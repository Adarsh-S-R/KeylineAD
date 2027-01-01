package collector

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
	"github.com/Adarsh-S-R/KeylineAD/internal/term"
	"github.com/go-ldap/ldap/v3"
)

// Client wraps an authenticated LDAP connection with domain context.
// ldapSearcher is the part of an LDAP connection the collectors use: a live *ldap.Conn, or an
// in-memory directory loaded from an AD Explorer snapshot (snapshot.go).
type ldapSearcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	Close() error
}

type Client struct {
	conn       ldapSearcher
	baseDN     string
	domainFQDN string
	configDN   string
	schemaDN   string
	server     string
	// forestRootDN is rootDSE rootDomainNamingContext (ForestDnsZones lives under it).
	forestRootDN string
	// refTime is when the directory was read: zero for a live connection (ages are measured from
	// now), the capture time for an AD Explorer snapshot.
	refTime time.Time
}

// now is the moment ages are measured from.
func (c *Client) now() time.Time {
	if !c.refTime.IsZero() {
		return c.refTime
	}
	return time.Now()
}

// Connect establishes an LDAP connection and authenticates with the credential type in cfg.
// LDAPS (636) is tried first, with certificate verification unless --tls-verify=false. A TLS
// handshake/certificate failure always fails closed (never falls back). Plaintext LDAP (389) is
// used as a fallback only when LDAPS itself cannot be reached (port closed/filtered), and for
// any credential only with --insecure-ldap (see plaintextFallbackErr).
func Connect(cfg *model.ScanConfig) (*Client, error) {
	if err := validateTarget(cfg); err != nil {
		return nil, err
	}
	if err := validateAuth(cfg); err != nil {
		return nil, err
	}
	server := cfg.Server
	if server == "" {
		server = cfg.Domain
	}

	conn, err := dialAndBind(cfg, server, true)
	if err != nil && errors.Is(err, errDial) {
		if ferr := plaintextFallbackErr(cfg, server, err); ferr != nil {
			return nil, ferr
		}
		term.Printf("[!] LDAPS (636) unreachable on %s; falling back to plaintext LDAP (389) - the bind credential will cross the network unencrypted\n", server)
		var plainErr error
		if conn, plainErr = dialAndBind(cfg, server, false); plainErr != nil {
			return nil, fmt.Errorf("LDAPS connect failed: %v; plaintext LDAP fallback: %w", err, plainErr)
		}
	} else if err != nil {
		return nil, err
	}

	// Discover base DN from rootDSE
	sr, err := conn.Search(&ldap.SearchRequest{
		BaseDN:     "",
		Scope:      ldap.ScopeBaseObject,
		Filter:     "(objectClass=*)",
		Attributes: []string{"defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "dnsHostName", "rootDomainNamingContext"},
	})
	if err != nil || len(sr.Entries) == 0 {
		return nil, fmt.Errorf("rootDSE query failed: %w", err)
	}

	root := sr.Entries[0]
	return &Client{
		conn:       &liveConn{Conn: conn, timeout: ldapTimeout, ping: ldapPing},
		baseDN:     root.GetAttributeValue("defaultNamingContext"),
		configDN:   root.GetAttributeValue("configurationNamingContext"),
		schemaDN:   root.GetAttributeValue("schemaNamingContext"),
		domainFQDN: root.GetAttributeValue("dnsHostName"),
		server:     server,

		forestRootDN: root.GetAttributeValue("rootDomainNamingContext"),
	}, nil
}

// plaintextFallbackErr says why Connect may not fall back to plaintext LDAP (389) after LDAPS
// (636) could not be reached, or nil when it may. A certificate logon never falls back. Every
// other credential needs --insecure-ldap: a password would cross the network in clear, an NT
// hash bind is an unsigned NTLM authentication an on-path attacker can relay (often of a
// privileged auditor account), and with a ccache the whole directory read is unsigned and
// unencrypted. Only an anonymous scan, which sends no credential, falls back on its own.
func plaintextFallbackErr(cfg *model.ScanConfig, server string, dialErr error) error {
	if hasCertCred(cfg) {
		return fmt.Errorf("certificate logon needs LDAPS (636), which is unreachable on %s: %w", server, dialErr)
	}
	if cfg.InsecureLDAP {
		return nil
	}
	var risk string
	switch {
	case hasPasswordCred(cfg):
		risk = "would send the bind password over the network unencrypted"
	case cfg.NTHash != "":
		risk = "would send an unsigned NTLM authentication that an on-path attacker can relay to other services, and the directory data in clear"
	case cfg.CCachePath != "":
		risk = "would read the whole directory over an unsigned, unencrypted connection"
	default:
		return nil
	}
	return fmt.Errorf("LDAPS (636) unreachable on %s, and a plaintext LDAP (389) fallback %s; "+
		"pass --insecure-ldap if you accept that risk: %w", server, risk, dialErr)
}

func (c *Client) Close() { c.conn.Close() }

func (c *Client) BaseDN() string   { return c.baseDN }
func (c *Client) ConfigDN() string { return c.configDN }
func (c *Client) SchemaDN() string { return c.schemaDN }

// search performs a paged LDAP search and returns all entries.
func (c *Client) search(baseDN, filter string, attrs []string) ([]*ldap.Entry, error) {
	return c.searchControls(baseDN, filter, attrs, nil)
}

// searchWithSDFlags performs a paged LDAP search requesting Owner+Group+DACL (0x07) via SDFlags control.
func (c *Client) searchWithSDFlags(baseDN, filter string, attrs []string) ([]*ldap.Entry, error) {
	sdCtrl := ldap.NewControlString("1.2.840.113556.1.4.801", false, "\x30\x03\x02\x01\x07")
	return c.searchControls(baseDN, filter, attrs, []ldap.Control{sdCtrl})
}

func (c *Client) searchControls(baseDN, filter string, attrs []string, extra []ldap.Control) ([]*ldap.Entry, error) {
	var entries []*ldap.Entry
	pagingControl := ldap.NewControlPaging(1000)

	for {
		controls := make([]ldap.Control, 0, 1+len(extra))
		controls = append(controls, pagingControl)
		controls = append(controls, extra...)
		req := &ldap.SearchRequest{
			BaseDN:     baseDN,
			Scope:      ldap.ScopeWholeSubtree,
			Filter:     filter,
			Attributes: attrs,
			Controls:   controls,
		}
		sr, err := c.conn.Search(req)
		if err != nil {
			return nil, fmt.Errorf("search %s %s: %w", baseDN, filter, err)
		}
		entries = append(entries, sr.Entries...)

		ctrl := ldap.FindControl(sr.Controls, ldap.ControlTypePaging)
		if ctrl == nil {
			break
		}
		paging := ctrl.(*ldap.ControlPaging)
		if len(paging.Cookie) == 0 {
			break
		}
		pagingControl.SetCookie(paging.Cookie)
	}
	return entries, nil
}

func parseSDRaw(raw []byte) (string, []model.ACE) {
	owner, effective, _ := parseSDRawFull(raw)
	return owner, effective
}

// parseSDRawFull also returns the ACEs that flow to descendants (inherit-only included), for
// containers whose delegations matter for the objects inside them (domain root, OUs).
func parseSDRawFull(raw []byte) (string, []model.ACE, []model.ACE) {
	if len(raw) == 0 {
		return "", nil, nil
	}
	owner, _, aces, err := acl.ParseSecurityDescriptor(raw)
	if err != nil {
		// A truncated/malformed ACL's partial ACE list could be missing exactly the grant that
		// would make an object look dangerous; don't let checks draw a false-safe conclusion from
		// an incomplete DACL, so the whole thing is discarded rather than kept partially.
		term.Printf("[!] malformed security descriptor, ACL discarded: %v\n", err)
		return "", nil, nil
	}
	for i := range aces {
		if aces[i].PrincipalName == "" {
			aces[i].PrincipalName = acl.WellKnownSIDName(aces[i].PrincipalSID)
		}
	}
	return owner, acl.FilterEffectiveACEs(aces), acl.InheritableACEs(aces)
}

func parseAllowedPrincipalsSD(raw []byte) []string {
	_, aces := parseSDRaw(raw)
	var sids []string
	seen := map[string]bool{}
	for _, a := range aces {
		if a.IsAllow && a.PrincipalSID != "" && !seen[a.PrincipalSID] {
			seen[a.PrincipalSID] = true
			sids = append(sids, a.PrincipalSID)
		}
	}
	return sids
}

// searchBase does a base-scope search (single object).
func (c *Client) searchBase(dn string, attrs []string) (*ldap.Entry, error) {
	sr, err := c.conn.Search(&ldap.SearchRequest{
		BaseDN:     dn,
		Scope:      ldap.ScopeBaseObject,
		Filter:     "(objectClass=*)",
		Attributes: attrs,
	})
	if err != nil || len(sr.Entries) == 0 {
		return nil, err
	}
	return sr.Entries[0], nil
}

// forestDomains returns the DNS names of the domains that have a crossRef with a NetBIOS name:
// every domain of the forest, but no application or configuration partition.
func forestDomains(crossRefs []*ldap.Entry) []string {
	var out []string
	for _, e := range crossRefs {
		if n := dnToFQDN(e.GetEqualFoldAttributeValue("nCName")); n != "" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// domainNetBIOS returns the NetBIOS name on the crossRef whose nCName is baseDN, or fallback when
// none can be read.
func domainNetBIOS(crossRefs []*ldap.Entry, baseDN, fallback string) string {
	for _, e := range crossRefs {
		if strings.EqualFold(e.GetEqualFoldAttributeValue("nCName"), baseDN) {
			if n := e.GetEqualFoldAttributeValue("nETBIOSName"); n != "" {
				return n
			}
		}
	}
	return fallback
}

// Domain info
func (c *Client) CollectDomainInfo() (*model.DomainInfo, error) {
	attrs := []string{
		"dc", "distinguishedName", "objectSid", "msDS-Behavior-Version",
		"forceLogoff", "minPwdLength", "lockoutThreshold", "ms-DS-MachineAccountQuota",
		"msDS-NcType", "nTMixedDomain",
	}
	entry, err := c.searchBase(c.baseDN, attrs)
	if err != nil {
		return nil, err
	}

	// Forest DFL from config partition
	forestEntry, _ := c.searchBase(
		"CN=Partitions,"+c.configDN,
		[]string{"msDS-Behavior-Version"},
	)

	// Schema version
	schemaEntry, _ := c.searchBase(c.schemaDN, []string{"objectVersion"})

	// Recycle Bin: the "Recycle Bin Feature" object under Optional Features is the feature's
	// static schema definition and normally always exists, enabled or not - its presence proves
	// nothing. Whether it is actually enabled is recorded as a backlink: the Partitions
	// container's own msDS-EnabledFeature attribute lists the DN of every optional feature
	// enabled for the forest, so that attribute - not the feature object - is what must be read.
	partitionsEntry, partitionsErr := c.searchBase("CN=Partitions,"+c.configDN, []string{"msDS-EnabledFeature"})

	// Entra ID sync indicators
	entraEntries, _ := c.search(c.baseDN,
		"(|(sAMAccountName=AZUREADSSOACC$)(sAMAccountName=MSOL_*)(sAMAccountName=AzureADKerberos$)(sAMAccountName=krbtgt_AzureAD))",
		[]string{"sAMAccountName", "distinguishedName"},
	)

	// krbtgt password age
	krbtgtEntries, _ := c.search(c.baseDN,
		"(samAccountName=krbtgt)",
		[]string{"pwdLastSet", "distinguishedName"},
	)

	// Pre-Windows 2000 Compatible Access group, found by its well-known SID so localized
	// group names work.
	pre2kEntries, pre2kErr := c.search(c.baseDN,
		"(objectSid=S-1-5-32-554)",
		[]string{"member", "sAMAccountName", "distinguishedName"},
	)

	// The NetBIOS name is chosen when the domain is created and need not match its DNS name
	// (spookysec.local can be THM-AD); it is stored only on the domain's crossRef object.
	crossRefs, _ := c.search("CN=Partitions,"+c.configDN, "(&(objectClass=crossRef)(nETBIOSName=*))",
		[]string{"nCName", "nETBIOSName"})

	info := &model.DomainInfo{
		FQDN:                  dnToFQDN(c.baseDN),
		NetBIOS:               domainNetBIOS(crossRefs, c.baseDN, entry.GetAttributeValue("dc")),
		DomainFunctionalLevel: attrInt(entry, "msDS-Behavior-Version"),
		MachineAccountQuota:   attrInt(entry, "ms-DS-MachineAccountQuota"),
		ForestDomains:         forestDomains(crossRefs),
	}

	if v, err := strconv.ParseInt(entry.GetAttributeValue("forceLogoff"), 10, 64); err == nil {
		off := v == math.MinInt64 // "never", else the grace period in negative 100 ns
		info.ForceLogoffOff = &off
	}
	info.SysvolReplication = c.sysvolReplication()

	if forestEntry != nil {
		info.ForestFunctionalLevel = attrInt(forestEntry, "msDS-Behavior-Version")
		info.ForestFunctionalLevelCollected = true
	}
	if schemaEntry != nil {
		info.SchemaVersion = attrInt(schemaEntry, "objectVersion")
	}

	if partitionsErr != nil {
		term.Printf("[!] Recycle Bin status query failed, leaving NotEvaluable: %v\n", partitionsErr)
	} else {
		info.RecycleBinCollected = true
		if partitionsEntry != nil {
			for _, dn := range partitionsEntry.GetAttributeValues("msDS-EnabledFeature") {
				if strings.Contains(strings.ToLower(dn), "cn=recycle bin feature,") {
					info.IsRecycleBinEnabled = true
					break
				}
			}
		}
	}

	for _, e := range entraEntries {
		sam := e.GetEqualFoldAttributeValue("sAMAccountName")
		if strings.EqualFold(sam, "AzureADKerberos$") || strings.EqualFold(sam, "krbtgt_AzureAD") {
			info.AzureADKerberosDetected = true
			continue
		}
		if strings.EqualFold(sam, "AZUREADSSOACC$") {
			info.EntraIDSyncDetected = true
			info.EntraIDSSOAccount = sam
		} else if strings.HasPrefix(strings.ToUpper(sam), "MSOL_") {
			info.EntraIDSyncDetected = true
			info.MSOnlineAccount = sam
		}
	}

	if len(krbtgtEntries) > 0 {
		if ps := fileTimeToTime(krbtgtEntries[0].GetAttributeValue("pwdLastSet")); ps != nil {
			info.KRBTGTPasswordLastSet = ps
			info.KRBTGTPasswordAge = int(c.now().Sub(*ps).Hours() / 24)
		}
	}

	if pre2kErr != nil {
		term.Printf("[!] Pre-Windows 2000 Compatible Access lookup failed, leaving NotEvaluable: %v\n", pre2kErr)
	} else if len(pre2kEntries) > 0 {
		e := pre2kEntries[0]
		info.PreAuth2kGroup = e.GetAttributeValue("sAMAccountName")
		if info.PreAuth2kGroup == "" {
			info.PreAuth2kGroup = "Pre-Windows 2000 Compatible Access"
		}
		members, mErr := c.rangedValues(e, "member")
		if mErr != nil {
			term.Printf("[!] Pre-Windows 2000 Compatible Access members incomplete, leaving NotEvaluable: %v\n", mErr)
		} else {
			info.Pre2kCollected = true
			info.Pre2kMembers = c.colMemberSIDs(members)
			info.Pre2kGroupPermissive = colPre2kPermissive(info.Pre2kMembers)
		}
	}

	// Count OUs
	ouEntries, _ := c.search(c.baseDN, "(objectClass=organizationalUnit)", []string{"distinguishedName"})
	info.OUCount = len(ouEntries)

	// SID from domain object
	if sidBytes := entry.GetRawAttributeValue("objectSid"); len(sidBytes) > 0 {
		info.SID = formatSID(sidBytes)
	}

	return info, nil
}

// sysvolReplication reads which replication service SYSVOL is set up for. DFSR keeps its groups under
// CN=DFSR-GlobalSettings and FRS its replica sets under CN=File Replication Service; other shares can
// have theirs there too, so only those of the SYSVOL type count (MS-FRS2 and the AD schema).
func (c *Client) sysvolReplication() *model.SysvolReplication {
	entries, err := c.search("CN=System,"+c.baseDN,
		"(|(objectClass=msDFSR-GlobalSettings)(objectClass=msDFSR-ReplicationGroup)(objectClass=nTFRSReplicaSet))",
		[]string{"objectClass", "msDFSR-Flags", "msDFSR-ReplicationGroupType", "fRSReplicaSetType"})
	if err != nil {
		term.Printf("[!] SYSVOL replication settings not read, leaving NotEvaluable: %v\n", err)
		return nil
	}
	r := &model.SysvolReplication{}
	for _, e := range entries {
		for _, class := range e.GetAttributeValues("objectClass") {
			switch strings.ToLower(class) {
			case "msdfsr-globalsettings":
				if n, err := strconv.Atoi(e.GetAttributeValue("msDFSR-Flags")); err == nil {
					r.MigrationState = &n
				}
			case "msdfsr-replicationgroup":
				r.DFSR = r.DFSR || attrInt(e, "msDFSR-ReplicationGroupType") == 1
			case "ntfrsreplicaset":
				r.FRS = r.FRS || attrInt(e, "fRSReplicaSetType") == 2
			}
		}
	}
	return r
}

// logonHoursRestrict reports whether a logonHours value (one bit per hour of the week) closes any
// hour. No value means no restriction.
func logonHoursRestrict(v []byte) bool {
	for _, b := range v {
		if b != 0xff {
			return true
		}
	}
	return false
}

// Domain Controllers
func (c *Client) CollectDomainControllers() ([]model.DomainController, error) {
	// DCs are found by their account type anywhere in the domain, not only in
	// OU=Domain Controllers: SERVER_TRUST_ACCOUNT (0x2000) for writable DCs, PARTIAL_SECRETS_ACCOUNT
	// (0x4000000) / primaryGroupID 521 for RODCs. A DC account outside the DC OU (moved, or a
	// rogue DCShadow-style object) must still be seen.
	entries, err := c.searchWithSDFlags(
		c.baseDN,
		colDCFilter,
		[]string{
			"distinguishedName", "dNSHostName", "objectSid", "operatingSystem",
			"operatingSystemVersion", "userAccountControl", "lastLogonTimestamp", "pwdLastSet",
			"whenCreated", "msDS-isRODC", "servicePrincipalName", "sAMAccountName", "cn",
			"msDS-SupportedEncryptionTypes", "nTSecurityDescriptor", "managedBy",
			"msDS-RevealOnDemandGroup", "msDS-NeverRevealGroup", "msDS-RevealedList", "primaryGroupID",
			"msDS-AllowedToActOnBehalfOfOtherIdentity",
		},
	)
	if err != nil {
		return nil, err
	}

	var dcs []model.DomainController
	for _, e := range entries {
		uac := attrInt64(e, "userAccountControl")
		dc := model.DomainController{
			DN:              e.GetAttributeValue("distinguishedName"),
			Hostname:        e.GetAttributeValue("dNSHostName"),
			OperatingSystem: e.GetAttributeValue("operatingSystem"),
			IsRODC:          (uac&0x4000000) != 0 || strings.EqualFold(e.GetAttributeValue("msDS-isRODC"), "TRUE"), // PARTIAL_SECRETS_ACCOUNT
			ManagedBy:       e.GetAttributeValue("managedBy"),
			RevealOnDemand:  e.GetAttributeValues("msDS-RevealOnDemandGroup"),
			NeverReveal:     e.GetAttributeValues("msDS-NeverRevealGroup"),
			RevealedList:    revealedDNs(e.GetAttributeValues("msDS-RevealedList")),
			UAC:             uac,
			PrimaryGroupID:  attrInt(e, "primaryGroupID"),
			SPNs:            e.GetAttributeValues("servicePrincipalName"),
			OSBuild:         colOSBuild(e.GetAttributeValue("operatingSystemVersion")),
		}
		if dc.OperatingSystem != "" && !patchlevel.IsWindowsOS(dc.OperatingSystem) {
			dc.OSBuild = "" // Samba: operatingSystemVersion is Samba's own version, not a Windows build
		}
		if sidBytes := e.GetRawAttributeValue("objectSid"); len(sidBytes) > 0 {
			dc.SID = formatSID(sidBytes)
		}
		if rbcdRaw := e.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity"); len(rbcdRaw) > 0 {
			dc.AllowedToActPrincipals = parseAllowedPrincipalsSD(rbcdRaw)
		}
		if sdBytes := e.GetRawAttributeValue("nTSecurityDescriptor"); len(sdBytes) > 0 {
			dc.OwnerSID, dc.ACEs = parseSDRaw(sdBytes)
		}
		if ll := e.GetAttributeValue("lastLogonTimestamp"); ll != "" {
			dc.LastLogon = fileTimeToTime(ll)
		}
		dc.PasswordLastSet = fileTimeToTime(e.GetAttributeValue("pwdLastSet"))
		encTypes := attrInt(e, "msDS-SupportedEncryptionTypes")
		dc.SupportedEncTypes = decodeEncTypes(encTypes)

		// The Entra Kerberos server object (CN=AzureADKerberos) is an RODC-shaped computer
		// account. Mark it so checks can tell it from a real DC. (The E3514235-... SPN is the
		// replication/GC SPN on every writable DC and says nothing about Entra Kerberos.)
		dc.AzureADKerberos = strings.EqualFold(e.GetAttributeValue("cn"), "AzureADKerberos") ||
			strings.EqualFold(e.GetAttributeValue("sAMAccountName"), "AzureADKerberos$")
		// msDS-RevealedList is a constructed attribute, which a DC may leave out of a subtree
		// search. Ask each RODC's own object for it when the search gave nothing. Samba and
		// directory snapshots do not have it at all; there msDS-RevealedUsers, the stored attribute
		// it is made from, still says whose secrets the RODC received.
		if dc.IsRODC && !dc.AzureADKerberos && len(dc.RevealedList) == 0 && dc.DN != "" {
			if be, err := c.searchBase(dc.DN, []string{"msDS-RevealedList", "msDS-RevealedUsers"}); err == nil && be != nil {
				if vals, err := c.rangedValues(be, "msDS-RevealedList"); err == nil {
					dc.RevealedList = revealedDNs(vals)
				}
				if len(dc.RevealedList) == 0 {
					if vals, err := c.rangedValues(be, "msDS-RevealedUsers"); err == nil {
						dc.RevealedUsers = revealedDNs(vals)
					}
				}
			}
		}
		dcs = append(dcs, dc)
	}
	return dcs, nil
}

// lapsSchemaAttributes are read from the schema because legacy LAPS gets a new schemaIDGUID in
// every forest it is installed in, so an ACE scoped to it cannot be named from a fixed table.
var lapsSchemaAttributes = []string{"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory",
	"msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory"}

// CollectSchemaAttributeNames reads the schemaIDGUID of the LAPS password attributes from the
// schema naming context: GUID (lower case) -> lDAPDisplayName. Attributes not in the schema are
// left out.
func (c *Client) CollectSchemaAttributeNames() (map[string]string, error) {
	if c.schemaDN == "" {
		return nil, fmt.Errorf("schema naming context not known")
	}
	var f strings.Builder
	f.WriteString("(&(objectClass=attributeSchema)(|")
	for _, n := range lapsSchemaAttributes {
		f.WriteString("(lDAPDisplayName=" + ldap.EscapeFilter(n) + ")")
	}
	f.WriteString("))")
	entries, err := c.search(c.schemaDN, f.String(), []string{"lDAPDisplayName", "schemaIDGUID"})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, e := range entries {
		name := e.GetAttributeValue("lDAPDisplayName")
		if raw := e.GetRawAttributeValue("schemaIDGUID"); name != "" && len(raw) == 16 {
			out[strings.ToLower(acl.FormatGUID(raw))] = name
		}
	}
	return out, nil
}

// revealedDNs turns msDS-RevealedList (DN-String) or msDS-RevealedUsers (DN-Binary) values, one
// per cached secret attribute, into the distinct account DNs.
func revealedDNs(vals []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range vals {
		dn := model.DNFromDNString(v)
		if k := strings.ToLower(dn); dn != "" && !seen[k] {
			seen[k] = true
			out = append(out, dn)
		}
	}
	return out
}

// Users
func (c *Client) CollectAccounts() ([]model.Account, error) {
	entries, err := c.search(
		c.baseDN,
		// Managed service accounts are not objectCategory=person. A class the schema does not know
		// makes only its own OR branch undefined, so older forests still return their users.
		"(|(&(objectCategory=person)(objectClass=user))(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-DelegatedManagedServiceAccount))",
		[]string{
			"distinguishedName", "sAMAccountName", "displayName", "userPrincipalName",
			"mail", "department", "title", "manager", "objectSid", "sIDHistory",
			"userAccountControl", "lastLogonTimestamp", "pwdLastSet", "whenCreated",
			"memberOf", "servicePrincipalName", "adminCount", "description",
			"msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
			"altSecurityIdentities", "unixUserPassword", "userPassword",
			"msDS-SupportedEncryptionTypes", "msDS-GroupMSAMembership", "primaryGroupID",
			// Logon script and the Windows Server 2025 dMSA migration back-link (ignored by
			// older schemas, which simply return nothing for it).
			"scriptPath", "msDS-SupersededManagedAccountLink",
			// Entra Connect source anchor (presence only: the account is synchronized).
			"mS-DS-ConsistencyGuid",
			"objectClass", "msDS-HostServiceAccountBL",
			"msDS-AssignedAuthNPolicy", "msDS-AssignedAuthNPolicySilo", "logonHours",
		},
	)
	if err != nil {
		return nil, err
	}

	now := c.now()
	var accounts []model.Account
	for _, e := range entries {
		uac := attrInt64(e, "userAccountControl")
		acc := model.Account{
			DN:                    e.GetAttributeValue("distinguishedName"),
			SAMAccountName:        e.GetAttributeValue("sAMAccountName"),
			DisplayName:           e.GetAttributeValue("displayName"),
			UPN:                   e.GetAttributeValue("userPrincipalName"),
			Email:                 e.GetAttributeValue("mail"),
			Department:            e.GetAttributeValue("department"),
			Title:                 e.GetAttributeValue("title"),
			Manager:               e.GetAttributeValue("manager"),
			PrimaryGroupID:        attrInt(e, "primaryGroupID"),
			UAC:                   uac,
			IsEnabled:             (uac & 0x2) == 0,
			PasswordNeverExpires:  (uac & 0x10000) != 0,
			PasswordNotRequired:   (uac & 0x20) != 0,
			UACHidden:             e.GetAttributeValue("userAccountControl") == "", // no account is without one
			AdminCount:            attrInt(e, "adminCount"),
			MemberOf:              e.GetAttributeValues("memberOf"),
			SPNs:                  e.GetAttributeValues("servicePrincipalName"),
			AltSecurityIdentities: e.GetAttributeValues("altSecurityIdentities"),
			AllowedToDelegateTo:   e.GetAttributeValues("msDS-AllowedToDelegateTo"),
			HasUserPassword:       len(e.GetRawAttributeValue("userPassword")) > 0,
			HasUnixUserPassword:   len(e.GetRawAttributeValue("unixUserPassword")) > 0,
			WhenCreated:           colGeneralizedTime(e.GetAttributeValue("whenCreated")),

			ScriptPath:                   e.GetAttributeValue("scriptPath"),
			SupersededManagedAccountLink: e.GetAttributeValue("msDS-SupersededManagedAccountLink"),
			ManagedType:                  managedAccountType(e),
			AuthNPolicy:                  e.GetAttributeValue("msDS-AssignedAuthNPolicy"),
			AuthNPolicySilo:              e.GetAttributeValue("msDS-AssignedAuthNPolicySilo"),
		}
		acc.LogonHoursSet = logonHoursRestrict(e.GetRawAttributeValue("logonHours"))
		if acc.ManagedType == "smsa" {
			acc.InstalledOn = e.GetAttributeValues("msDS-HostServiceAccountBL")
		}
		acc.SupportedEncTypes, acc.EncTypesSet = colEncTypes(e)
		if sidBytes := e.GetRawAttributeValue("objectSid"); len(sidBytes) > 0 {
			acc.SID = formatSID(sidBytes)
		}
		for _, sh := range e.GetRawAttributeValues("sIDHistory") {
			acc.SIDHistory = append(acc.SIDHistory, formatSID(sh))
		}
		if ll := e.GetAttributeValue("lastLogonTimestamp"); ll != "" {
			acc.LastLogon = fileTimeToTime(ll)
			if acc.LastLogon != nil {
				acc.NeverLoggedOn = false
				acc.IsActive = now.Sub(*acc.LastLogon) < 90*24*time.Hour
				acc.IsStaleLogin = now.Sub(*acc.LastLogon) > 90*24*time.Hour
			}
		} else {
			acc.NeverLoggedOn = true
		}
		if ps := fileTimeToTime(e.GetAttributeValue("pwdLastSet")); ps != nil {
			acc.PasswordLastSet = ps
			acc.IsPasswordStale = now.Sub(*ps) > 365*24*time.Hour
		}

		// Delegation type. RBCD (who may delegate TO this account) is parsed on its own: it
		// is independent of what this account may delegate to, and is a takeover edge either way.
		acc.DelegationType, acc.AllowedToActPrincipals = colDelegation(uac, acc.AllowedToDelegateTo,
			e.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity"))

		acc.SourceAnchorSet = len(e.GetRawAttributeValue("mS-DS-ConsistencyGuid")) > 0
		if model.IsEntraConnectorAccount(acc.SAMAccountName) {
			acc.EntraConnectServer, acc.EntraTenant = model.ParseEntraConnectDescription(e.GetAttributeValue("description"))
		}

		// A credential left in the description: a keyword followed by a value, not a mention
		// such as "password reset contact" (model.DescriptionHasCredential).
		acc.DescriptionFlagged = model.DescriptionHasCredential(e.GetAttributeValue("description"))

		acc.GroupCount = len(acc.MemberOf)
		accounts = append(accounts, acc)
	}
	return accounts, nil
}

// Computers
func (c *Client) CollectComputers() ([]model.Computer, error) {
	entries, err := c.search(
		c.baseDN,
		// DCs and RODCs (SERVER_TRUST 0x2000, PARTIAL_SECRETS 0x4000000) are collected by
		// CollectDomainControllers.
		"(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=8192))(!(userAccountControl:1.2.840.113556.1.4.803:=67108864)))",
		[]string{
			"distinguishedName", "sAMAccountName", "dNSHostName", "objectSid",
			"operatingSystem", "operatingSystemVersion", "userAccountControl",
			"lastLogonTimestamp", "pwdLastSet", "whenCreated", "memberOf",
			"servicePrincipalName", "msDS-AllowedToDelegateTo",
			"msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-SupportedEncryptionTypes",
			"ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime", "primaryGroupID", "objectClass",
		},
	)
	if err != nil {
		return nil, err
	}

	now := c.now()
	var computers []model.Computer
	for _, e := range entries {
		// Managed service account classes derive from computer; CollectAccounts reads them. They
		// are dropped here, not in the filter: a NOT on a class missing from the schema is
		// undefined and would hide every computer.
		if managedAccountType(e) != "" {
			continue
		}
		uac := attrInt64(e, "userAccountControl")
		comp := model.Computer{
			DN:                  e.GetAttributeValue("distinguishedName"),
			Name:                strings.TrimSuffix(e.GetAttributeValue("sAMAccountName"), "$"),
			DNSHostName:         e.GetAttributeValue("dNSHostName"),
			OperatingSystem:     e.GetAttributeValue("operatingSystem"),
			OperatingSystemVer:  e.GetAttributeValue("operatingSystemVersion"),
			IsEnabled:           (uac & 0x2) == 0,
			PrimaryGroupID:      attrInt(e, "primaryGroupID"),
			UAC:                 uac,
			UACHidden:           e.GetAttributeValue("userAccountControl") == "",
			MemberOf:            e.GetAttributeValues("memberOf"),
			SPNs:                e.GetAttributeValues("servicePrincipalName"),
			AllowedToDelegateTo: e.GetAttributeValues("msDS-AllowedToDelegateTo"),
			WhenCreated:         colGeneralizedTime(e.GetAttributeValue("whenCreated")),
		}
		comp.SupportedEncTypes, comp.EncTypesSet = colEncTypes(e)
		if sidBytes := e.GetRawAttributeValue("objectSid"); len(sidBytes) > 0 {
			comp.SID = formatSID(sidBytes)
		}
		if ll := fileTimeToTime(e.GetAttributeValue("lastLogonTimestamp")); ll != nil {
			comp.LastLogon = ll
			comp.IsStale = now.Sub(*ll) > 90*24*time.Hour
		}
		if ps := fileTimeToTime(e.GetAttributeValue("pwdLastSet")); ps != nil {
			comp.PasswordLastSet = ps
		}
		if lapExp := fileTimeToTime(e.GetAttributeValue("msLAPS-PasswordExpirationTime")); lapExp != nil {
			comp.LAPSExpiry = lapExp
			comp.HasLAPS = true
		} else if lapExp := fileTimeToTime(e.GetAttributeValue("ms-Mcs-AdmPwdExpirationTime")); lapExp != nil {
			comp.LAPSExpiry = lapExp
			comp.HasLAPS = true
		}

		os := strings.ToLower(comp.OperatingSystem)
		comp.IsLegacyOS = strings.Contains(os, "2003") || strings.Contains(os, "2000") ||
			strings.Contains(os, "xp") || strings.Contains(os, "vista") ||
			strings.Contains(os, "windows 7") || strings.Contains(os, "2008")

		comp.DelegationType, comp.AllowedToActPrincipals = colDelegation(uac, comp.AllowedToDelegateTo,
			e.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity"))

		computers = append(computers, comp)
	}
	return computers, nil
}

// Groups

func (c *Client) CollectGroups() ([]model.Group, error) {
	entries, err := c.search(
		c.baseDN,
		"(objectClass=group)",
		[]string{"distinguishedName", "sAMAccountName", "objectSid", "member", "adminCount", "managedBy"},
	)
	if err != nil {
		return nil, err
	}

	domSID := c.getDomainSID()
	var groups []model.Group
	var rangeErrs []string
	for _, e := range entries {
		members, rErr := c.rangedValues(e, "member")
		if rErr != nil {
			rangeErrs = append(rangeErrs, rErr.Error())
		}
		g := model.Group{
			DN:             e.GetAttributeValue("distinguishedName"),
			SAMAccountName: e.GetAttributeValue("sAMAccountName"),
			Members:        members,
			AdminCount:     attrInt(e, "adminCount"),
			ManagedBy:      e.GetAttributeValue("managedBy"),
		}
		if sidBytes := e.GetRawAttributeValue("objectSid"); len(sidBytes) > 0 {
			g.SID = formatSID(sidBytes)
		}
		// Privilege comes from the group's SID (acl.MarkPrivileged), not adminCount: SDProp
		// stamps adminCount=1 on every group nested in a protected group and never clears it.
		g.IsPrivileged = acl.IsProtectedGroupSID(g.SID) || isDA_EA_SA(g.SID, domSID)
		groups = append(groups, g)
	}
	if len(rangeErrs) > 0 {
		return groups, fmt.Errorf("%w: %d group(s): %s", ErrGroupMembersIncomplete, len(rangeErrs), strings.Join(rangeErrs, "; "))
	}
	return groups, nil
}

// ErrGroupMembersIncomplete: groups were collected but some large groups' members could not
// be fully read (range retrieval failed part-way).
var ErrGroupMembersIncomplete = errors.New("group membership incomplete")

// OUs
func (c *Client) CollectOUs() ([]model.OU, error) {
	entries, err := c.searchWithSDFlags(
		c.baseDN,
		"(objectClass=organizationalUnit)",
		[]string{"distinguishedName", "name", "gPLink", "gPOptions",
			"isCriticalSystemObject", "objectGUID", "nTSecurityDescriptor"},
	)
	if err != nil {
		return nil, err
	}

	var ous []model.OU
	for _, e := range entries {
		ou := model.OU{
			ObjectGUID:        objectGUID(e),
			DN:                e.GetAttributeValue("distinguishedName"),
			Name:              e.GetAttributeValue("name"),
			BlocksInheritance: attrInt(e, "gPOptions")&1 != 0,
		}
		// Parse gPLink: keep every link with its options, but only enabled
		// links count as LinkedGPOs (a disabled link applies nowhere).
		if gplink := e.GetAttributeValue("gPLink"); gplink != "" {
			ou.GPLinks = parseGPLink(gplink)
			ou.LinkedGPOs = enabledGPLinkGUIDs(ou.GPLinks)
		}
		// "Protect from accidental deletion" is an explicit DENY Delete/DeleteTree for Everyone
		// (S-1-1-0). isCriticalSystemObject only marks system objects and protects nothing.
		if sdBytes := e.GetRawAttributeValue("nTSecurityDescriptor"); len(sdBytes) > 0 {
			ou.OwnerSID, ou.ACEs, ou.InheritableACEs = parseSDRawFull(sdBytes)
			for _, ace := range ou.ACEs {
				if !ace.IsAllow && ace.PrincipalSID == "S-1-1-0" && (ace.AccessMask&0x10040 != 0) {
					ou.ProtectedFromDeletion = true
					break
				}
			}
		}
		ous = append(ous, ou)
	}
	return ous, nil
}

// Trusts
func (c *Client) CollectTrusts() ([]model.Trust, error) {
	entries, err := c.search(
		c.baseDN,
		"(objectClass=trustedDomain)",
		[]string{"distinguishedName", "trustType", "trustDirection", "trustAttributes",
			"trustPartner", "flatName", "securityIdentifier"},
	)
	if err != nil {
		return nil, err
	}

	var trusts []model.Trust
	for _, e := range entries {
		trusts = append(trusts, colParseTrust(e))
	}
	return trusts, nil
}

// ADCS - CAs, Templates, published status, and OID issuance policy links (ESC13)
func (c *Client) CollectADCS() ([]model.CertificateAuthority, []model.CertTemplate, bool, bool, error) {
	pkiBase := "CN=Public Key Services,CN=Services," + c.configDN

	// Certificate Authorities
	caEntries, err := c.searchWithSDFlags(
		"CN=Certification Authorities,"+pkiBase,
		"(objectClass=certificationAuthority)",
		[]string{"cn", "distinguishedName", "cACertificate", "objectGUID", "nTSecurityDescriptor"},
	)
	if err != nil {
		return nil, nil, false, false, err
	}

	// Enrollment Services (Enterprise CAs)
	esEntries, esErr := c.searchWithSDFlags(
		"CN=Enrollment Services,"+pkiBase,
		"(objectClass=pKIEnrollmentService)",
		[]string{
			"cn", "distinguishedName", "dNSHostName", "cACertificateDN", "cACertificate",
			"certificateTemplates", "flags", "objectGUID", "nTSecurityDescriptor",
		},
	)

	publishedByTemplate := map[string][]string{}
	// One entry per enrollment service. A root CA certificate object often has the same name as the
	// enterprise CA (a single-tier PKI); it is a different object with its own permissions, which
	// CollectCriticalACLs reads.
	var cas []model.CertificateAuthority
	enterprise := map[string]bool{}
	for _, e := range esEntries {
		cn := e.GetAttributeValue("cn")
		enterprise[strings.ToLower(cn)] = true
		enabledTpls := e.GetAttributeValues("certificateTemplates")
		for _, tName := range enabledTpls {
			key := strings.ToLower(strings.TrimSpace(tName))
			if key != "" {
				publishedByTemplate[key] = append(publishedByTemplate[key], cn)
			}
		}
		cas = append(cas, enrollmentServiceCA(e))
	}
	for _, e := range caEntries {
		if enterprise[strings.ToLower(e.GetAttributeValue("cn"))] {
			continue
		}
		cas = append(cas, certificationAuthorityCA(e, esErr == nil)) // no enrollment service of that name
	}
	publishedCollected := esErr == nil && len(esEntries) > 0

	// Enterprise OID issuance policies linked to AD groups (msDS-OIDToGroupLink)
	oidToGroup := map[string]string{}
	oidEntries, oidErr := c.search(
		"CN=OID,"+pkiBase,
		"(objectClass=msPKI-Enterprise-Oid)",
		[]string{"msPKI-Cert-Template-OID", "msDS-OIDToGroupLink"},
	)
	oidLinksCollected := oidErr == nil
	for _, oe := range oidEntries {
		oid := strings.TrimSpace(oe.GetAttributeValue("msPKI-Cert-Template-OID"))
		grpDN := strings.TrimSpace(oe.GetAttributeValue("msDS-OIDToGroupLink"))
		if oid != "" && grpDN != "" {
			oidToGroup[oid] = grpDN
		}
	}

	// Certificate Templates
	tmplEntries, err := c.searchWithSDFlags(
		"CN=Certificate Templates,"+pkiBase,
		"(objectClass=pKICertificateTemplate)",
		[]string{
			"cn", "distinguishedName", "msPKI-Certificate-Name-Flag",
			"msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag",
			"pKIExtendedKeyUsage", "msPKI-RA-Signature",
			"msPKI-Template-Schema-Version", "msPKI-Certificate-Application-Policy",
			"msPKI-RA-Application-Policies", "msPKI-Minimal-Key-Size",
			"msPKI-Template-Minor-Revision", "flags", "objectGUID",
			"nTSecurityDescriptor", "pKIOverlapPeriod", "pKIExpirationPeriod",
			"msPKI-Supersede-Templates", "revision",
			"msPKI-Cert-Template-OID", "msPKI-Certificate-Policy", "msPKI-RA-Policies",
		},
	)
	if err != nil {
		return cas, nil, oidLinksCollected, publishedCollected, err
	}

	var templates []model.CertTemplate
	for _, e := range tmplEntries {
		nameFlag := attrInt64(e, "msPKI-Certificate-Name-Flag")
		enrollFlag := attrInt64(e, "msPKI-Enrollment-Flag")
		_, tmplACEs := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		ownerSID, _ := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		issuanceOIDs := e.GetAttributeValues("msPKI-Certificate-Policy")
		var linkedGroups []string
		seenGroup := map[string]bool{}
		for _, oid := range issuanceOIDs {
			if grpDN := oidToGroup[strings.TrimSpace(oid)]; grpDN != "" && !seenGroup[grpDN] {
				seenGroup[grpDN] = true
				linkedGroups = append(linkedGroups, grpDN)
			}
		}
		name := e.GetAttributeValue("cn")
		t := model.CertTemplate{
			ObjectGUID:              objectGUID(e),
			Name:                    name,
			DN:                      e.GetAttributeValue("distinguishedName"),
			SchemaVersion:           attrInt(e, "msPKI-Template-Schema-Version"),
			OwnerSID:                ownerSID,
			EnrolleeSuppliesSubject: (nameFlag & 0x1) != 0,        // CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
			SubjectAltRequireUPN:    (nameFlag & 0x02000000) != 0, // CT_FLAG_SUBJECT_ALT_REQUIRE_UPN
			RequiresManagerApproval: (enrollFlag & 0x2) != 0,      // CT_FLAG_PEND_ALL_REQUESTS
			AuthorizedSignatures:    attrInt(e, "msPKI-RA-Signature"),
			EKUs:                    e.GetAttributeValues("pKIExtendedKeyUsage"),
			ApplicationPolicies:     e.GetAttributeValues("msPKI-Certificate-Application-Policy"),
			RAApplicationPolicies:   colRAAppPolicies(e.GetAttributeValues("msPKI-RA-Application-Policies")),
			IssuanceOIDs:            issuanceOIDs,
			LinkedGroups:            linkedGroups,
			PublishedOnCAs:          publishedByTemplate[strings.ToLower(name)],
			EnrollmentFlag:          enrollFlag,
			PrivateKeyFlag:          attrInt64(e, "msPKI-Private-Key-Flag"),
			CertificateNameFlag:     nameFlag,
			MinKeySize:              attrInt(e, "msPKI-Minimal-Key-Size"),
			ValidityPeriod:          filetimeIntervalToSpan(rawLargeInt(e, "pKIExpirationPeriod")),
			RenewalPeriod:           filetimeIntervalToSpan(rawLargeInt(e, "pKIOverlapPeriod")),
			ACEs:                    tmplACEs,
		}
		templates = append(templates, t)
	}
	return cas, templates, oidLinksCollected, publishedCollected, nil
}

// objectGUID reads an entry's objectGUID in the form BloodHound uses: upper case, no braces.
func objectGUID(e *ldap.Entry) string {
	return strings.ToUpper(acl.FormatGUID(e.GetRawAttributeValue("objectGUID")))
}

// GPOs (LDAP portion - no SYSVOL)
func (c *Client) CollectGPOs() ([]model.GPO, error) {
	entries, err := c.searchWithSDFlags(
		"CN=Policies,CN=System,"+c.baseDN,
		"(objectClass=groupPolicyContainer)",
		[]string{"cn", "distinguishedName", "displayName", "gPCFileSysPath", "flags", "gPCWQLFilter", "objectGUID", "nTSecurityDescriptor"},
	)
	if err != nil {
		return nil, err
	}

	var gpos []model.GPO
	for _, e := range entries {
		gpoOwner, gpoACEs := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		gpo := model.GPO{
			ObjectGUID:  objectGUID(e),
			GUID:        e.GetAttributeValue("cn"),
			Name:        e.GetAttributeValue("displayName"),
			DN:          e.GetAttributeValue("distinguishedName"),
			FileSysPath: e.GetAttributeValue("gPCFileSysPath"),
			Flags:       attrInt(e, "flags"),
			OwnerSID:    gpoOwner,
			ACEs:        gpoACEs,
			WMIFilter:   ParseGPCWQLFilter(e.GetAttributeValue("gPCWQLFilter")),
		}
		gpos = append(gpos, gpo)
	}
	return gpos, nil
}

// Password policy
func (c *Client) CollectPasswordPolicy() (*model.PasswordPolicy, *model.LockoutPolicy, error) {
	entry, err := c.searchBase(c.baseDN, []string{
		"minPwdLength", "maxPwdAge", "minPwdAge", "pwdHistoryLength",
		"pwdProperties", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
	})
	if err != nil || entry == nil {
		return nil, nil, err
	}

	pwdProps := attrInt(entry, "pwdProperties")
	pp := &model.PasswordPolicy{
		MinLength:            attrInt(entry, "minPwdLength"),
		HistoryCount:         attrInt(entry, "pwdHistoryLength"),
		ComplexityEnabled:    (pwdProps & 0x1) != 0,
		ReversibleEncryption: (pwdProps & 0x10) != 0,
	}
	// maxPwdAge is "never" when 0 or 0x8000000000000000 (math.MinInt64).
	pp.MaxAge, pp.NeverExpires = colADInterval(attrInt64(entry, "maxPwdAge"), 24*time.Hour, true)
	pp.MinAge, _ = colADInterval(attrInt64(entry, "minPwdAge"), 24*time.Hour, false)

	lp := &model.LockoutPolicy{
		Threshold: attrInt(entry, "lockoutThreshold"),
	}
	// lockoutDuration 0 or "forever" (MinInt64) means locked until an administrator unlocks.
	lp.Duration, lp.UntilAdminUnlock = colADInterval(attrInt64(entry, "lockoutDuration"), time.Minute, true)
	lp.ObservationWindow, _ = colADInterval(attrInt64(entry, "lockOutObservationWindow"), time.Minute, false)

	return pp, lp, nil
}

// Fine-grained password policies
func (c *Client) CollectFGPPs() ([]model.FineGrainedPasswordPolicy, error) {
	entries, err := c.search(
		"CN=Password Settings Container,CN=System,"+c.baseDN,
		"(objectClass=msDS-PasswordSettings)",
		[]string{
			"distinguishedName", "cn", "msDS-PasswordSettingsPrecedence",
			"msDS-MinimumPasswordLength", "msDS-MaximumPasswordAge",
			"msDS-MinimumPasswordAge", "msDS-PasswordHistoryLength",
			"msDS-PasswordComplexityEnabled", "msDS-PasswordReversibleEncryptionEnabled",
			"msDS-LockoutThreshold", "msDS-LockoutDuration",
			"msDS-LockoutObservationWindow", "msDS-PSOAppliesTo",
		},
	)
	if err != nil {
		return nil, err
	}

	var fgpps []model.FineGrainedPasswordPolicy
	for _, e := range entries {
		f := model.FineGrainedPasswordPolicy{
			DN:         e.GetAttributeValue("distinguishedName"),
			Name:       e.GetAttributeValue("cn"),
			Precedence: attrInt(e, "msDS-PasswordSettingsPrecedence"),
			AppliesTo:  e.GetAttributeValues("msDS-PSOAppliesTo"),
			PasswordPolicy: model.PasswordPolicy{
				MinLength:            attrInt(e, "msDS-MinimumPasswordLength"),
				HistoryCount:         attrInt(e, "msDS-PasswordHistoryLength"),
				ComplexityEnabled:    strings.EqualFold(e.GetAttributeValue("msDS-PasswordComplexityEnabled"), "TRUE"),
				ReversibleEncryption: strings.EqualFold(e.GetAttributeValue("msDS-PasswordReversibleEncryptionEnabled"), "TRUE"),
			},
			LockoutPolicy: model.LockoutPolicy{
				Threshold: attrInt(e, "msDS-LockoutThreshold"),
			},
		}
		f.PasswordPolicy.MaxAge, f.PasswordPolicy.NeverExpires = colADInterval(attrInt64(e, "msDS-MaximumPasswordAge"), 24*time.Hour, true)
		f.PasswordPolicy.MinAge, _ = colADInterval(attrInt64(e, "msDS-MinimumPasswordAge"), 24*time.Hour, false)
		f.LockoutPolicy.Duration, f.LockoutPolicy.UntilAdminUnlock = colADInterval(attrInt64(e, "msDS-LockoutDuration"), time.Minute, true)
		f.LockoutPolicy.ObservationWindow, _ = colADInterval(attrInt64(e, "msDS-LockoutObservationWindow"), time.Minute, false)
		fgpps = append(fgpps, f)
	}
	return fgpps, nil
}

// CollectCriticalACLs reads the permissions of the domain root, AdminSDHolder, the DC OU, the
// schema, the PKI objects and every group and user with adminCount=1. unread lists the kinds
// (model.Coverage.UnreadACLs) of which some could not be read, and err is the first failure. PKI
// objects need not exist; the others always do.
func (c *Client) CollectCriticalACLs() (acls []model.ObjectACL, unread []string, err error) {
	failed := func(kind string, why error) {
		if !slices.Contains(unread, kind) {
			unread = append(unread, kind)
		}
		if err == nil {
			err = why
		}
	}
	errNoSD := errors.New("the account may not read the permissions")

	// Targets: domain root, AdminSDHolder, DC OU, Schema, PKI Containers
	pkiBase := "CN=Public Key Services,CN=Services," + c.configDN
	targets := []struct {
		dn      string
		objType string
	}{
		{c.baseDN, "domain"},
		{"CN=AdminSDHolder,CN=System," + c.baseDN, "adminsdholder"},
		{"OU=Domain Controllers," + c.baseDN, "ou"},
		{"CN=Schema," + c.configDN, "schema"},
		{pkiBase, "pki"},
		{"CN=Enrollment Services," + pkiBase, "pki"},
		{"CN=Certificate Templates," + pkiBase, "pki"},
		{"CN=NTAuthCertificates," + pkiBase, "pki"},
	}

	for _, t := range targets {
		entry, searchErr := c.conn.Search(&ldap.SearchRequest{
			BaseDN:     t.dn,
			Scope:      ldap.ScopeBaseObject,
			Filter:     "(objectClass=*)",
			Attributes: []string{"objectGUID", "nTSecurityDescriptor"},
			// SD flags control: request DACL+OWNER+GROUP (0x07)
			Controls: []ldap.Control{
				ldap.NewControlString("1.2.840.113556.1.4.801", false, "\x30\x03\x02\x01\x07"),
			},
		})
		if searchErr != nil || len(entry.Entries) == 0 {
			if searchErr == nil {
				searchErr = errors.New("not visible to the account")
			}
			if t.objType != "pki" || !colIsNoSuchObject(searchErr) {
				failed(t.objType, fmt.Errorf("%s: %w", t.dn, searchErr))
			}
			continue
		}
		ownerSID, aces, inheritable := parseSDRawFull(entry.Entries[0].GetRawAttributeValue("nTSecurityDescriptor"))
		if ownerSID == "" && aces == nil {
			failed(t.objType, fmt.Errorf("%s: %w", t.dn, errNoSD))
		}
		acls = append(acls, model.ObjectACL{
			ObjectGUID:      objectGUID(entry.Entries[0]),
			ObjectDN:        t.dn,
			ObjectType:      t.objType,
			OwnerSID:        ownerSID,
			OwnerName:       acl.WellKnownSIDName(ownerSID),
			ACEs:            aces,
			InheritableACEs: inheritable,
		})
	}

	// Every other PKI object: issuance policies, root and intermediate certificates, CRL
	// distribution points. Templates and enrollment services are read by CollectADCS.
	have := map[string]bool{}
	for _, a := range acls {
		have[strings.ToLower(a.ObjectDN)] = true
	}
	entries, pkiErr := c.searchWithSDFlags(pkiBase,
		"(|(objectClass=container)(objectClass=certificationAuthority)(objectClass=cRLDistributionPoint)(objectClass=msPKI-Enterprise-Oid))",
		[]string{"distinguishedName", "nTSecurityDescriptor"})
	if pkiErr != nil && !colIsNoSuchObject(pkiErr) {
		failed("pki", pkiErr)
	}
	for _, e := range entries {
		dn := e.GetAttributeValue("distinguishedName")
		if dn == "" || have[strings.ToLower(dn)] {
			continue
		}
		owner, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		if owner == "" && aces == nil {
			failed("pki", fmt.Errorf("%s: %w", dn, errNoSD))
		}
		acls = append(acls, model.ObjectACL{ObjectDN: dn, ObjectType: "pkiother", OwnerSID: owner, OwnerName: acl.WellKnownSIDName(owner), ACEs: aces})
	}

	// Privileged groups & users (adminCount=1) ACLs for graph + PAM checks
	privEntries, privErr := c.searchWithSDFlags(
		c.baseDN,
		"(&(adminCount=1)(|(objectClass=group)(objectCategory=person)))",
		[]string{"distinguishedName", "objectClass", "nTSecurityDescriptor"},
	)
	if privErr != nil {
		failed("admins", privErr)
	}
	for _, e := range privEntries {
		objType := "user"
		for _, oc := range e.GetAttributeValues("objectClass") {
			if strings.EqualFold(oc, "group") {
				objType = "group"
				break
			}
		}
		dn := e.GetAttributeValue("distinguishedName")
		ownerSID, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		if ownerSID == "" && aces == nil {
			failed("admins", fmt.Errorf("%s: %w", dn, errNoSD))
		}
		acls = append(acls, model.ObjectACL{
			ObjectDN:   dn,
			ObjectType: objType,
			OwnerSID:   ownerSID,
			OwnerName:  acl.WellKnownSIDName(ownerSID),
			ACEs:       aces,
		})
	}
	return acls, unread, err
}

// gMSAs
func (c *Client) CollectGMSAs() ([]model.ManagedServiceAccount, error) {
	entries, err := c.search(
		c.baseDN,
		"(objectClass=msDS-GroupManagedServiceAccount)",
		[]string{
			"distinguishedName", "sAMAccountName", "pwdLastSet",
			"msDS-GroupMSAMembership", "servicePrincipalName", "msDS-ManagedPasswordInterval",
		},
	)
	if err != nil {
		return nil, err
	}

	var accounts []model.ManagedServiceAccount
	for _, e := range entries {
		a := model.ManagedServiceAccount{
			DN:             e.GetAttributeValue("distinguishedName"),
			SAMAccountName: e.GetAttributeValue("sAMAccountName"),
			IsGMSA:         true,
			SPNs:           e.GetAttributeValues("servicePrincipalName"),
			// msDS-ManagedPasswordInterval (days) is fixed at creation; 30 when unset.
			PasswordIntervalDays: 30,
		}
		if iv := attrInt(e, "msDS-ManagedPasswordInterval"); iv > 0 {
			a.PasswordIntervalDays = iv
		}
		if ps := fileTimeToTime(e.GetAttributeValue("pwdLastSet")); ps != nil {
			a.PasswordLastSet = ps
		}
		if gmsaRaw := e.GetRawAttributeValue("msDS-GroupMSAMembership"); len(gmsaRaw) > 0 {
			a.PrincipalsAllowedToRetrieve = parseAllowedPrincipalsSD(gmsaRaw)
		}
		accounts = append(accounts, a)
	}
	return accounts, nil
}

// DNS zones. AD-integrated zones live in three places: the DomainDnsZones partition, the
// ForestDnsZones partition (under the forest root domain, not this domain), and the legacy
// CN=MicrosoftDNS,CN=System container of the domain partition. A partition that does not exist
// is skipped; any other error fails the collection so callers can mark DNS as not collected.
// The result is non-nil (possibly empty) on success.
func (c *Client) CollectDNSZones() ([]model.DNSZone, error) {
	forestRoot := c.forestRootDN
	if forestRoot == "" {
		forestRoot = c.baseDN
	}
	zones := []model.DNSZone{}
	seen := map[string]bool{}
	var errs []string
	for _, base := range []string{
		"CN=MicrosoftDNS,DC=DomainDnsZones," + c.baseDN,
		"CN=MicrosoftDNS,DC=ForestDnsZones," + forestRoot,
		"CN=MicrosoftDNS,CN=System," + c.baseDN,
	} {
		entries, err := c.searchWithSDFlags(base, "(objectClass=dnsZone)",
			[]string{"dc", "dNSProperty", "distinguishedName", "nTSecurityDescriptor"})
		if err != nil {
			if !colIsNoSuchObject(err) {
				errs = append(errs, err.Error())
			}
			continue
		}
		for _, e := range entries {
			name := e.GetAttributeValue("dc")
			if name == ".." || name == "_msdcs" || name == "RootDNSServers" {
				continue
			}
			dn := e.GetAttributeValue("distinguishedName")
			if seen[strings.ToLower(dn)] {
				continue
			}
			seen[strings.ToLower(dn)] = true
			_, zoneACEs := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
			zones = append(zones, model.DNSZone{
				Name:                name,
				IsADIntegrated:      true,
				DN:                  dn,
				ACEs:                zoneACEs,
				AllowUnsecureUpdate: parseDNSPropertyAllowUpdate(e.GetRawAttributeValues("dNSProperty")),
			})
		}
	}
	if len(errs) > 0 {
		return zones, fmt.Errorf("DNS zone search: %s", strings.Join(errs, "; "))
	}
	return zones, nil
}

// isWeakCAPublicKey applies algorithm-specific key-size thresholds: RSA/DSA below 2048 bits is
// weak, but ECDSA uses far smaller bit sizes for equivalent or greater strength (P-256 = 256 bits
// is roughly RSA-3072 strength), so the same numeric threshold cannot apply to both.
//
// Duplicated (not shared) as internal/checks.isWeakCAKeySize: collector must not depend on
// checks. Keep both in sync, including if a new key algorithm (e.g. Ed25519) is added.
func isWeakCAPublicKey(alg string, bits int) bool {
	if bits <= 0 {
		return false
	}
	if alg == "ECDSA" {
		return bits < 224 // weaker than P-224; P-256/P-384/P-521 are all strong
	}
	return bits < 2048
}

// certThumbprints returns the SHA-1 thumbprint (upper-case hex, as certutil
// shows it) of each DER certificate value.
func certThumbprints(blobs [][]byte) []string {
	var out []string
	for _, raw := range blobs {
		if len(raw) == 0 {
			continue
		}
		sum := sha1.Sum(raw)
		out = append(out, strings.ToUpper(hex.EncodeToString(sum[:])))
	}
	return out
}

// CollectNTAuth reads the thumbprints of the certificates in the NTAuth store
// (CN=NTAuthCertificates). DCs only accept smart-card / PKINIT / Schannel logon
// certificates issued by a CA in this store.
func (c *Client) CollectNTAuth() ([]string, error) {
	e, err := c.searchBase("CN=NTAuthCertificates,CN=Public Key Services,CN=Services,"+c.configDN, []string{"cACertificate"})
	if err != nil {
		return nil, err
	}
	if e == nil {
		return []string{}, nil
	}
	thumbs := certThumbprints(e.GetRawAttributeValues("cACertificate"))
	if thumbs == nil {
		thumbs = []string{}
	}
	return thumbs, nil
}

// parseCACertInfo inspects DER-encoded cACertificate values and returns the weakest signature
// algorithm, and the key algorithm/bit length of whichever cert is weakest by its own
// algorithm-specific threshold (or the first parsed cert if none are weak).
func parseCACertInfo(blobs [][]byte) (sigAlg string, keyAlg string, keyBits int) {
	haveKey := false
	for _, raw := range blobs {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			continue
		}
		if sigAlg == "" {
			sigAlg = cert.SignatureAlgorithm.String()
		} else {
			alg := strings.ToUpper(cert.SignatureAlgorithm.String())
			if strings.Contains(alg, "MD2") || strings.Contains(alg, "MD5") || strings.Contains(alg, "SHA1") {
				sigAlg = cert.SignatureAlgorithm.String()
			}
		}
		var bits int
		var alg string
		switch pk := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			alg, bits = "RSA", pk.N.BitLen()
		case *ecdsa.PublicKey:
			alg, bits = "ECDSA", pk.Params().BitSize
		default:
			continue
		}
		switch {
		case !haveKey:
			keyAlg, keyBits, haveKey = alg, bits, true
		case isWeakCAPublicKey(alg, bits) && !isWeakCAPublicKey(keyAlg, keyBits):
			keyAlg, keyBits = alg, bits
		case isWeakCAPublicKey(alg, bits) == isWeakCAPublicKey(keyAlg, keyBits) && bits < keyBits:
			keyAlg, keyBits = alg, bits
		}
	}
	return sigAlg, keyAlg, keyBits
}

// parseDNSPropertyAllowUpdate reads DSPROPERTY_ZONE_ALLOW_UPDATE from dnsZone.dNSProperty
// (see colDNSAllowUpdate for the layout).
func parseDNSPropertyAllowUpdate(blobs [][]byte) *bool {
	return colDNSAllowUpdate(blobs)
}

// BitLocker recovery information objects (msFVE-RecoveryInformation), children of computer
// accounts. Their DACL controls who can read msFVE-RecoveryPassword.
func (c *Client) CollectBitLockerRecovery() ([]model.ObjectACL, error) {
	entries, err := c.searchWithSDFlags(c.baseDN, "(objectClass=msFVE-RecoveryInformation)",
		[]string{"distinguishedName", "nTSecurityDescriptor"})
	if err != nil {
		return nil, err
	}
	acls := make([]model.ObjectACL, 0, len(entries))
	for _, e := range entries {
		acls = append(acls, parseBitLockerEntry(e))
	}
	return acls, nil
}

// parseBitLockerEntry reads one msFVE-RecoveryInformation entry. A scan account that may read
// the security descriptor but not distinguishedName gets that attribute empty, so the entry's
// own DN is used then (as ParseWMIFilterEntry does): without it the finding names no object
// and the graph cannot find the computer the recovery object belongs to.
func parseBitLockerEntry(e *ldap.Entry) model.ObjectACL {
	dn := e.GetAttributeValue("distinguishedName")
	if dn == "" {
		dn = e.DN
	}
	owner, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
	return model.ObjectACL{
		ObjectDN:   dn,
		ObjectType: "bitlocker",
		OwnerSID:   owner,
		OwnerName:  acl.WellKnownSIDName(owner),
		ACEs:       aces,
	}
}

// dSHeuristics
func (c *Client) GetDSHeuristics() (string, error) {
	entry, err := c.searchBase(
		"CN=Directory Service,CN=Windows NT,CN=Services,"+c.configDN,
		[]string{"dSHeuristics"},
	)
	if err != nil || entry == nil {
		return "", err
	}
	return entry.GetAttributeValue("dSHeuristics"), nil
}

// Helpers
func attrInt(e *ldap.Entry, attr string) int {
	v, _ := strconv.Atoi(e.GetAttributeValue(attr))
	return v
}

func attrInt64(e *ldap.Entry, attr string) int64 {
	v, _ := strconv.ParseInt(e.GetAttributeValue(attr), 10, 64)
	return v
}

// fileTimeToTime converts a Windows FILETIME (100-ns intervals since 1601-01-01) to time.Time.
// filetimeIntervalToSpan converts a negative AD interval attribute (100-ns units, as found in
// pKIExpirationPeriod/pKIOverlapPeriod) into a human string such as "99 years" or "6 weeks".
// Returns "" when the value is absent or malformed.
func filetimeIntervalToSpan(v int64) string {
	if v == 0 {
		return ""
	}
	if v < 0 {
		v = -v
	}
	seconds := v / 10_000_000
	const (
		minute = 60
		hour   = 60 * minute
		day    = 24 * hour
		week   = 7 * day
		year   = 365 * day
	)
	switch {
	case seconds >= year && seconds%year == 0:
		return pluralUnit(seconds/year, "year")
	case seconds >= week && seconds%week == 0:
		return pluralUnit(seconds/week, "week")
	case seconds >= day && seconds%day == 0:
		return pluralUnit(seconds/day, "day")
	case seconds >= hour && seconds%hour == 0:
		return pluralUnit(seconds/hour, "hour")
	case seconds >= minute && seconds%minute == 0:
		return pluralUnit(seconds/minute, "minute")
	default:
		return pluralUnit(seconds, "second")
	}
}

func pluralUnit(n int64, unit string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// rawLargeInt decodes an 8-byte little-endian signed LargeInteger attribute delivered as a raw
// octet string (as ADCS period attributes are), rather than the decimal-string form most
// LargeInteger attributes use.
func rawLargeInt(e *ldap.Entry, attr string) int64 {
	raw := e.GetRawAttributeValue(attr)
	if len(raw) != 8 {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(raw))
}

func fileTimeToTime(s string) *time.Time {
	if s == "" || s == "0" || s == "9223372036854775807" {
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	const epoch = 116444736000000000 // 100-ns intervals between 1601 and 1970
	unixNs := (n - epoch) * 100
	t := time.Unix(0, unixNs).UTC()
	return &t
}

// formatSID converts raw objectSid bytes to S-1-X-... string.
func formatSID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	revision := int(b[0])
	subCount := int(b[1])
	authority := new(big.Int).SetBytes(b[2:8]).Int64()
	sid := fmt.Sprintf("S-%d-%d", revision, authority)
	for i := 0; i < subCount && 8+i*4+4 <= len(b); i++ {
		sub := uint32(b[8+i*4]) | uint32(b[9+i*4])<<8 | uint32(b[10+i*4])<<16 | uint32(b[11+i*4])<<24
		sid += fmt.Sprintf("-%d", sub)
	}
	return sid
}

func dnToFQDN(dn string) string {
	parts := strings.Split(strings.ToLower(dn), ",")
	var dcs []string
	for _, p := range parts {
		if strings.HasPrefix(p, "dc=") {
			dcs = append(dcs, strings.TrimPrefix(p, "dc="))
		}
	}
	return strings.Join(dcs, ".")
}

func (c *Client) getDomainSID() string {
	entry, _ := c.searchBase(c.baseDN, []string{"objectSid"})
	if entry == nil {
		return ""
	}
	return formatSID(entry.GetRawAttributeValue("objectSid"))
}

func isDA_EA_SA(sid, domSID string) bool {
	if domSID == "" {
		return false
	}
	return sid == domSID+"-512" || // Domain Admins
		sid == domSID+"-519" || // Enterprise Admins
		sid == domSID+"-518" // Schema Admins
}

func decodeEncTypes(mask int) []string {
	var types []string
	names := []string{"DES-CBC-CRC", "DES-CBC-MD5", "RC4-HMAC", "AES128-CTS-HMAC-SHA1-96", "AES256-CTS-HMAC-SHA1-96"}
	for i, name := range names {
		if mask&(1<<i) != 0 {
			types = append(types, name)
		}
	}
	return types
}

// parseGPLink splits a gPLink value into its entries, keeping each link's
// options (;0 enabled, ;1 disabled, ;2 enforced, ;3 enforced+disabled) and its
// link order. Windows prepends new links, so the last entry is link order 1.
func parseGPLink(gplink string) []model.GPLink {
	var links []model.GPLink
	for _, p := range strings.Split(gplink, "][") {
		p = strings.Trim(strings.TrimSpace(p), "[]")
		start := strings.Index(p, "{")
		end := strings.Index(p, "}")
		if start < 0 || end <= start {
			continue
		}
		l := model.GPLink{GUID: p[start : end+1], Path: p}
		if semi := strings.LastIndex(p, ";"); semi > end {
			l.Path = strings.TrimSpace(p[:semi])
			if opt, err := strconv.Atoi(strings.TrimSpace(p[semi+1:])); err == nil {
				l.Disabled = opt&1 != 0
				l.Enforced = opt&2 != 0
			}
		}
		links = append(links, l)
	}
	for i := range links {
		links[i].Order = len(links) - i
	}
	return links
}

// enabledGPLinkGUIDs returns the GUIDs of links that are not disabled.
func enabledGPLinkGUIDs(links []model.GPLink) []string {
	var guids []string
	for _, l := range links {
		if !l.Disabled {
			guids = append(guids, l.GUID)
		}
	}
	return guids
}
