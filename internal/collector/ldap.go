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
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// Client wraps an authenticated LDAP connection with domain context.
type Client struct {
	conn       *ldap.Conn
	baseDN     string
	domainFQDN string
	configDN   string
	schemaDN   string
	server     string
}

// Connect establishes an LDAP connection and authenticates with the credential type in cfg.
// LDAPS (636) is tried first, with certificate verification unless --tls-verify=false. A TLS
// handshake/certificate failure always fails closed (never falls back). Plaintext LDAP (389) is
// used as a fallback only when LDAPS itself cannot be reached (port closed/filtered): for a
// password bind that also requires --insecure-ldap, since the password would then cross the
// network unencrypted; a Kerberos ccache bind (no reusable cleartext secret) falls back
// automatically, with a warning.
func Connect(cfg *model.ScanConfig) (*Client, error) {
	if err := validateAuth(cfg); err != nil {
		return nil, err
	}
	server := cfg.Server
	if server == "" {
		server = cfg.Domain
	}

	conn, err := dialAndBind(cfg, server, true)
	if err != nil && errors.Is(err, errDial) {
		if hasPasswordCred(cfg) && !cfg.InsecureLDAP {
			return nil, fmt.Errorf(
				"LDAPS (636) unreachable on %s, and a plaintext LDAP (389) fallback would send the "+
					"bind password over the network unencrypted; pass --insecure-ldap if you accept "+
					"that risk: %w", server, err)
		}
		fmt.Fprintf(os.Stderr, "[!] LDAPS (636) unreachable on %s; falling back to plaintext LDAP (389) - the bind credential will cross the network unencrypted\n", server)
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
		Attributes: []string{"defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "dnsHostName"},
	})
	if err != nil || len(sr.Entries) == 0 {
		return nil, fmt.Errorf("rootDSE query failed: %w", err)
	}

	root := sr.Entries[0]
	return &Client{
		conn:       conn,
		baseDN:     root.GetAttributeValue("defaultNamingContext"),
		configDN:   root.GetAttributeValue("configurationNamingContext"),
		schemaDN:   root.GetAttributeValue("schemaNamingContext"),
		domainFQDN: root.GetAttributeValue("dnsHostName"),
		server:     server,
	}, nil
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
		fmt.Fprintf(os.Stderr, "[!] malformed security descriptor, ACL discarded: %v\n", err)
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
		"(|(samAccountName=AZUREADSSOACC$)(samAccountName=MSOL_*))",
		[]string{"samAccountName", "distinguishedName"},
	)

	// krbtgt password age
	krbtgtEntries, _ := c.search(c.baseDN,
		"(samAccountName=krbtgt)",
		[]string{"pwdLastSet", "distinguishedName"},
	)

	// Pre-Windows 2000 Compatible Access group
	pre2kEntries, _ := c.search(c.baseDN,
		"(samAccountName=Pre-Windows 2000 Compatible Access)",
		[]string{"member"},
	)

	info := &model.DomainInfo{
		FQDN:                  dnToFQDN(c.baseDN),
		NetBIOS:               entry.GetAttributeValue("dc"),
		DomainFunctionalLevel: attrInt(entry, "msDS-Behavior-Version"),
		MachineAccountQuota:   attrInt(entry, "ms-DS-MachineAccountQuota"),
	}

	if forestEntry != nil {
		info.ForestFunctionalLevel = attrInt(forestEntry, "msDS-Behavior-Version")
		info.ForestFunctionalLevelCollected = true
	}
	if schemaEntry != nil {
		info.SchemaVersion = attrInt(schemaEntry, "objectVersion")
	}

	if partitionsErr != nil {
		fmt.Fprintf(os.Stderr, "[!] Recycle Bin status query failed, leaving NotEvaluable: %v\n", partitionsErr)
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
		sam := e.GetAttributeValue("samAccountName")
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
			info.KRBTGTPasswordAge = int(time.Since(*ps).Hours() / 24)
		}
	}

	if len(pre2kEntries) > 0 {
		info.PreAuth2kGroup = "Pre-Windows 2000 Compatible Access"
		members := pre2kEntries[0].GetAttributeValues("member")
		// Check if Authenticated Users or Everyone is a member (permissive)
		for _, m := range members {
			if strings.Contains(strings.ToLower(m), "authenticated users") ||
				strings.Contains(strings.ToLower(m), "s-1-5-11") {
				info.Pre2kGroupPermissive = true
			}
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

// Domain Controllers
func (c *Client) CollectDomainControllers() ([]model.DomainController, error) {
	entries, err := c.searchWithSDFlags(
		"OU=Domain Controllers,"+c.baseDN,
		"(objectClass=computer)",
		[]string{
			"distinguishedName", "dNSHostName", "objectSid", "operatingSystem",
			"operatingSystemVersion", "userAccountControl", "lastLogonTimestamp",
			"whenCreated", "msDS-isRODC", "servicePrincipalName",
			"msDS-SupportedEncryptionTypes", "nTSecurityDescriptor", "managedBy",
			"msDS-RevealOnDemandGroup", "msDS-NeverRevealGroup", "msDS-RevealedList",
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
			RevealedList:    e.GetAttributeValues("msDS-RevealedList"),
		}
		if sidBytes := e.GetRawAttributeValue("objectSid"); len(sidBytes) > 0 {
			dc.SID = formatSID(sidBytes)
		}
		if sdBytes := e.GetRawAttributeValue("nTSecurityDescriptor"); len(sdBytes) > 0 {
			_, dc.ACEs = parseSDRaw(sdBytes)
		}
		if ll := e.GetAttributeValue("lastLogonTimestamp"); ll != "" {
			dc.LastLogon = fileTimeToTime(ll)
		}
		encTypes := attrInt(e, "msDS-SupportedEncryptionTypes")
		dc.SupportedEncTypes = decodeEncTypes(encTypes)

		spns := e.GetAttributeValues("servicePrincipalName")
		for _, spn := range spns {
			if strings.HasPrefix(spn, "E3514235-4B06-11D1-AB04") {
				dc.AzureADKerberos = true
			}
		}
		dcs = append(dcs, dc)
	}
	return dcs, nil
}

// Users
func (c *Client) CollectAccounts() ([]model.Account, error) {
	entries, err := c.search(
		c.baseDN,
		"(&(objectCategory=person)(objectClass=user))",
		[]string{
			"distinguishedName", "sAMAccountName", "displayName", "userPrincipalName",
			"mail", "department", "title", "manager", "objectSid", "sIDHistory",
			"userAccountControl", "lastLogonTimestamp", "pwdLastSet", "whenCreated",
			"memberOf", "servicePrincipalName", "adminCount", "description",
			"msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
			"altSecurityIdentities", "unixUserPassword", "userPassword",
			"msDS-SupportedEncryptionTypes", "msDS-GroupMSAMembership", "primaryGroupID",
		},
	)
	if err != nil {
		return nil, err
	}

	now := time.Now()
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
			AdminCount:            attrInt(e, "adminCount"),
			MemberOf:              e.GetAttributeValues("memberOf"),
			SPNs:                  e.GetAttributeValues("servicePrincipalName"),
			AltSecurityIdentities: e.GetAttributeValues("altSecurityIdentities"),
			AllowedToDelegateTo:   e.GetAttributeValues("msDS-AllowedToDelegateTo"),
			HasUserPassword:       len(e.GetRawAttributeValue("userPassword")) > 0,
			HasUnixUserPassword:   len(e.GetRawAttributeValue("unixUserPassword")) > 0,
		}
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

		// Delegation type
		if (uac & 0x80000) != 0 {
			acc.DelegationType = "unconstrained"
		} else if len(acc.AllowedToDelegateTo) > 0 {
			acc.DelegationType = "constrained"
		} else if rbcdRaw := e.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity"); len(rbcdRaw) > 0 {
			acc.DelegationType = "resource-based"
			acc.AllowedToActPrincipals = parseAllowedPrincipalsSD(rbcdRaw)
		}

		// Description password check (simple heuristic)
		desc := strings.ToLower(e.GetAttributeValue("description"))
		for _, kw := range []string{"password", "passwd", "pwd", "pass ", "cred"} {
			if strings.Contains(desc, kw) {
				acc.DescriptionFlagged = true
				break
			}
		}

		acc.GroupCount = len(acc.MemberOf)
		accounts = append(accounts, acc)
	}
	return accounts, nil
}

// Computers
func (c *Client) CollectComputers() ([]model.Computer, error) {
	entries, err := c.search(
		c.baseDN,
		"(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))",
		[]string{
			"distinguishedName", "sAMAccountName", "dNSHostName", "objectSid",
			"operatingSystem", "operatingSystemVersion", "userAccountControl",
			"lastLogonTimestamp", "pwdLastSet", "whenCreated", "memberOf",
			"servicePrincipalName", "msDS-AllowedToDelegateTo",
			"msDS-AllowedToActOnBehalfOfOtherIdentity",
			"ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime", "primaryGroupID",
		},
	)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	var computers []model.Computer
	for _, e := range entries {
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
			MemberOf:            e.GetAttributeValues("memberOf"),
			SPNs:                e.GetAttributeValues("servicePrincipalName"),
			AllowedToDelegateTo: e.GetAttributeValues("msDS-AllowedToDelegateTo"),
		}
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

		if (uac & 0x80000) != 0 {
			comp.DelegationType = "unconstrained"
		} else if len(comp.AllowedToDelegateTo) > 0 {
			comp.DelegationType = "constrained"
		} else if rbcdRaw := e.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity"); len(rbcdRaw) > 0 {
			comp.DelegationType = "resource-based"
			comp.AllowedToActPrincipals = parseAllowedPrincipalsSD(rbcdRaw)
		}

		computers = append(computers, comp)
	}
	return computers, nil
}

// Groups

func (c *Client) CollectGroups() ([]model.Group, error) {
	entries, err := c.search(
		c.baseDN,
		"(objectClass=group)",
		[]string{"distinguishedName", "sAMAccountName", "objectSid", "member", "adminCount"},
	)
	if err != nil {
		return nil, err
	}

	domSID := c.getDomainSID()
	var groups []model.Group
	for _, e := range entries {
		g := model.Group{
			DN:             e.GetAttributeValue("distinguishedName"),
			SAMAccountName: e.GetAttributeValue("sAMAccountName"),
			Members:        e.GetAttributeValues("member"),
			AdminCount:     attrInt(e, "adminCount"),
		}
		if sidBytes := e.GetRawAttributeValue("objectSid"); len(sidBytes) > 0 {
			g.SID = formatSID(sidBytes)
		}
		// Privilege comes from the group's SID (acl.MarkPrivileged), not adminCount: SDProp
		// stamps adminCount=1 on every group nested in a protected group and never clears it.
		g.IsPrivileged = acl.IsProtectedGroupSID(g.SID) || isDA_EA_SA(g.SID, domSID)
		groups = append(groups, g)
	}
	return groups, nil
}

// OUs
func (c *Client) CollectOUs() ([]model.OU, error) {
	entries, err := c.searchWithSDFlags(
		c.baseDN,
		"(objectClass=organizationalUnit)",
		[]string{"distinguishedName", "name", "gPLink", "gPOptions",
			"isCriticalSystemObject", "nTSecurityDescriptor"},
	)
	if err != nil {
		return nil, err
	}

	var ous []model.OU
	for _, e := range entries {
		ou := model.OU{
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
		// Parse nTSecurityDescriptor + explicit DENY Delete/DeleteTree on Everyone (S-1-1-0)
		ou.ProtectedFromDeletion = strings.Contains(
			e.GetAttributeValue("isCriticalSystemObject"), "TRUE",
		)
		if sdBytes := e.GetRawAttributeValue("nTSecurityDescriptor"); len(sdBytes) > 0 {
			_, ou.ACEs, ou.InheritableACEs = parseSDRawFull(sdBytes)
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
		[]string{"distinguishedName", "trustType", "trustDirection", "trustAttributes"},
	)
	if err != nil {
		return nil, err
	}

	var trusts []model.Trust
	for _, e := range entries {
		t := model.Trust{
			PartnerDN:       e.GetAttributeValue("distinguishedName"),
			TrustType:       attrInt(e, "trustType"),
			TrustDirection:  attrInt(e, "trustDirection"),
			TrustAttributes: attrInt(e, "trustAttributes"),
			IsActive:        true,
		}
		trusts = append(trusts, t)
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
		[]string{"cn", "distinguishedName", "cACertificate", "nTSecurityDescriptor"},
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
			"certificateTemplates", "flags", "nTSecurityDescriptor",
		},
	)

	publishedByTemplate := map[string][]string{}
	caMap := map[string]*model.CertificateAuthority{}
	for _, e := range caEntries {
		cn := e.GetAttributeValue("cn")
		_, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		sigAlg, keyAlg, keyBits := parseCACertInfo(e.GetRawAttributeValues("cACertificate"))
		caMap[cn] = &model.CertificateAuthority{
			Name:               cn,
			DN:                 e.GetAttributeValue("distinguishedName"),
			ACEs:               aces,
			SignatureAlgorithm: sigAlg,
			PublicKeyAlgorithm: keyAlg,
			PublicKeyBits:      keyBits,
		}
	}
	for _, e := range esEntries {
		cn := e.GetAttributeValue("cn")
		enabledTpls := e.GetAttributeValues("certificateTemplates")
		for _, tName := range enabledTpls {
			key := strings.ToLower(strings.TrimSpace(tName))
			if key != "" {
				publishedByTemplate[key] = append(publishedByTemplate[key], cn)
			}
		}
		_, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		thumbs := certThumbprints(e.GetRawAttributeValues("cACertificate"))
		if ca, ok := caMap[cn]; ok {
			ca.DNSName = e.GetAttributeValue("dNSHostName")
			ca.EnabledTemplates = enabledTpls
			ca.CertThumbprints = thumbs
			if len(aces) > 0 {
				ca.ACEs = aces
			}
		} else {
			sigAlg, keyAlg, keyBits := parseCACertInfo(e.GetRawAttributeValues("cACertificate"))
			caMap[cn] = &model.CertificateAuthority{
				Name:               cn,
				DN:                 e.GetAttributeValue("distinguishedName"),
				DNSName:            e.GetAttributeValue("dNSHostName"),
				EnabledTemplates:   enabledTpls,
				ACEs:               aces,
				CertThumbprints:    thumbs,
				SignatureAlgorithm: sigAlg,
				PublicKeyAlgorithm: keyAlg,
				PublicKeyBits:      keyBits,
			}
		}
	}
	publishedCollected := esErr == nil && len(esEntries) > 0

	var cas []model.CertificateAuthority
	for _, ca := range caMap {
		cas = append(cas, *ca)
	}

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
			"msPKI-Template-Minor-Revision", "flags",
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

// GPOs (LDAP portion - no SYSVOL)
func (c *Client) CollectGPOs() ([]model.GPO, error) {
	entries, err := c.searchWithSDFlags(
		"CN=Policies,CN=System,"+c.baseDN,
		"(objectClass=groupPolicyContainer)",
		[]string{"cn", "distinguishedName", "displayName", "gPCFileSysPath", "flags", "nTSecurityDescriptor"},
	)
	if err != nil {
		return nil, err
	}

	var gpos []model.GPO
	for _, e := range entries {
		_, gpoACEs := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		gpo := model.GPO{
			GUID:        e.GetAttributeValue("cn"),
			Name:        e.GetAttributeValue("displayName"),
			DN:          e.GetAttributeValue("distinguishedName"),
			FileSysPath: e.GetAttributeValue("gPCFileSysPath"),
			Flags:       attrInt(e, "flags"),
			ACEs:        gpoACEs,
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
	if maxAge := attrInt64(entry, "maxPwdAge"); maxAge < 0 {
		pp.MaxAge = int(-maxAge / (10000000 * 86400))
	}

	lp := &model.LockoutPolicy{
		Threshold: attrInt(entry, "lockoutThreshold"),
	}
	if dur := attrInt64(entry, "lockoutDuration"); dur < 0 {
		lp.Duration = int(-dur / (10000000 * 60))
	}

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
		fgpps = append(fgpps, f)
	}
	return fgpps, nil
}

// ACLs on critical objects
func (c *Client) CollectCriticalACLs() ([]model.ObjectACL, error) {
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

	var acls []model.ObjectACL
	for _, t := range targets {
		entry, err := c.conn.Search(&ldap.SearchRequest{
			BaseDN:     t.dn,
			Scope:      ldap.ScopeBaseObject,
			Filter:     "(objectClass=*)",
			Attributes: []string{"nTSecurityDescriptor"},
			// SD flags control: request DACL+OWNER+GROUP (0x07)
			Controls: []ldap.Control{
				ldap.NewControlString("1.2.840.113556.1.4.801", false, "\x30\x03\x02\x01\x07"),
			},
		})
		if err != nil || len(entry.Entries) == 0 {
			continue
		}
		ownerSID, aces, inheritable := parseSDRawFull(entry.Entries[0].GetRawAttributeValue("nTSecurityDescriptor"))
		acls = append(acls, model.ObjectACL{
			ObjectDN:        t.dn,
			ObjectType:      t.objType,
			OwnerSID:        ownerSID,
			OwnerName:       acl.WellKnownSIDName(ownerSID),
			ACEs:            aces,
			InheritableACEs: inheritable,
		})
	}

	// Privileged groups & users (adminCount=1) ACLs for graph + PAM checks
	privEntries, err := c.searchWithSDFlags(
		c.baseDN,
		"(&(adminCount=1)(|(objectClass=group)(objectCategory=person)))",
		[]string{"distinguishedName", "objectClass", "nTSecurityDescriptor"},
	)
	if err == nil {
		for _, e := range privEntries {
			objType := "user"
			for _, oc := range e.GetAttributeValues("objectClass") {
				if strings.EqualFold(oc, "group") {
					objType = "group"
					break
				}
			}
			ownerSID, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
			acls = append(acls, model.ObjectACL{
				ObjectDN:   e.GetAttributeValue("distinguishedName"),
				ObjectType: objType,
				OwnerSID:   ownerSID,
				OwnerName:  acl.WellKnownSIDName(ownerSID),
				ACEs:       aces,
			})
		}
	}
	return acls, nil
}

// gMSAs
func (c *Client) CollectGMSAs() ([]model.ManagedServiceAccount, error) {
	entries, err := c.search(
		c.baseDN,
		"(objectClass=msDS-GroupManagedServiceAccount)",
		[]string{
			"distinguishedName", "sAMAccountName", "pwdLastSet",
			"msDS-GroupMSAMembership", "servicePrincipalName",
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

// DNS zones
func (c *Client) CollectDNSZones() ([]model.DNSZone, error) {
	var zones []model.DNSZone
	for _, base := range []string{
		"CN=MicrosoftDNS,DC=DomainDnsZones," + c.baseDN,
		"CN=MicrosoftDNS,DC=ForestDnsZones," + c.baseDN,
	} {
		entries, err := c.searchWithSDFlags(base, "(objectClass=dnsZone)",
			[]string{"dc", "dNSProperty", "distinguishedName", "nTSecurityDescriptor"})
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.GetAttributeValue("dc")
			if name == ".." || name == "_msdcs" {
				continue
			}
			_, zoneACEs := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
			allowUnsec := parseDNSPropertyAllowUpdate(e.GetRawAttributeValues("dNSProperty"))
			zones = append(zones, model.DNSZone{
				Name:                name,
				IsADIntegrated:      true,
				DN:                  e.GetAttributeValue("distinguishedName"),
				ACEs:                zoneACEs,
				AllowUnsecureUpdate: allowUnsec,
			})
		}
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

// parseDNSPropertyAllowUpdate parses MS-DNSP DNS_RPC_ZONE_PROPERTY blobs on dnsZone.dNSProperty.
// Property ID 0x00000002 (DSPROPERTY_ZONE_ALLOW_UPDATE): 0=none, 1=unsecure+secure, 2=secure-only.
func parseDNSPropertyAllowUpdate(blobs [][]byte) *bool {
	for _, b := range blobs {
		if len(b) < 24 {
			continue
		}
		dataLen := binary.LittleEndian.Uint32(b[0:4])
		propID := binary.LittleEndian.Uint32(b[16:20])
		if propID != 2 || dataLen < 4 {
			continue
		}
		val := binary.LittleEndian.Uint32(b[20:24])
		unsec := val == 1
		return &unsec
	}
	return nil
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
		dn := e.GetAttributeValue("distinguishedName")
		owner, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		acls = append(acls, model.ObjectACL{
			ObjectDN:   dn,
			ObjectType: "bitlocker",
			OwnerSID:   owner,
			OwnerName:  acl.WellKnownSIDName(owner),
			ACEs:       aces,
		})
	}
	return acls, nil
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
		l := model.GPLink{GUID: p[start : end+1]}
		if semi := strings.LastIndex(p, ";"); semi > end {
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
