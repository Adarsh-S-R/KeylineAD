package output

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/logon"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

type bhMeta struct {
	Methods int64  `json:"methods"`
	Type    string `json:"type"`
	Count   int    `json:"count"`
	Version int    `json:"version"`
}

type bhFile struct {
	Data any    `json:"data"`
	Meta bhMeta `json:"meta"`
}

type bhTypedPrincipal struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectType       string `json:"ObjectType"`
}

type bhACE struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
	IsInherited   bool   `json:"IsInherited"`
}

type bhUser struct {
	ObjectIdentifier  string             `json:"ObjectIdentifier"`
	Properties        map[string]any     `json:"Properties"`
	PrimaryGroupSID   string             `json:"PrimaryGroupSID,omitempty"`
	SPNTargets        []any              `json:"SPNTargets"`
	HasSIDHistory     []bhTypedPrincipal `json:"HasSIDHistory"`
	AllowedToDelegate []bhTypedPrincipal `json:"AllowedToDelegate"`
	Aces              []bhACE            `json:"Aces"`
	IsACLProtected    bool               `json:"IsACLProtected"`
	IsDeleted         bool               `json:"IsDeleted"`
}

// bhCollected is SharpHound's {"Collected": true, "Results": [...]} wrapper.
type bhCollected[T any] struct {
	Collected     bool   `json:"Collected"`
	FailureReason string `json:"FailureReason,omitempty"`
	Results       []T    `json:"Results"`
}

type bhSession struct {
	UserSID     string `json:"UserSID"`
	ComputerSID string `json:"ComputerSID"`
}

// bhLocalGroup is a local group of a host. BloodHound CE draws AdminTo, CanPSRemote and
// ExecuteDCOM from its members, picking the group by the end of its id (-544, -580, -562).
type bhLocalGroup struct {
	ObjectIdentifier string             `json:"ObjectIdentifier"`
	Name             string             `json:"Name"`
	Collected        bool               `json:"Collected"`
	Results          []bhTypedPrincipal `json:"Results"`
	LocalNames       []any              `json:"LocalNames"`
}

// bhUserRight lists who holds a user right on a host.
type bhUserRight struct {
	Privilege  string             `json:"Privilege"`
	Collected  bool               `json:"Collected"`
	Results    []bhTypedPrincipal `json:"Results"`
	LocalNames []any              `json:"LocalNames"`
}

type bhComputer struct {
	ObjectIdentifier  string                 `json:"ObjectIdentifier"`
	Properties        map[string]any         `json:"Properties"`
	PrimaryGroupSID   string                 `json:"PrimaryGroupSID,omitempty"`
	AllowedToDelegate []bhTypedPrincipal     `json:"AllowedToDelegate"`
	AllowedToAct      []bhTypedPrincipal     `json:"AllowedToAct"`
	DumpSMSAPassword  []bhTypedPrincipal     `json:"DumpSMSAPassword"`
	Aces              []bhACE                `json:"Aces"`
	Sessions          bhCollected[bhSession] `json:"Sessions"`
	LocalGroups       []bhLocalGroup         `json:"LocalGroups"`
	UserRights        []bhUserRight          `json:"UserRights"`
	// IsDC and DomainSID give BloodHound CE its DCFor edge.
	IsDC           bool   `json:"IsDC"`
	DomainSID      string `json:"DomainSID"`
	IsACLProtected bool   `json:"IsACLProtected"`
	IsDeleted      bool   `json:"IsDeleted"`
}

type bhGroup struct {
	ObjectIdentifier string             `json:"ObjectIdentifier"`
	Properties       map[string]any     `json:"Properties"`
	Members          []bhTypedPrincipal `json:"Members"`
	Aces             []bhACE            `json:"Aces"`
	IsACLProtected   bool               `json:"IsACLProtected"`
	IsDeleted        bool               `json:"IsDeleted"`
}

type bhTrust struct {
	TargetDomainSID      string `json:"TargetDomainSid"`
	TargetDomainName     string `json:"TargetDomainName"`
	IsTransitive         bool   `json:"IsTransitive"`
	SidFilteringEnabled  bool   `json:"SidFilteringEnabled"`
	TrustDirection       string `json:"TrustDirection"`
	TrustType            string `json:"TrustType"`
	TGTDelegationEnabled *bool  `json:"TGTDelegationEnabled,omitempty"`
}

type bhDomain struct {
	ObjectIdentifier string             `json:"ObjectIdentifier"`
	Properties       map[string]any     `json:"Properties"`
	Links            []bhGPLink         `json:"Links"`
	ChildObjects     []bhTypedPrincipal `json:"ChildObjects"`
	Trusts           []bhTrust          `json:"Trusts"`
	Aces             []bhACE            `json:"Aces"`
	IsACLProtected   bool               `json:"IsACLProtected"`
	IsDeleted        bool               `json:"IsDeleted"`
}

type bhGPLink struct {
	GUID       string `json:"GUID"`
	IsEnforced bool   `json:"IsEnforced"`
}

type bhOU struct {
	ObjectIdentifier string             `json:"ObjectIdentifier"`
	Properties       map[string]any     `json:"Properties"`
	Links            []bhGPLink         `json:"Links"`
	ChildObjects     []bhTypedPrincipal `json:"ChildObjects"`
	Aces             []bhACE            `json:"Aces"`
	IsACLProtected   bool               `json:"IsACLProtected"`
	IsDeleted        bool               `json:"IsDeleted"`
}

type bhGPO struct {
	ObjectIdentifier string         `json:"ObjectIdentifier"`
	Properties       map[string]any `json:"Properties"`
	Aces             []bhACE        `json:"Aces"`
	IsACLProtected   bool           `json:"IsACLProtected"`
	IsDeleted        bool           `json:"IsDeleted"`
}

type bhContainer struct {
	ObjectIdentifier string             `json:"ObjectIdentifier"`
	Properties       map[string]any     `json:"Properties"`
	ChildObjects     []bhTypedPrincipal `json:"ChildObjects"`
	Aces             []bhACE            `json:"Aces"`
	IsACLProtected   bool               `json:"IsACLProtected"`
	IsDeleted        bool               `json:"IsDeleted"`
}

type bhCertTemplate struct {
	ObjectIdentifier string         `json:"ObjectIdentifier"`
	Properties       map[string]any `json:"Properties"`
	Aces             []bhACE        `json:"Aces"`
	IsACLProtected   bool           `json:"IsACLProtected"`
	IsDeleted        bool           `json:"IsDeleted"`
}

type bhCARegistryData struct {
	CASecurity struct {
		Data      []bhACE `json:"Data"`
		Collected bool    `json:"Collected"`
	} `json:"CASecurity"`
	IsUserSpecifiesSanEnabled struct {
		Value     bool `json:"Value"`
		Collected bool `json:"Collected"`
	} `json:"IsUserSpecifiesSanEnabled"`
}

type bhEnterpriseCA struct {
	ObjectIdentifier string         `json:"ObjectIdentifier"`
	Properties       map[string]any `json:"Properties"`
	// HostingComputer is the SID of the CA server's computer account; BloodHound CE draws
	// HostsCAService (and from it GoldenCert) from it.
	HostingComputer      string             `json:"HostingComputer,omitempty"`
	EnabledCertTemplates []bhTypedPrincipal `json:"EnabledCertTemplates"`
	CARegistryData       bhCARegistryData   `json:"CARegistryData"`
	Aces                 []bhACE            `json:"Aces"`
	IsACLProtected       bool               `json:"IsACLProtected"`
	IsDeleted            bool               `json:"IsDeleted"`
}

// bhPKIObject is a root CA (rootcas.json) or an NTAuth store (ntauthstores.json). BloodHound CE
// links them to the domain through DomainSID (RootCAFor, NTAuthStoreFor) and to enterprise CAs by
// certificate thumbprint (EnterpriseCAFor, TrustedForNTAuth).
type bhPKIObject struct {
	ObjectIdentifier string         `json:"ObjectIdentifier"`
	Properties       map[string]any `json:"Properties"`
	DomainSID        string         `json:"DomainSID"`
	Aces             []bhACE        `json:"Aces"`
	IsACLProtected   bool           `json:"IsACLProtected"`
	IsDeleted        bool           `json:"IsDeleted"`
}

// WriteBloodHound exports a full BloodHound CE v5 .zip archive (or JSON bundle if path ends with .json).
func WriteBloodHound(data *model.ScanData, path string) error {
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		return WriteFile(path, func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(buildBloodHoundFiles(data))
		})
	}
	return WriteBloodHoundZip(data, path)
}

// WriteBloodHoundZip creates a multi-file BloodHound CE v5 zip archive at path.
func WriteBloodHoundZip(data *model.ScanData, path string) error {
	if err := WriteFile(path, func(w io.Writer) error { return WriteBloodHoundZipToWriter(data, w) }); err != nil {
		return err
	}
	term.Printf("[+] BloodHound CE archive written to %s\n", path)
	return nil
}

// WriteBloodHoundZipToWriter streams a BloodHound CE v5 zip archive to w.
func WriteBloodHoundZipToWriter(data *model.ScanData, w io.Writer) error {
	zw := zip.NewWriter(w)
	files := buildBloodHoundFiles(data)
	for filename, payload := range files {
		entry, err := zw.Create(filename)
		if err != nil {
			_ = zw.Close()
			return err
		}
		b, err := json.Marshal(payload)
		if err != nil {
			_ = zw.Close()
			return err
		}
		if _, err := entry.Write(b); err != nil {
			_ = zw.Close()
			return err
		}
	}
	return zw.Close()
}

func buildBloodHoundFiles(data *model.ScanData) map[string]bhFile {
	out := map[string]bhFile{}
	if data == nil {
		return out
	}

	domains := newBHDomains(data)
	primary := domains.list[0]

	// gPLink names a GPO by its policy GUID, BloodHound by its objectGUID. The two default policies
	// have the same policy GUID in every domain, so the domain of the linking object decides.
	gpoIDs := map[string]string{}
	for _, g := range data.GPOs {
		pol := strings.Trim(strings.ToUpper(g.GUID), "{}")
		gpoIDs[pol+"|"+domainSuffix(g.DN)] = gpoExportID(g)
		if _, dup := gpoIDs[pol]; !dup {
			gpoIDs[pol] = gpoExportID(g)
		}
	}
	gpoID := func(policyGUID, linkedFrom string) string {
		pol := strings.Trim(strings.ToUpper(policyGUID), "{}")
		if id, ok := gpoIDs[pol+"|"+domainSuffix(linkedFrom)]; ok {
			return id
		}
		if id, ok := gpoIDs[pol]; ok {
			return id
		}
		return pol
	}

	// Build DN -> Principal and host -> SID maps
	dnToPrincipal := map[string]bhTypedPrincipal{}
	hostToPrincipal := map[string]bhTypedPrincipal{}
	samToSID := map[string]string{}
	aclByDN := map[string]model.ObjectACL{}
	for _, a := range data.ACLs {
		k := strings.ToLower(a.ObjectDN)
		cur := aclByDN[k]
		cur.ObjectDN = a.ObjectDN
		cur.ACEs = append(cur.ACEs, a.ACEs...)
		if a.OwnerSID != "" {
			cur.OwnerSID = a.OwnerSID
		}
		aclByDN[k] = cur
	}
	gmsaReaders := map[string][]string{}
	for _, g := range data.GMSAs {
		if g.DN != "" {
			gmsaReaders[strings.ToLower(g.DN)] = g.PrincipalsAllowedToRetrieve
		}
	}
	objACEs := func(dom *bhDomainInfo, dn, kind string, extra []model.ACE, owner string) []bhACE {
		o := aclByDN[strings.ToLower(dn)]
		aces := append(append([]model.ACE(nil), extra...), o.ACEs...)
		if owner == "" {
			owner = o.OwnerSID
		}
		outACEs := toBHACEsFor(aces, kind, dom.id)
		if owner != "" {
			outACEs = append(outACEs, bhACE{PrincipalSID: dom.id(owner), PrincipalType: "Base", RightName: "Owns"})
		}
		for _, r := range gmsaReaders[strings.ToLower(dn)] {
			outACEs = append(outACEs, bhACE{PrincipalSID: dom.id(r), PrincipalType: "Base", RightName: "ReadGMSAPassword"})
		}
		return outACEs
	}

	for _, a := range data.Accounts {
		if a.SID != "" {
			samToSID[strings.ToLower(a.SAMAccountName)] = a.SID
			if a.DN != "" {
				dnToPrincipal[strings.ToLower(a.DN)] = bhTypedPrincipal{ObjectIdentifier: a.SID, ObjectType: "User"}
			}
		}
	}
	// addHost registers a host by its short name and its name in its own domain. A short name that
	// two domains use stays with the primary one.
	addHost := func(short string, dom *bhDomainInfo, tp bhTypedPrincipal) {
		if _, taken := hostToPrincipal[short]; !taken || dom == primary {
			hostToPrincipal[short] = tp
		}
		hostToPrincipal[short+"."+strings.ToLower(dom.fqdn)] = tp
	}
	for _, c := range data.Computers {
		if c.SID != "" {
			tp := bhTypedPrincipal{ObjectIdentifier: c.SID, ObjectType: "Computer"}
			if c.DN != "" {
				dnToPrincipal[strings.ToLower(c.DN)] = tp
			}
			dom := domains.of(c.Domain, c.SID, c.DN)
			addHost(strings.ToLower(strings.TrimSuffix(c.Name, "$")), dom, tp)
		}
	}
	for _, dc := range data.DCs {
		if dc.SID != "" {
			tp := bhTypedPrincipal{ObjectIdentifier: dc.SID, ObjectType: "Computer"}
			if dc.DN != "" {
				dnToPrincipal[strings.ToLower(dc.DN)] = tp
			}
			if dc.Hostname != "" {
				host := strings.ToLower(dc.Hostname)
				addHost(strings.Split(host, ".")[0], domains.of(dc.Domain, dc.SID, dc.DN), tp)
				hostToPrincipal[host] = tp
			}
		}
	}
	for _, g := range data.Groups {
		if g.DN != "" && g.SID != "" {
			dnToPrincipal[strings.ToLower(g.DN)] = bhTypedPrincipal{ObjectIdentifier: domains.of(g.Domain, g.SID, g.DN).id(g.SID), ObjectType: "Group"}
		}
	}
	for _, ou := range data.OUs {
		if ou.DN != "" {
			dnToPrincipal[strings.ToLower(ou.DN)] = bhTypedPrincipal{ObjectIdentifier: exportGUID(ou.ObjectGUID, ou.DN), ObjectType: "OU"}
		}
	}
	pki := planBHPKI(data, primary.dn)
	containers := planBHContainers(data, dnToPrincipal, pki)
	// childrenOf lists the objects directly under a container DN (BloodHound's Contains edges).
	kidsByParent := map[string][]bhTypedPrincipal{}
	for dn, tp := range dnToPrincipal {
		if p := parentDN(dn); p != "" {
			kidsByParent[p] = append(kidsByParent[p], tp)
		}
	}
	childrenOf := func(dn string) []bhTypedPrincipal {
		kids := kidsByParent[strings.ToLower(strings.Join(splitRDNs(dn), ","))]
		sort.Slice(kids, func(i, j int) bool { return kids[i].ObjectIdentifier < kids[j].ObjectIdentifier })
		if kids == nil {
			kids = []bhTypedPrincipal{}
		}
		return kids
	}

	resolveSPN := func(spn string, dom *bhDomainInfo) (bhTypedPrincipal, bool) {
		if strings.HasPrefix(spn, "S-1-") {
			for _, tp := range hostToPrincipal {
				if tp.ObjectIdentifier == spn {
					return tp, true
				}
			}
			return bhTypedPrincipal{}, false
		}
		parts := strings.Split(spn, "/")
		if len(parts) < 2 {
			return bhTypedPrincipal{}, false
		}
		host := strings.ToLower(strings.Split(parts[1], ":")[0])
		short := strings.Split(host, ".")[0]
		names := []string{host, short + "." + strings.ToLower(dom.fqdn), short}
		if host == short { // the host of that name in the account's own domain comes first
			names = names[1:]
		}
		for _, n := range names {
			if tp, ok := hostToPrincipal[n]; ok {
				return tp, true
			}
		}
		return bhTypedPrincipal{}, false
	}
	delegTargets := func(spns []string, dom *bhDomainInfo) []bhTypedPrincipal {
		out := []bhTypedPrincipal{}
		seen := map[string]bool{}
		for _, spn := range spns {
			if tp, ok := resolveSPN(spn, dom); ok && !seen[tp.ObjectIdentifier] {
				seen[tp.ObjectIdentifier] = true
				out = append(out, tp)
			}
		}
		return out
	}
	// primaryGroup builds PrimaryGroupSID from primaryGroupID; 0 means it was not collected,
	// which stays empty rather than inventing Domain Users membership. DCs default to 516.
	primaryGroup := func(dom *bhDomainInfo, id, def int) string {
		if dom.sid == "" {
			return ""
		}
		if id <= 0 {
			if def == 0 {
				return ""
			}
			id = def
		}
		return fmt.Sprintf("%s-%d", dom.sid, id)
	}
	// hostAccess writes who is in the local groups of a host. A scan does not say which hosts it
	// read, so only a group with members, which must have been read, is written as collected.
	hostAccess := func(dom *bhDomainInfo, sid, host string, isDC bool, admins, rdp, psRemote, dcom []string) ([]bhLocalGroup, []bhUserRight) {
		groups, rights := []bhLocalGroup{}, []bhUserRight{}
		for _, g := range []struct {
			rid, name string
			members   []string
		}{{"544", "ADMINISTRATORS", admins}, {"555", "REMOTE DESKTOP USERS", rdp}, {"562", "DISTRIBUTED COM USERS", dcom}, {"580", "REMOTE MANAGEMENT USERS", psRemote}} {
			lg := bhLocalGroup{ObjectIdentifier: sid + "-" + g.rid, Name: g.name + "@" + strings.ToUpper(host), Collected: true, LocalNames: []any{}}
			if isDC {
				// A DC has the built-in groups of its domain. groups.json names them, and
				// BloodHound CE leaves a group with this name as it is.
				lg.ObjectIdentifier, lg.Name = dom.id("S-1-5-32-"+g.rid), "IGNOREME"
			}
			for _, m := range g.members {
				if id := dom.id(m); id != "" && id != lg.ObjectIdentifier {
					lg.Results = append(lg.Results, bhTypedPrincipal{ObjectIdentifier: id, ObjectType: "Base"})
				}
			}
			if len(lg.Results) == 0 {
				continue
			}
			groups = append(groups, lg)
			if g.rid == "555" {
				// Being in Remote Desktop Users is not enough for BloodHound CE: it draws CanRDP
				// only for members that hold the logon right too. The list kad keeps is of
				// principals that can log on.
				rights = append(rights, bhUserRight{Privilege: "SeRemoteInteractiveLogonRight", Collected: true, Results: lg.Results, LocalNames: []any{}})
			}
		}
		return groups, rights
	}
	sessions := func(compSID string, raw []string) bhCollected[bhSession] {
		out := bhCollected[bhSession]{Results: []bhSession{}}
		for _, r := range raw {
			u := strings.TrimSpace(r)
			if !strings.HasPrefix(strings.ToUpper(u), "S-1-") {
				if idx := strings.LastIndex(u, `\`); idx >= 0 {
					u = u[idx+1:]
				}
				u = samToSID[strings.ToLower(strings.Split(u, "@")[0])]
			}
			if u != "" {
				out.Results = append(out.Results, bhSession{UserSID: u, ComputerSID: compSID})
			}
		}
		out.Collected = len(out.Results) > 0 // no session: the host may not have been read
		return out
	}
	timeOr := func(t *time.Time) int64 {
		if t == nil {
			return -1
		}
		return t.Unix()
	}

	// Users
	var users []bhUser
	for _, a := range data.Accounts {
		if a.SID == "" {
			continue
		}
		dom := domains.of(a.Domain, a.SID, a.DN)
		var sidHist []bhTypedPrincipal
		for _, s := range a.SIDHistory {
			sidHist = append(sidHist, bhTypedPrincipal{ObjectIdentifier: s, ObjectType: "Base"})
		}
		if sidHist == nil {
			sidHist = []bhTypedPrincipal{}
		}
		users = append(users, bhUser{
			ObjectIdentifier:  a.SID,
			PrimaryGroupSID:   primaryGroup(dom, a.PrimaryGroupID, 0),
			SPNTargets:        []any{},
			HasSIDHistory:     sidHist,
			AllowedToDelegate: delegTargets(a.AllowedToDelegateTo, dom),
			Aces:              objACEs(dom, a.DN, "user", nil, ""),
			Properties: map[string]any{
				"name":                    strings.ToUpper(a.SAMAccountName + "@" + dom.fqdn),
				"samaccountname":          a.SAMAccountName,
				"displayname":             a.DisplayName,
				"email":                   a.Email,
				"domain":                  dom.fqdn,
				"domainsid":               dom.sid,
				"distinguishedname":       a.DN,
				"enabled":                 a.IsEnabled,
				"admincount":              a.AdminCount > 0,
				"hasspn":                  len(a.SPNs) > 0,
				"serviceprincipalnames":   nonNilStrings(a.SPNs),
				"allowedtodelegate":       nonNilStrings(a.AllowedToDelegateTo),
				"dontreqpreauth":          a.UAC&0x400000 != 0,
				"passwordnotreqd":         a.PasswordNotRequired,
				"pwdneverexpires":         a.PasswordNeverExpires,
				"unconstraineddelegation": a.UAC&0x80000 != 0,
				"trustedtoauth":           a.UAC&0x1000000 != 0,
				"gmsa":                    a.ManagedType == "gmsa" || len(gmsaReaders[strings.ToLower(a.DN)]) > 0,
				"lastlogontimestamp":      timeOr(a.LastLogon),
				"pwdlastset":              timeOr(a.PasswordLastSet),
				"whencreated":             timeOr(a.WhenCreated),
			},
		})
	}
	out["users.json"] = bhFile{Data: nonNilSlice(users), Meta: bhMeta{Methods: 0x1FFFF, Type: "users", Count: len(users), Version: 5}}

	smsaOn := map[string][]bhTypedPrincipal{}
	for _, a := range data.Accounts {
		for _, host := range a.InstalledOn {
			if a.SID != "" {
				k := strings.ToLower(host)
				smsaOn[k] = append(smsaOn[k], bhTypedPrincipal{ObjectIdentifier: a.SID, ObjectType: "User"})
			}
		}
	}

	// Computers (regular + DCs)
	var computers []bhComputer
	seenCompSID := map[string]bool{}
	dcLogon := logon.New(data)
	scope := acl.NewDomainScope(data)
	for i, dc := range data.DCs {
		if dc.SID == "" {
			continue
		}
		seenCompSID[dc.SID] = true
		dom := domains.of(dc.Domain, dc.SID, dc.DN)
		var actTargets []bhTypedPrincipal
		for _, sid := range dc.AllowedToActPrincipals {
			actTargets = append(actTargets, bhTypedPrincipal{ObjectIdentifier: dom.id(sid), ObjectType: "Base"})
		}
		// As in kad's own graph: where the policies were read, they say who can use Remote Desktop
		// on a DC, not the group alone.
		rdp := dc.CanRDP
		if grants, known := dcLogon.RemoteDesktop(i, func(sid string) bool { return !scope.IsPrivilegedSID(sid) }); known {
			rdp = nil
			for _, g := range grants {
				rdp = append(rdp, g.SID)
			}
		}
		localGroups, userRights := hostAccess(dom, dc.SID, dc.Hostname, true, dc.LocalAdmins, rdp, dc.CanPSRemote, dc.ExecuteDCOM)
		computers = append(computers, bhComputer{
			ObjectIdentifier:  dc.SID,
			PrimaryGroupSID:   primaryGroup(dom, dc.PrimaryGroupID, 516),
			AllowedToDelegate: []bhTypedPrincipal{},
			AllowedToAct:      nonNilSlice(actTargets),
			DumpSMSAPassword:  nonNilSlice(smsaOn[strings.ToLower(dc.DN)]),
			Aces:              objACEs(dom, dc.DN, "computer", dc.ACEs, dc.OwnerSID),
			Sessions:          sessions(dc.SID, dc.ActiveSessions),
			LocalGroups:       localGroups,
			UserRights:        userRights,
			IsDC:              !dc.IsEntraKerberos(), // the Entra Kerberos server object is no host
			DomainSID:         dom.sid,
			Properties: map[string]any{
				"name":                    strings.ToUpper(dc.Hostname),
				"domain":                  dom.fqdn,
				"domainsid":               dom.sid,
				"distinguishedname":       dc.DN,
				"enabled":                 true,
				"operatingsystem":         dc.OperatingSystem,
				"unconstraineddelegation": !dc.IsRODC,
				"isdc":                    true,
				"lastlogontimestamp":      timeOr(dc.LastLogon),
				"pwdlastset":              timeOr(dc.PasswordLastSet),
			},
		})
	}
	for _, c := range data.Computers {
		if c.SID == "" || seenCompSID[c.SID] {
			continue
		}
		seenCompSID[c.SID] = true
		dom := domains.of(c.Domain, c.SID, c.DN)
		var actTargets []bhTypedPrincipal
		for _, sid := range c.AllowedToActPrincipals {
			actTargets = append(actTargets, bhTypedPrincipal{ObjectIdentifier: dom.id(sid), ObjectType: "Base"})
		}
		host := c.DNSHostName
		if host == "" {
			host = c.Name + "." + dom.fqdn
		}
		localGroups, userRights := hostAccess(dom, c.SID, host, false, c.LocalAdmins, c.CanRDP, c.CanPSRemote, c.ExecuteDCOM)
		computers = append(computers, bhComputer{
			ObjectIdentifier:  c.SID,
			PrimaryGroupSID:   primaryGroup(dom, c.PrimaryGroupID, 0),
			AllowedToDelegate: delegTargets(c.AllowedToDelegateTo, dom),
			AllowedToAct:      nonNilSlice(actTargets),
			DumpSMSAPassword:  nonNilSlice(smsaOn[strings.ToLower(c.DN)]),
			Aces:              objACEs(dom, c.DN, "computer", nil, ""),
			Sessions:          sessions(c.SID, c.ActiveSessions),
			LocalGroups:       localGroups,
			UserRights:        userRights,
			DomainSID:         dom.sid,
			Properties: map[string]any{
				"name":                    strings.ToUpper(host),
				"samaccountname":          strings.TrimSuffix(c.Name, "$") + "$",
				"domain":                  dom.fqdn,
				"domainsid":               dom.sid,
				"distinguishedname":       c.DN,
				"enabled":                 c.IsEnabled,
				"operatingsystem":         c.OperatingSystem,
				"haslaps":                 c.HasLAPS,
				"unconstraineddelegation": c.UAC&0x80000 != 0 || c.DelegationType == "unconstrained",
				"trustedtoauth":           c.UAC&0x1000000 != 0,
				"serviceprincipalnames":   nonNilStrings(c.SPNs),
				"allowedtodelegate":       nonNilStrings(c.AllowedToDelegateTo),
				"lastlogontimestamp":      timeOr(c.LastLogon),
				"pwdlastset":              timeOr(c.PasswordLastSet),
			},
		})
	}
	out["computers.json"] = bhFile{Data: nonNilSlice(computers), Meta: bhMeta{Methods: 0x1FFFF, Type: "computers", Count: len(computers), Version: 5}}

	// Groups
	var groups []bhGroup
	for _, g := range data.Groups {
		if g.SID == "" {
			continue
		}
		dom := domains.of(g.Domain, g.SID, g.DN)
		members := make([]bhTypedPrincipal, 0, len(g.Members))
		memberSeen := map[string]bool{}
		addMember := func(tp bhTypedPrincipal) {
			if k := strings.ToUpper(tp.ObjectIdentifier); !memberSeen[k] {
				memberSeen[k] = true
				members = append(members, tp)
			}
		}
		for _, memDN := range g.Members {
			if tp, ok := dnToPrincipal[strings.ToLower(memDN)]; ok {
				// A built-in or well-known member belongs to the group's own domain. Those without
				// a directory object have the same DN in every domain of a forest import.
				if i := strings.Index(tp.ObjectIdentifier, "-S-1-"); i > 0 {
					tp.ObjectIdentifier = dom.id(tp.ObjectIdentifier[i+1:])
				}
				addMember(tp)
			} else if strings.HasPrefix(memDN, "S-1-") {
				addMember(bhTypedPrincipal{ObjectIdentifier: dom.id(memDN), ObjectType: "Base"})
			} else if sid := bhWellKnownMemberSID(memDN); sid != "" {
				// Authenticated Users, ANONYMOUS LOGON and the like have no object of their own;
				// SharpHound writes them as DOMAIN-S-1-5-11 groups.
				typ := "Group"
				if strings.HasPrefix(sid, "S-1-5-21-") {
					typ = "Base" // a principal of another domain: its type is not known here
				}
				addMember(bhTypedPrincipal{ObjectIdentifier: dom.id(sid), ObjectType: typ})
			}
		}
		// The collector resolves the Pre-Windows 2000 Compatible Access members to SIDs; use them
		// where a member DN (a localized well-known name) could not be mapped above.
		if strings.HasSuffix(strings.ToUpper(g.SID), "S-1-5-32-554") && dom.info != nil && dom.info.Pre2kCollected {
			for _, m := range dom.info.Pre2kMembers {
				if strings.HasPrefix(strings.ToUpper(m), "S-1-") {
					addMember(bhTypedPrincipal{ObjectIdentifier: dom.id(m), ObjectType: "Group"})
				}
			}
		}
		groups = append(groups, bhGroup{
			ObjectIdentifier: dom.id(g.SID),
			Members:          members,
			Aces:             objACEs(dom, g.DN, "group", nil, ""),
			Properties: map[string]any{
				"name":              strings.ToUpper(g.SAMAccountName + "@" + dom.fqdn),
				"samaccountname":    g.SAMAccountName,
				"domain":            dom.fqdn,
				"domainsid":         dom.sid,
				"distinguishedname": g.DN,
				"admincount":        g.AdminCount > 0,
				"highvalue":         g.IsPrivileged,
			},
		})
	}
	out["groups.json"] = bhFile{Data: nonNilSlice(groups), Meta: bhMeta{Methods: 0x1FFFF, Type: "groups", Count: len(groups), Version: 5}}

	// Domains
	var bhDoms []bhDomain
	collected := domains.collected(data)
	for _, dom := range domains.list {
		if dom.info == nil || dom.sid == "" {
			continue
		}
		var trusts []bhTrust
		for _, t := range data.Trusts {
			// A trust without a source belongs to the primary domain.
			src := primary
			if t.SourceDomainSID != "" || t.SourceDomain != "" {
				src = domains.of(t.SourceDomain, t.SourceDomainSID+"-0", "")
			}
			if src != dom {
				continue
			}
			dir := "Disabled"
			switch t.TrustDirection {
			case 1:
				dir = "Inbound"
			case 2:
				dir = "Outbound"
			case 3:
				dir = "Bidirectional"
			}
			tType := "External"
			sidFilter := t.TrustAttributes&0x4 != 0
			switch {
			case t.TrustAttributes&0x20 != 0:
				tType = "ParentChild"
				sidFilter = false
			case t.TrustAttributes&0x8 != 0:
				tType = "Forest"
				sidFilter = t.TrustAttributes&0x40 == 0
			case t.TrustType == 3 || t.TrustType == 4:
				tType = "Unknown"
			}
			name := t.TrustPartner
			if name == "" {
				name = dnToDomainName(t.PartnerDN)
			}
			var tgtDelegation *bool // left out when the scan's own source did not know
			if on := t.TrustAttributes&0x800 != 0; on || !t.TGTDelegationUnknown {
				tgtDelegation = &on
			}
			trusts = append(trusts, bhTrust{
				TargetDomainName:    strings.ToUpper(name),
				TargetDomainSID:     t.PartnerSID,
				IsTransitive:        t.TrustAttributes&0x1 == 0,
				SidFilteringEnabled: sidFilter,
				TrustDirection:      dir,
				TrustType:           tType,

				TGTDelegationEnabled: tgtDelegation,
			})
		}
		if trusts == nil {
			trusts = []bhTrust{}
		}
		var domACEs []model.ACE
		domOwner := ""
		for _, a := range data.ACLs {
			if a.ObjectType == "domain" && domains.ofDN(a.ObjectDN) == dom {
				domACEs = append(domACEs, a.ACEs...)
				if a.OwnerSID != "" {
					domOwner = a.OwnerSID
				}
			}
		}
		domBHACEs := toBHACEsFor(domACEs, "domain", dom.id)
		if domOwner != "" {
			domBHACEs = append(domBHACEs, bhACE{PrincipalSID: dom.id(domOwner), PrincipalType: "Base", RightName: "Owns"})
		}
		links := make([]bhGPLink, 0, len(dom.links))
		for _, l := range dom.links {
			if !l.Disabled {
				links = append(links, bhGPLink{GUID: gpoID(l.GUID, dom.dn), IsEnforced: l.Enforced})
			}
		}
		bhDoms = append(bhDoms, bhDomain{
			ObjectIdentifier: dom.sid,
			Links:            links,
			ChildObjects:     childrenOf(dom.dn),
			Trusts:           trusts,
			Aces:             domBHACEs,
			Properties: map[string]any{
				"name":                dom.fqdn,
				"domain":              dom.fqdn,
				"domainsid":           dom.sid,
				"distinguishedname":   strings.ToUpper(dom.dn),
				"functionallevel":     bhFunctionalLevelName(dom.info.DomainFunctionalLevel),
				"highvalue":           true,
				"collected":           collected[dom], // BloodHound CE skips its own analysis on a domain without it
				"machineaccountquota": dom.info.MachineAccountQuota,
			},
		})
	}
	out["domains.json"] = bhFile{Data: nonNilSlice(bhDoms), Meta: bhMeta{Methods: 0x1FFFF, Type: "domains", Count: len(bhDoms), Version: 5}}

	// GPOs
	var gpos []bhGPO
	for _, gpo := range data.GPOs {
		dom := domains.ofDN(gpo.DN)
		gpos = append(gpos, bhGPO{
			ObjectIdentifier: gpoExportID(gpo),
			Aces:             objACEs(dom, gpo.DN, "gpo", gpo.ACEs, gpo.OwnerSID),
			Properties: map[string]any{
				"name":              strings.ToUpper(gpo.Name + "@" + dom.fqdn),
				"domain":            dom.fqdn,
				"domainsid":         dom.sid,
				"distinguishedname": gpo.DN,
				"gpcpath":           gpo.FileSysPath,
			},
		})
	}
	out["gpos.json"] = bhFile{Data: nonNilSlice(gpos), Meta: bhMeta{Methods: 0x1FFFF, Type: "gpos", Count: len(gpos), Version: 5}}

	// OUs
	var ous []bhOU
	for _, ou := range data.OUs {
		dom := domains.ofDN(ou.DN)
		enforced := map[string]bool{}
		for _, l := range ou.GPLinks {
			if l.Enforced {
				enforced[strings.Trim(strings.ToUpper(l.GUID), "{}")] = true
			}
		}
		links := make([]bhGPLink, 0, len(ou.LinkedGPOs))
		for _, g := range ou.LinkedGPOs {
			id := strings.Trim(strings.ToUpper(g), "{}")
			links = append(links, bhGPLink{GUID: gpoID(g, ou.DN), IsEnforced: enforced[id]})
		}
		ous = append(ous, bhOU{
			ObjectIdentifier: exportGUID(ou.ObjectGUID, ou.DN),
			Links:            links,
			ChildObjects:     childrenOf(ou.DN),
			Aces:             objACEs(dom, ou.DN, "ou", ou.ACEs, ou.OwnerSID),
			Properties: map[string]any{
				"name":              strings.ToUpper(ou.Name + "@" + dom.fqdn),
				"domain":            dom.fqdn,
				"domainsid":         dom.sid,
				"distinguishedname": ou.DN,
				"blocksinheritance": ou.BlocksInheritance,
			},
		})
	}
	out["ous.json"] = bhFile{Data: nonNilSlice(ous), Meta: bhMeta{Methods: 0x1FFFF, Type: "ous", Count: len(ous), Version: 5}}

	// Containers: every container that has an ACL or holds an exported object, so BloodHound CE
	// keeps their ACEs and the Contains chain from the domain down to each object.
	bhContainers := make([]bhContainer, 0, len(containers))
	for _, c := range containers {
		dom := domains.ofDN(c.dn)
		bhContainers = append(bhContainers, bhContainer{
			ObjectIdentifier: c.id,
			ChildObjects:     childrenOf(c.dn),
			Aces:             objACEs(dom, c.dn, "container", nil, ""),
			IsACLProtected:   c.protected,
			Properties: map[string]any{
				"name":              strings.ToUpper(c.name + "@" + dom.fqdn),
				"domain":            dom.fqdn,
				"domainsid":         dom.sid,
				"distinguishedname": c.dn,
			},
		})
	}
	out["containers.json"] = bhFile{Data: bhContainers, Meta: bhMeta{Methods: 0x1FFFF, Type: "containers", Count: len(bhContainers), Version: 5}}

	// Root CAs and the NTAuth store.
	rootCAs := make([]bhPKIObject, 0, len(pki.roots))
	for _, r := range pki.roots {
		dom := domains.ofDN(r.dn)
		props := map[string]any{
			"name":                      strings.ToUpper(r.name + "@" + dom.fqdn),
			"domain":                    dom.fqdn,
			"domainsid":                 dom.sid,
			"distinguishedname":         r.dn,
			"hasbasicconstraints":       false,
			"basicconstraintpathlength": 0,
		}
		addCertProps(props, r.thumbprints, pki.chains)
		rootCAs = append(rootCAs, bhPKIObject{
			ObjectIdentifier: r.id,
			Properties:       props,
			DomainSID:        dom.sid,
			Aces:             objACEs(dom, r.dn, "rootca", r.aces, ""),
		})
	}
	out["rootcas.json"] = bhFile{Data: rootCAs, Meta: bhMeta{Methods: 0x1FFFF, Type: "rootcas", Count: len(rootCAs), Version: 5}}
	var stores []bhPKIObject
	if pki.ntauthDN != "" {
		dom := domains.ofDN(pki.ntauthDN)
		stores = append(stores, bhPKIObject{
			ObjectIdentifier: pki.ntauthID,
			DomainSID:        dom.sid,
			Aces:             objACEs(dom, pki.ntauthDN, "ntauthstore", nil, ""),
			Properties: map[string]any{
				"name":              strings.ToUpper("NTAuthCertificates@" + dom.fqdn),
				"domain":            dom.fqdn,
				"domainsid":         dom.sid,
				"distinguishedname": pki.ntauthDN,
				"certthumbprints":   nonNilStrings(data.NTAuthThumbprints),
			},
		})
	}
	out["ntauthstores.json"] = bhFile{Data: nonNilSlice(stores), Meta: bhMeta{Methods: 0x1FFFF, Type: "ntauthstores", Count: len(stores), Version: 5}}

	// ADCS CertTemplates & EnterpriseCAs
	var certTemplates []bhCertTemplate
	type namedRef struct {
		dn  string
		ref bhTypedPrincipal
	}
	tmplRefs := map[string][]namedRef{} // lower-case template name -> one ref per forest
	for _, t := range data.CertTemplates {
		id := exportGUID(t.ObjectGUID, t.DN)
		dom := domains.ofDN(t.DN)
		aces := toBHACEsFor(t.ACEs, "template", dom.id)
		if t.OwnerSID != "" {
			aces = append(aces, bhACE{PrincipalSID: dom.id(t.OwnerSID), PrincipalType: "Base", RightName: "Owns"})
		}
		certTemplates = append(certTemplates, bhCertTemplate{
			ObjectIdentifier: id,
			Aces:             aces,
			Properties:       bhTemplateProperties(t, dom.fqdn, dom.sid),
		})
		ref := bhTypedPrincipal{ObjectIdentifier: id, ObjectType: "CertTemplate"}
		tmplRefs[strings.ToLower(t.Name)] = append(tmplRefs[strings.ToLower(t.Name)], namedRef{t.DN, ref})
	}
	out["certtemplates.json"] = bhFile{Data: nonNilSlice(certTemplates), Meta: bhMeta{Methods: 0x1FFFF, Type: "certtemplates", Count: len(certTemplates), Version: 5}}

	var enterpriseCAs []bhEnterpriseCA
	for _, ca := range adcs.EnterpriseCAs(data) {
		dom := domains.ofDN(ca.DN)
		// Templates this CA publishes: its own list, else every template naming it, else (when
		// publication was never collected) all templates.
		var refs []bhTypedPrincipal
		seen := map[string]bool{}
		addRef := func(name string) {
			for _, r := range tmplRefs[strings.ToLower(name)] {
				if adcs.SameForest(r.dn, ca.DN) && !seen[r.ref.ObjectIdentifier] {
					seen[r.ref.ObjectIdentifier] = true
					refs = append(refs, r.ref)
				}
			}
		}
		for _, n := range ca.EnabledTemplates {
			addRef(n)
		}
		for _, t := range data.CertTemplates {
			for _, cn := range t.PublishedOnCAs {
				if strings.EqualFold(cn, ca.Name) {
					addRef(t.Name)
				}
			}
		}
		if len(refs) == 0 && !data.PublishedTemplatesCollected {
			for _, t := range data.CertTemplates {
				addRef(t.Name)
			}
		}
		var reg bhCARegistryData
		if ca.CASecurityCollected {
			reg.CASecurity.Collected = true
			reg.CASecurity.Data = bhCASecurityACEs(ca.CASecurityACEs, dom.id)
		}
		if ca.EditFlagsCollected || ca.RegistryCollected {
			reg.IsUserSpecifiesSanEnabled.Collected = true
			reg.IsUserSpecifiesSanEnabled.Value = ca.ArbitrarySANAllowed
		}
		aces := append(objACEs(dom, ca.DN, "ca", ca.ACEs, ""), bhCASecurityACEs(ca.CASecurityACEs, dom.id)...)
		props := map[string]any{
			"name":                               strings.ToUpper(ca.Name + "@" + dom.fqdn),
			"domain":                             dom.fqdn,
			"domainsid":                          dom.sid,
			"distinguishedname":                  ca.DN,
			"dnshostname":                        ca.DNSName,
			"caname":                             ca.Name,
			"isuserspecifiessanenabled":          ca.ArbitrarySANAllowed,
			"isuserspecifiessanenabledcollected": reg.IsUserSpecifiesSanEnabled.Collected,
			"casecuritycollected":                reg.CASecurity.Collected,
			"hasbasicconstraints":                false,
			"basicconstraintpathlength":          0,
		}
		addCertProps(props, ca.CertThumbprints, pki.chains)
		host := ""
		if h := strings.ToLower(strings.TrimSuffix(ca.DNSName, ".")); h != "" {
			if tp, ok := hostToPrincipal[h]; ok {
				host = tp.ObjectIdentifier
			} else if tp, ok := hostToPrincipal[strings.Split(h, ".")[0]]; ok {
				host = tp.ObjectIdentifier
			}
		}
		enterpriseCAs = append(enterpriseCAs, bhEnterpriseCA{
			ObjectIdentifier:     exportGUID(ca.ObjectGUID, ca.DN),
			EnabledCertTemplates: nonNilSlice(refs),
			CARegistryData:       reg,
			HostingComputer:      host,
			Aces:                 aces,
			Properties:           props,
		})
	}
	out["enterprisecas.json"] = bhFile{Data: nonNilSlice(enterpriseCAs), Meta: bhMeta{Methods: 0x1FFFF, Type: "enterprisecas", Count: len(enterpriseCAs), Version: 5}}

	return out
}

// bhSIDFor prefixes well-known and BUILTIN SIDs with the domain name, as SharpHound does.
func bhSIDFor(sid, domFQDN string) string {
	if sid == "" || strings.HasPrefix(sid, "S-1-5-21-") || !strings.HasPrefix(sid, "S-1-") {
		return sid
	}
	return strings.ToUpper(domFQDN) + "-" + sid
}

// bhWellKnownMemberSID returns the SID behind a group member that has no object of its own: a
// foreign security principal (CN=S-1-5-11,CN=ForeignSecurityPrincipals,...) or a well-known
// principal (CN=Anonymous Logon,CN=WellKnown Security Principals,CN=Configuration,...).
func bhWellKnownMemberSID(dn string) string {
	rdn, rest, ok := strings.Cut(dn, ",")
	if !ok || len(rdn) < 4 || !strings.EqualFold(rdn[:3], "cn=") {
		return ""
	}
	name := strings.TrimSpace(rdn[3:])
	rest = strings.ToLower(strings.TrimSpace(rest))
	switch {
	case strings.HasPrefix(rest, "cn=foreignsecurityprincipals,") && strings.HasPrefix(strings.ToUpper(name), "S-1-"):
		return strings.ToUpper(name)
	case strings.HasPrefix(rest, "cn=wellknown security principals,"):
		return acl.WellKnownNameSID(name)
	}
	return ""
}

// bhFunctionalLevelName writes a functional level the way SharpHound does ("2016").
func bhFunctionalLevelName(lvl int) string {
	names := map[int]string{0: "2000 Mixed/Native", 1: "2003 Interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012", 6: "2012 R2", 7: "2016", 10: "2025"}
	if n, ok := names[lvl]; ok {
		return n
	}
	return fmt.Sprintf("%d", lvl)
}

// bhCASecurityACEs turns the CA's own security descriptor into ManageCA / ManageCertificates /
// Enroll rights.
func bhCASecurityACEs(aces []model.ACE, bhID func(string) string) []bhACE {
	out := []bhACE{}
	for _, a := range aces {
		if !a.IsAllow || a.PrincipalSID == "" {
			continue
		}
		pt := a.PrincipalType
		if pt == "" || pt == "Unknown" {
			pt = "Base"
		}
		if a.AccessMask&0x1 != 0 {
			out = append(out, bhACE{PrincipalSID: bhID(a.PrincipalSID), PrincipalType: pt, RightName: "ManageCA"})
		}
		if a.AccessMask&0x2 != 0 {
			out = append(out, bhACE{PrincipalSID: bhID(a.PrincipalSID), PrincipalType: pt, RightName: "ManageCertificates"})
		}
		if a.AccessMask&0x200 != 0 {
			out = append(out, bhACE{PrincipalSID: bhID(a.PrincipalSID), PrincipalType: pt, RightName: "Enroll"})
		}
	}
	return out
}

func fqdnDN(fqdn string) string {
	var parts []string
	for _, p := range strings.Split(strings.ToLower(fqdn), ".") {
		if p != "" {
			parts = append(parts, "DC="+p)
		}
	}
	return strings.Join(parts, ",")
}

func toBHACEsFor(aces []model.ACE, kind string, bhID func(string) string) []bhACE {
	if len(aces) == 0 {
		return []bhACE{}
	}
	var out []bhACE
	seen := map[string]bool{}
	for _, a := range aces {
		if !a.IsAllow || a.PrincipalSID == "" || a.InheritOnly {
			continue
		}
		for _, right := range bhRightNamesFor(a, kind) {
			if !bhRightApplies(right, kind) {
				continue
			}
			ptype := a.PrincipalType
			if ptype == "" || ptype == "Unknown" {
				ptype = "Group"
			}
			key := a.PrincipalSID + "|" + right + fmt.Sprint(a.IsInherited)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, bhACE{
				PrincipalSID:  bhID(a.PrincipalSID),
				PrincipalType: ptype,
				RightName:     right,
				IsInherited:   a.IsInherited,
			})
		}
	}
	if out == nil {
		return []bhACE{}
	}
	return out
}

// bhRightKinds lists the object kinds each attribute-specific right means something on. An ACE for
// the member attribute inherited by a user, for example, grants nothing there.
var bhRightKinds = map[string]string{
	"AddMember": "group", "AddSelf": "group",
	"ForceChangePassword": "user computer", "WriteSPN": "user computer",
	"WriteAltSecurityIdentities": "user computer", "AddKeyCredentialLink": "user computer",
	"WriteAccountRestrictions": "user computer", "ReadLAPSPassword": "computer",
	"WriteGPLink": "ou domain", "GetChanges": "domain", "GetChangesAll": "domain",
	"GetChangesInFilteredSet": "domain", "Enroll": "template ca", "AutoEnroll": "template",
	"WritePKIEnrollmentFlag": "template", "WritePKINameFlag": "template",
}

func bhRightApplies(right, kind string) bool {
	kinds, limited := bhRightKinds[right]
	return !limited || kind == "" || strings.Contains(" "+kinds+" ", " "+kind+" ")
}

func bhRightNames(a model.ACE) []string { return bhRightNamesFor(a, "") }

// bhRightNamesFor names the BloodHound edges an ACE grants on an object of the given kind
// ("" when unknown). Full control is GenericAll alone, as SharpHound reports it.
func bhRightNamesFor(a model.ACE, kind string) []string {
	ot := strings.ToLower(a.ObjectType)
	m := a.AccessMask
	if m&0x10000000 != 0 || m&0xF01FF == 0xF01FF {
		return []string{"GenericAll"}
	}
	var rights []string
	if m&0x40000 != 0 {
		rights = append(rights, "WriteDacl")
	}
	if m&0x80000 != 0 {
		rights = append(rights, "WriteOwner")
	}
	if m&0x40000000 != 0 || (m&0x20 != 0 && ot == "") {
		rights = append(rights, "GenericWrite")
	}
	if m&0x100 != 0 {
		switch {
		case ot == "":
			rights = append(rights, "AllExtendedRights")
		case strings.Contains(ot, "1131f6aa"):
			rights = append(rights, "GetChanges")
		case strings.Contains(ot, "1131f6ad"):
			rights = append(rights, "GetChangesAll")
		case strings.Contains(ot, "89e95b76"):
			rights = append(rights, "GetChangesInFilteredSet")
		case strings.Contains(ot, "00299570"):
			rights = append(rights, "ForceChangePassword")
		case strings.Contains(ot, "0e10c968"):
			rights = append(rights, "Enroll")
		case strings.Contains(ot, "a05b8cc2"):
			rights = append(rights, "AutoEnroll")
		case strings.Contains(ot, "ms-mcs-admpwd") || strings.Contains(ot, "mslaps-"):
			rights = append(rights, "ReadLAPSPassword")
		}
	}
	if m&0x20 != 0 && ot != "" {
		switch {
		case strings.Contains(ot, "bf9679c0") || strings.Contains(ot, "bc0ac240"): // member, or the Membership set
			rights = append(rights, "AddMember")
		case strings.Contains(ot, "5b47d60f"):
			rights = append(rights, "AddKeyCredentialLink")
		case strings.Contains(ot, "e48d0154"): // Public-Information holds both
			rights = append(rights, "WriteSPN", "WriteAltSecurityIdentities")
		case strings.Contains(ot, "f3a64788"):
			rights = append(rights, "WriteSPN")
		case strings.Contains(ot, "00fbf30c"):
			rights = append(rights, "WriteAltSecurityIdentities")
		case strings.Contains(ot, "3f78c3e5") || strings.Contains(ot, "4c164200"):
			rights = append(rights, "WriteAccountRestrictions")
		case strings.Contains(ot, "f30e3bbe"):
			rights = append(rights, "WriteGPLink")
		case strings.Contains(ot, "d15ef7d8"):
			rights = append(rights, "WritePKIEnrollmentFlag")
		case strings.Contains(ot, "ea1dddc4"):
			rights = append(rights, "WritePKINameFlag")
		}
	}
	// 0x8 (ADS_RIGHT_DS_SELF) is a generic validated-write bit; only the "member" attribute
	// GUID (or no ObjectType) on a group means self-membership. Other validated writes (e.g.
	// computer's Validated-MS-DS-Additional-DNS-Host-Name) also use this bit but are not AddSelf.
	if m&0x8 != 0 && (ot == "" || strings.Contains(ot, "bf9679c0")) && (kind == "" || kind == "group") {
		rights = append(rights, "AddSelf")
	}
	return rights
}

// exportGUID is the ID an object gets in the export: its real objectGUID, so the data merges with a
// SharpHound collection, or a stable hash of its DN for scans that predate objectGUID collection.
func exportGUID(guid, dn string) string {
	if guid != "" {
		return strings.ToUpper(strings.Trim(guid, "{}"))
	}
	return deterministicGUID(dn)
}

func gpoExportID(g model.GPO) string {
	if g.ObjectGUID == "" && g.GUID != "" {
		return strings.Trim(strings.ToUpper(g.GUID), "{}")
	}
	return exportGUID(g.ObjectGUID, g.DN)
}

func deterministicGUID(seed string) string {
	h := sha256.Sum256([]byte(strings.ToUpper(seed)))
	b := hex.EncodeToString(h[:16])
	return strings.ToUpper(fmt.Sprintf("%s-%s-%s-%s-%s", b[0:8], b[8:12], b[12:16], b[16:20], b[20:32]))
}

// domainSuffix is the DC= part of a DN in lower case ("dc=corp,dc=local").
func domainSuffix(dn string) string {
	dn = strings.ToLower(dn)
	if strings.HasPrefix(dn, "dc=") {
		return dn
	}
	if i := strings.Index(dn, ",dc="); i >= 0 {
		return dn[i+1:]
	}
	return ""
}

func dnToDomainName(dn string) string {
	first := strings.Split(dn, ",")[0]
	if idx := strings.Index(first, "="); idx >= 0 {
		return first[idx+1:]
	}
	return dn
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
