package output

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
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

type bhComputer struct {
	ObjectIdentifier  string             `json:"ObjectIdentifier"`
	Properties        map[string]any     `json:"Properties"`
	PrimaryGroupSID   string             `json:"PrimaryGroupSID,omitempty"`
	AllowedToDelegate []bhTypedPrincipal `json:"AllowedToDelegate"`
	AllowedToAct      []bhTypedPrincipal `json:"AllowedToAct"`
	Aces              []bhACE            `json:"Aces"`
	IsACLProtected    bool               `json:"IsACLProtected"`
	IsDeleted         bool               `json:"IsDeleted"`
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
	TargetDomainSID     string `json:"TargetDomainSid"`
	TargetDomainName    string `json:"TargetDomainName"`
	IsTransitive        bool   `json:"IsTransitive"`
	SidFilteringEnabled bool   `json:"SidFilteringEnabled"`
	TrustDirection      string `json:"TrustDirection"`
	TrustType           string `json:"TrustType"`
}

type bhDomain struct {
	ObjectIdentifier string             `json:"ObjectIdentifier"`
	Properties       map[string]any     `json:"Properties"`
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

type bhEnterpriseCA struct {
	ObjectIdentifier     string             `json:"ObjectIdentifier"`
	Properties           map[string]any     `json:"Properties"`
	EnabledCertTemplates []bhTypedPrincipal `json:"EnabledCertTemplates"`
	Aces                 []bhACE            `json:"Aces"`
	IsACLProtected       bool               `json:"IsACLProtected"`
	IsDeleted            bool               `json:"IsDeleted"`
}

// WriteBloodHound exports a full BloodHound CE v5 .zip archive (or JSON bundle if path ends with .json).
func WriteBloodHound(data *model.ScanData, path string) error {
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		files := buildBloodHoundFiles(data)
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		return enc.Encode(files)
	}
	return WriteBloodHoundZip(data, path)
}

// WriteBloodHoundZip creates a multi-file BloodHound CE v5 zip archive at path.
func WriteBloodHoundZip(data *model.ScanData, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := WriteBloodHoundZipToWriter(data, f); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "[+] BloodHound CE archive written to %s\n", path)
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

	domFQDN := ""
	domSID := ""
	if data.Domain != nil {
		domFQDN = strings.ToUpper(data.Domain.FQDN)
		domSID = data.Domain.SID
	}
	if domFQDN == "" {
		domFQDN = "UNKNOWN.LOCAL"
	}

	// Build DN -> Principal and host -> SID maps
	dnToPrincipal := map[string]bhTypedPrincipal{}
	hostToPrincipal := map[string]bhTypedPrincipal{}
	aclByDN := map[string][]model.ACE{}
	for _, a := range data.ACLs {
		aclByDN[strings.ToLower(a.ObjectDN)] = a.ACEs
	}

	for _, a := range data.Accounts {
		if a.DN != "" && a.SID != "" {
			dnToPrincipal[strings.ToLower(a.DN)] = bhTypedPrincipal{ObjectIdentifier: a.SID, ObjectType: "User"}
		}
	}
	for _, c := range data.Computers {
		if c.SID != "" {
			tp := bhTypedPrincipal{ObjectIdentifier: c.SID, ObjectType: "Computer"}
			if c.DN != "" {
				dnToPrincipal[strings.ToLower(c.DN)] = tp
			}
			short := strings.ToLower(strings.TrimSuffix(c.Name, "$"))
			hostToPrincipal[short] = tp
			hostToPrincipal[short+"."+strings.ToLower(domFQDN)] = tp
		}
	}
	for _, dc := range data.DCs {
		if dc.SID != "" {
			tp := bhTypedPrincipal{ObjectIdentifier: dc.SID, ObjectType: "Computer"}
			if dc.DN != "" {
				dnToPrincipal[strings.ToLower(dc.DN)] = tp
			}
			if dc.Hostname != "" {
				hostToPrincipal[strings.ToLower(dc.Hostname)] = tp
				hostToPrincipal[strings.Split(strings.ToLower(dc.Hostname), ".")[0]] = tp
			}
		}
	}
	for _, g := range data.Groups {
		if g.DN != "" && g.SID != "" {
			dnToPrincipal[strings.ToLower(g.DN)] = bhTypedPrincipal{ObjectIdentifier: g.SID, ObjectType: "Group"}
		}
	}

	resolveSPN := func(spn string) (bhTypedPrincipal, bool) {
		parts := strings.Split(spn, "/")
		if len(parts) < 2 {
			return bhTypedPrincipal{}, false
		}
		host := strings.ToLower(strings.Split(parts[1], ":")[0])
		if tp, ok := hostToPrincipal[host]; ok {
			return tp, true
		}
		short := strings.Split(host, ".")[0]
		tp, ok := hostToPrincipal[short]
		return tp, ok
	}

	// Users
	var users []bhUser
	for _, a := range data.Accounts {
		if a.SID == "" {
			continue
		}
		var lastLogon int64 = -1
		if a.LastLogon != nil {
			lastLogon = a.LastLogon.Unix()
		}
		var pwdLastSet int64 = -1
		if a.PasswordLastSet != nil {
			pwdLastSet = a.PasswordLastSet.Unix()
		}
		var sidHist []bhTypedPrincipal
		for _, s := range a.SIDHistory {
			sidHist = append(sidHist, bhTypedPrincipal{ObjectIdentifier: s, ObjectType: "Base"})
		}
		if sidHist == nil {
			sidHist = []bhTypedPrincipal{}
		}
		var delTargets []bhTypedPrincipal
		for _, spn := range a.AllowedToDelegateTo {
			if tp, ok := resolveSPN(spn); ok {
				delTargets = append(delTargets, tp)
			}
		}
		if delTargets == nil {
			delTargets = []bhTypedPrincipal{}
		}
		primaryGrp := ""
		if domSID != "" {
			primaryGrp = domSID + "-513"
		}
		users = append(users, bhUser{
			ObjectIdentifier:  a.SID,
			PrimaryGroupSID:   primaryGrp,
			SPNTargets:        []any{},
			HasSIDHistory:     sidHist,
			AllowedToDelegate: delTargets,
			Aces:              toBHACEs(aclByDN[strings.ToLower(a.DN)]),
			Properties: map[string]any{
				"name":                    strings.ToUpper(a.SAMAccountName + "@" + domFQDN),
				"samaccountname":          a.SAMAccountName,
				"displayname":             a.DisplayName,
				"domain":                  domFQDN,
				"domainsid":               domSID,
				"distinguishedname":       a.DN,
				"enabled":                 a.IsEnabled,
				"admincount":              a.AdminCount > 0,
				"hasspn":                  len(a.SPNs) > 0,
				"serviceprincipalnames":   nonNilStrings(a.SPNs),
				"dontreqpreauth":          a.UAC&0x400000 != 0,
				"passwordnotreqd":         a.PasswordNotRequired,
				"pwdneverexpires":         a.PasswordNeverExpires,
				"unconstraineddelegation": a.UAC&0x80000 != 0,
				"trustedtoauth":           a.UAC&0x1000000 != 0,
				"lastlogontimestamp":      lastLogon,
				"pwdlastset":              pwdLastSet,
			},
		})
	}
	out["users.json"] = bhFile{Data: nonNilSlice(users), Meta: bhMeta{Methods: 0x1FFFF, Type: "users", Count: len(users), Version: 5}}

	// Computers (regular + DCs)
	var computers []bhComputer
	seenCompSID := map[string]bool{}
	for _, dc := range data.DCs {
		if dc.SID == "" {
			continue
		}
		seenCompSID[dc.SID] = true
		var lastLogon int64 = -1
		if dc.LastLogon != nil {
			lastLogon = dc.LastLogon.Unix()
		}
		primaryGrp := ""
		if domSID != "" {
			primaryGrp = domSID + "-516"
		}
		computers = append(computers, bhComputer{
			ObjectIdentifier:  dc.SID,
			PrimaryGroupSID:   primaryGrp,
			AllowedToDelegate: []bhTypedPrincipal{},
			AllowedToAct:      []bhTypedPrincipal{},
			Aces:              toBHACEs(dc.ACEs),
			Properties: map[string]any{
				"name":                    strings.ToUpper(dc.Hostname),
				"domain":                  domFQDN,
				"domainsid":               domSID,
				"distinguishedname":       dc.DN,
				"enabled":                 true,
				"operatingsystem":         dc.OperatingSystem,
				"unconstraineddelegation": !dc.IsRODC,
				"isdc":                    true,
				"lastlogontimestamp":      lastLogon,
			},
		})
	}
	for _, c := range data.Computers {
		if c.SID == "" || seenCompSID[c.SID] {
			continue
		}
		seenCompSID[c.SID] = true
		var lastLogon int64 = -1
		if c.LastLogon != nil {
			lastLogon = c.LastLogon.Unix()
		}
		var delTargets []bhTypedPrincipal
		for _, spn := range c.AllowedToDelegateTo {
			if tp, ok := resolveSPN(spn); ok {
				delTargets = append(delTargets, tp)
			}
		}
		if delTargets == nil {
			delTargets = []bhTypedPrincipal{}
		}
		var actTargets []bhTypedPrincipal
		for _, sid := range c.AllowedToActPrincipals {
			actTargets = append(actTargets, bhTypedPrincipal{ObjectIdentifier: sid, ObjectType: "Base"})
		}
		if actTargets == nil {
			actTargets = []bhTypedPrincipal{}
		}
		primaryGrp := ""
		if domSID != "" {
			primaryGrp = domSID + "-515"
		}
		computers = append(computers, bhComputer{
			ObjectIdentifier:  c.SID,
			PrimaryGroupSID:   primaryGrp,
			AllowedToDelegate: delTargets,
			AllowedToAct:      actTargets,
			Aces:              toBHACEs(aclByDN[strings.ToLower(c.DN)]),
			Properties: map[string]any{
				"name":                    strings.ToUpper(c.Name + "." + domFQDN),
				"samaccountname":          c.Name + "$",
				"domain":                  domFQDN,
				"domainsid":               domSID,
				"distinguishedname":       c.DN,
				"enabled":                 c.IsEnabled,
				"operatingsystem":         c.OperatingSystem,
				"haslaps":                 c.HasLAPS,
				"unconstraineddelegation": c.UAC&0x80000 != 0,
				"trustedtoauth":           c.UAC&0x1000000 != 0,
				"serviceprincipalnames":   nonNilStrings(c.SPNs),
				"lastlogontimestamp":      lastLogon,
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
		members := make([]bhTypedPrincipal, 0, len(g.Members))
		for _, memDN := range g.Members {
			if tp, ok := dnToPrincipal[strings.ToLower(memDN)]; ok {
				members = append(members, tp)
			}
		}
		groups = append(groups, bhGroup{
			ObjectIdentifier: g.SID,
			Members:          members,
			Aces:             toBHACEs(aclByDN[strings.ToLower(g.DN)]),
			Properties: map[string]any{
				"name":              strings.ToUpper(g.SAMAccountName + "@" + domFQDN),
				"samaccountname":    g.SAMAccountName,
				"domain":            domFQDN,
				"domainsid":         domSID,
				"distinguishedname": g.DN,
				"admincount":        g.AdminCount > 0,
				"highvalue":         g.IsPrivileged,
			},
		})
	}
	out["groups.json"] = bhFile{Data: nonNilSlice(groups), Meta: bhMeta{Methods: 0x1FFFF, Type: "groups", Count: len(groups), Version: 5}}

	// Domain
	var domains []bhDomain
	if data.Domain != nil && domSID != "" {
		var trusts []bhTrust
		for _, t := range data.Trusts {
			dir := "Disabled"
			switch t.TrustDirection {
			case 1:
				dir = "Inbound"
			case 2:
				dir = "Outbound"
			case 3:
				dir = "Bidirectional"
			}
			tType := "Unknown"
			if t.TrustType == 2 {
				tType = "External"
				if t.TrustAttributes&0x8 != 0 {
					tType = "Forest"
				}
			}
			trusts = append(trusts, bhTrust{
				TargetDomainName:    strings.ToUpper(dnToDomainName(t.PartnerDN)),
				TargetDomainSID:     deterministicGUID(t.PartnerDN),
				IsTransitive:        t.TrustAttributes&0x1 == 0,
				SidFilteringEnabled: t.TrustAttributes&0x4 != 0,
				TrustDirection:      dir,
				TrustType:           tType,
			})
		}
		if trusts == nil {
			trusts = []bhTrust{}
		}
		var domACEs []model.ACE
		for _, a := range data.ACLs {
			if a.ObjectType == "domain" {
				domACEs = a.ACEs
				break
			}
		}
		domains = append(domains, bhDomain{
			ObjectIdentifier: domSID,
			ChildObjects:     []bhTypedPrincipal{},
			Trusts:           trusts,
			Aces:             toBHACEs(domACEs),
			Properties: map[string]any{
				"name":                domFQDN,
				"domain":              domFQDN,
				"domainsid":           domSID,
				"functionallevel":     fmt.Sprintf("%d", data.Domain.DomainFunctionalLevel),
				"highvalue":           true,
				"machineaccountquota": data.Domain.MachineAccountQuota,
			},
		})
	}
	out["domains.json"] = bhFile{Data: nonNilSlice(domains), Meta: bhMeta{Methods: 0x1FFFF, Type: "domains", Count: len(domains), Version: 5}}

	// GPOs
	var gpos []bhGPO
	for _, gpo := range data.GPOs {
		guid := strings.Trim(strings.ToUpper(gpo.GUID), "{}")
		if guid == "" {
			guid = deterministicGUID(gpo.DN)
		}
		gpos = append(gpos, bhGPO{
			ObjectIdentifier: guid,
			Aces:             toBHACEs(gpo.ACEs),
			Properties: map[string]any{
				"name":              strings.ToUpper(gpo.Name + "@" + domFQDN),
				"domain":            domFQDN,
				"domainsid":         domSID,
				"distinguishedname": gpo.DN,
				"gpcpath":           gpo.FileSysPath,
			},
		})
	}
	out["gpos.json"] = bhFile{Data: nonNilSlice(gpos), Meta: bhMeta{Methods: 0x1FFFF, Type: "gpos", Count: len(gpos), Version: 5}}

	// OUs
	var ous []bhOU
	for _, ou := range data.OUs {
		links := make([]bhGPLink, 0, len(ou.LinkedGPOs))
		for _, g := range ou.LinkedGPOs {
			links = append(links, bhGPLink{GUID: strings.Trim(strings.ToUpper(g), "{}")})
		}
		ous = append(ous, bhOU{
			ObjectIdentifier: deterministicGUID(ou.DN),
			Links:            links,
			ChildObjects:     []bhTypedPrincipal{},
			Aces:             toBHACEs(ou.ACEs),
			Properties: map[string]any{
				"name":              strings.ToUpper(ou.Name + "@" + domFQDN),
				"domain":            domFQDN,
				"domainsid":         domSID,
				"distinguishedname": ou.DN,
			},
		})
	}
	out["ous.json"] = bhFile{Data: nonNilSlice(ous), Meta: bhMeta{Methods: 0x1FFFF, Type: "ous", Count: len(ous), Version: 5}}

	// Containers (AdminSDHolder, PKI containers)
	var containers []bhContainer
	for _, a := range data.ACLs {
		if a.ObjectType == "adminsdholder" || a.ObjectType == "pki" || a.ObjectType == "schema" {
			containers = append(containers, bhContainer{
				ObjectIdentifier: deterministicGUID(a.ObjectDN),
				ChildObjects:     []bhTypedPrincipal{},
				Aces:             toBHACEs(a.ACEs),
				Properties: map[string]any{
					"name":              strings.ToUpper(a.ObjectDN),
					"domain":            domFQDN,
					"domainsid":         domSID,
					"distinguishedname": a.ObjectDN,
				},
			})
		}
	}
	out["containers.json"] = bhFile{Data: nonNilSlice(containers), Meta: bhMeta{Methods: 0x1FFFF, Type: "containers", Count: len(containers), Version: 5}}

	// ADCS CertTemplates & EnterpriseCAs
	var certTemplates []bhCertTemplate
	var enabledTemplateRefs []bhTypedPrincipal
	for _, t := range data.CertTemplates {
		id := deterministicGUID(t.DN)
		certTemplates = append(certTemplates, bhCertTemplate{
			ObjectIdentifier: id,
			Aces:             toBHACEs(t.ACEs),
			Properties: map[string]any{
				"name":                    strings.ToUpper(t.Name + "@" + domFQDN),
				"domain":                  domFQDN,
				"domainsid":               domSID,
				"distinguishedname":       t.DN,
				"enrolleesuppliessubject": t.EnrolleeSuppliesSubject,
				"requiresmanagerapproval": t.RequiresManagerApproval,
				"ekus":                    nonNilStrings(t.EKUs),
				"schemaversion":           t.SchemaVersion,
				"authorizedsignatures":    t.AuthorizedSignatures,
			},
		})
		enabledTemplateRefs = append(enabledTemplateRefs, bhTypedPrincipal{ObjectIdentifier: id, ObjectType: "CertTemplate"})
	}
	out["certtemplates.json"] = bhFile{Data: nonNilSlice(certTemplates), Meta: bhMeta{Methods: 0x1FFFF, Type: "certtemplates", Count: len(certTemplates), Version: 5}}

	var enterpriseCAs []bhEnterpriseCA
	for _, ca := range data.CAs {
		enterpriseCAs = append(enterpriseCAs, bhEnterpriseCA{
			ObjectIdentifier:     deterministicGUID(ca.DN),
			EnabledCertTemplates: nonNilSlice(enabledTemplateRefs),
			Aces:                 toBHACEs(ca.ACEs),
			Properties: map[string]any{
				"name":                      strings.ToUpper(ca.Name + "@" + domFQDN),
				"domain":                    domFQDN,
				"domainsid":                 domSID,
				"distinguishedname":         ca.DN,
				"dnshostname":               ca.DNSName,
				"caname":                    ca.Name,
				"isuserspecifiessanenabled": ca.ArbitrarySANAllowed,
			},
		})
	}
	out["enterprisecas.json"] = bhFile{Data: nonNilSlice(enterpriseCAs), Meta: bhMeta{Methods: 0x1FFFF, Type: "enterprisecas", Count: len(enterpriseCAs), Version: 5}}

	return out
}

func toBHACEs(aces []model.ACE) []bhACE {
	if len(aces) == 0 {
		return []bhACE{}
	}
	var out []bhACE
	for _, a := range aces {
		if !a.IsAllow || a.PrincipalSID == "" {
			continue
		}
		for _, right := range bhRightNames(a) {
			ptype := a.PrincipalType
			if ptype == "" || ptype == "Unknown" {
				ptype = "Group"
			}
			out = append(out, bhACE{
				PrincipalSID:  a.PrincipalSID,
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

func bhRightNames(a model.ACE) []string {
	ot := strings.ToLower(a.ObjectType)
	var rights []string
	if a.AccessMask&0x10000000 != 0 {
		rights = append(rights, "GenericAll")
	}
	if a.AccessMask&0x40000 != 0 {
		rights = append(rights, "WriteDacl")
	}
	if a.AccessMask&0x80000 != 0 {
		rights = append(rights, "WriteOwner")
	}
	if a.AccessMask&0x40000000 != 0 {
		rights = append(rights, "GenericWrite")
	}
	if a.AccessMask&0x100 != 0 {
		switch {
		case strings.Contains(ot, "1131f6aa"):
			rights = append(rights, "GetChanges")
		case strings.Contains(ot, "1131f6ad"):
			rights = append(rights, "GetChangesAll")
		case strings.Contains(ot, "00299570"):
			rights = append(rights, "ForceChangePassword")
		case strings.Contains(ot, "0e10c968"):
			rights = append(rights, "Enroll")
		case strings.Contains(ot, "a05b8cc2"):
			rights = append(rights, "AutoEnroll")
		}
	}
	if a.AccessMask&0x20 != 0 {
		switch {
		case strings.Contains(ot, "bf9679c0"):
			rights = append(rights, "AddMember")
		case strings.Contains(ot, "5b47d60f"):
			rights = append(rights, "AddKeyCredentialLink")
		case strings.Contains(ot, "f3a64788"):
			rights = append(rights, "WriteSPN")
		case strings.Contains(ot, "00fbf30c"):
			rights = append(rights, "WriteAltSecurityIdentities")
		}
	}
	// 0x8 (ADS_RIGHT_DS_SELF) is a generic validated-write bit; only the "member" attribute
	// GUID (or no ObjectType) means self-membership. Other validated writes (e.g. computer's
	// Validated-MS-DS-Additional-DNS-Host-Name) also use this bit but are not AddSelf.
	if a.AccessMask&0x8 != 0 && (ot == "" || strings.Contains(ot, "bf9679c0")) {
		rights = append(rights, "AddSelf")
	}
	return rights
}

func deterministicGUID(seed string) string {
	h := sha256.Sum256([]byte(strings.ToUpper(seed)))
	b := hex.EncodeToString(h[:16])
	return strings.ToUpper(fmt.Sprintf("%s-%s-%s-%s-%s", b[0:8], b[8:12], b[12:16], b[16:20], b[20:32]))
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
