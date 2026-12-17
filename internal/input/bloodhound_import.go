package input

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	maxBHFileBytes  = 100 << 20 // 100 MiB safety cap per archive entry
	maxBHTotalBytes = 2 << 30   // 2 GiB aggregate uncompressed cap across the whole archive
	maxBHEntries    = 20000     // refuse an archive with an implausible number of JSON entries
)

type bhGenericEnvelope struct {
	Meta struct {
		Type    string `json:"type"`
		Count   int    `json:"count"`
		Version int    `json:"version"`
	} `json:"meta"`
	Data json.RawMessage `json:"data"`
}

type bhRawACE struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
	IsInherited   bool   `json:"IsInherited"`
}

type bhPrincipalRef struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectType       string `json:"ObjectType"`
}

type bhSessionRef struct {
	UserSID     string `json:"UserSID"`
	ComputerSID string `json:"ComputerSID"`
}

// bhList parses either a BloodHound CE `{ "Collected": true, "Results": [...] }` wrapper
// or a legacy flat `[...]` JSON array.
type bhList[T any] struct {
	Items []T
}

func (l *bhList[T]) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		return json.Unmarshal(data, &l.Items)
	}
	var wrapped struct {
		Results []T `json:"Results"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return err
	}
	l.Items = wrapped.Results
	return nil
}

type bhRawNode struct {
	ObjectIdentifier string           `json:"ObjectIdentifier"`
	Properties       map[string]any   `json:"Properties"`
	Members          []bhPrincipalRef `json:"Members"`
	Links            []struct {
		GUID string `json:"GUID"`
	} `json:"Links"`
	Trusts []struct {
		TargetDomainSID     string `json:"TargetDomainSid"`
		TargetDomainName    string `json:"TargetDomainName"`
		IsTransitive        bool   `json:"IsTransitive"`
		SidFilteringEnabled bool   `json:"SidFilteringEnabled"`
		TrustDirection      string `json:"TrustDirection"`
		TrustType           string `json:"TrustType"`
	} `json:"Trusts"`
	AllowedToDelegate    []bhPrincipalRef       `json:"AllowedToDelegate"`
	AllowedToAct         []bhPrincipalRef       `json:"AllowedToAct"`
	HasSIDHistory        []bhPrincipalRef       `json:"HasSIDHistory"`
	EnabledCertTemplates []bhPrincipalRef       `json:"EnabledCertTemplates"`
	Sessions             bhList[bhSessionRef]   `json:"Sessions"`
	PrivilegedSessions   bhList[bhSessionRef]   `json:"PrivilegedSessions"`
	RegistrySessions     bhList[bhSessionRef]   `json:"RegistrySessions"`
	LocalAdmins          bhList[bhPrincipalRef] `json:"LocalAdmins"`
	RemoteDesktopUsers   bhList[bhPrincipalRef] `json:"RemoteDesktopUsers"`
	PSRemoteUsers        bhList[bhPrincipalRef] `json:"PSRemoteUsers"`
	DcomUsers            bhList[bhPrincipalRef] `json:"DcomUsers"`
	Aces                 []bhRawACE             `json:"Aces"`
}

// ImportBloodHoundZip parses a SharpHound / BloodHound CE .zip archive into ScanData.
func ImportBloodHoundZip(r io.ReaderAt, size int64) (*model.ScanData, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("open bloodhound zip: %w", err)
	}

	buckets := map[string][]bhRawNode{}
	var totalBytes int64
	entryCount := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		entryCount++
		if entryCount > maxBHEntries {
			return nil, fmt.Errorf("archive has more than %d JSON entries, refusing to import (possible resource-exhaustion attempt)", maxBHEntries)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", f.Name, err)
		}
		// Read one byte past the cap so a file at or under it is never confused with one that
		// was silently truncated by the LimitReader - accepting truncated JSON as complete could
		// understate collected data (e.g. a partial ACL list) rather than fail loudly.
		raw, readErr := io.ReadAll(io.LimitReader(rc, maxBHFileBytes+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", f.Name, readErr)
		}
		if int64(len(raw)) > maxBHFileBytes {
			return nil, fmt.Errorf("%s exceeds the %d MiB per-entry limit, refusing to import a possibly truncated file", f.Name, maxBHFileBytes>>20)
		}
		totalBytes += int64(len(raw))
		if totalBytes > maxBHTotalBytes {
			return nil, fmt.Errorf("archive exceeds the %d MiB aggregate uncompressed-size limit, refusing to import (possible resource-exhaustion attempt)", maxBHTotalBytes>>20)
		}

		var env bhGenericEnvelope
		if err := json.Unmarshal(raw, &env); err == nil && len(env.Data) > 0 {
			kind := strings.ToLower(env.Meta.Type)
			if kind == "" {
				kind = inferBHTypeFromName(f.Name)
			}
			var items []bhRawNode
			if err := json.Unmarshal(env.Data, &items); err == nil && kind != "" {
				buckets[kind] = append(buckets[kind], items...)
			}
		} else {
			// Also support KeylineAD WriteBloodHound JSON map format
			var mapFmt map[string]bhGenericEnvelope
			if err := json.Unmarshal(raw, &mapFmt); err == nil {
				for fname, sub := range mapFmt {
					kind := strings.ToLower(sub.Meta.Type)
					if kind == "" {
						kind = inferBHTypeFromName(fname)
					}
					var items []bhRawNode
					if err := json.Unmarshal(sub.Data, &items); err == nil && kind != "" {
						buckets[kind] = append(buckets[kind], items...)
					}
				}
			}
		}
	}

	return hydrateScanData(buckets)
}

// ImportBloodHoundJSON parses either a single BloodHound CE JSON file or a KeylineAD multi-file JSON map.
func ImportBloodHoundJSON(raw []byte) (*model.ScanData, error) {
	buckets := map[string][]bhRawNode{}
	var env bhGenericEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && len(env.Data) > 0 && env.Meta.Type != "" {
		var items []bhRawNode
		if err := json.Unmarshal(env.Data, &items); err != nil {
			return nil, err
		}
		buckets[strings.ToLower(env.Meta.Type)] = items
		return hydrateScanData(buckets)
	}

	var mapFmt map[string]bhGenericEnvelope
	if err := json.Unmarshal(raw, &mapFmt); err == nil && len(mapFmt) > 0 {
		for fname, sub := range mapFmt {
			kind := strings.ToLower(sub.Meta.Type)
			if kind == "" {
				kind = inferBHTypeFromName(fname)
			}
			var items []bhRawNode
			if err := json.Unmarshal(sub.Data, &items); err == nil && kind != "" {
				buckets[kind] = append(buckets[kind], items...)
			}
		}
		return hydrateScanData(buckets)
	}
	return nil, fmt.Errorf("unrecognized BloodHound JSON format")
}

func hydrateScanData(buckets map[string][]bhRawNode) (*model.ScanData, error) {
	data := &model.ScanData{
		RunDate: time.Now().UTC(),
		Version: "bh-import",
	}

	sidToDN := map[string]string{}
	sidToName := map[string]string{}

	// Domains
	for _, d := range buckets["domains"] {
		fqdn := propStr(d.Properties, "name", "domain")
		dn := propStr(d.Properties, "distinguishedname")
		if dn == "" && fqdn != "" {
			dn = fqdnToDN(fqdn)
		}
		if data.Domain == nil {
			data.Domain = &model.DomainInfo{
				FQDN:                fqdn,
				SID:                 d.ObjectIdentifier,
				MachineAccountQuota: propInt(d.Properties, "machineaccountquota"),
			}
			if fl := propInt(d.Properties, "functionallevel"); fl > 0 {
				data.Domain.DomainFunctionalLevel = fl
			}
		}
		if d.ObjectIdentifier != "" && dn != "" {
			sidToDN[d.ObjectIdentifier] = dn
			sidToName[d.ObjectIdentifier] = fqdn
		}
		if len(d.Aces) > 0 {
			data.ACLs = append(data.ACLs, model.ObjectACL{
				ObjectDN:   dn,
				ObjectType: "domain",
				ACEs:       fromBHACEs(d.Aces),
			})
		}
		for _, t := range d.Trusts {
			dir := 0
			switch strings.ToLower(t.TrustDirection) {
			case "inbound":
				dir = 1
			case "outbound":
				dir = 2
			case "bidirectional":
				dir = 3
			}
			attrs := 0
			if t.SidFilteringEnabled {
				attrs |= 0x4
			}
			if strings.EqualFold(t.TrustType, "Forest") {
				attrs |= 0x8
			}
			data.Trusts = append(data.Trusts, model.Trust{
				PartnerDN:       "CN=" + t.TargetDomainName + ",CN=System," + dn,
				TrustType:       2,
				TrustDirection:  dir,
				TrustAttributes: attrs,
				IsActive:        true,
			})
		}
	}

	// Users
	for _, u := range buckets["users"] {
		name := propStr(u.Properties, "samaccountname", "name")
		short := strings.Split(name, "@")[0]
		dn := propStr(u.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN=" + short + ",CN=Users"
		}
		var uac int64
		if propBool(u.Properties, "dontreqpreauth") {
			uac |= 0x400000
		}
		if propBool(u.Properties, "passwordnotreqd") {
			uac |= 0x20
		}
		if propBool(u.Properties, "pwdneverexpires") {
			uac |= 0x10000
		}
		if propBool(u.Properties, "unconstraineddelegation") {
			uac |= 0x80000
		}
		if propBool(u.Properties, "trustedtoauth") {
			uac |= 0x1000000
		}
		spns := propStrings(u.Properties, "serviceprincipalnames")
		var delTargets []string
		for _, dt := range u.AllowedToDelegate {
			delTargets = append(delTargets, dt.ObjectIdentifier)
		}
		delType := ""
		if uac&0x80000 != 0 {
			delType = "unconstrained"
		} else if len(delTargets) > 0 {
			delType = "constrained"
		}
		var sidHist []string
		for _, sh := range u.HasSIDHistory {
			sidHist = append(sidHist, sh.ObjectIdentifier)
		}
		adminCnt := 0
		if propBool(u.Properties, "admincount") || propInt(u.Properties, "admincount") > 0 {
			adminCnt = 1
		}
		acc := model.Account{
			SAMAccountName:       short,
			DisplayName:          propStr(u.Properties, "displayname"),
			DN:                   dn,
			SID:                  u.ObjectIdentifier,
			SIDHistory:           sidHist,
			IsEnabled:            propBoolDefault(u.Properties, "enabled", true),
			PasswordNeverExpires: propBool(u.Properties, "pwdneverexpires"),
			PasswordNotRequired:  propBool(u.Properties, "passwordnotreqd"),
			SPNs:                 spns,
			UAC:                  uac,
			AllowedToDelegateTo:  delTargets,
			DelegationType:       delType,
			AdminCount:           adminCnt,
		}
		data.Accounts = append(data.Accounts, acc)
		if u.ObjectIdentifier != "" {
			sidToDN[u.ObjectIdentifier] = dn
			sidToName[u.ObjectIdentifier] = short
		}
		if len(u.Aces) > 0 {
			data.ACLs = append(data.ACLs, model.ObjectACL{
				ObjectDN:   dn,
				ObjectType: "user",
				ACEs:       fromBHACEs(u.Aces),
			})
		}
		// A gMSA's 240-byte password rotates automatically and is unlike a human-chosen one;
		// BloodHound CE's "Users" export sometimes includes Managed Service Accounts, so record
		// objects from CN=Managed Service Accounts in data.GMSAs (instead of matching any "$"
		// suffix, which would misclassify AZUREADSSOACC$ or trust accounts as gMSAs).
		if strings.Contains(strings.ToLower(dn), "cn=managed service accounts,") {
			data.GMSAs = append(data.GMSAs, model.ManagedServiceAccount{
				SAMAccountName:  short,
				DN:              dn,
				IsGMSA:          true,
				SPNs:            spns,
				PasswordLastSet: propUnixTime(u.Properties, "pwdlastset"),
			})
			data.GMSAsCollected = true
		}
		ensureDomainFallback(data, propStr(u.Properties, "domain"), propStr(u.Properties, "domainsid"))
		if data.Domain != nil {
			if strings.EqualFold(short, "AZUREADSSOACC$") {
				data.Domain.EntraIDSyncDetected = true
				data.Domain.EntraIDSSOAccount = short
			} else if strings.HasPrefix(strings.ToUpper(short), "MSOL_") || strings.HasPrefix(strings.ToUpper(short), "AAD_") {
				data.Domain.EntraIDSyncDetected = true
				data.Domain.MSOnlineAccount = short
			}
		}
	}

	// Computers & DCs
	for _, c := range buckets["computers"] {
		name := propStr(c.Properties, "name", "samaccountname")
		short := strings.TrimSuffix(strings.Split(name, ".")[0], "$")
		dn := propStr(c.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN=" + short + ",CN=Computers"
		}
		isDC := propBool(c.Properties, "isdc") || strings.Contains(strings.ToLower(dn), "ou=domain controllers,")
		aces := fromBHACEs(c.Aces)
		localAdmins := extractBHIDs(c.LocalAdmins.Items)
		canRDP := extractBHIDs(c.RemoteDesktopUsers.Items)
		canPSRemote := extractBHIDs(c.PSRemoteUsers.Items)
		execDCOM := extractBHIDs(c.DcomUsers.Items)
		sessions := extractBHSessions(c.Sessions.Items, c.PrivilegedSessions.Items, c.RegistrySessions.Items)
		if isDC {
			data.DCs = append(data.DCs, model.DomainController{
				Hostname:        name,
				DN:              dn,
				SID:             c.ObjectIdentifier,
				OperatingSystem: propStr(c.Properties, "operatingsystem"),
				ACEs:            aces,
				LocalAdmins:     localAdmins,
				CanRDP:          canRDP,
				CanPSRemote:     canPSRemote,
				ExecuteDCOM:     execDCOM,
				ActiveSessions:  sessions,
			})
		}
		var actPrincipals []string
		for _, a := range c.AllowedToAct {
			actPrincipals = append(actPrincipals, a.ObjectIdentifier)
		}
		delType := ""
		if propBool(c.Properties, "unconstraineddelegation") {
			delType = "unconstrained"
		} else if len(c.AllowedToDelegate) > 0 {
			delType = "constrained"
		} else if len(actPrincipals) > 0 {
			delType = "resource-based"
		}
		var delTargets []string
		for _, dt := range c.AllowedToDelegate {
			delTargets = append(delTargets, dt.ObjectIdentifier)
		}
		comp := model.Computer{
			Name:                   short,
			DNSHostName:            name,
			DN:                     dn,
			SID:                    c.ObjectIdentifier,
			OperatingSystem:        propStr(c.Properties, "operatingsystem"),
			IsEnabled:              propBoolDefault(c.Properties, "enabled", true),
			HasLAPS:                propBool(c.Properties, "haslaps"),
			DelegationType:         delType,
			AllowedToDelegateTo:    delTargets,
			AllowedToActPrincipals: actPrincipals,
			LocalAdmins:            localAdmins,
			CanRDP:                 canRDP,
			CanPSRemote:            canPSRemote,
			ExecuteDCOM:            execDCOM,
			ActiveSessions:         sessions,
		}
		data.Computers = append(data.Computers, comp)
		if c.ObjectIdentifier != "" {
			sidToDN[c.ObjectIdentifier] = dn
			sidToName[c.ObjectIdentifier] = short
		}
		if len(aces) > 0 && !isDC {
			data.ACLs = append(data.ACLs, model.ObjectACL{
				ObjectDN:   dn,
				ObjectType: "computer",
				ACEs:       aces,
			})
		}
		ensureDomainFallback(data, propStr(c.Properties, "domain"), propStr(c.Properties, "domainsid"))
	}

	// Groups
	for _, g := range buckets["groups"] {
		name := propStr(g.Properties, "samaccountname", "name")
		short := strings.Split(name, "@")[0]
		dn := propStr(g.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN=" + short + ",CN=Users"
		}
		if g.ObjectIdentifier != "" {
			sidToDN[g.ObjectIdentifier] = dn
			sidToName[g.ObjectIdentifier] = short
		}
	}
	for _, g := range buckets["groups"] {
		name := propStr(g.Properties, "samaccountname", "name")
		short := strings.Split(name, "@")[0]
		dn := propStr(g.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN=" + short + ",CN=Users"
		}
		var memDNs []string
		for _, m := range g.Members {
			if targetDN, ok := sidToDN[m.ObjectIdentifier]; ok {
				memDNs = append(memDNs, targetDN)
			} else if m.ObjectIdentifier != "" {
				memDNs = append(memDNs, m.ObjectIdentifier)
			}
		}
		adminCnt := 0
		if propBool(g.Properties, "admincount") {
			adminCnt = 1
		}
		data.Groups = append(data.Groups, model.Group{
			SAMAccountName: short,
			DN:             dn,
			SID:            g.ObjectIdentifier,
			IsPrivileged:   propBool(g.Properties, "highvalue") || adminCnt > 0 || acl.IsPrivilegedSID(g.ObjectIdentifier),
			Members:        memDNs,
			AdminCount:     adminCnt,
		})
		if len(g.Aces) > 0 {
			data.ACLs = append(data.ACLs, model.ObjectACL{
				ObjectDN:   dn,
				ObjectType: "group",
				ACEs:       fromBHACEs(g.Aces),
			})
		}
	}

	// GPOs & OUs & Containers
	for _, gpo := range buckets["gpos"] {
		name := strings.Split(propStr(gpo.Properties, "name"), "@")[0]
		dn := propStr(gpo.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN={" + gpo.ObjectIdentifier + "},CN=Policies,CN=System"
		}
		data.GPOs = append(data.GPOs, model.GPO{
			GUID:        gpo.ObjectIdentifier,
			Name:        name,
			DN:          dn,
			FileSysPath: propStr(gpo.Properties, "gpcpath"),
			ACEs:        fromBHACEs(gpo.Aces),
		})
	}
	for _, ou := range buckets["ous"] {
		name := strings.Split(propStr(ou.Properties, "name"), "@")[0]
		dn := propStr(ou.Properties, "distinguishedname")
		var links []string
		for _, l := range ou.Links {
			links = append(links, l.GUID)
		}
		data.OUs = append(data.OUs, model.OU{
			Name:       name,
			DN:         dn,
			LinkedGPOs: links,
			ACEs:       fromBHACEs(ou.Aces),
		})
	}
	for _, cont := range buckets["containers"] {
		dn := propStr(cont.Properties, "distinguishedname", "name")
		objType := "container"
		if strings.Contains(strings.ToLower(dn), "adminsdholder") {
			objType = "adminsdholder"
		} else if strings.Contains(strings.ToLower(dn), "public key services") {
			objType = "pki"
		}
		if len(cont.Aces) > 0 {
			data.ACLs = append(data.ACLs, model.ObjectACL{
				ObjectDN:   dn,
				ObjectType: objType,
				ACEs:       fromBHACEs(cont.Aces),
			})
		}
	}

	// ADCS CAs & Templates
	for _, ca := range buckets["enterprisecas"] {
		name := strings.Split(propStr(ca.Properties, "caname", "name"), "@")[0]
		_, hasSANProp := ca.Properties["isuserspecifiessanenabled"]
		data.CAs = append(data.CAs, model.CertificateAuthority{
			Name:                name,
			DN:                  propStr(ca.Properties, "distinguishedname"),
			DNSName:             propStr(ca.Properties, "dnshostname"),
			ArbitrarySANAllowed: propBool(ca.Properties, "isuserspecifiessanenabled"),
			RegistryCollected:   hasSANProp,
			ACEs:                fromBHACEs(ca.Aces),
		})
	}
	for _, t := range buckets["certtemplates"] {
		name := strings.Split(propStr(t.Properties, "name"), "@")[0]
		data.CertTemplates = append(data.CertTemplates, model.CertTemplate{
			Name:                    name,
			DN:                      propStr(t.Properties, "distinguishedname"),
			SchemaVersion:           propInt(t.Properties, "schemaversion"),
			EnrolleeSuppliesSubject: propBool(t.Properties, "enrolleesuppliessubject"),
			RequiresManagerApproval: propBool(t.Properties, "requiresmanagerapproval"),
			AuthorizedSignatures:    propInt(t.Properties, "authorizedsignatures"),
			EKUs:                    propStrings(t.Properties, "ekus"),
			ACEs:                    fromBHACEs(t.Aces),
		})
	}

	if data.Domain == nil {
		return nil, fmt.Errorf("BloodHound archive/JSON contained no recognizable AD objects")
	}
	acl.ResolveScanPrincipals(data)
	return data, nil
}

func fromBHACEs(raw []bhRawACE) []model.ACE {
	var out []model.ACE
	for _, r := range raw {
		if r.PrincipalSID == "" {
			continue
		}
		var mask uint32
		var objType string
		switch r.RightName {
		case "GenericAll":
			mask = 0x10000000
		case "WriteDacl":
			mask = 0x40000
		case "WriteOwner":
			mask = 0x80000
		case "GenericWrite":
			mask = 0x40000000
		case "GetChanges":
			mask = 0x100
			objType = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
		case "GetChangesAll", "DCSync":
			mask = 0x100
			objType = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
		case "ForceChangePassword":
			mask = 0x100
			objType = "00299570-246d-11d0-a768-00aa006e0529"
		case "Enroll":
			mask = 0x100
			objType = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
		case "AutoEnroll":
			mask = 0x100
			objType = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
		case "AddMember":
			mask = 0x20
			objType = "bf9679c0-0de6-11d0-a285-00aa003049e2"
		case "AddSelf":
			mask = 0x8
			objType = "bf9679c0-0de6-11d0-a285-00aa003049e2"
		case "AddKeyCredentialLink":
			mask = 0x20
			objType = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
		case "WriteAltSecurityIdentities":
			mask = 0x20
			objType = "00fbf30c-91fe-11d1-aebc-0000f80367c1"
		case "WriteSPN":
			mask = 0x20
			objType = "f3a64788-5306-11d1-a9c5-0000f80367c1"
		case "WriteProperty":
			mask = 0x20
		default:
			continue
		}
		out = append(out, model.ACE{
			PrincipalSID:  r.PrincipalSID,
			PrincipalType: r.PrincipalType,
			IsAllow:       true,
			AccessType:    "Allow",
			AccessMask:    mask,
			Rights:        []string{r.RightName},
			ObjectType:    objType,
			IsInherited:   r.IsInherited,
		})
	}
	return out
}

func extractBHIDs(refs []bhPrincipalRef) []string {
	if len(refs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range refs {
		id := strings.TrimSpace(r.ObjectIdentifier)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func extractBHSessions(groups ...[]bhSessionRef) []string {
	seen := map[string]bool{}
	var out []string
	for _, grp := range groups {
		for _, s := range grp {
			uid := strings.TrimSpace(s.UserSID)
			if uid == "" || seen[uid] {
				continue
			}
			seen[uid] = true
			out = append(out, uid)
		}
	}
	return out
}

func inferBHTypeFromName(name string) string {
	low := strings.ToLower(name)
	for _, k := range []string{"users", "computers", "groups", "domains", "gpos", "ous", "containers", "certtemplates", "enterprisecas"} {
		if strings.Contains(low, k) {
			return k
		}
	}
	return ""
}

func ensureDomainFallback(data *model.ScanData, domainName, domainSID string) {
	if data.Domain == nil && domainName != "" {
		data.Domain = &model.DomainInfo{FQDN: strings.ToLower(domainName), SID: domainSID}
	}
}

func fqdnToDN(fqdn string) string {
	parts := strings.Split(strings.ToLower(fqdn), ".")
	var dcs []string
	for _, p := range parts {
		if p != "" {
			dcs = append(dcs, "DC="+p)
		}
	}
	return strings.Join(dcs, ",")
}

func propStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok2 := v.(string); ok2 && s != "" {
				return s
			}
		}
	}
	return ""
}

func propBool(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok2 := v.(bool); ok2 {
			return b
		}
	}
	return false
}

func propBoolDefault(m map[string]any, key string, def bool) bool {
	if v, ok := m[key]; ok {
		if b, ok2 := v.(bool); ok2 {
			return b
		}
	}
	return def
}

func propInt(m map[string]any, key string) int {
	if v, ok := m[key]; ok && v != nil {
		switch t := v.(type) {
		case float64:
			return int(t)
		case int:
			return t
		case string:
			var n int
			_, _ = fmt.Sscanf(t, "%d", &n)
			return n
		}
	}
	return 0
}

func propUnixTime(m map[string]any, key string) *time.Time {
	v := propInt(m, key)
	if v <= 0 {
		return nil
	}
	t := time.Unix(int64(v), 0).UTC()
	return &t
}

func propStrings(m map[string]any, key string) []string {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	slice, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range slice {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
