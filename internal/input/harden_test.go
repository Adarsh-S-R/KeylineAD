package input

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A SharpHound-shaped bundle with the RightNames the old importer dropped.
const inSharpHound = `{
  "domains": {"meta": {"type": "domains", "version": 6}, "data": [
    {"ObjectIdentifier": "S-1-5-21-1-2-3", "Properties": {"name": "CORP.LOCAL", "distinguishedname": "DC=CORP,DC=LOCAL", "functionallevel": "2012 R2"},
     "Links": [{"GUID": "AAAA-1", "IsEnforced": true}],
     "Trusts": [
       {"TargetDomainSid": "S-1-5-21-9-9-9", "TargetDomainName": "CHILD.CORP.LOCAL", "IsTransitive": true, "SidFilteringEnabled": false, "TrustDirection": "Bidirectional", "TrustType": "ParentChild"},
       {"TargetDomainSid": "S-1-5-21-8-8-8", "TargetDomainName": "PARTNER.COM", "IsTransitive": true, "SidFilteringEnabled": true, "TrustDirection": "Outbound", "TrustType": "Forest"}
     ],
     "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1105", "PrincipalType": "User", "RightName": "Owns", "IsInherited": false}]}
  ]},
  "users": {"meta": {"type": "users", "version": 6}, "data": [
    {"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "PrimaryGroupSID": "S-1-5-21-1-2-3-513",
     "Properties": {"samaccountname": "alice", "distinguishedname": "CN=alice,CN=Users,DC=corp,DC=local", "enabled": true, "lastlogontimestamp": 1700000000, "pwdlastset": 1600000000, "allowedtodelegate": ["cifs/srv01.corp.local"]},
     "Aces": [
       {"PrincipalSID": "S-1-5-21-1-2-3-1102", "PrincipalType": "User", "RightName": "AllExtendedRights", "IsInherited": false},
       {"PrincipalSID": "S-1-5-21-1-2-3-1103", "PrincipalType": "User", "RightName": "Owns", "IsInherited": false},
       {"PrincipalSID": "CORP.LOCAL-S-1-5-32-555", "PrincipalType": "Group", "RightName": "WriteAccountRestrictions", "IsInherited": true}
     ]},
    {"ObjectIdentifier": "S-1-5-21-1-2-3-1104", "Properties": {"samaccountname": "gmsa_web$", "distinguishedname": "CN=gmsa_web,CN=Managed Service Accounts,DC=corp,DC=local", "gmsa": true, "enabled": true},
     "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-513", "PrincipalType": "Group", "RightName": "ReadGMSAPassword", "IsInherited": false}]}
  ]},
  "computers": {"meta": {"type": "computers", "version": 6}, "data": [
    {"ObjectIdentifier": "S-1-5-21-1-2-3-1201", "PrimaryGroupSID": "S-1-5-21-1-2-3-515",
     "Properties": {"name": "SRV01.CORP.LOCAL", "distinguishedname": "CN=SRV01,OU=Servers,DC=corp,DC=local", "enabled": true},
     "AllowedToDelegate": [], "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1102", "PrincipalType": "User", "RightName": "ReadLAPSPassword", "IsInherited": false}]},
    {"ObjectIdentifier": "S-1-5-21-1-2-3-1202",
     "Properties": {"name": "APP01.CORP.LOCAL", "distinguishedname": "CN=APP01,OU=Servers,DC=corp,DC=local", "enabled": true},
     "AllowedToDelegate": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1201", "ObjectType": "Computer"}]}
  ]},
  "groups": {"meta": {"type": "groups", "version": 6}, "data": [
    {"ObjectIdentifier": "S-1-5-21-1-2-3-3000", "Properties": {"samaccountname": "StaleAdmins", "admincount": true, "highvalue": true}, "Members": []},
    {"ObjectIdentifier": "CORP.LOCAL-S-1-5-32-548", "Properties": {"samaccountname": "Account Operators"}, "Members": []}
  ]},
  "certtemplates": {"meta": {"type": "certtemplates", "version": 6}, "data": [
    {"ObjectIdentifier": "T-1", "Properties": {"name": "USERAUTH@CORP.LOCAL", "schemaversion": 2, "ekus": ["1.3.6.1.5.5.7.3.2"], "certificateapplicationpolicy": ["1.3.6.1.5.5.7.3.1"]}},
    {"ObjectIdentifier": "T-2", "Properties": {"name": "UNPUBLISHED@CORP.LOCAL"}}
  ]},
  "enterprisecas": {"meta": {"type": "enterprisecas", "version": 6}, "data": [
    {"ObjectIdentifier": "CA-1", "Properties": {"caname": "corp-CA", "distinguishedname": "CN=corp-CA,DC=corp,DC=local"},
     "EnabledCertTemplates": [{"ObjectIdentifier": "T-1", "ObjectType": "CertTemplate"}],
     "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1102", "PrincipalType": "User", "RightName": "ManageCA", "IsInherited": false}],
     "CARegistryData": {"CASecurity": {"Collected": true, "Data": [
        {"PrincipalSID": "S-1-5-21-1-2-3-1102", "PrincipalType": "User", "RightName": "ManageCA"},
        {"PrincipalSID": "S-1-5-21-1-2-3-513", "PrincipalType": "Group", "RightName": "Enroll"}]},
       "IsUserSpecifiesSanEnabled": {"Collected": true, "Value": false}}}
  ]}
}`

func inACL(d *model.ScanData, dn string) *model.ObjectACL {
	for i := range d.ACLs {
		if d.ACLs[i].ObjectDN == dn {
			return &d.ACLs[i]
		}
	}
	return nil
}

func TestHardenSharpHoundRightsAndMetadata(t *testing.T) {
	d, err := ImportBloodHoundJSON([]byte(inSharpHound))
	if err != nil {
		t.Fatal(err)
	}
	if d.Domain.DomainFunctionalLevel != 6 {
		t.Fatalf("functional level \"2012 R2\" should be 6, got %d", d.Domain.DomainFunctionalLevel)
	}
	if len(d.DomainGPLinks) != 1 || !d.DomainGPLinks[0].Enforced {
		t.Fatalf("domain links: %+v", d.DomainGPLinks)
	}
	alice := inACL(d, "CN=alice,CN=Users,DC=corp,DC=local")
	if alice == nil || alice.OwnerSID != "S-1-5-21-1-2-3-1103" || len(alice.ACEs) != 2 {
		t.Fatalf("alice ACL: %+v", alice)
	}
	for _, a := range alice.ACEs {
		switch a.PrincipalSID {
		case "S-1-5-21-1-2-3-1102":
			if a.AccessMask != 0x100 || a.ObjectType != "" {
				t.Fatalf("AllExtendedRights: %+v", a)
			}
		case "S-1-5-32-555":
			if a.AccessMask != 0x20 || a.ObjectType != "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79" {
				t.Fatalf("WriteAccountRestrictions: %+v", a)
			}
		default:
			t.Fatalf("unexpected principal %q (BUILTIN prefix not stripped?)", a.PrincipalSID)
		}
	}
	if len(d.GMSAs) != 1 || len(d.GMSAs[0].PrincipalsAllowedToRetrieve) != 1 {
		t.Fatalf("gMSA readers: %+v", d.GMSAs)
	}
	ca := d.CAs[0]
	if !ca.CASecurityCollected || len(ca.CASecurityACEs) != 3 || len(ca.EnabledTemplates) != 1 {
		t.Fatalf("CA security / templates: %+v", ca)
	}
	if !d.PublishedTemplatesCollected || d.CertTemplates[0].PublishedOnCAs[0] != "corp-CA" || len(d.CertTemplates[1].PublishedOnCAs) != 0 {
		t.Fatalf("template publication: %+v", d.CertTemplates)
	}
	if got := d.CertTemplates[0].ApplicationPolicies; len(got) != 1 {
		t.Fatalf("application policies: %v", got)
	}
	for _, g := range d.Groups {
		if g.SAMAccountName == "StaleAdmins" && g.IsPrivileged {
			t.Fatal("adminCount/highvalue must not make a group privileged")
		}
		if g.SAMAccountName == "Account Operators" && (!g.IsPrivileged || g.SID != "S-1-5-32-548") {
			t.Fatalf("Account Operators: %+v", g)
		}
	}
	var alicePG int
	for _, a := range d.Accounts {
		if a.SAMAccountName == "alice" {
			alicePG = a.PrimaryGroupID
			if a.LastLogon == nil || a.PasswordLastSet == nil {
				t.Fatal("timestamps not imported")
			}
			if len(a.AllowedToDelegateTo) != 1 || a.AllowedToDelegateTo[0] != "cifs/srv01.corp.local" {
				t.Fatalf("delegation SPNs: %v", a.AllowedToDelegateTo)
			}
		}
	}
	if alicePG != 513 {
		t.Fatalf("primary group RID: %d", alicePG)
	}
	for _, c := range d.Computers {
		if c.Name == "APP01" && (len(c.AllowedToDelegateTo) != 1 || c.AllowedToDelegateTo[0] != "host/srv01.corp.local") {
			t.Fatalf("SID delegation target should become an SPN: %v", c.AllowedToDelegateTo)
		}
	}
	cov := d.Coverage
	if cov == nil || cov.Source != "bloodhound" || !cov.LogonTimestamps || cov.Sysvol || !cov.Trusts || len(cov.Notes) == 0 {
		t.Fatalf("coverage: %+v", cov)
	}
	// Trusts: parent/child is within the forest; the forest trust filters SIDs.
	for _, tr := range d.Trusts {
		switch tr.TrustPartner {
		case "child.corp.local":
			if tr.TrustAttributes&0x20 == 0 || tr.PartnerSID != "S-1-5-21-9-9-9" {
				t.Fatalf("parent/child trust: %+v", tr)
			}
		case "partner.com":
			if tr.TrustAttributes != 0x8 {
				t.Fatalf("filtered forest trust attrs: %#x", tr.TrustAttributes)
			}
		}
	}

	g := graph.Build(d)
	want := map[string]bool{"AllExtendedRights": false, "Owns": false, "WriteAccountRestrictions": false, "ReadGMSAPassword": false, "ESC7": false, "AllowedToDelegate": false, "ReadLAPSPassword": false}
	for _, e := range g.Edges {
		if _, ok := want[e.Kind]; ok {
			want[e.Kind] = true
		}
		if e.Kind == "CrossForestTrust" {
			t.Fatalf("parent/child and filtered forest trusts are not SID-filtering gaps: %+v", e)
		}
	}
	for k, ok := range want {
		if !ok {
			t.Errorf("no %s edge after import", k)
		}
	}
}
