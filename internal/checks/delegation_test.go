package checks

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	dlgBase   = "DC=corp,DC=local"
	dlgConfig = "CN=Configuration," + dlgBase
	dlgStaff  = "OU=Staff," + dlgBase
	dlgPCs    = "OU=Workstations," + dlgBase
)

func dlgSID(rid int) string { return fmt.Sprintf("%s-%d", dcaDom, rid) }

// dlgACEs is dcaACEs with the inheritance flags (CI, IO, ID) and the inherited object class. It
// returns the ACEs that count on the object and those that flow below it, as the collector does.
func dlgACEs(t *testing.T, sddl, creator string) (own, down []model.ACE) {
	t.Helper()
	for _, s := range strings.Split(strings.Trim(sddl, "()"), ")(") {
		f := strings.Split(s, ";")
		flags, class := f[1], strings.ToLower(f[4])
		f[1] = ""
		a := dcaACEs(t, "("+strings.Join(f, ";")+")", creator)[0]
		a.IsInherited, a.InheritOnly, a.Inheritable = strings.Contains(flags, "ID"), strings.Contains(flags, "IO"), strings.Contains(flags, "CI")
		a.InheritedObjectType = class
		if n := acl.ClassNames[class]; n != "" {
			a.InheritedObjectType = n
		}
		if !a.InheritOnly {
			own = append(own, a)
		}
		if a.Inheritable {
			down = append(down, a)
		}
	}
	return own, down
}

func dlgObj(t *testing.T, dn, kind, owner, sddl string) model.ObjectACL {
	own, down := dlgACEs(t, sddl, owner)
	return model.ObjectACL{ObjectDN: dn, ObjectType: kind, OwnerSID: owner, ACEs: own, InheritableACEs: down}
}

const (
	dlgFull   = "(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)"
	dlgReadAU = "(A;;RPLCLORC;;;AU)"
	// What Exchange setup puts on the domain root for every class below, some of it (Exchange 2013
	// deployment permissions reference on learn.microsoft.com), as an object inherits it: EWP writes
	// member and userAccountControl, Organization Management displayName.
	dlgExchange = "(OA;CIID;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;S-1-5-21-1-2-3-1401)" +
		"(OA;CIID;WP;bf967a68-0de6-11d0-a285-00aa003049e2;;S-1-5-21-1-2-3-1401)" +
		"(OA;CIID;WP;bf967953-0de6-11d0-a285-00aa003049e2;;S-1-5-21-1-2-3-1402)" +
		"(OA;CIID;CC;bf967aba-0de6-11d0-a285-00aa003049e2;;S-1-5-21-1-2-3-1401)"
	// ms-DFSR-GlobalSettings and ms-DFSR-LocalSettings, default security descriptor.
	dlgDFSR = "(A;;RPLCLORC;;;AU)(A;;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;DA)(A;;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;CO)(A;;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;SY)"
	// Forest-wide updates, operations 95 and 96.
	dlgKDS = "(A;;RPLCLORC;;;AU)(A;;RPWPCRLCLOCCRCWDWOSW;;;EA)(A;;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;SY)"
)

// delegatedDomain is a domain with the default permissions and the delegations that Microsoft's
// documents tell administrators to make: a help desk group, a join account, a cluster, a group
// manager, Exchange and Entra Connect. The names of the built-in groups are German.
func delegatedDomain(t *testing.T) *model.ScanData {
	const user, computer, group = "bf967aba-0de6-11d0-a285-00aa003049e2", "bf967a86-0de6-11d0-a285-00aa003049e2", "bf967a9c-0de6-11d0-a285-00aa003049e2"
	da := dlgSID(512)
	d := &model.ScanData{
		Domain:                &model.DomainInfo{FQDN: "corp.local", SID: dcaDom},
		DSHeuristicsCollected: true, KDSRootKeysCollected: true,
		DCs: []model.DomainController{{Hostname: "DC01.corp.local", DN: dcaDN, SID: dlgSID(1000)}},
		Accounts: []model.Account{
			{SAMAccountName: "Administrator", SID: dlgSID(500), DN: "CN=Administrator,CN=Users," + dlgBase, IsEnabled: true},
			{SAMAccountName: "jdoe", SID: dlgSID(1105), DN: "CN=jdoe," + dlgStaff, IsEnabled: true},
			{SAMAccountName: "asmith", SID: dlgSID(1106), DN: "CN=asmith," + dlgStaff, IsEnabled: true},
			{SAMAccountName: "svc-join", SID: dlgSID(1107), DN: "CN=svc-join," + dlgStaff, IsEnabled: true},
			{SAMAccountName: "MSOL_1a2b3c", SID: dlgSID(1108), DN: "CN=MSOL_1a2b3c,CN=Users," + dlgBase, IsEnabled: true},
		},
		Computers: []model.Computer{
			{Name: "PC1", SID: dlgSID(1201), DN: "CN=PC1," + dlgPCs, IsEnabled: true, OperatingSystem: "Windows 11"},
			{Name: "PC2", SID: dlgSID(1202), DN: "CN=PC2,CN=Computers," + dlgBase, IsEnabled: true, OperatingSystem: "Windows 11"},
			{Name: "CLU1", SID: dlgSID(1203), DN: "CN=CLU1," + dlgPCs, IsEnabled: true, SPNs: []string{"MSClusterVirtualServer/CLU1"}},
			{Name: "SQLVCO", SID: dlgSID(1204), DN: "CN=SQLVCO," + dlgPCs},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domänen-Admins", SID: da, DN: "CN=Domänen-Admins,CN=Users," + dlgBase, Members: []string{"CN=Administrator,CN=Users," + dlgBase}},
			{SAMAccountName: "Domänen-Benutzer", SID: dlgSID(513), DN: "CN=Domänen-Benutzer,CN=Users," + dlgBase},
			{SAMAccountName: "Domänencomputer", SID: dlgSID(515), DN: "CN=Domänencomputer,CN=Users," + dlgBase},
			{SAMAccountName: "Richtlinien-Ersteller-Besitzer", SID: dlgSID(520), DN: "CN=Richtlinien-Ersteller-Besitzer,CN=Users," + dlgBase},
			{SAMAccountName: "DnsAdmins", SID: dlgSID(1101), DN: "CN=DnsAdmins,CN=Users," + dlgBase},
			{SAMAccountName: "Exchange Windows Permissions", SID: dlgSID(1401), DN: "CN=Exchange Windows Permissions,OU=Microsoft Exchange Security Groups," + dlgBase},
			{SAMAccountName: "Organization Management", SID: dlgSID(1402), DN: "CN=Organization Management,OU=Microsoft Exchange Security Groups," + dlgBase},
			{SAMAccountName: "Helpdesk", SID: dlgSID(1301), DN: "CN=Helpdesk," + dlgStaff, ManagedBy: "CN=asmith," + dlgStaff, Members: []string{"CN=jdoe," + dlgStaff}},
			{SAMAccountName: "Identity Team", SID: dlgSID(1302), DN: "CN=Identity Team," + dlgStaff},
			{SAMAccountName: "Football", SID: dlgSID(1303), DN: "CN=Football," + dlgStaff},
		},
		KDSRootKeys: []model.KDSRootKey{{DN: "CN=k1,CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services," + dlgConfig, OwnerSID: dlgSID(519),
			ACEs: []model.ACE{{PrincipalSID: da, IsAllow: true, AccessMask: 0xF01FF}}}},
		Coverage: &model.Coverage{Source: "ldap", OUs: true, AllACLs: true},
	}
	reset := "(OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;" + user + ";S-1-5-21-1-2-3-1301)"
	// Active Directory domain join permissions on learn.microsoft.com, for svc-join.
	join := "(OA;CI;CC;" + computer + ";;S-1-5-21-1-2-3-1107)" +
		"(OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;" + computer + ";S-1-5-21-1-2-3-1107)" +
		"(OA;CIIO;WP;4c164200-20c0-11d0-a768-00aa006e0529;" + computer + ";S-1-5-21-1-2-3-1107)" +
		"(OA;CIIO;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;" + computer + ";S-1-5-21-1-2-3-1107)" +
		"(OA;CIIO;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;" + computer + ";S-1-5-21-1-2-3-1107)"
	ou := func(dn, name, sddl string) model.OU {
		own, down := dlgACEs(t, sddl, da)
		return model.OU{DN: dn, Name: name, OwnerSID: da, ACEs: own, InheritableACEs: down}
	}
	d.OUs = []model.OU{
		// The identity team runs the groups in the OU: ordinary delegated group administration.
		ou(dlgStaff, "Staff", dlgFull+dlgReadAU+dlgExchange+reset+"(OA;CIIO;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;"+group+";S-1-5-21-1-2-3-1302)"),
		ou(dlgPCs, "Workstations", dlgFull+dlgReadAU+dlgExchange+join),
	}
	const member = "bf9679c0-0de6-11d0-a285-00aa003049e2"
	kds := "CN=Group Key Distribution Service,CN=Services," + dlgConfig
	dfsr := "CN=DFSR-GlobalSettings,CN=System," + dlgBase
	d.ACLs = []model.ObjectACL{
		dlgObj(t, dlgBase, "domain", "S-1-5-32-544", dlgFull+dlgReadAU+strings.ReplaceAll(dlgExchange, "CIID", "CI")+
			// Read access of Pre-Windows 2000 Compatible Access, and AU's harmless extended rights.
			"(OA;CIIO;RP;4c164200-20c0-11d0-a768-00aa006e0529;"+user+";RU)(OA;;CR;280f369c-67c7-438e-ae98-1d46f3c6f541;;AU)"),
		dlgObj(t, "CN=Computers,"+dlgBase, "container", da, dlgFull+dlgReadAU+
			"(OA;;CCDC;"+computer+";;AO)(OA;;CCDC;"+user+";;AO)(OA;;CC;"+computer+";;S-1-5-21-1-2-3-1203)"+dlgExchange),
		dlgObj(t, "CN=Users,"+dlgBase, "container", da, dlgFull+dlgReadAU+"(OA;;CCDC;"+user+";;AO)"+dlgExchange),
		dlgObj(t, "CN=Schema,"+dlgConfig, "schema", dlgSID(518), "(A;CI;RPWPCRCCLCLORCWOWDSW;;;S-1-5-21-1-2-3-518)(A;CI;RPLCLORC;;;AU)"+
			"(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;ED)(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-2-3-498)"),
		dlgObj(t, "CN=User,CN=Schema,"+dlgConfig, "schemaobject", dlgSID(518), "(A;CIID;RPWPCRCCLCLORCWOWDSW;;;S-1-5-21-1-2-3-518)(A;CIID;RPLCLORC;;;AU)"),
		dlgObj(t, kds, "kds", dlgSID(519), dlgKDS), dlgObj(t, "CN=Master Root Keys,"+kds, "kds", dlgSID(519), dlgKDS),
		dlgObj(t, dfsr, "dfsr", da, dlgDFSR+dlgExchange),
		// Created by the DC that started the migration, demoted and deleted since (RID 1050).
		dlgObj(t, "CN=Domain System Volume,"+dfsr, "dfsr", dlgSID(1050), dlgDFSR+dlgExchange),
		dlgObj(t, "CN=DFSR-LocalSettings,"+dcaDN, "dfsr", dlgSID(1000), dlgDFSR),
		dlgObj(t, d.Accounts[1].DN, "user", da, dlgFull+dlgReadAU+"(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)"+
			"(OA;ID;CR;00299570-246d-11d0-a768-00aa006e0529;;S-1-5-21-1-2-3-1301)(OA;ID;WP;4c164200-20c0-11d0-a768-00aa006e0529;;S-1-5-21-1-2-3-1108)"),
		dlgObj(t, d.Accounts[2].DN, "user", da, dlgFull+dlgReadAU),
		dlgObj(t, d.Accounts[3].DN, "user", da, dlgFull+dlgReadAU),
		dlgObj(t, d.Accounts[4].DN, "user", da, dlgFull+dlgReadAU),
		// Joined by jdoe through the machine account quota.
		dlgObj(t, d.Computers[0].DN, "computer", dlgSID(1105), computerClassSDDL+strings.ReplaceAll(strings.ReplaceAll(join, "CIIO", "ID"), "(OA;CI;CC;"+computer+";;S-1-5-21-1-2-3-1107)", "")),
		dlgObj(t, d.Computers[1].DN, "computer", dlgSID(1106), computerClassSDDL),
		// The user who set the cluster up, and the cluster's account on a staged clustered role.
		dlgObj(t, d.Computers[2].DN, "computer", da, computerClassSDDL+"(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;S-1-5-21-1-2-3-1106)"),
		dlgObj(t, d.Computers[3].DN, "computer", da, computerClassSDDL+"(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;S-1-5-21-1-2-3-1203)"),
	}
	for _, g := range d.Groups[1:] {
		sddl := dlgFull + dlgReadAU + "(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)" + dlgExchange
		switch g.SAMAccountName {
		case "Helpdesk":
			sddl += "(OA;;WP;" + member + ";;S-1-5-21-1-2-3-1106)" // "Manager can update membership list"
			fallthrough
		case "Football":
			sddl += "(OA;ID;WP;" + member + ";;S-1-5-21-1-2-3-1302)"
		}
		d.ACLs = append(d.ACLs, dlgObj(t, g.DN, "group", da, sddl))
	}
	return d
}

var dlgRules = []string{"kad-pam-043", "kad-pam-055", "kad-pam-056", "kad-pam-057", "kad-pam-058", "kad-pam-059", "kad-cfg-031"}

func TestDefaultPermissionsAndDocumentedDelegationsAreNoFinding(t *testing.T) {
	for _, r := range RunAll(delegatedDomain(t)) {
		for _, id := range dlgRules {
			if r.TestID == id && r.Outcome != model.OutcomeSecure {
				t.Errorf("%s: %s %s %+v", id, r.Outcome, r.NotEvaluableReason, r.AffectedObjects)
			}
		}
	}
}

// Each bad permission is named by the rule for it, with its holder, and by no other of these rules.
func TestDelegationsThatAreFindings(t *testing.T) {
	const (
		jdoe   = ";;;S-1-5-21-1-2-3-1105)"
		sales  = "S-1-5-21-1-2-3-1303" // Football, an ordinary group
		full   = "(A;;RPWPCRCCDCLCLORCWOWDSDDTSW"
		pcs    = "bf967a86-0de6-11d0-a285-00aa003049e2"
		member = "bf9679c0-0de6-11d0-a285-00aa003049e2"
	)
	on := func(dn, sddl string) func(*testing.T, *model.ScanData) {
		return func(t *testing.T, d *model.ScanData) {
			own, down := dlgACEs(t, sddl, "")
			for i := range d.OUs {
				if strings.EqualFold(d.OUs[i].DN, dn) {
					d.OUs[i].ACEs, d.OUs[i].InheritableACEs = append(d.OUs[i].ACEs, own...), append(d.OUs[i].InheritableACEs, down...)
					return
				}
			}
			for i := range d.ACLs {
				if o := &d.ACLs[i]; strings.EqualFold(o.ObjectDN, dn) {
					o.ACEs, o.InheritableACEs = append(o.ACEs, own...), append(o.InheritableACEs, down...)
					return
				}
			}
			t.Fatalf("no %s", dn)
		}
	}
	owner := func(dn, sid string) func(*testing.T, *model.ScanData) {
		return func(t *testing.T, d *model.ScanData) {
			for i := range d.ACLs {
				if d.ACLs[i].ObjectDN == dn {
					d.ACLs[i].OwnerSID = sid
				}
			}
		}
	}
	kds, dfsr := "CN=Group Key Distribution Service,CN=Services,"+dlgConfig, "CN=DFSR-GlobalSettings,CN=System,"+dlgBase
	for _, c := range []struct {
		name string
		edit func(*testing.T, *model.ScanData)
		want map[string]string // rule -> part of its one line
	}{
		{"schema container", on("CN=Schema,"+dlgConfig, "(A;;WD;;;"+sales+")"), map[string]string{"kad-pam-055": "Football: WriteDacl on Schema"}},
		{"schema objects below, inherit only", on("CN=Schema,"+dlgConfig, "(A;CIIO;WP;;;"+sales+")"), map[string]string{"kad-pam-055": "Football: GenericWrite on Schema"}},
		{"one class", on("CN=User,CN=Schema,"+dlgConfig, "(OA;;WP;807a6d30-1669-11d0-a064-00aa006c33ed;"+jdoe[2:]), map[string]string{"kad-pam-055": "jdoe: WriteProperty on User"}},
		{"owner of a class", owner("CN=User,CN=Schema,"+dlgConfig, dlgSID(1105)), map[string]string{"kad-pam-055": "jdoe: owner of User"}},
		{"KDS key container", on("CN=Master Root Keys,"+kds, full+jdoe), map[string]string{"kad-pam-043": "jdoe: GenericAll on the container of the KDS root keys, Master Root Keys"}},
		{"own KDS key", on("CN=Master Root Keys,"+kds, "(OA;;CC;aa02fd41-17e0-4f18-8687-b2239649736b;;"+sales+")"), map[string]string{"kad-pam-043": "Football: CreateChild"}},
		{"read of all KDS keys below", on(kds, "(A;CIIO;RP;;;"+sales+")"), map[string]string{"kad-pam-043": "Football: ReadProperty (all attributes), inherited by the keys"}},
		{"DFSR settings", on(dfsr, "(A;CI;RPWPCRCCDCLCLORCWOWDSDDTSW;;;"+sales+")"), map[string]string{"kad-pam-056": "Football: GenericAll on DFSR-GlobalSettings"}},
		{"SYSVOL replication group", on("CN=Domain System Volume,"+dfsr, "(A;;CC"+jdoe), map[string]string{"kad-pam-056": "jdoe: CreateChild on Domain System Volume"}},
		{"DFSR settings of a DC", on("CN=DFSR-LocalSettings,"+dcaDN, "(A;;WO"+jdoe), map[string]string{"kad-pam-056": "jdoe: WriteOwner on DFSR-LocalSettings"}},
		{"inherited from the DC's own object, which kad-pam-001 judges", on("CN=DFSR-LocalSettings,"+dcaDN, "(A;ID;WD"+jdoe), nil},
		{"computers may write all workstations", on(dlgPCs, "(A;CIIO;RPWP;;"+pcs+";S-1-5-21-1-2-3-515)"),
			map[string]string{"kad-pam-057": "Domänencomputer: GenericWrite on computers (3 there now) below OU Workstations"}},
		{"everyone on one user", on("CN=asmith,"+dlgStaff, "(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;WD)"), map[string]string{"kad-pam-057": "Everyone: password reset on user asmith"}},
		{"a group with all users in it", func(t *testing.T, d *model.ScanData) {
			d.Groups[9].Members = []string{d.Groups[1].DN}
			on("CN=PC2,CN=Computers,"+dlgBase, "(A;;WD;;;"+sales+")")(t, d)
		}, map[string]string{"kad-pam-057": "Football (Domänen-Benutzer is in it): WriteDacl on computer PC2"}},
		{"one account on one user", on("CN=asmith,"+dlgStaff, full+jdoe), map[string]string{"kad-pam-059": "jdoe: GenericAll on user asmith"}},
		{"one account on two users", func(t *testing.T, d *model.ScanData) {
			on("CN=asmith,"+dlgStaff, "(A;;WD;;;S-1-5-21-1-2-3-1201)")(t, d)
			on("CN=jdoe,"+dlgStaff, "(A;;WD;;;S-1-5-21-1-2-3-1201)")(t, d)
		}, map[string]string{"kad-pam-059": "PC1: WriteDacl on 2 users (asmith, jdoe) below " + dlgStaff}},
		{"SPN of a computer", on("CN=PC2,CN=Computers,"+dlgBase, "(OA;;WP;f3a64788-5306-11d1-a9c5-0000f80367c1;"+jdoe[2:]), map[string]string{"kad-pam-059": "jdoe: write to servicePrincipalName on computer PC2"}},
		{"one account on the users of an OU", on(dlgStaff, "(A;CIIO;WD;;bf967aba-0de6-11d0-a285-00aa003049e2;S-1-5-21-1-2-3-1106)"), map[string]string{"kad-pam-059": "asmith: WriteDacl on users (3 there now) below OU Staff"}},
		{"computer controls the Computers container", on("CN=Computers,"+dlgBase, "(A;CI;RPWPCRCCDCLCLORCWOWDSDDTSW;;;S-1-5-21-1-2-3-1201)"), map[string]string{"kad-cfg-031": "PC1 -> Computers"}},
		{"what is in the Computers container", on("CN=Computers,"+dlgBase, "(A;CIIO;RPWPCRCCDCLCLORCWOWDSDDTSW;;;S-1-5-21-1-2-3-1201)"), map[string]string{"kad-cfg-031": "not the container itself"}},
		{"permissions of a sensitive group", on(d520, "(A;;WD;;;"+sales+")"), map[string]string{"kad-pam-058": "Football can take over Richtlinien-Ersteller-Besitzer (WriteDacl; the group can create GPOs)"}},
		{"members of a sensitive group, inherited", on("CN=DnsAdmins,CN=Users,"+dlgBase, "(OA;ID;WP;"+member+";;"+sales+")"), map[string]string{"kad-pam-058": "Football can take over DnsAdmins"}},
		{"group with rights", on("CN=Helpdesk,"+dlgStaff, "(A;;WD;;;"+sales+")"), map[string]string{"kad-pam-058": "Football can take over Helpdesk (WriteDacl; the group has rights on OU Staff)"}},
		{"owner of a group with rights", owner("CN=Helpdesk,"+dlgStaff, dlgSID(1106)), map[string]string{"kad-pam-058": "asmith can take over Helpdesk (owner"}},
		{"manager with more than the member list", on("CN=Helpdesk,"+dlgStaff, "(A;;WD;;;S-1-5-21-1-2-3-1106)"), map[string]string{"kad-pam-058": "asmith can take over Helpdesk (WriteDacl"}},
		{"a member gains nothing", on("CN=Helpdesk,"+dlgStaff, "(A;;WD"+jdoe), nil},
		{"group without rights", on("CN=Football,"+dlgStaff, "(A;;WD"+jdoe), nil},
		{"ordinary group on ordinary users", on("CN=asmith,"+dlgStaff, full+";;;"+sales+")"), nil},
		{"SELF", on("CN=PC2,CN=Computers,"+dlgBase, "(OA;;WP;f3a64788-5306-11d1-a9c5-0000f80367c1;;PS)"), nil},
	} {
		d := delegatedDomain(t)
		c.edit(t, d)
		acl.ResolveScanPrincipals(d)
		got := map[string]model.CheckResult{}
		for _, r := range RunAll(d) {
			got[r.TestID] = r
		}
		for _, id := range dlgRules {
			r := got[id]
			want, bad := c.want[id]
			if !bad {
				if r.Outcome != model.OutcomeSecure {
					t.Errorf("%s: %s is %s %s %+v, want Secure", c.name, id, r.Outcome, r.NotEvaluableReason, r.AffectedObjects)
				}
				continue
			}
			if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, want) {
				t.Errorf("%s: %s is %s %+v, want one line with %q", c.name, id, r.Outcome, r.AffectedObjects, want)
			}
		}
	}
}

const d520 = "CN=Richtlinien-Ersteller-Besitzer,CN=Users," + dlgBase

// What was not read is never Secure.
func TestDelegationRulesNeedThePermissions(t *testing.T) {
	without := func(d *model.ScanData, kinds ...string) {
		d.ACLs = keep(d.ACLs, func(o model.ObjectACL) bool {
			for _, k := range kinds {
				if o.ObjectType == k {
					return false
				}
			}
			return true
		})
	}
	for id, edit := range map[string]func(*model.ScanData){
		"kad-pam-043": func(d *model.ScanData) { d.KDSRootKeys = nil },
		"kad-pam-055": func(d *model.ScanData) { without(d, "schemaobject") },
		"kad-pam-056": func(d *model.ScanData) { without(d, "dfsr") },
		"kad-pam-057": func(d *model.ScanData) { d.Coverage.AllACLs = false },
		"kad-pam-059": func(d *model.ScanData) { d.Coverage.AllACLs = false },
		"kad-pam-058": func(d *model.ScanData) { d.Coverage.AllACLs = false; without(d, "group") },
	} {
		d := delegatedDomain(t)
		edit(d)
		if r := Registry[id](d); r.Outcome != model.OutcomeNotEvaluable || r.NotEvaluableReason == "" {
			t.Errorf("%s: %s, want NotEvaluable with a reason", id, r.Outcome)
		}
	}
	// One object that --all-acls could not read is enough.
	for _, id := range []string{"kad-pam-057", "kad-pam-059"} {
		d := delegatedDomain(t)
		d.ACLs = keep(d.ACLs, func(o model.ObjectACL) bool { return o.ObjectDN != d.Accounts[2].DN })
		if r := Registry[id](d); r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "permissions of 1 of 19 users") {
			t.Errorf("%s with one user not read: %s %s", id, r.Outcome, r.NotEvaluableReason)
		}
	}
	// A scan without --all-acls reads the groups that hold rights, and that is all kad-pam-058 needs.
	d := delegatedDomain(t)
	d.Coverage.AllACLs = false
	need := GroupsWithRights(d)
	d.ACLs = keep(d.ACLs, func(o model.ObjectACL) bool {
		if o.ObjectType != "group" {
			return true
		}
		for _, g := range d.Groups {
			for _, sid := range need {
				if g.DN == o.ObjectDN && g.SID == sid {
					return true
				}
			}
		}
		return false
	})
	if r := Registry["kad-pam-058"](d); r.Outcome != model.OutcomeSecure {
		t.Errorf("kad-pam-058 with the groups that hold rights read: %s %s %+v", r.Outcome, r.NotEvaluableReason, r.AffectedObjects)
	}
}

// Another forest's Domain Users is as broad as our own; its admins are ordinary groups here.
func TestTakeoverRightsAcrossForests(t *testing.T) {
	d := delegatedDomain(t)
	d.Trusts = []model.Trust{{TrustPartner: "other.test", PartnerSID: "S-1-5-21-7-7-7", TrustAttributes: 0x8}}
	for i := range d.ACLs {
		if d.ACLs[i].ObjectDN == d.Accounts[2].DN {
			d.ACLs[i].ACEs = append(d.ACLs[i].ACEs, model.ACE{PrincipalSID: "S-1-5-21-7-7-7-513", IsAllow: true, AccessMask: aceWriteDacl},
				model.ACE{PrincipalSID: "S-1-5-21-7-7-7-512", IsAllow: true, AccessMask: aceWriteDacl})
		}
		if d.ACLs[i].ObjectType == "schema" {
			d.ACLs[i].ACEs = append(d.ACLs[i].ACEs, model.ACE{PrincipalSID: "S-1-5-21-7-7-7-512", IsAllow: true, AccessMask: aceWriteDacl})
		}
	}
	for id, want := range map[string]int{"kad-pam-055": 1, "kad-pam-057": 1, "kad-pam-059": 0} {
		if r := Registry[id](d); r.AffectedCount != want {
			t.Errorf("%s: %d %+v, want %d", id, r.AffectedCount, r.AffectedObjects, want)
		}
	}
}

// Every object carries a few dozen inherited entries on a large domain, so the pass has to stay
// linear in users, computers and groups.
func TestDelegationPassIsLinear(t *testing.T) {
	build := func(n int) *model.ScanData {
		d := delegatedDomain(t)
		shared := d.ACLs[10].ACEs
		for i := range n {
			dn := fmt.Sprintf("CN=u%d,%s", i, dlgStaff)
			d.Accounts = append(d.Accounts, model.Account{SAMAccountName: fmt.Sprintf("u%d", i), SID: dlgSID(100000 + i), DN: dn, IsEnabled: true})
			o := model.ObjectACL{ObjectDN: dn, ObjectType: "user", OwnerSID: dlgSID(512), ACEs: append(shared[:len(shared):len(shared)],
				model.ACE{PrincipalSID: dlgSID(100000 + (i+1)%n), IsAllow: true, AccessMask: aceWriteDacl})}
			d.ACLs = append(d.ACLs, o)
		}
		return d
	}
	took := func(n int) time.Duration {
		d := build(n)
		best := time.Hour
		for range 3 {
			start := time.Now()
			newDelegations(d).takeoverObjects(holderSingle, false)
			best = min(best, time.Since(start))
		}
		return best
	}
	small, large := took(2000), took(20000)
	if large > 40*small+200*time.Millisecond {
		t.Errorf("10 times the users took %v instead of %v", large, small)
	}
}
