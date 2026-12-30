package checks

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	dcaDom  = "S-1-5-21-1-2-3"
	dcaDN   = "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"
	dcaUser = dcaDom + "-1105"
)

// dcaRules read the permissions or the owner of Tier-0 or computer objects.
var dcaRules = []string{"kad-pam-001", "kad-pam-007", "kad-pam-013", "kad-adcs-esc14", "kad-cfg-046"}

// computerClassSDDL is the defaultSecurityDescriptor of the computer class since Windows Server
// 2003, copied from https://learn.microsoft.com/windows/win32/adschema/c-computer. A DC gets it
// when its account is created; promotion does not replace it. It gives Account Operators (AO) full
// control, on a DC too.
const computerClassSDDL = "(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)" +
	"(A;;RPCRLCLORCSDDT;;;CO)(OA;;WP;4c164200-20c0-11d0-a768-00aa006e0529;;CO)(A;;RPLCLORC;;;AU)" +
	"(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)(A;;CCDC;;;PS)(OA;;CCDC;bf967aa8-0de6-11d0-a285-00aa003049e2;;PO)" +
	"(OA;;RPWP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;PS)" +
	"(OA;;RPWP;77B5B886-944A-11d1-AEBD-0000F80367C1;;PS)(OA;;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;;PS)" +
	"(OA;;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;;CO)(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;CO)" +
	"(OA;;WP;3e0abfd0-126a-11d0-a060-00aa006c33ed;bf967a86-0de6-11d0-a285-00aa003049e2;CO)" +
	"(OA;;WP;5f202010-79a5-11d0-9020-00c04fc2d4cf;bf967a86-0de6-11d0-a285-00aa003049e2;CO)" +
	"(OA;;WP;bf967950-0de6-11d0-a285-00aa003049e2;bf967a86-0de6-11d0-a285-00aa003049e2;CO)" +
	"(OA;;WP;bf967953-0de6-11d0-a285-00aa003049e2;bf967a86-0de6-11d0-a285-00aa003049e2;CO)" +
	"(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)"

// inheritedDCSDDL is what a DC inherits from the default permissions of the domain root (Server
// 2016 schema or later): the DC writes its own TPM, RBCD and key credential data, Key Admins and
// Enterprise Key Admins write msDS-KeyCredentialLink. Terminal Server License Servers (561) hold a
// scoped write meant for users.
const inheritedDCSDDL = "(OA;ID;RP;b7c69e6d-2cc7-11d2-854e-00a0c983f608;;ED)(OA;ID;RPWPCR;91e647de-d96f-4b70-9557-d63ff4f3ccd8;;PS)" +
	"(OA;ID;WP;ea1b7b93-5e48-46d5-bc6c-4df4fda78a35;;PS)(OA;ID;RPWP;3f78c3e5-f79a-46bd-a0b8-9d18116ddc79;;PS)" +
	"(OA;ID;RPWP;5b47d60f-6090-40b2-9f37-2a4de88f3063;;KA)(OA;ID;RPWP;5b47d60f-6090-40b2-9f37-2a4de88f3063;;EK)" +
	"(OA;ID;SW;9b026da6-0d3c-465c-8bee-5199d7165cba;;PS)(OA;ID;SW;9b026da6-0d3c-465c-8bee-5199d7165cba;;CO)" +
	"(OA;ID;RPWP;5805bc62-bdc9-4428-a5e2-856a0f4c185e;;S-1-5-32-561)" +
	"(A;ID;RPWPCRCCDCLCLORCWOWDSDDTSW;;;EA)(A;ID;LC;;;RU)(A;ID;RPWPCRCCLCLORCWOWDSDSW;;;BA)"

// dcaACEs turns the allow ACEs of an SDDL DACL into the model, with CREATOR OWNER replaced by
// creator, as Windows does when it creates the object.
func dcaACEs(t *testing.T, sddl, creator string) []model.ACE {
	t.Helper()
	rights := map[string]uint32{"CC": 1, "DC": 2, "LC": 4, "SW": 8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
		"SD": 0x10000, "RC": 0x20000, "WD": 0x40000, "WO": 0x80000}
	sids := map[string]string{"DA": dcaDom + "-512", "EA": dcaDom + "-519", "CA": dcaDom + "-517", "KA": dcaDom + "-526", "EK": dcaDom + "-527",
		"AO": "S-1-5-32-548", "PO": "S-1-5-32-550", "BA": "S-1-5-32-544", "RU": "S-1-5-32-554", "SY": "S-1-5-18", "AU": "S-1-5-11",
		"WD": "S-1-1-0", "PS": "S-1-5-10", "ED": "S-1-5-9", "CO": creator}
	var out []model.ACE
	for _, s := range strings.Split(strings.Trim(sddl, "()"), ")(") {
		f := strings.Split(s, ";")
		if len(f) != 6 {
			t.Fatalf("ACE %q", s)
		}
		a := model.ACE{IsAllow: true, IsInherited: f[1] == "ID", ObjectType: strings.ToLower(f[3]), PrincipalSID: f[5]}
		if sid := sids[f[5]]; sid != "" {
			a.PrincipalSID = sid
		} else if !strings.HasPrefix(f[5], "S-1-") {
			t.Fatalf("trustee %q", f[5])
		}
		for r := f[2]; r != ""; r = r[2:] {
			if rights[r[:2]] == 0 {
				t.Fatalf("right %q in %q", r[:2], s)
			}
			a.AccessMask |= rights[r[:2]]
		}
		out = append(out, a)
	}
	return out
}

// dcaLab is a domain with a CA and one DC as a scan without --all-acls stores it: the DC's
// permissions and owner are on the DC only.
func dcaLab(owner string, aces []model.ACE) *model.ScanData {
	return &model.ScanData{
		Domain:                &model.DomainInfo{FQDN: "corp.local", SID: dcaDom},
		DSHeuristicsCollected: true,
		CAs:                   []model.CertificateAuthority{{Name: "corp-CA", DN: "CN=corp-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"}},
		DCs:                   []model.DomainController{{Hostname: "DC01.corp.local", DN: dcaDN, SID: dcaDom + "-1000", OwnerSID: owner, ACEs: aces}},
		Accounts:              []model.Account{{SAMAccountName: "jdoe", SID: dcaUser, DN: "CN=jdoe,CN=Users,DC=corp,DC=local", IsEnabled: true}},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: dcaDom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsPrivileged: true},
			{SAMAccountName: "Branch Admins", SID: dcaDom + "-1300", DN: "CN=Branch Admins,CN=Users,DC=corp,DC=local"}},
		ACLs: []model.ObjectACL{{ObjectDN: "CN=AdminSDHolder,CN=System,DC=corp,DC=local", ObjectType: "adminsdholder", OwnerSID: dcaDom + "-512",
			ACEs: []model.ACE{{PrincipalSID: dcaDom + "-512", IsAllow: true, AccessMask: 0xF01FF}}}},
	}
}

// dcaAllACLs is the same scan with --all-acls: the DC's object is in the ACL list too.
func dcaAllACLs(d *model.ScanData) *model.ScanData {
	for _, dc := range d.DCs {
		d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: strings.ToUpper(dc.DN), ObjectType: "computer", OwnerSID: dc.OwnerSID, OwnerName: r1MemberName(d, dc.OwnerSID), ACEs: dc.ACEs})
	}
	return d
}

// Rights on a DC's own computer object are found when the scan holds them only on the DC, and
// listed once when --all-acls put the object in the ACL list as well.
func TestRightsOnDCObjectFoundWithoutAllACLs(t *testing.T) {
	write := []model.ACE{{PrincipalSID: dcaUser, PrincipalName: "jdoe", IsAllow: true, AccessMask: aceGenericWrit}}
	for name, d := range map[string]*model.ScanData{"standard": dcaLab("", write), "all-acls": dcaAllACLs(dcaLab("", write))} {
		for _, id := range []string{"kad-pam-001", "kad-pam-013", "kad-adcs-esc14"} {
			r := Registry[id](d)
			if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.EqualFold(r.AffectedObjects[0].DN, dcaDN) {
				t.Errorf("%s %s: %s %+v, want jdoe on DC01 once", name, id, r.Outcome, r.AffectedObjects)
			}
		}
	}
	// The DCs' permissions alone never show that the other privileged objects are fine.
	d := dcaLab("", nil)
	d.DCs[0].ACEs = dcaACEs(t, computerClassSDDL, dcaDom+"-512")
	d.ACLs = nil
	for _, id := range []string{"kad-pam-001", "kad-pam-007", "kad-pam-013", "kad-adcs-esc14"} {
		if r := Registry[id](d); r.Outcome != model.OutcomeNotEvaluable {
			t.Errorf("%s with no other ACL: %s, want NotEvaluable", id, r.Outcome)
		}
	}
}

// An unprivileged owner of a DC's computer object is reported from a scan without --all-acls. The
// owners of the DCs say nothing about the other computers, so kad-cfg-046 is never Secure on them.
func TestUnprivilegedOwnerOfDCObject(t *testing.T) {
	for name, mk := range map[string]func(*model.ScanData) *model.ScanData{"standard": func(d *model.ScanData) *model.ScanData { return d }, "all-acls": dcaAllACLs} {
		d := mk(dcaLab(dcaUser, nil))
		for _, id := range []string{"kad-pam-007", "kad-cfg-046"} {
			r := Registry[id](d)
			if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.EqualFold(r.AffectedObjects[0].DisplayName, "jdoe owns "+dcaDN) {
				t.Errorf("%s %s: %s %+v, want jdoe owns DC01", name, id, r.Outcome, r.AffectedObjects)
			}
		}
	}
	if r := Registry["kad-cfg-046"](dcaLab(dcaDom+"-512", nil)); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("kad-cfg-046 with only DC owners: %s, want NotEvaluable", r.Outcome)
	}
}

// The permissions every DC has by default are no finding in any rule.
func TestDefaultDCPermissionsAreNoFinding(t *testing.T) {
	admins := dcaDom + "-512"
	aces := append(dcaACEs(t, computerClassSDDL, admins), dcaACEs(t, inheritedDCSDDL, admins)...)
	// The DC's own account, written out instead of SELF.
	aces = append(aces, model.ACE{PrincipalSID: dcaDom + "-1000", IsAllow: true, AccessMask: aceWriteProp, ObjectType: kclGUID})
	for _, owner := range []string{admins, dcaDom + "-519", dcaDom + "-500", "S-1-5-32-544", "S-1-5-18"} {
		without, with := RunAll(dcaLab("", nil)), RunAll(dcaLab(owner, aces))
		for i := range without {
			if !reflect.DeepEqual(without[i].Outcome, with[i].Outcome) || !reflect.DeepEqual(without[i].AffectedObjects, with[i].AffectedObjects) {
				t.Errorf("owner %s: %s changed from %s to %s %+v", owner, with[i].TestID, without[i].Outcome, with[i].Outcome, with[i].AffectedObjects)
			}
		}
		d := dcaAllACLs(dcaLab(owner, aces))
		d.DCs[0].IsRODC = true
		for _, id := range dcaRules {
			if r := Registry[id](d); r.Outcome != model.OutcomeSecure {
				t.Errorf("owner %s, all-acls, %s: %s %+v", owner, id, r.Outcome, r.AffectedObjects)
			}
		}
	}
}

// Windows gives the account that joined the machine the CREATOR OWNER entries: all extended rights
// (password reset) and a write of the account restrictions. When that is an ordinary user, it is
// the takeover the rules look for on every Tier-0 object, so it is reported on a DC too.
func TestOrdinaryJoinerOfDCIsReported(t *testing.T) {
	d := dcaLab(dcaUser, dcaACEs(t, computerClassSDDL, dcaUser))
	for id, want := range map[string]int{"kad-pam-001": 1, "kad-pam-007": 1, "kad-pam-013": 0, "kad-adcs-esc14": 0} {
		if r := Registry[id](d); r.AffectedCount != want {
			t.Errorf("%s: %d %+v, want %d", id, r.AffectedCount, r.AffectedObjects, want)
		}
	}
}

// The delegated administrator of an RODC (managedBy) is a local administrator of that server by
// design. Rights that give only the RODC's own identity add nothing to that; rights that can change
// what the RODC may cache do, and so do the same rights held by anyone else or on a writable DC.
func TestRODCDelegatedAdmin(t *testing.T) {
	branch := dcaDom + "-1300"
	ace := func(sid string, mask uint32, ot string) model.ACE {
		return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: mask, ObjectType: ot}
	}
	host := func(sid string) []model.ACE {
		return []model.ACE{ace(sid, aceExtRight, "00299570-246d-11d0-a768-00aa006e0529"), ace(sid, aceExtRight, ""),
			ace(sid, aceWriteProp, "4c164200-20c0-11d0-a768-00aa006e0529"), ace(sid, aceWriteProp, kclGUID)}
	}
	lab := func(rodc bool, owner string, aces []model.ACE) *model.ScanData {
		d := dcaLab(owner, append(dcaACEs(t, computerClassSDDL, dcaDom+"-512"), aces...))
		d.DCs[0].IsRODC, d.DCs[0].ManagedBy = rodc, "CN=Branch Admins,CN=Users,DC=corp,DC=local"
		return d
	}
	count := func(d *model.ScanData, id string) int { return Registry[id](d).AffectedCount }
	for name, mk := range map[string]func(*model.ScanData) *model.ScanData{"standard": func(d *model.ScanData) *model.ScanData { return d }, "all-acls": dcaAllACLs} {
		for _, id := range dcaRules {
			if n := count(mk(lab(true, dcaDom+"-512", host(branch))), id); n != 0 {
				t.Errorf("%s %s: delegated RODC admin reported (%d)", name, id, n)
			}
		}
		for what, d := range map[string]*model.ScanData{
			"another group on the RODC": lab(true, "", host(dcaUser)),
			"writable DC":               lab(false, "", host(branch)),
			"generic write":             lab(true, "", []model.ACE{ace(branch, 0x20028, "")}),
			"write DACL":                lab(true, "", []model.ACE{ace(branch, aceWriteDacl, "")}),
			"SPN write":                 lab(true, "", []model.ACE{ace(branch, aceWriteProp, "f3a64788-5306-11d1-a9c5-0000f80367c1")}),
		} {
			if n := count(mk(d), "kad-pam-001"); n != 1 {
				t.Errorf("%s kad-pam-001, %s: %d, want 1", name, what, n)
			}
		}
		if n := count(mk(lab(true, branch, nil)), "kad-pam-007"); n != 1 {
			t.Errorf("%s kad-pam-007: delegated admin owns the RODC object: %d, want 1", name, n)
		}
	}
}
