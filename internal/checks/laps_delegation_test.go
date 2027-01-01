package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// lapsLab has LAPS computers in one OU and the default holders on it; the legacy LAPS attribute has
// a schema GUID of its own in this forest.
func lapsLab(extra ...model.ACE) *model.ScanData {
	full := func(sid string) model.ACE {
		return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: aceGenericAll, Inheritable: true}
	}
	return &model.ScanData{Domain: &model.DomainInfo{FQDN: "firma.example", SID: tSID},
		SchemaAttributeNames: map[string]string{lapsLegacyGUID: "ms-Mcs-AdmPwd", lapsWindowsGUID: "msLAPS-Password", lapsEncryptedGUID: "msLAPS-EncryptedPassword"},
		Groups:               []model.Group{{SAMAccountName: "Domänen-Admins", SID: tSID + "-512", DN: "CN=Domänen-Admins,CN=Users,DC=firma,DC=example"}},
		Computers:            []model.Computer{{Name: "SRV1", DN: "CN=SRV1,OU=Server,DC=firma,DC=example", SID: tSID + "-2001", HasLAPS: true}},
		OUs:                  []model.OU{{Name: "Server", DN: "OU=Server,DC=firma,DC=example", InheritableACEs: append([]model.ACE{full(tSID + "-512"), full("S-1-5-18"), full("S-1-5-32-544")}, extra...)}}}
}

const (
	lapsLegacyGUID    = "7a9b1c53-1d2e-4f60-8a71-90b2c3d4e5f6"
	lapsWindowsGUID   = "8b9b1c53-1d2e-4f60-8a71-90b2c3d4e5f6"
	lapsEncryptedGUID = "9c9b1c53-1d2e-4f60-8a71-90b2c3d4e5f6"
)

// The LAPS cmdlets delegate reading with Read Property and Control Access on the password attribute
// of descendant computers.
func TestLAPSReadDelegatedWithTheCmdlets(t *testing.T) {
	grant := func(sid, attr string, mask uint32) model.ACE {
		return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: mask, ObjectType: attr, InheritOnly: true, Inheritable: true, InheritedObjectType: "computer"}
	}
	const read = aceReadProp | aceExtRight
	for name, tc := range map[string]struct {
		ace     model.ACE
		want    model.Outcome
		mention string
	}{
		"legacy LAPS":             {grant(helpdesk, lapsLegacyGUID, read), model.OutcomeVulnerable, "computers in Server"},
		"Windows LAPS":            {grant(helpdesk, lapsWindowsGUID, read), model.OutcomeVulnerable, ""},
		"Windows LAPS, encrypted": {grant(helpdesk, lapsEncryptedGUID, read), model.OutcomeVulnerable, "decrypt"},
		"encrypted property set":  {grant(helpdesk, "f3531ec6-6330-4f8e-8d39-7a671fbac605", read), model.OutcomeVulnerable, "decrypt"},
		"domain admins":           {grant(tSID+"-512", lapsLegacyGUID, read), model.OutcomeSecure, ""},
		"the computer itself":     {grant("S-1-5-10", "f3531ec6-6330-4f8e-8d39-7a671fbac605", aceReadProp|aceWriteProp), model.OutcomeSecure, ""},
		// The attribute is confidential: Read Property alone shows nothing.
		"read property only":  {grant(helpdesk, lapsLegacyGUID, aceReadProp), model.OutcomeSecure, ""},
		"write only":          {grant(helpdesk, lapsLegacyGUID, aceWriteProp), model.OutcomeSecure, ""},
		"another attribute":   {grant(helpdesk, "bf967950-0de6-11d0-a285-00aa003049e2", read), model.OutcomeSecure, ""},
		"on users, not hosts": {func() model.ACE { a := grant(helpdesk, lapsLegacyGUID, read); a.InheritedObjectType = "user"; return a }(), model.OutcomeSecure, ""},
	} {
		d := lapsLab(tc.ace)
		acl.ResolveScanPrincipals(d)
		expectReason(t, name, "kad-pam-026", d, tc.want, tc.mention)
	}
	// Without the schema's GUIDs the grant is visible, but not what it is for.
	d := lapsLab(grant(helpdesk, lapsLegacyGUID, read))
	d.SchemaAttributeNames = nil
	acl.ResolveScanPrincipals(d)
	expectReason(t, "schema not read", "kad-pam-026", d, model.OutcomeNotEvaluable, "schema GUIDs")
}

// BloodHound shows the delegation on each computer it reaches, not on the OU.
func TestLAPSReadersInAnImport(t *testing.T) {
	d := lapsLab()
	d.Coverage = &model.Coverage{Source: "bloodhound"}
	for _, n := range []string{"SRV1", "SRV2", "SRV3", "SRV4"} {
		d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: "CN=" + n + ",OU=Server,DC=firma,DC=example", ObjectType: "computer", ACEs: []model.ACE{
			{PrincipalSID: tSID + "-512", IsAllow: true, AccessMask: aceExtRight, ObjectType: "ms-Mcs-AdmPwd", IsInherited: true},
			{PrincipalSID: helpdesk, PrincipalName: "Helpdesk", IsAllow: true, AccessMask: aceExtRight, ObjectType: "ms-Mcs-AdmPwd", IsInherited: true}}})
	}
	r := Registry["kad-pam-026"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "4 computer(s): SRV1, SRV2, SRV3 and 1 more") {
		t.Errorf("%s %+v, want one line for the principal", r.Outcome, r.AffectedObjects)
	}
}
