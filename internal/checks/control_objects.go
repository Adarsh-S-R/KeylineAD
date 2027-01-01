package checks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Objects that give control of the domain without being privileged accounts themselves: the schema
// and the DFSR settings that replicate SYSVOL. By default only Tier 0 can change either: the class
// defaults of the DFSR objects are full control for Domain Admins, SYSTEM and the creator, and read
// for Authenticated Users (Microsoft AD schema, ms-DFSR-GlobalSettings).

func init() {
	Registry["kad-pam-055"] = checkSchemaControl
	Registry["kad-pam-056"] = checkSysvolDFSRControl
}

// objectChange names the right that lets the holder of an Allow ACE change an object or what is in
// it, or "". Extended rights are not among them: on the schema they are replication rights. A write
// to one attribute, or the creation of one class, counts only when it was set on the object itself:
// products grant these on the domain root for their own attributes (Exchange does, for all classes),
// and every object below inherits them.
func objectChange(a model.ACE) string {
	m := a.AccessMask
	switch {
	case m&aceGenericAll != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&aceWriteDacl != 0:
		return "WriteDacl"
	case m&aceWriteOwner != 0:
		return "WriteOwner"
	case m&aceGenericWrit != 0 || m&aceWriteProp != 0 && a.ObjectType == "":
		return "GenericWrite"
	case m&0x1 != 0 && a.ObjectType == "":
		return "CreateChild"
	case a.IsInherited:
	case m&aceWriteProp != 0:
		return "WriteProperty"
	case m&0x1 != 0:
		return "CreateChild"
	}
	return ""
}

// controlHolders lists each principal outside Tier 0 that can change one of the objects, one line
// per principal. tops are the objects whose inherited and inheritable permissions count too; on
// the others, which sit below them, only what was set on the object itself does. classes are the
// object classes below the tops, beside "" for all.
func controlHolders(data *model.ScanData, objs []model.ObjectACL, top func(model.ObjectACL) bool, classes ...string) []model.AffectedObject {
	who := cachedDelegations(data).principalIndex
	type grant struct {
		dn    string
		parts []string
	}
	grants := map[string]*grant{}
	var order []string
	for _, o := range objs {
		seen := map[string]bool{}
		add := func(sid, right string) {
			if right == "" || seen[sid] || !who.outsider(sid, o.ObjectDN) {
				return
			}
			seen[sid] = true
			g := grants[sid]
			if g == nil {
				g = &grant{dn: o.ObjectDN}
				grants[sid] = g
				order = append(order, sid)
			}
			if right += " on "; right == "owner on " {
				right = "owner of "
			}
			g.parts = append(g.parts, right+fdShortDN(o.ObjectDN))
		}
		for _, a := range o.ACEs {
			if a.IsAllow && (top(o) || !a.IsInherited) {
				add(a.PrincipalSID, objectChange(a))
			}
		}
		if top(o) {
			for _, a := range o.InheritableACEs {
				if class := strings.ToLower(a.InheritedObjectType); a.IsAllow && (class == "" || slices.Contains(classes, class)) {
					add(a.PrincipalSID, objectChange(a))
				}
			}
		}
		if access := acl.EffectiveOwnerAccess(o.ObjectType, o.ACEs, false, false); access.Implicit || ownerGrantsControl(access.Limited) {
			add(o.OwnerSID, "owner")
		}
	}
	var out []model.AffectedObject
	for _, sid := range order {
		g := grants[sid]
		out = append(out, model.AffectedObject{ID: sid, Type: "principal", DN: g.dn,
			DisplayName: fmt.Sprintf("%s: %s", who.name(sid), r1Join(g.parts, 4))})
	}
	return out
}

func aclsOfType(data *model.ScanData, kind string) []model.ObjectACL {
	return keep(data.ACLs, func(o model.ObjectACL) bool { return o.ObjectType == kind })
}

// checkSchemaControl: whoever can change the schema can put a permission of their own on every
// user, group, computer or GPO created from then on (defaultSecurityDescriptor), or make a
// confidential attribute such as a LAPS password readable.
func checkSchemaControl(data *model.ScanData) model.CheckResult {
	head := aclsOfType(data, "schema")
	objs := aclsOfType(data, "schemaobject")
	out := controlHolders(data, append(head, objs...), func(o model.ObjectACL) bool { return o.ObjectType == "schema" },
		"bf967a83-0de6-11d0-a285-00aa003049e2", "bf967a80-0de6-11d0-a285-00aa003049e2") // classSchema, attributeSchema
	switch {
	case len(out) > 0:
		return vulnerable(len(out), out...)
	case fromBloodHound(data):
		return notEvaluable("the schema's permissions are not in BloodHound data")
	case len(head) == 0 || len(head[0].ACEs) == 0:
		return notEvaluable("the schema's permissions not collected")
	case len(objs) == 0:
		return notEvaluable("the permissions of the schema's classes not collected; nothing was found on the schema itself")
	}
	return secure()
}

// checkSysvolDFSRControl: whoever can change the DFSR settings of SYSVOL can add a member or point
// a DC at another folder, and so put their own GPO files and logon scripts on every DC.
func checkSysvolDFSRControl(data *model.ScanData) model.CheckResult {
	objs := aclsOfType(data, "dfsr")
	global := func(o model.ObjectACL) bool {
		return strings.HasPrefix(strings.ToLower(o.ObjectDN), "cn=dfsr-globalsettings,")
	}
	out := controlHolders(data, objs, global)
	switch {
	case len(out) > 0:
		return vulnerable(len(out), out...)
	case fromBloodHound(data):
		return notEvaluable("DFSR settings are not in BloodHound data")
	case !slices.ContainsFunc(objs, global):
		return notEvaluable("CN=DFSR-GlobalSettings not collected, or not there: SYSVOL is then not replicated by DFSR")
	case len(objs) == 1:
		return notEvaluable("no DFSR settings of SYSVOL below CN=DFSR-GlobalSettings: not visible to the scan account, or SYSVOL is not replicated by DFSR")
	}
	return secure()
}
