package acl

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Property sets that hold an attribute whose write leads to takeover. An ACE granting
// WriteProperty on the set grants it on every attribute in the set (attributeSecurityGUID in the
// AD schema).
var propertySetAttrs = map[string]struct {
	name  string
	attrs []string
}{
	"e48d0154-bcf8-11d1-8702-00c04fb96050": {"Public-Information", []string{guidAltSecIDs, guidSPN}},
	"bc0ac240-79a9-11d0-9020-00c04fc2d4cf": {"Membership", []string{guidMember}},
	"5f202010-79a5-11d0-9020-00c04fc2d4cf": {"Logon-Information", []string{guidScriptPath}},
	"4c164200-20c0-11d0-a768-00aa006e0529": {"Account-Restrictions", []string{guidAllowedToAct}},
	"9b026da6-0d3c-465c-8bee-5199d7165cba": {"DS-Validated-Write-Computer", []string{guidKeyCredentialLink}},
}

var propertySetAttrNames = map[string]string{
	guidAltSecIDs:         "altSecurityIdentities",
	guidSPN:               "servicePrincipalName",
	guidMember:            "member",
	guidScriptPath:        "scriptPath",
	guidAllowedToAct:      "msDS-AllowedToActOnBehalfOfOtherIdentity",
	guidKeyCredentialLink: "msDS-KeyCredentialLink",
}

// CoversAttr reports whether an ACE's object type names the attribute itself or a property set
// that holds it. An empty object type (all properties) is left to the caller.
func CoversAttr(objectType, attrGUID string) bool {
	ot := strings.ToLower(objectType)
	if strings.Contains(ot, attrGUID) {
		return true
	}
	for set, s := range propertySetAttrs {
		if strings.Contains(ot, set) {
			for _, a := range s.attrs {
				if a == attrGUID {
					return true
				}
			}
		}
	}
	return false
}

// ExpandPropertySet turns a WriteProperty ACE on a property set into one ACE per takeover
// attribute in the set. Any other ACE is returned alone and unchanged.
func ExpandPropertySet(a model.ACE) []model.ACE {
	const writeProperty = 0x20
	if a.AccessMask&writeProperty == 0 || a.ObjectType == "" {
		return []model.ACE{a}
	}
	ot := strings.ToLower(a.ObjectType)
	for set, s := range propertySetAttrs {
		if !strings.Contains(ot, set) {
			continue
		}
		out := make([]model.ACE, 0, len(s.attrs))
		for _, g := range s.attrs {
			b := a
			b.ObjectType = propertySetAttrNames[g] + " in " + s.name + " (" + g + ")"
			out = append(out, b)
		}
		return out
	}
	return []model.ACE{a}
}
