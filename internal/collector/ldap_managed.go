package collector

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// Managed service account classes, PAM shadow principals and authentication policies. All
// read-only searches; no password blob is requested.

// managedAccountType returns "gmsa", "smsa" or "dmsa" from an entry's objectClass, "" for
// anything else.
func managedAccountType(e *ldap.Entry) string {
	t := ""
	for _, oc := range e.GetAttributeValues("objectClass") {
		switch strings.ToLower(oc) {
		case "msds-delegatedmanagedserviceaccount":
			return "dmsa"
		case "msds-groupmanagedserviceaccount":
			t = "gmsa"
		case "msds-managedserviceaccount":
			if t == "" {
				t = "smsa"
			}
		}
	}
	return t
}

func ldapBool(e *ldap.Entry, attr string) bool {
	return strings.EqualFold(e.GetAttributeValue(attr), "TRUE")
}

func entryDN(e *ldap.Entry) string {
	if dn := e.GetAttributeValue("distinguishedName"); dn != "" {
		return dn
	}
	return e.DN
}

// CollectShadowPrincipals reads the PAM shadow principals and the DACL of their container. A
// forest below the Windows Server 2016 schema has no container and gives an empty list.
func (c *Client) CollectShadowPrincipals() ([]model.ShadowPrincipal, *model.ObjectACL, error) {
	base := "CN=Shadow Principal Configuration,CN=Services," + c.configDN
	entries, err := c.searchWithSDFlags(base, "(objectClass=*)",
		[]string{"distinguishedName", "objectClass", "name", "member", "msDS-ShadowPrincipalSid", "nTSecurityDescriptor"})
	if err != nil {
		if colIsNoSuchObject(err) {
			return []model.ShadowPrincipal{}, nil, nil
		}
		return nil, nil, err
	}
	out := []model.ShadowPrincipal{}
	var container *model.ObjectACL
	for _, e := range entries {
		owner, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		dn := entryDN(e)
		if strings.EqualFold(dn, base) {
			if len(aces) > 0 {
				container = &model.ObjectACL{ObjectDN: dn, ObjectType: "shadowcontainer", OwnerSID: owner,
					OwnerName: acl.WellKnownSIDName(owner), ACEs: aces}
			}
			continue
		}
		raw := e.GetRawAttributeValue("msDS-ShadowPrincipalSid")
		if len(raw) == 0 {
			continue
		}
		members, err := c.rangedValues(e, "member")
		if err != nil {
			return nil, nil, err
		}
		out = append(out, model.ShadowPrincipal{DN: dn, Name: e.GetAttributeValue("name"),
			ShadowSID: formatSID(raw), Members: members, OwnerSID: owner, ACEs: aces})
	}
	return out, container, nil
}

// CollectAuthNPolicies reads authentication policies and policy silos. A forest below the
// Windows Server 2012 R2 schema has no container and gives empty lists.
func (c *Client) CollectAuthNPolicies() ([]model.AuthNPolicy, []model.AuthNPolicySilo, error) {
	base := "CN=AuthN Policy Configuration,CN=Services," + c.configDN
	entries, err := c.search(base, "(|(objectClass=msDS-AuthNPolicy)(objectClass=msDS-AuthNPolicySilo))",
		[]string{"distinguishedName", "objectClass", "name", "msDS-AuthNPolicyEnforced", "msDS-UserAllowedToAuthenticateFrom",
			"msDS-AuthNPolicySiloEnforced", "msDS-AuthNPolicySiloMembers", "msDS-UserAuthNPolicy"})
	if err != nil {
		if colIsNoSuchObject(err) {
			return []model.AuthNPolicy{}, []model.AuthNPolicySilo{}, nil
		}
		return nil, nil, err
	}
	policies, silos := []model.AuthNPolicy{}, []model.AuthNPolicySilo{}
	for _, e := range entries {
		silo := false
		for _, oc := range e.GetAttributeValues("objectClass") {
			silo = silo || strings.EqualFold(oc, "msDS-AuthNPolicySilo")
		}
		if !silo {
			policies = append(policies, model.AuthNPolicy{DN: entryDN(e), Name: e.GetAttributeValue("name"),
				Enforced:           ldapBool(e, "msDS-AuthNPolicyEnforced"),
				RestrictsUserLogon: len(e.GetRawAttributeValue("msDS-UserAllowedToAuthenticateFrom")) > 0})
			continue
		}
		members, err := c.rangedValues(e, "msDS-AuthNPolicySiloMembers")
		if err != nil {
			return nil, nil, err
		}
		silos = append(silos, model.AuthNPolicySilo{DN: entryDN(e), Name: e.GetAttributeValue("name"),
			Enforced: ldapBool(e, "msDS-AuthNPolicySiloEnforced"), Members: members,
			UserPolicy: e.GetAttributeValue("msDS-UserAuthNPolicy")})
	}
	return policies, silos, nil
}
