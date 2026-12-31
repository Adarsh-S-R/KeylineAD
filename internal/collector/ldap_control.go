package collector

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// Permissions of objects that are not privileged accounts themselves but lead to them: the schema,
// the KDS root key containers, the DFSR settings that replicate SYSVOL, the default Users and
// Computers containers, and groups that hold rights. Authenticated Users can read all of them by
// default, so an ordinary scan account is enough.

// schemaObjects are the schema objects that decide who controls new or secret data: classes whose
// defaultSecurityDescriptor is stamped on every new object, and secret attributes whose
// searchFlags keep them confidential.
var schemaObjects = []string{
	"user", "inetOrgPerson", "computer", "group", "organizationalUnit", "container", "groupPolicyContainer",
	"msDS-GroupManagedServiceAccount", "msDS-DelegatedManagedServiceAccount", "pKICertificateTemplate",
	"pKIEnrollmentService", "msKds-ProvRootKey",
	"ms-Mcs-AdmPwd", "msLAPS-Password", "msKds-RootKeyData",
}

// CollectControlACLs reads the permissions of those objects. unread lists the kinds
// (model.Coverage.UnreadACLs) of which some could not be read, and err is the first failure. An
// object that does not exist (no KDS containers before Windows Server 2012, no DFSR settings while
// SYSVOL still uses FRS) is no failure: the result then holds nothing for that kind.
func (c *Client) CollectControlACLs() (acls []model.ObjectACL, unread []string, err error) {
	seen := map[string]bool{}
	failed := func(kind string, why error) {
		if !seen[kind] {
			seen[kind] = true
			unread = append(unread, kind)
		}
		if err == nil {
			err = why
		}
	}
	add := func(kind, objType string, e *ldap.Entry) {
		dn := e.GetAttributeValue("distinguishedName")
		if dn == "" {
			dn = e.DN
		}
		owner, aces, inheritable := parseSDRawFull(e.GetRawAttributeValue("nTSecurityDescriptor"))
		if owner == "" && aces == nil {
			failed(kind, fmt.Errorf("%s: the account may not read the permissions", dn))
			return
		}
		acls = append(acls, model.ObjectACL{ObjectGUID: objectGUID(e), ObjectDN: dn, ObjectType: objType,
			OwnerSID: owner, OwnerName: acl.WellKnownSIDName(owner), ACEs: aces, InheritableACEs: inheritable})
	}
	attrs := []string{"distinguishedName", "objectGUID", "nTSecurityDescriptor"}

	kds := "CN=Group Key Distribution Service,CN=Services," + c.configDN
	dfsr := "CN=DFSR-GlobalSettings,CN=System," + c.baseDN
	for _, t := range []struct{ dn, kind, objType string }{
		{"CN=Computers," + c.baseDN, "containers", "container"},
		{"CN=Users," + c.baseDN, "containers", "container"},
		{kds, "kds", "kds"},
		{"CN=Master Root Keys," + kds, "kds", "kds"},
		{dfsr, "dfsr", "dfsr"},
	} {
		sr, searchErr := c.conn.Search(&ldap.SearchRequest{BaseDN: t.dn, Scope: ldap.ScopeBaseObject,
			Filter: "(objectClass=*)", Attributes: attrs, Controls: []ldap.Control{fdSDFlagsControl()}})
		switch {
		case colIsNoSuchObject(searchErr):
		case searchErr != nil:
			failed(t.kind, fmt.Errorf("%s: %w", t.dn, searchErr))
		case len(sr.Entries) == 0:
			failed(t.kind, errors.New(t.dn+": not visible to the account"))
		default:
			add(t.kind, t.objType, sr.Entries[0])
		}
	}

	schema := c.schemaDN
	if schema == "" {
		schema = "CN=Schema," + c.configDN
	}
	var names strings.Builder
	for _, n := range schemaObjects {
		names.WriteString("(lDAPDisplayName=" + n + ")")
	}
	for _, t := range []struct{ base, filter, kind, objType string }{
		// The replication group of SYSVOL, not those of DFS folders on file servers.
		{"CN=Domain System Volume," + dfsr, "(objectClass=*)", "dfsr", "dfsr"},
		{"OU=Domain Controllers," + c.baseDN, "(|(objectClass=msDFSR-LocalSettings)(objectClass=msDFSR-Subscriber)(objectClass=msDFSR-Subscription))", "dfsr", "dfsr"},
		{schema, "(|" + names.String() + ")", "schemaobjects", "schemaobject"},
	} {
		entries, searchErr := c.searchWithSDFlags(t.base, t.filter, attrs)
		if searchErr != nil && !colIsNoSuchObject(searchErr) {
			failed(t.kind, fmt.Errorf("%s: %w", t.base, searchErr))
			continue
		}
		for _, e := range entries {
			if t.objType == "dfsr" && !sysvolDFSRObject(e.DN) {
				continue // another replication group that a DC takes part in
			}
			add(t.kind, t.objType, e)
		}
	}
	return acls, unread, err
}

// sysvolDFSRObject reports whether a DFSR object belongs to the replication of SYSVOL: the domain's
// Domain System Volume group with everything in it, a DC's DFSR-LocalSettings, or its Domain
// System Volume subscription. Windows creates them with these names in every language.
func sysvolDFSRObject(dn string) bool {
	l := strings.ToLower(dn)
	return strings.HasPrefix(l, "cn=dfsr-localsettings,") || strings.HasPrefix(l, "cn=domain system volume,") ||
		strings.Contains(l, ",cn=domain system volume,")
}

// groupACLBatch is how many groups one search asks for.
const groupACLBatch = 100

// CollectGroupACLs reads the permissions of the groups with these SIDs, skipping DNs already in
// have. A group whose permissions the account may not read is left out.
func (c *Client) CollectGroupACLs(sids []string, have []model.ObjectACL) ([]model.ObjectACL, error) {
	if len(sids) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(have))
	for _, o := range have {
		seen[strings.ToLower(o.ObjectDN)] = true
	}
	var out []model.ObjectACL
	for len(sids) > 0 {
		n := min(groupACLBatch, len(sids))
		var f strings.Builder
		for _, s := range sids[:n] {
			f.WriteString("(objectSid=" + ldap.EscapeFilter(s) + ")")
		}
		sids = sids[n:]
		entries, err := c.searchWithSDFlags(c.baseDN, "(|"+f.String()+")", []string{"distinguishedName", "nTSecurityDescriptor"})
		if err != nil {
			return out, err
		}
		for _, e := range entries {
			dn := e.GetAttributeValue("distinguishedName")
			owner, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
			if dn == "" || seen[strings.ToLower(dn)] || owner == "" && aces == nil {
				continue
			}
			seen[strings.ToLower(dn)] = true
			out = append(out, model.ObjectACL{ObjectDN: dn, ObjectType: "group", OwnerSID: owner, OwnerName: acl.WellKnownSIDName(owner), ACEs: aces})
		}
	}
	return out, nil
}
