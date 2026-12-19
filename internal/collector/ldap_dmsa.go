package collector

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// dMSA (Windows Server 2025), KDS root key, Deleted Objects and credential-roaming collection.
// Everything here is a read-only LDAP search; key material (msKds-RootKeyData, roaming blobs)
// is never requested, only object names, link attributes and security descriptors.

// fdSDFlagsControl asks for Owner+Group+DACL (0x07) of nTSecurityDescriptor.
func fdSDFlagsControl() ldap.Control {
	return ldap.NewControlString("1.2.840.113556.1.4.801", false, "\x30\x03\x02\x01\x07")
}

// fdShowDeletedOID is LDAP_SERVER_SHOW_DELETED_OID, needed to read CN=Deleted Objects.
const fdShowDeletedOID = "1.2.840.113556.1.4.417"

// fdDeletedObjectsWKGUID is the well-known GUID of the Deleted Objects container.
const fdDeletedObjectsWKGUID = "18e2ea80684f11d2b9aa00c04f79f805"

// CollectDMSAs reads every delegated managed service account with its migration link, state,
// password readers and DACL. On a forest without the Windows Server 2025 schema the class does
// not exist and the search simply returns nothing.
func (c *Client) CollectDMSAs() ([]model.DelegatedMSA, error) {
	entries, err := c.searchWithSDFlags(c.baseDN, "(objectClass=msDS-DelegatedManagedServiceAccount)",
		[]string{"distinguishedName", "sAMAccountName", "objectSid", "msDS-DelegatedMSAState",
			"msDS-ManagedAccountPrecededByLink", "msDS-GroupMSAMembership", "nTSecurityDescriptor"})
	if err != nil {
		return nil, err
	}
	out := make([]model.DelegatedMSA, 0, len(entries))
	for _, e := range entries {
		out = append(out, fdParseDMSA(e))
	}
	return out, nil
}

// fdParseDMSA turns one msDS-DelegatedManagedServiceAccount entry into the model.
func fdParseDMSA(e *ldap.Entry) model.DelegatedMSA {
	d := model.DelegatedMSA{
		DN:             e.GetAttributeValue("distinguishedName"),
		SAMAccountName: e.GetAttributeValue("sAMAccountName"),
		PrecededBy:     e.GetAttributeValue("msDS-ManagedAccountPrecededByLink"),
	}
	if d.DN == "" {
		d.DN = e.DN
	}
	if v, err := strconv.Atoi(strings.TrimSpace(e.GetAttributeValue("msDS-DelegatedMSAState"))); err == nil {
		d.State = v
	}
	if sid := e.GetRawAttributeValue("objectSid"); len(sid) > 0 {
		d.SID = formatSID(sid)
	}
	if raw := e.GetRawAttributeValue("msDS-GroupMSAMembership"); len(raw) > 0 {
		d.PrincipalsAllowedToRetrieve = parseAllowedPrincipalsSD(raw)
	}
	if raw := e.GetRawAttributeValue("nTSecurityDescriptor"); len(raw) > 0 {
		d.OwnerSID, d.ACEs = parseSDRaw(raw)
	}
	return d
}

// fdKDSRootKeysDN is where KDS root keys live in the configuration partition.
func fdKDSRootKeysDN(configDN string) string {
	return "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services," + configDN
}

// CollectKDSRootKeys reads the KDS root key objects and their DACLs (never msKds-RootKeyData).
// By default only forest-root Domain Admins, Enterprise Admins and SYSTEM can see these
// objects, so a non-admin scan gets an empty list; a missing container also gives an empty
// list. Any other error is returned so the caller marks the step as not collected.
func (c *Client) CollectKDSRootKeys() ([]model.KDSRootKey, error) {
	sr, err := c.conn.Search(&ldap.SearchRequest{
		BaseDN:     fdKDSRootKeysDN(c.configDN),
		Scope:      ldap.ScopeSingleLevel,
		Filter:     "(objectClass=msKds-ProvRootKey)",
		Attributes: []string{"distinguishedName", "msKds-CreateTime", "nTSecurityDescriptor"},
		Controls:   []ldap.Control{fdSDFlagsControl()},
	})
	if err != nil {
		if colIsNoSuchObject(err) {
			return []model.KDSRootKey{}, nil
		}
		return nil, err
	}
	out := make([]model.KDSRootKey, 0, len(sr.Entries))
	for _, e := range sr.Entries {
		out = append(out, fdParseKDSRootKey(e))
	}
	return out, nil
}

// fdParseKDSRootKey turns one msKds-ProvRootKey entry into the model.
func fdParseKDSRootKey(e *ldap.Entry) model.KDSRootKey {
	k := model.KDSRootKey{DN: e.GetAttributeValue("distinguishedName")}
	if k.DN == "" {
		k.DN = e.DN
	}
	k.CreateTime = fileTimeToTime(e.GetAttributeValue("msKds-CreateTime"))
	if raw := e.GetRawAttributeValue("nTSecurityDescriptor"); len(raw) > 0 {
		k.OwnerSID, k.ACEs = parseSDRaw(raw)
	}
	return k
}

// CollectDeletedObjectsACL reads the DACL of the Deleted Objects container (with the
// show-deleted control). Non-admins normally cannot read it; that is reported as an error so
// the rule stays NotEvaluable.
func (c *Client) CollectDeletedObjectsACL() (*model.ObjectACL, error) {
	sr, err := c.conn.Search(&ldap.SearchRequest{
		BaseDN:     "<WKGUID=" + fdDeletedObjectsWKGUID + "," + c.baseDN + ">",
		Scope:      ldap.ScopeBaseObject,
		Filter:     "(objectClass=*)",
		Attributes: []string{"distinguishedName", "nTSecurityDescriptor"},
		Controls:   []ldap.Control{fdSDFlagsControl(), ldap.NewControlString(fdShowDeletedOID, true, "")},
	})
	if err != nil {
		return nil, err
	}
	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("Deleted Objects container not visible")
	}
	return fdParseDeletedObjects(sr.Entries[0])
}

// fdParseDeletedObjects builds the ObjectACL of the Deleted Objects container.
func fdParseDeletedObjects(e *ldap.Entry) (*model.ObjectACL, error) {
	raw := e.GetRawAttributeValue("nTSecurityDescriptor")
	if len(raw) == 0 {
		return nil, fmt.Errorf("Deleted Objects security descriptor not readable")
	}
	owner, aces := parseSDRaw(raw)
	if owner == "" && len(aces) == 0 {
		return nil, fmt.Errorf("Deleted Objects security descriptor could not be parsed")
	}
	dn := e.GetAttributeValue("distinguishedName")
	if dn == "" {
		dn = e.DN
	}
	return &model.ObjectACL{ObjectDN: dn, ObjectType: "deletedobjects", OwnerSID: owner,
		OwnerName: acl.WellKnownSIDName(owner), ACEs: aces}, nil
}

// CollectCredentialRoamingDNs returns the DNs of accounts that hold credential roaming data
// (encrypted certificates/keys and DPAPI master keys stored in AD). Only the presence of the
// attributes is tested; their values are never read. The attributes sit in the
// Private-Information property set, so a non-admin scan usually sees none.
func (c *Client) CollectCredentialRoamingDNs() ([]string, error) {
	entries, err := c.search(c.baseDN,
		"(&(objectCategory=person)(objectClass=user)(|(msPKIAccountCredentials=*)(msPKIDPAPIMasterKeys=*)(msPKIRoamingTimeStamp=*)))",
		[]string{"distinguishedName"})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		dn := e.GetAttributeValue("distinguishedName")
		if dn == "" {
			dn = e.DN
		}
		out = append(out, dn)
	}
	return out, nil
}

// FDMarkCredentialRoaming sets Account.CredentialRoaming for the given DNs.
func FDMarkCredentialRoaming(accounts []model.Account, dns []string) {
	set := make(map[string]bool, len(dns))
	for _, dn := range dns {
		set[strings.ToLower(dn)] = true
	}
	for i := range accounts {
		if set[strings.ToLower(accounts[i].DN)] {
			accounts[i].CredentialRoaming = true
		}
	}
}

// FDScanAccount returns the bare sAMAccountName from a --username value
// ("CORP\\alice", "alice@corp.local" or "alice").
func FDScanAccount(user string) string {
	u := strings.TrimSpace(user)
	if i := strings.LastIndex(u, `\`); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.Index(u, "@"); i >= 0 {
		u = u[:i]
	}
	return u
}
