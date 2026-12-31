package checks

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Hybrid identity (Entra Connect) rules: who can rewrite the source anchor or UPN of synced
// accounts (SyncJacking), and who controls the Entra Connect connector account or server.

const (
	hyConsistencyGUID = "23773dc2-b63a-11d2-90e1-00c04fd91ab1" // mS-DS-ConsistencyGuid
	hyPublicInfoSet   = "e48d0154-bcf8-11d1-8702-00c04fb96050" // Public-Information property set (holds userPrincipalName)
)

func init() {
	Registry["kad-auth-030"] = hyCheckSyncJacking
	Registry["kad-auth-031"] = hyCheckEntraConnectControl
}

// hySourceAnchorWrite names the right an Allow ACE gives over a synced account's source anchor
// or UPN, or "" when it gives none.
func hySourceAnchorWrite(a model.ACE) string {
	if !a.IsAllow || a.InheritOnly {
		return ""
	}
	m := a.AccessMask
	switch {
	case m&aceGenericAll != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&0x40000000 != 0:
		return "GenericWrite"
	case m&aceWriteDacl != 0:
		return "WriteDacl"
	case m&0x80000 != 0:
		return "WriteOwner"
	}
	if m&aceWriteProp == 0 {
		return ""
	}
	ot := strings.ToLower(a.ObjectType)
	switch {
	case ot == "":
		return "WriteProperty (all properties)"
	case strings.Contains(ot, hyConsistencyGUID):
		return "WriteProperty (mS-DS-ConsistencyGuid)"
	case strings.Contains(ot, fdUPNGUID):
		return "WriteProperty (userPrincipalName)"
	case strings.Contains(ot, hyPublicInfoSet):
		return "WriteProperty (Public-Information, includes userPrincipalName)"
	}
	return ""
}

// hyHybridSIDs are the hybrid service accounts, which hold their writes by design.
func hyHybridSIDs(data *model.ScanData) map[string]bool {
	out := map[string]bool{}
	for _, a := range data.Accounts {
		if a.SID != "" && model.HybridAccountRole(a.SAMAccountName) != "" {
			out[a.SID] = true
		}
	}
	for _, g := range data.GMSAs {
		if g.ID != "" && model.HybridAccountRole(g.SAMAccountName) != "" {
			out[g.ID] = true
		}
	}
	return out
}

// hySyncRole reports whether an account of the domain has a role that synchronization setup gives
// it. A connector account the administrator chose has no telling name.
func hySyncRole(data *model.ScanData) bool {
	role := func(sam, dn string) bool {
		r := model.HybridAccountRole(sam)
		return r != "" && r != "Entra Kerberos object" && (data.Domain == nil || strings.EqualFold(acl.DNDomain(dn), data.Domain.FQDN))
	}
	return slices.ContainsFunc(data.Accounts, func(a model.Account) bool { return role(a.SAMAccountName, a.DN) }) ||
		slices.ContainsFunc(data.GMSAs, func(g model.ManagedServiceAccount) bool { return role(g.SAMAccountName, g.DN) })
}

func hyHybridDetected(data *model.ScanData) bool {
	if data.Domain != nil && (data.Domain.EntraIDSyncDetected || data.Domain.MSOnlineAccount != "") {
		return true
	}
	for _, a := range data.Accounts {
		if a.SourceAnchorSet || model.IsEntraConnectorAccount(a.SAMAccountName) {
			return true
		}
	}
	return false
}

// hyCheckSyncJacking: a non-Tier-0 principal can write mS-DS-ConsistencyGuid or
// userPrincipalName (or has full or generic write) on accounts that Entra Connect synchronizes.
// Rewriting the source anchor and UPN of a synced account can make Entra Connect match it to a
// different cloud account and take that account over (SyncJacking).
func hyCheckSyncJacking(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("source anchors are not in BloodHound data")
	}
	if !hyHybridDetected(data) {
		return notEvaluable("no Entra Connect synchronization detected (no MSOL_ account and no account with mS-DS-ConsistencyGuid)")
	}
	var synced []model.Account
	for _, a := range data.Accounts {
		if a.SourceAnchorSet && a.IsEnabled {
			synced = append(synced, a)
		}
	}
	if len(synced) == 0 {
		return notEvaluable("no enabled account has mS-DS-ConsistencyGuid set (the source anchor may be objectGUID, which cannot be rewritten)")
	}
	priv := privilegedSIDs(data)
	hybrid := hyHybridSIDs(data)
	aclByDN := map[string]model.ObjectACL{}
	for _, o := range data.ACLs {
		if o.ObjectType == "user" {
			aclByDN[strings.ToLower(o.ObjectDN)] = o
		}
	}
	type grant struct {
		name, right string
		objects     []string
	}
	grants := map[string]*grant{}
	add := func(sid, name, right, obj string) {
		if !untrustedPrincipal(sid, priv) || hybrid[sid] {
			return
		}
		key := sid + "|" + right
		g := grants[key]
		if g == nil {
			if name == "" {
				name = sid
			}
			g = &grant{name: name, right: right}
			grants[key] = g
		}
		g.objects = append(g.objects, obj)
	}
	ouByDN := map[string]model.OU{}
	for _, ou := range data.OUs {
		ouByDN[strings.ToLower(ou.DN)] = ou
	}
	evaluated := false
	for _, a := range synced {
		if o, ok := aclByDN[strings.ToLower(a.DN)]; ok {
			evaluated = true
			for _, ace := range o.ACEs {
				if r := hySourceAnchorWrite(ace); r != "" {
					add(ace.PrincipalSID, ace.PrincipalName, r, a.SAMAccountName)
				}
			}
			continue
		}
		// No per-account DACL: use what the OUs above it pass down.
		for dn := r2ParentDN(a.DN); dn != ""; dn = r2ParentDN(dn) {
			ou, ok := ouByDN[strings.ToLower(dn)]
			if !ok {
				continue
			}
			evaluated = evaluated || len(ou.ACEs) > 0 || len(ou.InheritableACEs) > 0
			for _, ace := range ou.InheritableACEs {
				scope := strings.ToLower(ace.InheritedObjectType)
				if scope != "" && scope != "user" && scope != "inetorgperson" {
					continue
				}
				inh := ace
				inh.InheritOnly = false
				if r := hySourceAnchorWrite(inh); r != "" {
					add(ace.PrincipalSID, ace.PrincipalName, r+" inherited from "+fdShortDN(ou.DN), a.SAMAccountName)
				}
			}
		}
	}
	if len(grants) > 0 {
		keys := make([]string, 0, len(grants))
		for k := range grants {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []model.AffectedObject
		for _, k := range keys {
			g := grants[k]
			sort.Strings(g.objects)
			uniq := g.objects[:0]
			for i, o := range g.objects {
				if i == 0 || o != g.objects[i-1] {
					uniq = append(uniq, o)
				}
			}
			eg := strings.Join(uniq[:min(3, len(uniq))], ", ")
			if len(uniq) > 3 {
				eg += ", ..."
			}
			out = append(out, model.AffectedObject{ID: strings.Split(k, "|")[0], Type: "principal",
				DisplayName: fmt.Sprintf("%s: %s on %d synced account(s) (%s)", g.name, g.right, len(uniq), eg)})
		}
		return vulnerable(len(out), out...)
	}
	if !evaluated {
		return notEvaluable("permissions of synced accounts not collected (use --all-acls)")
	}
	if covKnown(data) && !data.Coverage.AllACLs {
		return notEvaluable("per-account permissions not collected (use --all-acls); no OU-level grant found")
	}
	return secure()
}

// hyCheckEntraConnectControl: a non-Tier-0 principal controls the Entra Connect connector
// account (which holds DCSync rights) or the Entra Connect server (which stores that account's
// password and can be used to extract it).
func hyCheckEntraConnectControl(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("Entra Connect accounts are not identified in BloodHound data")
	}
	var connectors []model.Account
	servers := map[string]bool{}
	for _, a := range data.Accounts {
		if model.IsEntraConnectorAccount(a.SAMAccountName) || (data.Domain != nil && a.SAMAccountName != "" && strings.EqualFold(a.SAMAccountName, data.Domain.MSOnlineAccount)) {
			connectors = append(connectors, a)
			if a.EntraConnectServer != "" {
				servers[strings.ToLower(strings.Split(a.EntraConnectServer, ".")[0])] = true
			}
		}
	}
	if len(connectors) == 0 {
		return notEvaluable("no Entra Connect connector account (MSOL_, Sync_ or the Cloud Sync agent gMSA) found")
	}
	privOn := privilegedSIDsOn(data)
	hybrid := hyHybridSIDs(data)
	aclByDN := map[string]model.ObjectACL{}
	for _, o := range data.ACLs {
		aclByDN[strings.ToLower(o.ObjectDN)] = o
	}
	for _, o := range dcObjectACLs(data) {
		aclByDN[strings.ToLower(o.ObjectDN)] = o
	}
	var out []model.AffectedObject
	seen := map[string]bool{}
	evaluated := false
	check := func(dn, label string) {
		o, ok := aclByDN[strings.ToLower(dn)]
		if !ok {
			return
		}
		evaluated = true
		priv := privOn(dn)
		for _, ace := range o.ACEs {
			if !ace.IsAllow || !r2DangerousControl(ace) || !untrustedPrincipal(ace.PrincipalSID, priv) || hybrid[ace.PrincipalSID] {
				continue
			}
			key := ace.PrincipalSID + "|" + dn
			if seen[key] {
				continue
			}
			seen[key] = true
			name := ace.PrincipalName
			if name == "" {
				name = ace.PrincipalSID
			}
			rights := ace.Rights
			if len(rights) == 0 {
				rights = acl.AccessMaskNames(ace.AccessMask)
			}
			out = append(out, model.AffectedObject{ID: ace.PrincipalSID, Type: "principal", DN: dn,
				DisplayName: fmt.Sprintf("%s: %s on %s", name, strings.Join(rights, "/"), label)})
		}
	}
	for _, a := range connectors {
		check(a.DN, a.SAMAccountName+" ("+cmp.Or(model.HybridAccountRole(a.SAMAccountName), "Entra Connect AD DS connector account")+", holds DCSync rights)")
	}
	server := func(name, dn string, localAdmins []string) {
		if short, _, _ := strings.Cut(strings.ToLower(strings.TrimSuffix(name, "$")), "."); !servers[short] {
			return
		}
		label := name + " (Entra Connect server)"
		check(dn, label)
		if localAdmins != nil {
			evaluated = true
			priv := privOn(dn)
			for _, sid := range localAdmins {
				if !untrustedPrincipal(sid, priv) || hybrid[sid] {
					continue
				}
				key := sid + "|admin|" + dn
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, model.AffectedObject{ID: sid, Type: "principal", DN: dn,
					DisplayName: fmt.Sprintf("%s: local administrator on %s", r1MemberName(data, sid), label)})
			}
		}
	}
	for _, c := range data.Computers {
		server(c.Name, c.DN, c.LocalAdmins)
	}
	for _, dc := range data.DCs { // Entra Connect may run on a domain controller
		server(dc.Hostname, dc.DN, dc.LocalAdmins)
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if !evaluated {
		return notEvaluable("permissions of the Entra Connect connector account and server not collected (use --all-acls)")
	}
	return secure()
}
