package checks

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// SPN and name hygiene (UPN collisions, invisible Unicode, self-writable UPN, possible ghost
// SPNs) and the Deleted Objects container DACL.
func init() {
	Registry["kad-dir-033"] = fdCheckUPNCollisions
	Registry["kad-dir-034"] = fdCheckInvisibleUnicode
	Registry["kad-dir-035"] = fdCheckSelfWriteUPN
	Registry["kad-dir-036"] = fdCheckGhostSPNs
	Registry["kad-dir-037"] = fdCheckDeletedObjectsReadable
}

// fdHiddenRune reports characters that render as nothing (or as plain space) and so let two
// names that look equal differ: format characters (zero-width space/joiners, bidi controls,
// BOM, soft hyphen), control characters, non-ASCII spaces and invisible fillers.
func fdHiddenRune(r rune) bool {
	switch r {
	case 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x2800, 0x3164, 0xFFA0:
		return true
	}
	if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cc, r) {
		return true
	}
	return r != ' ' && unicode.IsSpace(r)
}

// fdHiddenChars lists the code points fdHiddenRune flags in s ("U+200B, U+202E").
func fdHiddenChars(s string) []string {
	var out []string
	seen := map[rune]bool{}
	for _, r := range s {
		if fdHiddenRune(r) && !seen[r] {
			seen[r] = true
			out = append(out, fmt.Sprintf("U+%04X", r))
		}
	}
	return out
}

// fdNormName lower-cases a name and strips hidden characters, so look-alike names compare equal.
func fdNormName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if !fdHiddenRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// fdVisible drops hidden characters but keeps case, for display.
func fdVisible(s string) string {
	return strings.Map(func(r rune) rune {
		if fdHiddenRune(r) {
			return -1
		}
		return r
	}, s)
}

type fdPrincipal struct {
	id, kind, name, dn string
}

func (p fdPrincipal) obj(text string) model.AffectedObject {
	return model.AffectedObject{ID: p.id, Type: p.kind, DisplayName: text, DN: p.dn}
}

// fdSAMOwners maps normalized sAMAccountNames to their objects (users, computers, DCs,
// groups, gMSAs, dMSAs).
func fdSAMOwners(data *model.ScanData) map[string][]fdPrincipal {
	m := map[string][]fdPrincipal{}
	add := func(sam string, p fdPrincipal) {
		if k := fdNormName(sam); k != "" {
			m[k] = append(m[k], p)
		}
	}
	for _, a := range data.Accounts {
		add(a.SAMAccountName, fdPrincipal{a.SID, "account", a.SAMAccountName, a.DN})
	}
	for _, c := range data.Computers {
		add(c.Name+"$", fdPrincipal{c.SID, "computer", c.Name + "$", c.DN})
	}
	for _, dc := range data.DCs {
		if short := strings.SplitN(dc.Hostname, ".", 2)[0]; short != "" {
			add(short+"$", fdPrincipal{dc.SID, "computer", short + "$", dc.DN})
		}
	}
	for _, g := range data.Groups {
		add(g.SAMAccountName, fdPrincipal{g.SID, "group", g.SAMAccountName, g.DN})
	}
	for _, g := range data.GMSAs {
		add(g.SAMAccountName, fdPrincipal{"", "gmsa", g.SAMAccountName, g.DN})
	}
	for _, d := range data.DMSAs {
		add(d.SAMAccountName, fdPrincipal{d.SID, "dmsa", d.SAMAccountName, d.DN})
	}
	return m
}

// fdOther returns the first owner that is not the account itself and, when domain is not nil,
// sits in that domain.
func fdOther(owners []fdPrincipal, dn string, domain func(string) bool) (fdPrincipal, bool) {
	for _, o := range owners {
		if !strings.EqualFold(o.dn, dn) && (domain == nil || domain(o.dn)) {
			return o, true
		}
	}
	return fdPrincipal{}, false
}

// fdNameDomains tells which domain an object sits in, for name lookups that are per domain
// (sAMAccountName, implicit UPN). On a single-domain scan every object is in the one domain, as
// before. In a merged multi-domain import the domain is the one the DN names; a DN that names
// none counts as the primary domain, as the importer files it.
type fdNameDomains struct {
	multi   bool
	primary string
	suffix  map[string]string // lower-cased FQDN or NetBIOS name -> domain key
}

func newFDNameDomains(data *model.ScanData) fdNameDomains {
	nd := fdNameDomains{multi: len(data.ExtraDomains) > 0, suffix: map[string]string{}}
	add := func(info *model.DomainInfo) {
		if info == nil {
			return
		}
		key := ""
		if nd.multi {
			key = strings.ToLower(info.FQDN)
		}
		for _, n := range []string{info.FQDN, info.NetBIOS} {
			if n = strings.ToLower(n); n != "" {
				if _, taken := nd.suffix[n]; !taken {
					nd.suffix[n] = key
				}
			}
		}
	}
	if data.Domain != nil {
		nd.primary = strings.ToLower(data.Domain.FQDN)
	}
	add(data.Domain)
	for i := range data.ExtraDomains {
		add(&data.ExtraDomains[i])
	}
	return nd
}

// of returns the domain key of a DN ("" on a single-domain scan).
func (nd fdNameDomains) of(dn string) string {
	if !nd.multi {
		return ""
	}
	if d := strings.ToLower(acl.DNDomain(dn)); d != "" {
		return d
	}
	return nd.primary
}

// in returns a filter for objects in the domain with the given key.
func (nd fdNameDomains) in(key string) func(string) bool {
	if !nd.multi {
		return nil
	}
	return func(dn string) bool { return nd.of(dn) == key }
}

// fdCheckUPNCollisions: an account's userPrincipalName equals another account's
// sAMAccountName, its implicit UPN (sAMAccountName@domain), or another account's UPN (after
// removing invisible characters). Kerberos then resolves the name to the wrong principal;
// ResetNightmare (CVE-2026-27912) set a UPN to the target's sAMAccountName to reset its password.
func fdCheckUPNCollisions(data *model.ScanData) model.CheckResult {
	if len(data.Accounts) == 0 {
		return notEvaluable("user accounts not collected")
	}
	// sAMAccountNames are unique per domain, so a bare UPN is compared with the account's own
	// domain and an implicit UPN (name@domain) with the domain its suffix names.
	domains := newFDNameDomains(data)
	sams := fdSAMOwners(data)
	upns := map[string][]model.Account{}
	for _, a := range data.Accounts {
		if u := fdNormName(a.UPN); u != "" {
			upns[u] = append(upns[u], a)
		}
	}
	var out []model.AffectedObject
	for _, a := range data.Accounts {
		u := fdNormName(a.UPN)
		if u == "" {
			continue
		}
		me := fdPrincipal{a.SID, "account", a.SAMAccountName, a.DN}
		local, suffix, hasAt := strings.Cut(u, "@")
		if !hasAt {
			if o, ok := fdOther(sams[u], a.DN, domains.in(domains.of(a.DN))); ok {
				out = append(out, me.obj(fmt.Sprintf("%s has UPN %q, the sAMAccountName of %s", a.SAMAccountName, a.UPN, o.name)))
				continue
			}
		} else if key, ok := domains.suffix[suffix]; ok {
			if o, ok := fdOther(sams[local], a.DN, domains.in(key)); ok {
				out = append(out, me.obj(fmt.Sprintf("%s has UPN %q, the implicit UPN of %s", a.SAMAccountName, a.UPN, o.name)))
				continue
			}
		}
		for _, b := range upns[u] {
			if !strings.EqualFold(b.DN, a.DN) {
				out = append(out, me.obj(fmt.Sprintf("%s shares UPN %q with %s", a.SAMAccountName, a.UPN, b.SAMAccountName)))
				break
			}
		}
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}

// fdCheckInvisibleUnicode: SPNs or account names carry invisible, zero-width or bidirectional
// Unicode characters. Such names look identical to another account's while bypassing
// uniqueness checks (KerberLoss, CVE-2026-25177: duplicate SPNs/UPNs, SPN-jacking, DoS).
func fdCheckInvisibleUnicode(data *model.ScanData) model.CheckResult {
	if len(data.Accounts) == 0 && len(data.Computers) == 0 {
		return notEvaluable("accounts and computers not collected")
	}
	var out []model.AffectedObject
	check := func(p fdPrincipal, fields map[string][]string) {
		var hits []string
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, field := range keys {
			for _, v := range fields[field] {
				if cs := fdHiddenChars(v); len(cs) > 0 {
					hits = append(hits, fmt.Sprintf("%s %q (%s)", field, v, strings.Join(cs, ", ")))
				}
			}
		}
		if len(hits) > 0 {
			out = append(out, p.obj(fdVisible(p.name)+": "+strings.Join(hits, "; ")))
		}
	}
	for _, a := range data.Accounts {
		check(fdPrincipal{a.SID, "account", a.SAMAccountName, a.DN},
			map[string][]string{"sAMAccountName": {a.SAMAccountName}, "userPrincipalName": {a.UPN}, "SPN": a.SPNs})
	}
	for _, c := range data.Computers {
		check(fdPrincipal{c.SID, "computer", c.Name + "$", c.DN},
			map[string][]string{"sAMAccountName": {c.Name}, "dNSHostName": {c.DNSHostName}, "SPN": c.SPNs})
	}
	inComputers := map[string]bool{}
	for _, c := range data.Computers {
		inComputers[strings.ToLower(c.DN)] = true
	}
	for _, dc := range data.DCs {
		if inComputers[strings.ToLower(dc.DN)] {
			continue // already checked as a computer
		}
		check(fdPrincipal{dc.SID, "dc", dc.Hostname, dc.DN}, map[string][]string{"dNSHostName": {dc.Hostname}, "SPN": dc.SPNs})
	}
	for _, g := range data.Groups {
		check(fdPrincipal{g.SID, "group", g.SAMAccountName, g.DN}, map[string][]string{"sAMAccountName": {g.SAMAccountName}})
	}
	inAccounts := map[string]bool{}
	for _, a := range data.Accounts {
		inAccounts[strings.ToLower(a.DN)] = true
	}
	for _, g := range data.GMSAs {
		if inAccounts[strings.ToLower(g.DN)] {
			continue // already checked as an account
		}
		check(fdPrincipal{"", "gmsa", g.SAMAccountName, g.DN}, map[string][]string{"sAMAccountName": {g.SAMAccountName}, "SPN": g.SPNs})
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}

// fdUPNGUID is the schemaIDGUID of userPrincipalName.
const fdUPNGUID = "28630ebb-41d5-11d1-a9c1-0000f80367c1"

// fdSelfUPNRight names how an ACE for SELF lets an object change its own UPN, or "".
func fdSelfUPNRight(a model.ACE) string {
	if !a.IsAllow || !(a.PrincipalSID == "S-1-5-10" || strings.HasSuffix(a.PrincipalSID, "-S-1-5-10")) {
		return ""
	}
	m, ot := a.AccessMask, strings.ToLower(a.ObjectType)
	switch {
	case m&0x10000000 != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&0x40000000 != 0:
		return "GenericWrite"
	case m&0x40000 != 0:
		return "WriteDacl"
	case m&0x80000 != 0:
		return "WriteOwner"
	case m&0x20 != 0 && ot == "":
		return "WriteProperty (all attributes)"
	case m&0x20 != 0 && strings.Contains(ot, fdUPNGUID):
		return "WriteProperty (userPrincipalName)"
	case m&0x20 != 0 && strings.Contains(ot, hyPublicInfoSet):
		return "WriteProperty (Public-Information, which holds userPrincipalName)"
	}
	return ""
}

// fdCheckSelfWriteUPN: an ACE for SELF lets accounts change their own userPrincipalName, so
// every such account can set its UPN to another account's name (ResetNightmare, name
// confusion) without any delegated right.
func fdCheckSelfWriteUPN(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("SELF ACEs are not in BloodHound data")
	}
	var out []model.AffectedObject
	for _, ou := range data.OUs {
		for _, a := range ou.InheritableACEs {
			scope := strings.ToLower(a.InheritedObjectType)
			if scope != "" && scope != "user" && scope != "computer" && scope != "inetorgperson" {
				continue
			}
			if right := fdSelfUPNRight(a); right != "" {
				label := "all objects"
				if scope != "" {
					label = a.InheritedObjectType + " objects"
				}
				out = append(out, model.AffectedObject{Type: "ou", DN: ou.DN,
					DisplayName: fmt.Sprintf("OU %s: SELF has %s on %s inside it", fdShortDN(ou.DN), right, label)})
				break
			}
		}
	}
	objectACLs := false
	for _, o := range data.ACLs {
		if o.ObjectType != "user" && o.ObjectType != "computer" {
			continue
		}
		objectACLs = true
		for _, a := range o.ACEs {
			if right := fdSelfUPNRight(a); right != "" {
				out = append(out, model.AffectedObject{Type: o.ObjectType, DN: o.ObjectDN,
					DisplayName: fmt.Sprintf("%s: SELF has %s", fdShortDN(o.ObjectDN), right)})
				break
			}
		}
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if !hasOUs(data) {
		return notEvaluable("OU permissions not collected")
	}
	if covKnown(data) && !data.Coverage.AllACLs {
		return notEvaluable("per-account permissions not collected (use --all-acls); no OU-level SELF grant found")
	}
	if !objectACLs && !covKnown(data) {
		return notEvaluable("account permissions not collected")
	}
	return secure()
}

// fdSPNHost returns the lower-cased host of an SPN ("cifs/fs01.corp.local:445" ->
// "fs01.corp.local") and its service class.
func fdSPNHost(spn string) (class, host string) {
	class, rest, ok := strings.Cut(spn, "/")
	if !ok {
		return "", ""
	}
	host, _, _ = strings.Cut(rest, "/")
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	return strings.ToLower(class), strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// fdCheckGhostSPNs: HOST/ or CIFS/ SPNs on computer accounts whose host name matches no
// computer in the domain while sitting in the domain's DNS namespace. Such names may have no
// DNS record; any user can usually register one in AD-integrated DNS and, where SMB signing
// is not required, reflect Kerberos authentication back to the host (Ghost SPN,
// CVE-2025-58726). DNS records are not collected, so these are candidates only.
func fdCheckGhostSPNs(data *model.ScanData) model.CheckResult {
	if len(data.Computers) == 0 {
		return notEvaluable("computers not collected")
	}
	fqdn, netbios := "", ""
	if data.Domain != nil {
		fqdn, netbios = strings.ToLower(data.Domain.FQDN), strings.ToLower(data.Domain.NetBIOS)
	}
	if fqdn == "" {
		return notEvaluable("domain DNS name not collected")
	}
	short, full := map[string]bool{fqdn: true}, map[string]bool{fqdn: true}
	if netbios != "" {
		short[netbios] = true
	}
	addHost := func(name, dns string) {
		n := strings.TrimSuffix(strings.ToLower(name), "$")
		if n != "" {
			short[n] = true
			full[n+"."+fqdn] = true
		}
		if d := strings.TrimSuffix(strings.ToLower(dns), "."); d != "" {
			full[d] = true
			short[strings.SplitN(d, ".", 2)[0]] = true
		}
	}
	for _, c := range data.Computers {
		addHost(c.Name, c.DNSHostName)
	}
	for _, dc := range data.DCs {
		addHost("", dc.Hostname)
	}
	var out []model.AffectedObject
	for _, c := range data.Computers {
		var ghosts []string
		seen := map[string]bool{}
		for _, spn := range c.SPNs {
			class, host := fdSPNHost(spn)
			if (class != "host" && class != "cifs") || host == "" || seen[host] {
				continue
			}
			unknown := false
			if !strings.Contains(host, ".") {
				unknown = !short[host]
			} else if strings.HasSuffix(host, "."+fqdn) {
				unknown = !full[host]
			}
			if unknown {
				seen[host] = true
				ghosts = append(ghosts, spn)
			}
		}
		if len(ghosts) > 0 {
			sort.Strings(ghosts)
			out = append(out, computerObjText(c, fmt.Sprintf("%s: SPN host matches no computer, may be a ghost SPN: %s", c.Name, strings.Join(ghosts, ", "))))
		}
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}

func computerObjText(c model.Computer, text string) model.AffectedObject {
	o := computerObj(c)
	o.DisplayName = text
	return o
}

// fdCheckDeletedObjectsReadable: non-Tier-0 principals can list or read the Deleted Objects
// container, exposing deleted (and, with the Recycle Bin, almost complete) objects.
func fdCheckDeletedObjectsReadable(data *model.ScanData) model.CheckResult {
	if data.DeletedObjectsACL == nil {
		return notEvaluable("the Deleted Objects container permissions were not readable; by default Windows hides them from administrators too, so check on a DC as SYSTEM: psexec -s dsacls \"CN=Deleted Objects,<domain DN>\"")
	}
	priv := privilegedSIDs(data)
	d := data.DeletedObjectsACL
	var out []model.AffectedObject
	seen := map[string]bool{}
	for _, a := range d.ACEs {
		if !a.IsAllow || seen[a.PrincipalSID] || !untrustedPrincipal(a.PrincipalSID, priv) {
			continue
		}
		m := a.AccessMask
		if m&(0x10000000|0x80000000|0x40000|0x80000|0x10|0x4) == 0 {
			continue
		}
		seen[a.PrincipalSID] = true
		name := a.PrincipalName
		if name == "" {
			name = acl.WellKnownSIDName(a.PrincipalSID)
		}
		out = append(out, model.AffectedObject{ID: a.PrincipalSID, Type: "container", DN: d.ObjectDN,
			DisplayName: fmt.Sprintf("%s: %s on Deleted Objects", name, strings.Join(acl.AccessMaskNames(m), "|"))})
	}
	if d.OwnerSID != "" && untrustedPrincipal(d.OwnerSID, priv) && !seen[d.OwnerSID] {
		out = append(out, model.AffectedObject{ID: d.OwnerSID, Type: "container", DN: d.ObjectDN,
			DisplayName: ownerDisplayName(*d) + " owns Deleted Objects"})
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}
