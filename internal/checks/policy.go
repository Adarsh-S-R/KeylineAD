package checks

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	registerPolicyChecks()
}

func registerPolicyChecks() {

	// LDAP Signing Not Required on Domain Controllers. Each DC is judged by what kad read for
	// it: the unsigned NTLM bind probe (only with --insecure-ldap) or the DC's LDAPServerIntegrity
	// registry value, else the winning GPO that sets the value for that DC. A DC that none of
	// these decides keeps the rule from saying Secure.
	Registry["kad-auth-012"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		perDC, scoped := dcEffectiveGPOs(data)
		// Without link options only GPOs linked to the Domain Controllers OU (then the domain
		// root) can set this for DCs; a GPO linked to some other OU says nothing about them.
		var fallback *model.GPO
		fallbackKnown := false
		if !scoped {
			gpos, known := r1DCLinkedGPOs(data)
			fallbackKnown = known
			for i := range gpos {
				if gpos[i].LDAPServerIntegrity != 0 {
					fallback = &gpos[i]
					break
				}
			}
		}
		var undecided []string
		fallbackFlagged := false
		nReal := 0
		for i, dc := range data.DCs {
			if dc.IsEntraKerberos() {
				continue
			}
			nReal++
			if dc.LDAPSigningEnforced != nil {
				if !*dc.LDAPSigningEnforced {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
				continue
			}
			decided := false
			if scoped {
				for _, gpo := range perDC[i] {
					if gpo.LDAPServerIntegrity == 0 {
						continue
					}
					decided = true
					if gpo.LDAPServerIntegrity < 2 {
						affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (" + gpo.Name + ")", DN: dc.DN})
					}
					break
				}
			} else if fallback != nil {
				decided = true
				if fallback.LDAPServerIntegrity < 2 && !fallbackFlagged {
					fallbackFlagged = true
					affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: fallback.Name + " (LDAPServerIntegrity=1)", DN: fallback.DN})
				}
			}
			if !decided {
				name := dc.Hostname
				if name == "" {
					name = dc.DN
				}
				undecided = append(undecided, name)
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if nReal == 0 {
			return notEvaluable("no domain controllers collected")
		}
		if len(undecided) == 0 {
			return secure()
		}
		sort.Strings(undecided)
		how := "no GPO linked to it sets LDAPServerIntegrity"
		if !scoped && !fallbackKnown {
			how = "GPO link data for the Domain Controllers OU was not read"
		}
		return notEvaluable(fmt.Sprintf("LDAP signing not read on %s: the unsigned bind probe runs only with --profile full and --insecure-ldap, the DC's LDAPServerIntegrity registry value was not read, and %s", strings.Join(undecided, ", "), how))
	}

	// LDAP Channel Binding Not Enforced
	Registry["kad-auth-013"] = checkChannelBinding

	// SMB Signing Not Enforced on Domain Controllers
	Registry["kad-cfg-007"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.SMBSigningRequired != nil {
				probed = true
				if !*dc.SMBSigningRequired {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if probed {
			// A DC the probe did not read is decided by the GPO that wins for it, as below.
			decided := map[string]bool{}
			if _, ok := dcEffectiveGPOs(data); !ok && smbSigningRequiredByGPO(data) {
				for _, dc := range data.DCs {
					decided[dc.Hostname+"|"+dc.DN] = true
				}
			}
			if perDC, ok := dcEffectiveGPOs(data); ok {
				for i, dc := range data.DCs {
					if dc.SMBSigningRequired != nil || dc.IsEntraKerberos() {
						continue
					}
					on, from, set := gposcope.Winning(perDC[i], smbSigningSetting)
					decided[dc.Hostname+"|"+dc.DN] = set
					if set && !on {
						affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DN: dc.DN,
							DisplayName: dc.Hostname + " (GPO " + from.Name + " turns SMB signing off)"})
					}
				}
			}
			if len(affected) > 0 {
				return vulnerable(len(affected), affected...)
			}
			return secureOnReadDCs(data, "SMB signing", func(dc model.DomainController) bool {
				return dc.SMBSigningRequired != nil || decided[dc.Hostname+"|"+dc.DN]
			})
		}
		// Without a probe, the GPO that wins for each DC decides: a higher-precedence GPO that
		// turns signing off beats a lower one (often the Default Domain Controllers Policy) that
		// turns it on.
		if perDC, ok := dcEffectiveGPOs(data); ok {
			all := len(model.RealDCs(data.DCs)) > 0
			for i, dc := range data.DCs {
				if dc.IsEntraKerberos() {
					continue // not a host: it has no SMB server and applies no GPO
				}
				on, from, set := gposcope.Winning(perDC[i], smbSigningSetting)
				if set && !on {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DN: dc.DN,
						DisplayName: dc.Hostname + " (GPO " + from.Name + " turns SMB signing off)"})
				}
				all = all && set && on
			}
			if len(affected) > 0 {
				return vulnerable(len(affected), affected...)
			}
			if all {
				return secure()
			}
			return notEvaluable("SMB signing requires DC probe, or a GPO linked to every DC that requires it")
		}
		for _, gpo := range appliedGPOs(data) {
			if on, set := smbSigningSetting(gpo); set && !on {
				return notEvaluable("SMB signing: a GPO turns SMB signing off, and GPO link order was not collected")
			}
		}
		if smbSigningRequiredByGPO(data) {
			return secure()
		}
		return notEvaluable("SMB signing requires DC probe or GPO/SYSVOL data")
	}

	// SMBv1 Enabled on Domain Controllers
	Registry["kad-cfg-008"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.SupportsSMB1 != nil {
				probed = true
				if *dc.SupportsSMB1 {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if !probed {
			return notEvaluable("SMBv1 probe not run")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secureOnReadDCs(data, "SMBv1 support", func(dc model.DomainController) bool { return dc.SupportsSMB1 != nil })
	}

	// Print Spooler Running on Domain Controllers
	Registry["kad-cfg-002"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.SpoolerRunning != nil {
				probed = true
				if *dc.SpoolerRunning {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if !probed {
			return notEvaluable("Spooler RPC probe not run")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secureOnReadDCs(data, "Print Spooler state", func(dc model.DomainController) bool { return dc.SpoolerRunning != nil })
	}

	// WebClient (WebDAV) Service Running on Domain Controllers
	Registry["kad-cfg-016"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.WebClientRunning != nil {
				probed = true
				if *dc.WebClientRunning {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if !probed {
			return notEvaluable("WebClient probe not run")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secureOnReadDCs(data, "WebClient state", func(dc model.DomainController) bool { return dc.WebClientRunning != nil })
	}

	// Group Policy Preferences Password in SYSVOL (cpassword) (GPP cpassword or SYSVOL scripts)
	Registry["kad-cfg-001"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GPOs) == 0 {
			return notEvaluable("GPOs not collected")
		}
		var affected []model.AffectedObject
		parsed := false
		for _, gpo := range data.GPOs {
			if gpo.PasswordPolicy != nil || gpo.LockoutPolicy != nil || len(gpo.SecurityOptions) > 0 || len(gpo.RegistrySettings) > 0 ||
				len(gpo.PrivilegeRights) > 0 || gpo.HasCpassword || len(gpo.OrphanedGPPPasswordFiles) > 0 || len(gpo.SysvolScriptPasswordFiles) > 0 {
				parsed = true
			}
			if gpo.HasCpassword || len(gpo.OrphanedGPPPasswordFiles) > 0 || len(gpo.SysvolScriptPasswordFiles) > 0 {
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: gpo.Name, DN: gpo.DN})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		// With a Coverage record, SYSVOL having been read is enough (a SYSVOL with no
		// GptTmpl.inf files is still a clean SYSVOL); older data falls back to "something parsed".
		if covKnown(data) {
			if !data.Coverage.Sysvol {
				return notEvaluable(sysvolReason)
			}
			if data.Coverage.SysvolPolicyCut || data.Coverage.SysvolScriptCut || data.Coverage.SysvolListingCut {
				return notEvaluable(sysvolCutReason(data))
			}
			return secure()
		}
		if !parsed {
			return notEvaluable("SYSVOL GPO files not collected")
		}
		return secure()
	}

	// Weak Minimum Password Length (Below 14). The domain root's minPwdLength is the
	// policy in force (always collected over LDAP); GPOs are only a fallback for SYSVOL-only
	// data. PSOs with a shorter minimum weaken the policy for their targets and are listed too.
	Registry["kad-cfg-003"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		decided := false
		if data.Domain != nil && data.Domain.PasswordPolicy != nil {
			decided = true
			if n := data.Domain.PasswordPolicy.MinLength; n < 14 {
				obj := r1DomainObj(data)
				obj.DisplayName += fmt.Sprintf(" (minPwdLength = %d)", n)
				affected = append(affected, obj)
			}
		} else {
			// Highest-precedence domain-linked GPO that sets MinimumPasswordLength wins; a GPO
			// that sets only other [System Access] keys carries MinLength 0 and must not decide.
			var first, winner *model.GPO
			gpos := domainPolicyGPOs(data)
			if !data.GPLinkScopeCollected {
				gpos = linkedOrAll(data.DomainGPLinks, gpos)
			}
			unordered := !data.GPLinkScopeCollected && len(data.DomainGPLinks) == 0 && minLengthsDisagree(gpos)
			for i := range gpos {
				if gpos[i].PasswordPolicy == nil {
					continue
				}
				if first == nil {
					first = &gpos[i]
				}
				if gpos[i].PasswordPolicy.MinLength > 0 {
					winner = &gpos[i]
					break
				}
			}
			switch {
			case unordered:
				return notEvaluable("the GPOs set different minimum password lengths, and without link data it is not known which one applies to the domain")
			case winner != nil:
				decided = true
				if winner.PasswordPolicy.MinLength < 14 {
					affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: fmt.Sprintf("%s (MinimumPasswordLength = %d)", winner.Name, winner.PasswordPolicy.MinLength), DN: winner.DN})
				}
			case first != nil:
				decided = true
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: first.Name + " (MinimumPasswordLength 0 or not set)", DN: first.DN})
			}
		}
		for _, f := range data.FGPPs {
			if len(f.AppliesTo) > 0 && f.MinLength < 14 {
				affected = append(affected, model.AffectedObject{Type: "fgpp", DisplayName: fmt.Sprintf("%s (PSO minimum length %d)", f.Name, f.MinLength), DN: f.DN})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !decided {
			return notEvaluable("domain password policy not collected")
		}
		if why := psosUnread(data); why != "" {
			return notEvaluable("the domain policy requires at least 14 characters, but " + why)
		}
		return secure()
	}

	// Reversible Encryption Enabled in Password Policy: domain root pwdProperties bit 0x10
	// (DOMAIN_PASSWORD_STORE_CLEARTEXT), PSOs with msDS-PasswordReversibleEncryptionEnabled,
	// and (SYSVOL-only data) a domain-linked GPO with ClearTextPassword = 1.
	Registry["kad-cfg-012"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		decided := false
		if data.Domain != nil && data.Domain.PasswordPolicy != nil {
			decided = true
			if data.Domain.PasswordPolicy.ReversibleEncryption {
				obj := r1DomainObj(data)
				obj.DisplayName += " (pwdProperties: store passwords using reversible encryption)"
				affected = append(affected, obj)
			}
		} else {
			for _, gpo := range accountPolicyGPOs(data) {
				if gpo.PasswordPolicy == nil {
					continue
				}
				decided = true
				if gpo.PasswordPolicy.ReversibleEncryption {
					affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: gpo.Name + " (ClearTextPassword = 1)", DN: gpo.DN})
					break
				}
			}
		}
		for _, f := range data.FGPPs {
			if f.ReversibleEncryption && len(f.AppliesTo) > 0 {
				affected = append(affected, model.AffectedObject{Type: "fgpp", DisplayName: f.Name + " (PSO enables reversible encryption)", DN: f.DN})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !decided {
			return notEvaluable("domain password policy not collected")
		}
		if why := psosUnread(data); why != "" {
			return notEvaluable("the domain policy does not store reversible passwords, but " + why)
		}
		return secure()
	}

	// GPOs Writable by Non-Privileged Principals: a non-Tier-0 principal that can edit a GPO (GenericAll,
	// GenericWrite, write-all-properties - GPMC's "Edit settings" -, WriteDacl/WriteOwner, or a
	// write to gPCFileSysPath) can run code on everything the GPO applies to.
	Registry["kad-cfg-014"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GPOs) == 0 {
			return notEvaluable("GPOs not collected")
		}
		privOn := privilegedSIDsOn(data)
		var affected []model.AffectedObject
		anyACL := false
		for _, gpo := range data.GPOs {
			if len(gpo.ACEs) > 0 {
				anyACL = true
			}
			priv := privOn(gpo.DN)
			var who []string
			seen := map[string]bool{}
			for _, ace := range gpo.ACEs {
				if !ace.IsAllow || ace.InheritOnly || seen[ace.PrincipalSID] {
					continue
				}
				if !untrustedPrincipal(ace.PrincipalSID, priv) || strings.HasSuffix(ace.PrincipalSID, "-520") { // Group Policy Creator Owners
					continue
				}
				if !acl.IsHighPrivilege(ace.AccessMask, ace.ObjectType) {
					continue
				}
				seen[ace.PrincipalSID] = true
				name := ace.PrincipalName
				if name == "" {
					name = r1MemberName(data, ace.PrincipalSID)
				}
				who = append(who, name)
			}
			// The owner can rewrite the permissions, unless OWNER RIGHTS entries take that away.
			if o := gpo.OwnerSID; o != "" && !seen[o] && untrustedPrincipal(o, priv) {
				if access := acl.EffectiveOwnerAccess("gpo", gpo.ACEs, false, false); access.Implicit || ownerGrantsControl(access.Limited) {
					who = append(who, r1MemberName(data, o)+" (owner)")
				}
			}
			if len(who) > 0 {
				affected = append(affected, model.AffectedObject{ID: gpo.GUID, Type: "gpo", DisplayName: gpo.Name + " <- " + strings.Join(who, ", "), DN: gpo.DN})
			}
		}
		if !anyACL {
			return notEvaluable("GPO ACLs not collected")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// Insecure dSHeuristics Value, read position by position (1-based):
	//   7  fLDAPBlockAnonOps: '2' lets anonymous users run LDAP operations beyond rootDSE;
	//   8  fAllowAnonNSPI: '1' allows anonymous NSPI (address book) enumeration;
	//   16 dwAdminSDExMask: non-'0' removes operator groups from AdminSDHolder protection;
	//   21 DoNotVerifyUPNAndOrSPNUniqueness: non-'0' allows duplicate UPNs/SPNs.
	Registry["kad-cfg-009"] = func(data *model.ScanData) model.CheckResult {
		dsh := strings.TrimSpace(data.DSHeuristics)
		if !data.DSHeuristicsCollected && dsh == "" {
			return notEvaluable("dSHeuristics not collected")
		}
		var reasons []string
		at := func(pos int) byte {
			if len(dsh) >= pos {
				return dsh[pos-1]
			}
			return '0'
		}
		if at(7) == '2' {
			reasons = append(reasons, "anonymous LDAP operations allowed (char 7 = 2)")
		}
		if at(8) == '1' {
			reasons = append(reasons, "anonymous NSPI allowed (char 8 = 1)")
		}
		if c := at(16); c != '0' {
			reasons = append(reasons, "operator groups excluded from AdminSDHolder (char 16 = "+string(c)+")")
		}
		if c := at(21); c != '0' {
			reasons = append(reasons, "UPN/SPN uniqueness checks disabled (char 21 = "+string(c)+")")
		}
		if len(reasons) == 0 {
			return secure()
		}
		return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: "dSHeuristics=" + dsh + ": " + strings.Join(reasons, "; ")})
	}
}

// smbSigningRequiredByGPO answers for DCs when GPO link options were not collected: a GPO that
// reaches them requires signing and none turns it off. Without link lists any applied GPO counts.
func smbSigningRequiredByGPO(data *model.ScanData) bool {
	reaching, known := r1DCLinkedGPOs(data)
	if !known {
		reaching = appliedGPOs(data)
	}
	on := func(want bool) func(model.GPO) bool {
		return func(g model.GPO) bool {
			v, set := smbSigningSetting(g)
			return set && v == want
		}
	}
	return slices.ContainsFunc(reaching, on(true)) && !slices.ContainsFunc(appliedGPOs(data), on(false))
}

// r1DCLinkedGPOs returns, without link options, the GPOs linked to OU=Domain Controllers
// (in link order) followed by those linked to the domain root. known=false when neither link
// list was collected.
func r1DCLinkedGPOs(data *model.ScanData) (gpos []model.GPO, known bool) {
	byGUID := map[string]model.GPO{}
	for _, g := range data.GPOs {
		byGUID[normGUID(g.GUID)] = g
	}
	seen := map[string]bool{}
	add := func(guid string) {
		k := normGUID(guid)
		if g, ok := byGUID[k]; ok && !seen[k] && gposcope.ComputerEnabled(g) {
			seen[k] = true
			gpos = append(gpos, g)
		}
	}
	for _, ou := range data.OUs {
		if !strings.HasPrefix(strings.ToLower(ou.DN), "ou=domain controllers,") {
			continue
		}
		known = true
		if ou.GPLinks != nil {
			links := append([]model.GPLink(nil), ou.GPLinks...)
			sort.SliceStable(links, func(i, j int) bool { return links[i].Order < links[j].Order })
			for _, l := range links {
				if !l.Disabled {
					add(l.GUID)
				}
			}
			continue
		}
		for _, g := range ou.LinkedGPOs {
			add(g)
		}
	}
	if len(data.DomainGPLinks) > 0 {
		known = true
		for _, l := range data.DomainGPLinks {
			if !l.Disabled {
				add(l.GUID)
			}
		}
	}
	return gpos, known
}

// smbSigningSetting reads "Microsoft network server: Digitally sign communications (always)"
// (LanmanServer RequireSecuritySignature) from a GPO: GptTmpl.inf first, then Registry.pol,
// then the SMBSigningRequired flag of data that kept only that. set=false when the GPO does
// not define it.
func smbSigningSetting(g model.GPO) (on, set bool) {
	const secKey = `MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature`
	for k, v := range g.SecurityOptions {
		if !strings.EqualFold(k, secKey) {
			continue
		}
		v = strings.TrimSpace(v)
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = strings.TrimSpace(v[i+1:])
		}
		switch strings.Trim(v, `"`) {
		case "1":
			return true, true
		case "0":
			return false, true
		}
	}
	if v, ok := gpoRegDWORD(g, `system\currentcontrolset\services\lanmanserver\parameters\requiresecuritysignature`); ok {
		return v != 0, true
	}
	if g.SMBSigningRequired {
		return true, true
	}
	return false, false
}

// linkedOrAll is the GPOs of the enabled links, highest precedence first, or all of them when the
// links are not known.
func linkedOrAll(links []model.GPLink, gpos []model.GPO) []model.GPO {
	if len(links) == 0 {
		return gpos
	}
	links = slices.Clone(links)
	slices.SortStableFunc(links, func(a, b model.GPLink) int { return a.Order - b.Order })
	var out []model.GPO
	for _, l := range links {
		if i := slices.IndexFunc(gpos, func(g model.GPO) bool { return normGUID(g.GUID) == normGUID(l.GUID) }); i >= 0 && !l.Disabled {
			out = append(out, gpos[i])
		}
	}
	return out
}

// accountPolicyGPOs is domainPolicyGPOs that also leaves out disabled links when only the links,
// not the rest of the scope, were collected.
func accountPolicyGPOs(data *model.ScanData) []model.GPO {
	if data.GPLinkScopeCollected {
		return domainPolicyGPOs(data)
	}
	return linkedOrAll(data.DomainGPLinks, domainPolicyGPOs(data))
}

// minLengthsDisagree reports whether some GPO sets a minimum length that passes and another one
// that does not.
func minLengthsDisagree(gpos []model.GPO) bool {
	var weak, strong bool
	for _, g := range gpos {
		if p := g.PasswordPolicy; p != nil && p.MinLength > 0 {
			weak, strong = weak || p.MinLength < 14, strong || p.MinLength >= 14
		}
	}
	return weak && strong
}
