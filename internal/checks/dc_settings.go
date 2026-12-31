package checks

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
)

// Registry settings of domain controllers that Group Policy can set. What the DC's own registry
// holds, where kad read it, beats the policy that wins on the DC.

const (
	lsaKey      = `System\CurrentControlSet\Control\Lsa\`
	servicesKey = `System\CurrentControlSet\Services\`
)

// policyNumber reads a number that a GPO gives the registry value HKLM\key, from its security
// options (GptTmpl.inf) or its Registry.pol.
func policyNumber(key string) func(model.GPO) (int, bool) {
	option, pol := r2SecOpt(`MACHINE\`+key), strings.ToLower(key)
	return func(g model.GPO) (int, bool) {
		if s, ok := option(g); ok {
			if n, err := strconv.Atoi(s); err == nil {
				return n, true
			}
		}
		v, ok := gpoRegDWORD(g, pol)
		return int(v), ok
	}
}

func securityOptionsRead(data *model.ScanData) bool {
	for _, g := range data.GPOs {
		if g.SecurityOptions != nil {
			return true
		}
	}
	return false
}

func otherOS(dc model.DomainController) bool {
	return dc.OperatingSystem != "" && !patchlevel.IsWindowsOS(dc.OperatingSystem)
}

// checkLMOnDCs decides NoLMHash and LmCompatibilityLevel for each DC. The Windows defaults are the
// safe ones, but a DC of which neither the registry nor a policy is known is not called safe.
func checkLMOnDCs(data *model.ScanData) model.CheckResult {
	noLM, level := policyNumber(lsaKey+"NoLMHash"), policyNumber(lsaKey+"LmCompatibilityLevel")
	weak := func(gpos []model.GPO, hashKnown, levelKnown bool) (why []string, hashSet, levelSet bool) {
		v, g, hashSet := gposcope.Winning(gpos, noLM)
		if hashSet && !hashKnown && v == 0 {
			why = append(why, "NoLMHash=0 by "+g.Name)
		}
		v, g, levelSet = gposcope.Winning(gpos, level)
		if levelSet && !levelKnown && v < 3 {
			why = append(why, fmt.Sprintf("LmCompatibilityLevel=%d by %s", v, g.Name))
		}
		return why, hashSet, levelSet
	}
	var affected []model.AffectedObject
	perDC, scoped := dcEffectiveGPOs(data)
	if !scoped {
		// Which GPO wins is not known. A weak one is reported by itself unless the DCs were read.
		applied := appliedGPOs(data)
		perDC = map[int][]model.GPO{}
		read := false
		for i, dc := range data.DCs {
			perDC[i] = applied
			read = read || dc.NoLMHash != nil || dc.LMCompatibilityLevel != nil
		}
		for _, g := range applied {
			if why, _, _ := weak([]model.GPO{g}, false, false); len(why) > 0 && !read {
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + " (" + strings.Join(why, ", ") + ")", DN: g.DN})
			}
		}
		if len(data.DCs) == 0 && len(affected) == 0 {
			if _, hashSet, levelSet := weak(applied, true, true); hashSet && levelSet {
				return secure()
			}
			return notEvaluable("no domain controller collected and no GPO sets both NoLMHash and LmCompatibilityLevel")
		}
	}
	unread := map[string][]string{} // what is missing -> DCs
	var other []string
	for i, dc := range data.DCs {
		if dc.IsEntraKerberos() {
			continue
		}
		if otherOS(dc) {
			other = append(other, dc.Hostname+" ("+dc.OperatingSystem+")")
			continue
		}
		hashKnown, levelKnown := dc.NoLMHash != nil, dc.LMCompatibilityLevel != nil || dc.LMCompatibilityRead
		var why []string
		if hashKnown && !*dc.NoLMHash {
			why = append(why, "NoLMHash=0 in its registry")
		}
		if dc.LMCompatibilityLevel != nil && *dc.LMCompatibilityLevel < 3 {
			why = append(why, fmt.Sprintf("LmCompatibilityLevel=%d in its registry", *dc.LMCompatibilityLevel))
		}
		byPolicy, hashSet, levelSet := weak(perDC[i], hashKnown, levelKnown)
		if scoped {
			why = append(why, byPolicy...)
		}
		if len(why) > 0 {
			affected = append(affected, fpDCObj(dc, strings.Join(why, ", ")))
			continue
		}
		var missing []string
		if !hashKnown && !hashSet {
			missing = append(missing, "NoLMHash")
		}
		if !levelKnown && !levelSet {
			missing = append(missing, "LmCompatibilityLevel")
		}
		if len(missing) > 0 {
			k := strings.Join(missing, " and ")
			unread[k] = append(unread[k], dc.Hostname)
		}
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	var reasons []string
	for _, k := range sortedKeys(unread) {
		sort.Strings(unread[k])
		s := k + " not read from " + strings.Join(unread[k], ", ")
		if securityOptionsRead(data) {
			s += ", and no GPO that was read sets it there"
		} else {
			s += ", and no GPO security settings were read"
		}
		reasons = append(reasons, s)
	}
	if len(reasons) > 0 {
		reasons = append(reasons, "The Windows defaults are safe, but the registry can hold something else: set both in a GPO for the domain controllers, or rescan with --profile full and an administrator account")
	}
	if len(other) > 0 {
		sort.Strings(other)
		reasons = append(reasons, strings.Join(other, ", ")+" is not Windows, so neither the Windows default nor a GPO says what it does; on Samba check 'lanman auth' in smb.conf")
	}
	if len(reasons) > 0 {
		return notEvaluable(strings.Join(reasons, ". "))
	}
	return secure()
}

// checkChannelBinding decides each DC by what it did with an NTLM bind over LDAPS, else by the
// policy that wins on it. Only "Always" (2) refuses a relayed bind: with "When supported" (1), the
// default since Windows Server 2025, a client that sends no token is let in.
func checkChannelBinding(data *model.ScanData) model.CheckResult {
	perDC, _ := dcEffectiveGPOs(data)
	var affected []model.AffectedObject
	known, probed := map[string]bool{}, false
	for i, dc := range data.DCs {
		if dc.LDAPSChannelBinding != nil {
			probed = true
			if !*dc.LDAPSChannelBinding {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
			}
			continue
		}
		if dc.IsEntraKerberos() || otherOS(dc) {
			continue
		}
		v, g, set := gposcope.Winning(perDC[i], policyNumber(servicesKey+`NTDS\Parameters\LdapEnforceChannelBinding`))
		if !set {
			continue
		}
		known[dc.Hostname+"|"+dc.DN] = true
		if v < 2 {
			mode := "never"
			if v == 1 {
				mode = "when supported"
			}
			affected = append(affected, fpDCObj(dc, fmt.Sprintf("LdapEnforceChannelBinding %d, %s, set by %s", v, mode, g.Name)))
		}
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	if !probed && len(known) == 0 {
		return notProbed(data, "LDAPS channel binding", "LDAPS on port 636 gave no clear answer, and no GPO that was read sets it on the DCs", "requires probe (--profile full) or a GPO that sets it on the DCs")
	}
	return secureOnReadDCs(data, "LDAPS channel binding", func(dc model.DomainController) bool {
		return dc.LDAPSChannelBinding != nil || known[dc.Hostname+"|"+dc.DN]
	})
}

// checkNetlogonSecureChannel reports DCs that do not enforce secure RPC on the Netlogon channel, and
// policies that exempt accounts from it. The February 2021 update enforces it whatever
// FullSecureChannelProtection says, but the accounts that "Domain controller: Allow vulnerable
// Netlogon secure channel connections" allows stay exempt on every patch level.
func checkNetlogonSecureChannel(data *model.ScanData) model.CheckResult {
	probed := false
	var affected []model.AffectedObject
	for _, dc := range data.DCs {
		if dc.ZerologonEnforced == nil {
			continue
		}
		probed = true
		if !*dc.ZerologonEnforced {
			affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
		}
	}
	list := func(g model.GPO) (string, bool) {
		if v, ok := r2SecOpt(`MACHINE\` + servicesKey + `Netlogon\Parameters\VulnerableChannelAllowList`)(g); ok {
			return v, true
		}
		v, ok := g.RegistrySettings[strings.ToLower(servicesKey+`Netlogon\Parameters\VulnerableChannelAllowList`)].(string)
		return v, ok
	}
	where, gpos := map[string][]string{}, map[string]model.GPO{} // by GPO GUID
	if perDC, scoped := dcEffectiveGPOs(data); scoped {
		for i, dc := range data.DCs {
			if dc.IsEntraKerberos() {
				continue
			}
			if v, g, set := gposcope.Winning(perDC[i], list); set && len(sddlAllowed(data, v)) > 0 {
				where[g.GUID], gpos[g.GUID] = append(where[g.GUID], dc.Hostname), g
			}
		}
	} else {
		for _, g := range appliedGPOs(data) {
			if v, set := list(g); set && len(sddlAllowed(data, v)) > 0 {
				gpos[g.GUID] = g
			}
		}
	}
	for _, guid := range sortedKeys(gpos) {
		g := gpos[guid]
		v, _ := list(g)
		text := g.Name + " exempts " + r1Join(sddlAllowed(data, v), 5) + " from secure RPC"
		if dcs := where[guid]; len(dcs) > 0 {
			sort.Strings(dcs)
			text += " on " + r1Join(dcs, 5)
		}
		affected = append(affected, model.AffectedObject{ID: g.GUID, Type: "gpo", DisplayName: text, DN: g.DN})
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	if !probed {
		return notProbed(data, "FullSecureChannelProtection", registryDenied, "requires DC registry probe (--profile full)")
	}
	if covKnown(data) && !securityOptionsRead(data) {
		return notEvaluable("the DCs enforce secure RPC, but no GPO security settings were read, so accounts that a policy exempts are not known")
	}
	return secureOnReadDCs(data, "FullSecureChannelProtection", func(dc model.DomainController) bool { return dc.ZerologonEnforced != nil })
}

// sddlAliases are the SDDL names of the principals a policy editor writes by alias, not by SID.
var sddlAliases = map[string]string{"WD": "S-1-1-0", "AN": "S-1-5-7", "AU": "S-1-5-11", "IU": "S-1-5-4", "NU": "S-1-5-2",
	"SY": "S-1-5-18", "LS": "S-1-5-19", "NS": "S-1-5-20", "ED": "S-1-5-9", "BA": "S-1-5-32-544", "BU": "S-1-5-32-545",
	"BG": "S-1-5-32-546", "PU": "S-1-5-32-547", "AO": "S-1-5-32-548", "SO": "S-1-5-32-549", "PO": "S-1-5-32-550",
	"BO": "S-1-5-32-551", "RU": "S-1-5-32-554", "LA": "-500", "LG": "-501", "DA": "-512", "DU": "-513", "DG": "-514",
	"DC": "-515", "DD": "-516", "CA": "-517", "RO": "-498", "SA": "-518", "EA": "-519", "PA": "-520"}

// sddlAllowed names the principals that the DACL of a security descriptor in SDDL form allows
// something, less those it denies.
func sddlAllowed(data *model.ScanData, sddl string) []string {
	i := strings.Index(sddl, "D:")
	if i < 0 {
		return nil
	}
	dacl, _, _ := strings.Cut(sddl[i:], ")S:") // the SACL follows
	allowed, denied := map[string]bool{}, map[string]bool{}
	for _, ace := range strings.Split(dacl, "(")[1:] {
		ace, _, _ = strings.Cut(ace, ")")
		f := strings.Split(ace, ";")
		if len(f) < 6 {
			continue
		}
		sid := strings.ToUpper(strings.TrimSpace(f[5]))
		if s := sddlAliases[sid]; strings.HasPrefix(s, "S-") {
			sid = s
		} else if s != "" && data.Domain != nil && data.Domain.SID != "" {
			sid = data.Domain.SID + s
		}
		switch f[0] {
		case "A", "OA":
			allowed[sid] = true
		case "D", "OD":
			denied[sid] = true
		}
	}
	var out []string
	for sid := range allowed {
		if !denied[sid] {
			out = append(out, r1MemberName(data, sid))
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
