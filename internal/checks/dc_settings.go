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
		if dc.AzureADKerberos {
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

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
