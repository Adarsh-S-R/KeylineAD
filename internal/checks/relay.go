package checks

import (
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/relay"
)

func init() {
	// Authentication Coercion RPC Interfaces Reachable on Domain Controllers:
	// from the safe coercion probe (--profile full). Any authenticated user can
	// make such a DC authenticate to an attacker (PetitPotam, PrinterBug,
	// DFSCoerce, ShadowCoerce, CheeseOunce) and relay it.
	Registry["kad-cfg-047"] = func(data *model.ScanData) model.CheckResult {
		probed := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.Coercion == nil {
				continue
			}
			probed = true
			if len(dc.Coercion.Protocols) > 0 {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc",
					DisplayName: dc.Hostname + " (" + strings.Join(dc.Coercion.Protocols, ", ") + ")", DN: dc.DN})
			}
		}
		if !probed {
			return notEvaluable("coercion RPC probe not run (use --profile full)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "coercion RPC interfaces", func(dc model.DomainController) bool { return dc.Coercion != nil })
		}
		return vulnerable(len(affected), affected...)
	}

	// NTLM Coerce-and-Relay Paths to Computer Takeover: one affected object per
	// computer that any authenticated user can take over, naming each relay.
	Registry["kad-cfg-048"] = func(data *model.ScanData) model.CheckResult {
		res := relay.Analyze(data)
		paths := res.Paths
		if !res.Evaluated && len(res.Gaps) == 0 {
			return notEvaluable("relay signals not collected (SMB/LDAP signing, LDAPS channel binding or CA enrollment probes need --profile full; member hosts need --sweep-hosts)")
		}
		byTarget := map[string][]string{}
		obj := map[string]model.AffectedObject{}
		for _, p := range paths {
			key := p.TargetSID
			kind := strings.TrimPrefix(p.Kind, "CoerceAndRelayNTLMTo")
			byTarget[key] = append(byTarget[key], kind+" via "+strings.Join(p.RelayTo, "/"))
			typ := "computer"
			if p.TargetIsDC {
				typ = "dc"
			}
			obj[key] = model.AffectedObject{ID: p.TargetSID, Type: typ, DN: p.TargetDN, DisplayName: p.TargetName}
		}
		if len(obj) == 0 {
			if len(res.Gaps) > 0 {
				// A path may exist where a needed signal is missing: not Secure.
				return notEvaluable(strings.Join(res.Gaps, "; "))
			}
			return secure()
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := obj[keys[i]], obj[keys[j]]
			if (a.Type == "dc") != (b.Type == "dc") {
				return a.Type == "dc" // DCs first: those paths reach Tier 0
			}
			if a.DisplayName != b.DisplayName {
				return a.DisplayName < b.DisplayName
			}
			return keys[i] < keys[j]
		})
		var affected []model.AffectedObject
		for _, k := range keys {
			o := obj[k]
			o.DisplayName += " (" + strings.Join(byTarget[k], "; ") + ")"
			affected = append(affected, o)
		}
		return vulnerable(len(affected), affected...)
	}
}
