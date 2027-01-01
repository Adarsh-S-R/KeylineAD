package checks

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-dir-024"] = checkDCInDMZ
	Registry["kad-dir-026"] = checkSysvolHealth
	Registry["kad-dir-030"] = checkReplication
	Registry["kad-cfg-026"] = checkWSUSPinning
}

// AD does not record which network is a DMZ: the sites that are one come from --dmz-sites.
func checkDCInDMZ(data *model.ScanData) model.CheckResult {
	if len(data.DMZSites) == 0 {
		return notEvaluable("AD does not record which sites are a DMZ: name them with --dmz-sites")
	}
	if !data.ADSitesCollected {
		return notEvaluable("AD sites not collected")
	}
	siteOf := map[string]string{}
	known := map[string]bool{}
	for _, s := range data.ADSites {
		known[strings.ToLower(s.Name)] = true
		for _, dn := range s.DCDNs {
			siteOf[strings.ToLower(dn)] = s.Name
		}
	}
	dmz := map[string]bool{}
	for _, name := range data.DMZSites {
		k := strings.ToLower(strings.TrimSpace(name))
		if !known[k] {
			return notEvaluable("no AD site is named " + name)
		}
		dmz[k] = true
	}
	var affected []model.AffectedObject
	for _, dc := range model.RealDCs(data.DCs) {
		if site := siteOf[strings.ToLower(dc.DN)]; !dc.IsRODC && dmz[strings.ToLower(site)] {
			affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DN: dc.DN,
				DisplayName: dcName(dc) + " (writable DC in site " + site + ")"})
		}
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	if len(model.RealDCs(data.DCs)) == 0 {
		return notEvaluable("no domain controllers collected")
	}
	return secureOnReadDCs(data, "AD site", func(dc model.DomainController) bool {
		return dc.IsRODC || siteOf[strings.ToLower(dc.DN)] != ""
	})
}

func checkReplication(data *model.ScanData) model.CheckResult {
	var affected []model.AffectedObject
	read := false
	for _, dc := range model.RealDCs(data.DCs) {
		if !dc.ReplRead {
			continue
		}
		read = true
		var failing []string
		for _, n := range dc.ReplNeighbors {
			if n.Failures > 0 {
				failing = append(failing, fmt.Sprintf("%s from %s: error %d, %d times in a row", n.NC, n.Source, n.LastResult, n.Failures))
			}
		}
		if len(failing) > 0 {
			sort.Strings(failing)
			affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DN: dc.DN,
				DisplayName: dcName(dc) + " (" + r1Join(failing, 3) + ")"})
		}
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	if !read {
		return notProbed(data, "Replication status", "no DC returned its replication partners to the scan account", "requires --profile full")
	}
	return secureOnReadDCs(data, "Replication status", func(dc model.DomainController) bool { return dc.ReplRead })
}

// checkSysvolHealth compares the version of each GPO's files between the DCs' SYSVOL copies.
func checkSysvolHealth(data *model.ScanData) model.CheckResult {
	var affected []model.AffectedObject
	read, found := false, false
	dcs := model.RealDCs(data.DCs)
	for _, g := range data.GPOs {
		var states []string
		var versions []int
		for _, dc := range dcs {
			v, ok := dc.SysvolVersions[g.GUID]
			if !ok {
				continue
			}
			read, found = true, found || v >= 0
			versions = append(versions, v)
			state := "version " + fmt.Sprint(v)
			if v < 0 {
				state = "missing"
			}
			states = append(states, dcName(dc)+": "+state)
		}
		slices.Sort(versions)
		if len(slices.Compact(versions)) > 1 {
			sort.Strings(states)
			affected = append(affected, model.AffectedObject{ID: g.GUID, Type: "gpo", DN: g.DN,
				DisplayName: g.Name + " differs between DCs (" + r1Join(states, 4) + ")"})
		}
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	if !read {
		return notProbed(data, "SYSVOL copies", "no DC's SYSVOL could be read over SMB", "require --profile full")
	}
	if !found {
		return notEvaluable("no GPT.INI was found on any DC: there was nothing to compare")
	}
	return secureOnReadDCs(data, "GPT.INI of every GPO", func(dc model.DomainController) bool {
		return dc.SysvolVersions != nil && !slices.ContainsFunc(data.GPOs, func(g model.GPO) bool {
			_, ok := dc.SysvolVersions[g.GUID]
			return !ok
		})
	})
}

// checkWSUSPinning can only show pinning turned off. That it is enforced also takes certificates
// in a store on each client, which no policy file shows.
func checkWSUSPinning(data *model.ScanData) model.CheckResult {
	const wuKey = `software\policies\microsoft\windows\windowsupdate\`
	if !gpoRegistry(data) {
		return notEvaluable(sysvolReason)
	}
	server := func(g model.GPO) (string, bool) {
		u, _ := g.RegistrySettings[wuKey+"wuserver"].(string)
		return strings.ToLower(strings.TrimSpace(u)), strings.TrimSpace(u) != ""
	}
	if !slices.ContainsFunc(appliedGPOs(data), func(g model.GPO) bool { _, ok := server(g); return ok }) {
		return notEvaluable("WSUS not configured by GPO")
	}
	setting := func(name string) func(model.GPO) (uint32, bool) {
		return func(g model.GPO) (uint32, bool) { return gpoRegDWORD(g, wuKey+name) }
	}
	use, off := setting(`au\usewuserver`), setting("donotenforceenterprisetlscertpinningforupdatedetection")
	var affected []model.AffectedObject
	for _, g := range gposInEffect(data, func(gpos []model.GPO) (model.GPO, bool) {
		u, _, ok := gposcope.Winning(gpos, server)
		if v, _, set := gposcope.Winning(gpos, use); set && v == 0 {
			ok = false
		}
		v, from, set := gposcope.Winning(gpos, off)
		return from, ok && strings.HasPrefix(u, "https://") && set && v == 1
	}) {
		affected = append(affected, model.AffectedObject{ID: g.GUID, Type: "gpo", DN: g.DN, DisplayName: g.Name + ": certificate pinning turned off"})
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	return notEvaluable("no policy turns pinning off for an HTTPS WSUS server; whether clients hold the pinned certificates cannot be read from AD or SYSVOL (an http:// server is kad-cfg-021)")
}
