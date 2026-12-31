package checks

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
)

// Patch-level and Kerberos 2026 hygiene rules. Builds and update revisions (UBR) come from
// MS-RRP in --profile full (DomainController.OSBuild, CertificateAuthority.OSBuild); the fix
// table and support dates live in internal/patchlevel.

// fpNow is the clock the end-of-support rule uses (tests pin it).
var fpNow = time.Now

// fpEOSWindow: releases whose support ends within this window are reported too.
const fpEOSWindow = 180 * 24 * time.Hour

const (
	fpEncDES = 0x1 | 0x2 // DES-CBC-CRC, DES-CBC-MD5
	fpEncRC4 = 0x4

	// Registry.pol key of "KDC support for claims, compound authentication and Kerberos armoring".
	fpArmorPolKey = `software\microsoft\windows\currentversion\policies\system\kdc\parameters\enablecbacandarmor`
)

func fpDCObj(dc model.DomainController, detail string) model.AffectedObject {
	name := dc.Hostname
	if detail != "" {
		name += " (" + detail + ")"
	}
	return model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: name, DN: dc.DN}
}

// fpUnknown builds the NotEvaluable reason for hosts whose state could not be read.
func fpUnknown(what string, hosts []string, hint string) model.CheckResult {
	sort.Strings(hosts)
	return notEvaluable(fmt.Sprintf("%s unknown for %s (%s)", what, strings.Join(hosts, ", "), hint))
}

// fpCABuild returns the CA server's build: its own registry read, else the DC with the same
// host name (a CA on a DC), else "".
func fpCABuild(data *model.ScanData, ca model.CertificateAuthority) string {
	if ca.OSBuild != "" {
		return ca.OSBuild
	}
	for _, dc := range data.DCs {
		if ca.DNSName != "" && strings.EqualFold(dc.Hostname, ca.DNSName) {
			return dc.OSBuild
		}
	}
	return ""
}

func fpCAName(ca model.CertificateAuthority) string {
	if ca.DNSName != "" {
		return ca.Name + " on " + ca.DNSName
	}
	return ca.Name
}

// fpPatchRule is kad-cfg-049 (DCs) and kad-cfg-050 (CA servers).
type fpPatchHost struct {
	name  string
	build string
	obj   func(detail string) model.AffectedObject
}

func fpPatchCheck(hosts []fpPatchHost, isDC, isCA bool) model.CheckResult {
	var affected []model.AffectedObject
	var unknown []string
	for _, h := range hosts {
		missing, st := patchlevel.Check(h.build, isDC, isCA)
		switch st {
		case patchlevel.Missing:
			affected = append(affected, h.obj(fmt.Sprintf("build %s; missing %s", h.build, strings.Join(patchlevel.IDs(missing), ", "))))
		case patchlevel.Unknown:
			if v, ok := patchlevel.ParseBuild(h.build); ok && v.HasUBR {
				unknown = append(unknown, h.name+" build "+v.String()+" not in the patch table")
			} else {
				unknown = append(unknown, h.name)
			}
		}
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	if len(unknown) > 0 {
		return fpUnknown("patch level", unknown, "OS build and UBR are read over remote registry in --profile full; patch table reviewed "+patchlevel.TableReviewed)
	}
	return secure()
}

// fpRC4Default says whether a DC's KDC issues RC4 (or DES) for accounts without
// msDS-SupportedEncryptionTypes (KB5073381). known=false when it cannot be told.
func fpRC4Default(dc model.DomainController) (weak bool, why string, known bool) {
	if !dc.KDCEncTypesCollected {
		return false, "", false
	}
	if dc.KDCEncTypes != nil {
		v := *dc.KDCEncTypes
		if v&(fpEncRC4|fpEncDES) != 0 {
			return true, fmt.Sprintf("DefaultDomainSupportedEncTypes=0x%X allows RC4/DES", v), true
		}
		return false, "", true
	}
	v, ok := patchlevel.ParseBuild(dc.OSBuild)
	if !ok {
		return false, "", false
	}
	if v.Build < patchlevel.Build2012 {
		return true, "pre-2012 KDC: default includes RC4", true
	}
	audit, listed := patchlevel.RC4AuditUBR[v.Build]
	if !listed || !v.HasUBR {
		return false, "", false
	}
	switch {
	case v.UBR >= patchlevel.RC4EnforceUBR[v.Build]:
		return false, "", true // April 2026 or later: AES-SHA1 only by default
	case v.UBR >= audit:
		if !dc.RC4PhaseCollected {
			return false, "", false
		}
		if dc.RC4DefaultDisablementPhase != nil && *dc.RC4DefaultDisablementPhase == 2 {
			return false, "", true
		}
		return true, fmt.Sprintf("build %s, January 2026 update but RC4DefaultDisablementPhase not 2", v), true
	default:
		return true, fmt.Sprintf("build %s predates the January 2026 Kerberos update: default 0x27 includes RC4", v), true
	}
}

// fpArmorFromGPO returns, per DC index, whether the winning GPO enables KDC armoring. ok=false
// when GPO registry settings or link scope were not collected.
func fpArmorFromGPO(data *model.ScanData) (map[int]bool, bool) {
	if fromBloodHound(data) || !hasSysvol(data) || !gpoRegistry(data) {
		return nil, false
	}
	perDC, ok := dcEffectiveGPOs(data)
	if !ok {
		return nil, false
	}
	out := map[int]bool{}
	for i := range data.DCs {
		for _, g := range perDC[i] {
			if v, set := gpoRegDWORD(g, fpArmorPolKey); set {
				out[i] = v == 1
				break
			}
		}
	}
	return out, true
}

func init() {
	// Domain Controllers Missing AD Security Updates.
	Registry["kad-cfg-049"] = func(data *model.ScanData) model.CheckResult {
		dcs := model.RealDCs(data.DCs)
		if len(dcs) == 0 {
			return notEvaluable("no domain controllers collected")
		}
		hosts := make([]fpPatchHost, 0, len(dcs))
		for _, dc := range dcs {
			dc := dc
			hosts = append(hosts, fpPatchHost{name: dc.Hostname, build: dc.OSBuild,
				obj: func(d string) model.AffectedObject { return fpDCObj(dc, d) }})
		}
		return fpPatchCheck(hosts, true, false)
	}

	// Certificate Authority Servers Missing AD CS Security Updates.
	Registry["kad-cfg-050"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		hosts := make([]fpPatchHost, 0, len(adcs.EnterpriseCAs(data)))
		for _, ca := range adcs.EnterpriseCAs(data) {
			ca := ca
			hosts = append(hosts, fpPatchHost{name: fpCAName(ca), build: fpCABuild(data, ca),
				obj: func(d string) model.AffectedObject {
					return model.AffectedObject{ID: ca.DN, Type: "ca", DisplayName: fpCAName(ca) + " (" + d + ")", DN: ca.DN}
				}})
		}
		return fpPatchCheck(hosts, false, true)
	}

	// Domain Controllers or CA Servers on Windows Server at or Near End of Support.
	Registry["kad-cfg-051"] = func(data *model.ScanData) model.CheckResult {
		dcs := model.RealDCs(data.DCs)
		if len(dcs) == 0 && len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no domain controllers or CA servers collected")
		}
		now := fpNow()
		var affected []model.AffectedObject
		var unknown []string
		judged := 0
		judge := func(build int, label string, obj func(string) model.AffectedObject) {
			judged++
			if build == 0 {
				unknown = append(unknown, label)
				return
			}
			name, end, ended, soon, known := patchlevel.SupportState(build, now, fpEOSWindow)
			switch {
			case !known:
			case ended:
				affected = append(affected, obj(fmt.Sprintf("%s, support ended %s", name, end.Format("2006-01-02"))))
			case soon:
				affected = append(affected, obj(fmt.Sprintf("%s, support ends %s, still supported until then", name, end.Format("2006-01-02"))))
			}
		}
		seen := map[string]bool{}
		var nonWindows []string
		for _, dc := range dcs {
			dc := dc
			seen[strings.ToLower(dc.Hostname)] = true
			if dc.OperatingSystem != "" && !patchlevel.IsWindowsOS(dc.OperatingSystem) {
				// Samba answers SMB and remote-registry version queries as Windows 6.1 build 7600;
				// that build says nothing about a Samba DC's support.
				nonWindows = append(nonWindows, dc.Hostname+" ("+dc.OperatingSystem+")")
				continue
			}
			judge(fpBuildOf(dc.OSBuild, dc.OperatingSystem), dc.Hostname, func(d string) model.AffectedObject { return fpDCObj(dc, d) })
		}
		for _, ca := range adcs.EnterpriseCAs(data) {
			ca := ca
			if ca.DNSName != "" && seen[strings.ToLower(ca.DNSName)] {
				continue // the CA runs on a DC already judged
			}
			build := fpBuildOf(ca.OSBuild, "")
			if build == 0 {
				for _, c := range data.Computers {
					if ca.DNSName != "" && strings.EqualFold(c.DNSHostName, ca.DNSName) {
						build = fpBuildOf(c.OperatingSystemVer, c.OperatingSystem)
						break
					}
				}
			}
			judge(build, fpCAName(ca), func(d string) model.AffectedObject {
				return model.AffectedObject{ID: ca.DN, Type: "ca", DisplayName: fpCAName(ca) + " (" + d + ")", DN: ca.DN}
			})
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(unknown) > 0 {
			return fpUnknown("Windows version", unknown, "operatingSystem/operatingSystemVersion not collected")
		}
		if len(nonWindows) > 0 && judged == 0 {
			sort.Strings(nonWindows)
			return notEvaluable("no Windows DC or CA server: " + strings.Join(nonWindows, ", ") + " is not Windows; check its own vendor's support dates (Samba supports its three newest release series)")
		}
		return secure()
	}

	// Domain Controllers Allow RC4 by Default for Accounts Without Encryption Types.
	Registry["kad-auth-027"] = func(data *model.ScanData) model.CheckResult {
		dcs := model.RealDCs(data.DCs)
		if len(dcs) == 0 {
			return notEvaluable("no domain controllers collected")
		}
		var affected []model.AffectedObject
		var unknown, nonWindows []string
		for _, dc := range dcs {
			if dc.OperatingSystem != "" && !patchlevel.IsWindowsOS(dc.OperatingSystem) {
				nonWindows = append(nonWindows, dc.Hostname+" ("+dc.OperatingSystem+")")
				continue
			}
			weak, why, known := fpRC4Default(dc)
			switch {
			case !known:
				unknown = append(unknown, dc.Hostname)
			case weak:
				affected = append(affected, fpDCObj(dc, why))
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(unknown) > 0 {
			return fpUnknown("KDC RC4 default", unknown, "needs DefaultDomainSupportedEncTypes, RC4DefaultDisablementPhase and build/UBR from remote registry in --profile full")
		}
		if len(nonWindows) == len(dcs) {
			sort.Strings(nonWindows)
			return notEvaluable("no Windows DC: " + strings.Join(nonWindows, ", ") + " is not Windows, so the Windows KDC default (KB5073381) does not apply; on Samba check 'kdc default domain supported enctypes' in smb.conf")
		}
		return secure()
	}

	// Kerberos Armoring (FAST) Not Enabled on Domain Controllers.
	Registry["kad-auth-028"] = func(data *model.ScanData) model.CheckResult {
		if len(model.RealDCs(data.DCs)) == 0 {
			return notEvaluable("no domain controllers collected")
		}
		fromGPO, gpoOK := fpArmorFromGPO(data)
		lowDFL := func(dn string) bool {
			d := domainOfDN(data, dn)
			if d == nil {
				d = data.Domain
			}
			return d != nil && d.DomainFunctionalLevel > 0 && d.DomainFunctionalLevel < 5
		}
		var affected []model.AffectedObject
		var unknown, nonWindows []string
		for i, dc := range data.DCs {
			if dc.IsEntraKerberos() {
				continue
			}
			if otherOS(dc) {
				nonWindows = append(nonWindows, dc.Hostname+" ("+dc.OperatingSystem+")")
				continue
			}
			var on, known bool
			switch {
			case dc.KDCArmoringEnabled != nil:
				on, known = *dc.KDCArmoringEnabled, true
			case gpoOK:
				on, known = fromGPO[i], true
			}
			switch {
			case !known:
				unknown = append(unknown, dc.Hostname)
			case !on:
				affected = append(affected, fpDCObj(dc, "KDC armoring policy not enabled"))
			case lowDFL(dc.DN):
				affected = append(affected, fpDCObj(dc, "policy enabled, but domain functional level is below 2012 so armoring is not advertised"))
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(unknown) > 0 {
			return fpUnknown("KDC armoring policy", unknown, "needs the DC registry (--profile full) or SYSVOL Registry.pol with GPO link scope")
		}
		if len(nonWindows) > 0 {
			sort.Strings(nonWindows)
			return notEvaluable(strings.Join(nonWindows, ", ") + " is not Windows, so neither the KDC policy nor its Windows default says whether it offers armoring")
		}
		return secure()
	}
}

// fpBuildOf returns the OS build from a build string ("17763.9487", "10.0 (17763)") or, failing
// that, from the operatingSystem name. 0 when unknown.
func fpBuildOf(build, osName string) int {
	b := strings.TrimSpace(build)
	if i := strings.IndexByte(b, '('); i >= 0 { // "10.0 (17763)"
		b = strings.TrimSuffix(strings.TrimSpace(b[i+1:]), ")")
	}
	if v, ok := patchlevel.ParseBuild(b); ok {
		return v.Build
	}
	return patchlevel.BuildFromOSName(osName)
}
