package model

import "strings"

// SCCMShortName lower-cases a host name and keeps its first label ("CM01.corp.local", "CM01$"
// -> "cm01").
func SCCMShortName(name string) string {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "$"))
	if i := strings.IndexByte(n, '.'); i >= 0 {
		n = n[:i]
	}
	return n
}

// SCCMSiteSystems returns the short names (SCCMShortName) of computers that are SCCM site
// servers (computer accounts with full control of the System Management container, as SCCM
// setup grants), management points or PXE servers, with their roles.
func SCCMSiteSystems(data *ScanData) map[string]string {
	out := map[string]string{}
	if data == nil || data.SCCM == nil {
		return out
	}
	addRole := func(name, role string) {
		if name == "" {
			return
		}
		switch cur := out[name]; {
		case cur == "":
			out[name] = role
		case !strings.Contains(cur, role):
			out[name] = cur + ", " + role
		}
	}
	bySID := map[string]string{}
	byDN := map[string]string{}
	for _, c := range data.Computers {
		if c.SID != "" {
			bySID[c.SID] = SCCMShortName(c.Name)
		}
		if c.DN != "" {
			byDN[strings.ToLower(c.DN)] = SCCMShortName(c.Name)
		}
	}
	for _, o := range data.ACLs {
		if o.ObjectType != "sccm" {
			continue
		}
		for _, a := range o.ACEs {
			full := a.AccessMask&0x10000000 != 0 || a.AccessMask&0xF01FF == 0xF01FF
			if name, ok := bySID[a.PrincipalSID]; ok && a.IsAllow && full {
				addRole(name, "site server")
			}
		}
	}
	for _, mp := range data.SCCM.ManagementPoints {
		addRole(SCCMShortName(mp.DNSHostName), "management point")
	}
	for _, dn := range data.SCCM.PXEHosts {
		if name, ok := byDN[strings.ToLower(dn)]; ok {
			addRole(name, "PXE server")
		}
	}
	return out
}
