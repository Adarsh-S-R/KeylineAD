package collector

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// SCCM (Configuration Manager) discovery over LDAP. Read-only searches of what SCCM publishes
// in AD: the System Management container and its DACL (site servers get Full Control on it),
// mSSMSSite and mSSMSManagementPoint objects, and IntelliMirror service connection points that
// Windows Deployment Services creates for PXE servers. Nothing is sent to the SCCM servers.

// sccmContainerDN is CN=System Management under the domain's System container.
func sccmContainerDN(baseDN string) string {
	return "CN=System Management,CN=System," + baseDN
}

// CollectSCCM returns the SCCM footprint and the System Management container's DACL (nil when
// the container does not exist or its DACL could not be read).
func (c *Client) CollectSCCM() (*model.SCCMInfo, *model.ObjectACL, error) {
	info := &model.SCCMInfo{ContainerDN: sccmContainerDN(c.baseDN)}
	var containerACL *model.ObjectACL
	sr, err := c.conn.Search(&ldap.SearchRequest{
		BaseDN: info.ContainerDN, Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)",
		Attributes: []string{"distinguishedName", "nTSecurityDescriptor"},
		Controls:   []ldap.Control{fdSDFlagsControl()},
	})
	switch {
	case err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		// No System Management container: SCCM never extended AD here.
	case err != nil:
		return nil, nil, err
	case len(sr.Entries) > 0:
		info.ContainerExists = true
		if raw := sr.Entries[0].GetRawAttributeValue("nTSecurityDescriptor"); len(raw) > 0 {
			owner, aces, inh := parseSDRawFull(raw)
			containerACL = &model.ObjectACL{ObjectDN: info.ContainerDN, ObjectType: "sccm", OwnerSID: owner, ACEs: aces, InheritableACEs: inh}
		}
	}
	if info.ContainerExists {
		sites, err := c.search(info.ContainerDN, "(objectClass=mSSMSSite)", []string{"distinguishedName", "cn", "mSSMSSiteCode"})
		if err != nil {
			return nil, nil, err
		}
		for _, e := range sites {
			info.Sites = append(info.Sites, SCCMParseSite(e))
		}
		mps, err := c.search(info.ContainerDN, "(objectClass=mSSMSManagementPoint)",
			[]string{"distinguishedName", "cn", "dNSHostName", "mSSMSMPName", "mSSMSSiteCode", "mSSMSDefaultMP"})
		if err != nil {
			return nil, nil, err
		}
		for _, e := range mps {
			info.ManagementPoints = append(info.ManagementPoints, SCCMParseManagementPoint(e))
		}
	}
	// PXE: WDS publishes an intellimirrorSCP under the server's computer object.
	if pxe, err := c.search(c.baseDN, "(objectClass=intellimirrorSCP)", []string{"distinguishedName"}); err != nil {
		info.PXENotRead = true
	} else {
		seen := map[string]bool{}
		for _, e := range pxe {
			dn := e.GetAttributeValue("distinguishedName")
			if dn == "" {
				dn = e.DN
			}
			if parent := sccmParentDN(dn); parent != "" && !seen[strings.ToLower(parent)] {
				seen[strings.ToLower(parent)] = true
				info.PXEHosts = append(info.PXEHosts, parent)
			}
		}
	}
	return info, containerACL, nil
}

// SCCMParseSite turns an mSSMSSite entry into the model.
func SCCMParseSite(e *ldap.Entry) model.SCCMSite {
	s := model.SCCMSite{Name: e.GetAttributeValue("cn"), SiteCode: e.GetAttributeValue("mSSMSSiteCode"), DN: e.GetAttributeValue("distinguishedName")}
	if s.DN == "" {
		s.DN = e.DN
	}
	return s
}

// SCCMParseManagementPoint turns an mSSMSManagementPoint entry into the model.
func SCCMParseManagementPoint(e *ldap.Entry) model.SCCMManagementPoint {
	mp := model.SCCMManagementPoint{
		Name:        e.GetAttributeValue("cn"),
		DNSHostName: e.GetAttributeValue("dNSHostName"),
		SiteCode:    e.GetAttributeValue("mSSMSSiteCode"),
		DN:          e.GetAttributeValue("distinguishedName"),
		Default:     strings.EqualFold(e.GetAttributeValue("mSSMSDefaultMP"), "TRUE"),
	}
	if mp.DN == "" {
		mp.DN = e.DN
	}
	if mp.DNSHostName == "" {
		mp.DNSHostName = e.GetAttributeValue("mSSMSMPName")
	}
	return mp
}

// sccmParentDN drops the first RDN of a DN, honouring escaped commas.
func sccmParentDN(dn string) string {
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			return strings.TrimSpace(dn[i+1:])
		}
	}
	return ""
}
