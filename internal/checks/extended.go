package checks

import (
	"fmt"
	"net"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	registerExtendedChecks()
}

// sshDisplayName formats a host's SSH finding label, omitting the empty parens that
// fmt.Sprintf("%s (%s)", name, "") would otherwise produce when SSHBanner wasn't actually
// captured (e.g. hand-edited or externally supplied scan data setting SSHOutdatedOrWeak directly).
func sshDisplayName(name, banner string) string {
	if banner == "" {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, banner)
}

func isWeakSPNString(spn string) bool {
	s := strings.TrimSpace(spn)
	if s == "" || strings.Contains(s, "*") || strings.ContainsAny(s, " \t") {
		return true
	}
	slash := strings.IndexByte(s, '/')
	if slash <= 0 || slash == len(s)-1 {
		return true
	}
	host := s[slash+1:]
	if colon := strings.LastIndexByte(host, ':'); colon > 0 {
		host = host[:colon]
	}
	if strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil {
		return true
	}
	return false
}

// isWeakCAKeySize applies algorithm-specific thresholds: RSA/DSA below 2048 bits is weak, but
// ECDSA uses much smaller bit sizes for equivalent or greater strength (P-256 = 256 bits is
// roughly RSA-3072 strength), so the same numeric threshold cannot apply to both.
//
// Duplicated (not shared) as internal/collector.isWeakCAPublicKey: checks must not depend on
// collector internals this way. Keep both in sync, including if a new key algorithm (e.g.
// Ed25519) is added.
func isWeakCAKeySize(alg string, bits int) bool {
	if bits <= 0 {
		return false
	}
	if alg == "ECDSA" {
		return bits < 224 // weaker than P-224; P-256/P-384/P-521 are all strong
	}
	return bits < 2048
}

// isBroadRODCPrincipal reports whether an msDS-RevealOnDemandGroup entry (a DN, a SID or a
// foreign-security-principal DN) is a broad principal: Everyone, Authenticated Users, BUILTIN\Users,
// Domain Users or Domain Computers. Only the BUILTIN Users group matches by DN prefix; other
// objects in CN=Users (such as the default Allowed RODC Password Replication Group) do not.
func isBroadRODCPrincipal(data *model.ScanData, dnOrSID string) bool {
	v := strings.TrimSpace(dnOrSID)
	if broadSID(v) {
		return true
	}
	low := strings.ToLower(v)
	// CN=S-1-5-11,CN=ForeignSecurityPrincipals,... and similar.
	if strings.HasPrefix(low, "cn=s-1-") {
		if end := strings.IndexByte(v, ','); end > 3 && broadSID(v[3:end]) {
			return true
		}
	}
	if data != nil {
		for _, g := range data.Groups {
			if g.DN != "" && strings.EqualFold(g.DN, v) {
				return broadSID(g.SID)
			}
		}
	}
	return strings.HasPrefix(low, "cn=users,cn=builtin,") ||
		strings.HasPrefix(low, "cn=domain users,") ||
		strings.HasPrefix(low, "cn=domain computers,") ||
		strings.HasPrefix(low, "cn=authenticated users,") ||
		strings.HasPrefix(low, "cn=everyone,")
}

func registerExtendedChecks() {
	// Insecure SPN Configuration on Service Accounts: enabled non-krbtgt user accounts whose SPNs are
	// malformed/wildcard/IP-targeted or paired with weak/unrotated credential settings.
	Registry["kad-auth-019"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Accounts) == 0 {
			return notEvaluable("accounts not collected")
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || strings.EqualFold(a.SAMAccountName, "krbtgt") || len(a.SPNs) == 0 {
				continue
			}
			weakSPN := false
			for _, spn := range a.SPNs {
				if isWeakSPNString(spn) {
					weakSPN = true
					break
				}
			}
			weakPosture := a.PasswordNotRequired || a.HasUserPassword || a.UAC&0x200000 != 0 || (a.PasswordNeverExpires && a.IsPasswordStale)
			if weakSPN || weakPosture {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Insecure RODC Configuration: missing Denied PRP list, overly broad RevealOnDemand, a Tier-0 group
	// in it, or missing ManagedBy.
	Registry["kad-dir-017"] = func(data *model.ScanData) model.CheckResult {
		rs := rodcs(data)
		if len(rs) == 0 {
			return notEvaluable("no RODCs in domain")
		}
		privGroups, privMembers := privScope(data)
		var affected []model.AffectedObject
		var unread []string
		for _, dc := range rs {
			var reasons []string
			switch {
			case replicationPolicyUnread(dc):
				unread = append(unread, dcName(dc))
			case len(dc.NeverReveal) == 0 && len(dc.RevealOnDemand) > 0:
				reasons = append(reasons, "no NeverReveal deny list")
			}
			for _, allowed := range dc.RevealOnDemand {
				if isBroadRODCPrincipal(data, allowed) {
					reasons = append(reasons, "broad RevealOnDemand: "+allowed)
					break
				}
			}
			// A Tier-0 group or account on the allowed list that only the denied list keeps off the RODC: nothing
			// is cached while that holds. Without the denial it is kad-pam-024's.
			denied := rodcDenied(data, dc)
			for _, allowed := range dc.RevealOnDemand {
				if l := strings.ToLower(allowed); (privGroups[l] || privMembers[l]) && denied(allowed) {
					reasons = append(reasons, r1MemberName(data, allowed)+" is on the allowed list, and only the denied list keeps its passwords from being cached")
				}
			}
			if strings.TrimSpace(dc.ManagedBy) == "" && !dc.IsEntraKerberos() {
				reasons = append(reasons, "no ManagedBy delegation")
			}
			if len(reasons) > 0 {
				affected = append(affected, model.AffectedObject{
					ID:          dc.SID,
					Type:        "dc",
					DisplayName: fmt.Sprintf("%s (%s)", dcName(dc), strings.Join(reasons, "; ")),
					DN:          dc.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(unread) > 0 {
			return notEvaluable(replicationPolicyReason(unread))
		}
		return secure()
	}

	// Insecure Dynamic DNS Updates Allowed (MS-DNSP DSPROPERTY_ZONE_ALLOW_UPDATE == 1).
	Registry["kad-dir-025"] = func(data *model.ScanData) model.CheckResult {
		probed := false
		var affected []model.AffectedObject
		for _, z := range data.DNSZones {
			if z.AllowUnsecureUpdate == nil {
				continue
			}
			probed = true
			if *z.AllowUnsecureUpdate {
				affected = append(affected, model.AffectedObject{Type: "dnszone", DisplayName: z.Name, DN: z.DN})
			}
		}
		if !probed {
			return notEvaluable("AD DNS zone dNSProperty update policy not collected")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// SDProp Run Interval Above Default (AdminSDProtectFrequency > 3600 seconds on a DC).
	Registry["kad-dir-028"] = func(data *model.ScanData) model.CheckResult {
		probed := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.SDPropInterval == nil {
				continue
			}
			probed = true
			if *dc.SDPropInterval > 3600 {
				affected = append(affected, model.AffectedObject{
					ID:          dc.SID,
					Type:        "dc",
					DisplayName: fmt.Sprintf("%s (AdminSDProtectFrequency=%ds)", dc.Hostname, *dc.SDPropInterval),
					DN:          dc.DN,
				})
			}
		}
		if !probed {
			return notProbed(data, "SDProp interval", registryDenied, "requires DC registry probe (--profile full)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "AdminSDProtectFrequency", func(dc model.DomainController) bool { return dc.SDPropInterval != nil })
		}
		return vulnerable(len(affected), affected...)
	}

	// Domain Object Readable by Anonymous LDAP Bind (unauthenticated RootDSE namingContexts search).
	Registry["kad-dir-029"] = func(data *model.ScanData) model.CheckResult {
		probed := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.LDAPNullBaseAllowed == nil {
				continue
			}
			probed = true
			if *dc.LDAPNullBaseAllowed {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
			}
		}
		if !probed {
			return notEvaluable("LDAP null-base probe requires --profile full")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "anonymous LDAP probe", func(dc model.DomainController) bool { return dc.LDAPNullBaseAllowed != nil })
		}
		return vulnerable(len(affected), affected...)
	}

	// SMB Signing Not Enforced on Member Computers (populated by --sweep-hosts).
	Registry["kad-cfg-005"] = func(data *model.ScanData) model.CheckResult {
		probed := false
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if c.SMBSigningRequired == nil {
				continue
			}
			probed = true
			if !*c.SMBSigningRequired {
				affected = append(affected, computerObj(c))
			}
		}
		if !probed {
			return notEvaluable("computer SMB signing requires --sweep-hosts with reachable hosts")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// SMB Session Enumeration (NetSessionEnum) Not Restricted: SrvsvcSessionInfo grants it to
	// everybody, or the DC listed its sessions to an anonymous caller or to an ordinary scan account.
	// The Windows default changed between releases, so nothing is assumed without such an answer.
	Registry["kad-cfg-025"] = func(data *model.ScanData) model.CheckResult {
		probed := false
		var affected []model.AffectedObject
		// open is nil when the answer is not known. A refusal counts from any scan account, a list
		// only from an ordinary one, because administrators always get it.
		ordinary := scannerIsOrdinary(data)
		open := func(dc model.DomainController) *bool {
			if dc.NetSessionEnumOpen == nil && dc.SessionsListedByScanner != nil && (ordinary || !*dc.SessionsListedByScanner) {
				return dc.SessionsListedByScanner
			}
			return dc.NetSessionEnumOpen
		}
		for _, dc := range data.DCs {
			answer := open(dc)
			if answer == nil {
				continue
			}
			probed = true
			if *answer {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
			}
		}
		if !probed {
			return notProbed(data, "Net Session descriptor", registryDenied, "requires DC registry probe (--profile full)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "SrvsvcSessionInfo", func(dc model.DomainController) bool { return open(dc) != nil })
		}
		return vulnerable(len(affected), affected...)
	}

	// WSUS Accepts Deprecated TLS Versions (TLS <= 1.1 accepted on HTTPS WUServer, or SCHANNEL SSL3/TLS1.0 enabled in GPO).
	Registry["kad-cfg-027"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		evaluated := false
		if data.Domain != nil && data.Domain.WSUSTLSProbed {
			evaluated = true
			for _, u := range data.Domain.WSUSWeakTLS {
				affected = append(affected, model.AffectedObject{Type: "wsus", DisplayName: u})
			}
		}
		const schannelBase = `system\currentcontrolset\control\securityproviders\schannel\protocols\`
		for _, g := range appliedGPOs(data) {
			for _, proto := range []string{"ssl 2.0", "ssl 3.0", "tls 1.0", "tls 1.1"} {
				if v, ok := gpoRegDWORD(g, schannelBase+proto+`\server\enabled`); ok {
					evaluated = true
					if v == 1 {
						affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + ": " + strings.ToUpper(proto) + " enabled", DN: g.DN})
					}
				}
			}
		}
		if !evaluated {
			return notEvaluable("requires HTTPS WSUS endpoint (--profile full) or SCHANNEL GPO data")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Weak CA Certificate Key or Signature Algorithm (CA certificate uses MD2/MD5/SHA1 or <2048-bit key).
	Registry["kad-cfg-028"] = func(data *model.ScanData) model.CheckResult {
		collected := false
		var affected []model.AffectedObject
		for _, ca := range data.CAs {
			if ca.SignatureAlgorithm == "" && ca.PublicKeyBits == 0 {
				continue
			}
			collected = true
			alg := strings.ToUpper(ca.SignatureAlgorithm)
			weakAlg := strings.Contains(alg, "MD2") || strings.Contains(alg, "MD5") || strings.Contains(alg, "SHA1")
			weakKey := isWeakCAKeySize(ca.PublicKeyAlgorithm, ca.PublicKeyBits)
			if weakAlg || weakKey {
				var detail []string
				if ca.SignatureAlgorithm != "" {
					detail = append(detail, ca.SignatureAlgorithm)
				}
				if ca.PublicKeyBits > 0 {
					keyDesc := strings.TrimSpace(ca.PublicKeyAlgorithm + " " + fmt.Sprintf("%dbit", ca.PublicKeyBits))
					detail = append(detail, keyDesc)
				}
				name := ca.Name
				if len(detail) > 0 {
					name = fmt.Sprintf("%s (%s)", ca.Name, strings.Join(detail, ", "))
				}
				affected = append(affected, model.AffectedObject{Type: "ca", DisplayName: name, DN: ca.DN})
			}
		}
		if !collected {
			return notEvaluable("CA certificates not collected")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// LM Hash Storage or LM Authentication Enabled (NoLMHash disabled or LMCompatibilityLevel < 3 via DC registry or GPO).
	Registry["kad-cfg-029"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.NoLMHash != nil {
				evaluated = true
				if !*dc.NoLMHash {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (NoLMHash=0)", DN: dc.DN})
					continue
				}
			}
			if dc.LMCompatibilityLevel != nil {
				evaluated = true
				if *dc.LMCompatibilityLevel < 3 {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: fmt.Sprintf("%s (LmCompatibilityLevel=%d)", dc.Hostname, *dc.LMCompatibilityLevel), DN: dc.DN})
				}
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if evaluated {
			return secureOnReadDCs(data, "NoLmHash and LmCompatibilityLevel", func(dc model.DomainController) bool { return dc.NoLMHash != nil || dc.LMCompatibilityLevel != nil })
		}
		const noLMKey = `MACHINE\System\CurrentControlSet\Control\Lsa\NoLmHash`
		const lmCompatKey = `MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`
		secOptsCollected := false
		for _, g := range data.GPOs {
			if g.SecurityOptions != nil {
				secOptsCollected = true
				break
			}
		}
		// With link scope, judge the settings that win on each DC.
		if perDC, ok := dcEffectiveGPOs(data); ok && secOptsCollected {
			for i, dc := range data.DCs {
				var reasons []string
				if v, g, set := gposcope.Winning(perDC[i], r2SecOpt(noLMKey)); set && v == "0" {
					reasons = append(reasons, "NoLmHash=0 by "+g.Name)
				}
				if v, g, set := gposcope.Winning(perDC[i], r2SecOpt(lmCompatKey)); set && (v == "0" || v == "1" || v == "2") {
					reasons = append(reasons, "LmCompatibilityLevel="+v+" by "+g.Name)
				}
				if len(reasons) > 0 {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (" + strings.Join(reasons, ", ") + ")", DN: dc.DN})
				}
			}
			return r2Result(affected)
		}
		for _, g := range appliedGPOs(data) {
			if g.SecurityOptions == nil {
				continue
			}
			if v, ok := g.SecurityOptions[`MACHINE\System\CurrentControlSet\Control\Lsa\NoLmHash`]; ok {
				evaluated = true
				if strings.HasSuffix(strings.TrimSpace(v), ",0") {
					affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + " (NoLmHash=0)", DN: g.DN})
				}
			}
			if v, ok := g.SecurityOptions[`MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`]; ok {
				evaluated = true
				t := strings.TrimSpace(v)
				if strings.HasSuffix(t, ",0") || strings.HasSuffix(t, ",1") || strings.HasSuffix(t, ",2") {
					affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + " (LM auth allowed)", DN: g.DN})
				}
			}
		}
		if !evaluated {
			return notEvaluable("requires DC registry probe (--profile full) or SYSVOL GPO data")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Netlogon Secure Channel Not Fully Enforced (Zerologon, CVE-2020-1472). The Feb 2021 patch
	// (KB4598838) makes secure RPC mandatory regardless of this registry value on any DC patched
	// since, so this is a legacy/completeness signal rather than a live RCE indicator on a
	// supported, patched DC; it stays useful for catching DCs that were never fully hardened.
	Registry["kad-cfg-036"] = func(data *model.ScanData) model.CheckResult {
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
		if !probed {
			return notProbed(data, "FullSecureChannelProtection", registryDenied, "requires DC registry probe (--profile full)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "FullSecureChannelProtection", func(dc model.DomainController) bool { return dc.ZerologonEnforced != nil })
		}
		return vulnerable(len(affected), affected...)
	}

	// Anonymous SAMR / Null-Session Enumeration Allowed. RestrictAnonymous=0 is the Windows
	// default; with RestrictAnonymousSAM=1 (also the default) anonymous SAM enumeration is already
	// blocked. A DC is exposed when RestrictAnonymousSAM=0, or when RestrictAnonymous=0 and
	// anonymous sessions are granted more (Everyone includes Anonymous, or Anonymous Logon /
	// Everyone in Pre-Windows 2000 Compatible Access).
	Registry["kad-cfg-037"] = func(data *model.ScanData) model.CheckResult {
		anonInPre2k := false
		if data.Domain != nil {
			for _, m := range data.Domain.Pre2kMembers {
				m = strings.ToUpper(strings.TrimSpace(m))
				if strings.HasSuffix(m, "S-1-5-7") || strings.HasPrefix(m, "CN=S-1-5-7,") {
					anonInPre2k = true
				}
			}
		}
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			var reasons []string
			if dc.RestrictAnonymousSAM != nil {
				evaluated = true
				if *dc.RestrictAnonymousSAM == 0 {
					reasons = append(reasons, "RestrictAnonymousSAM=0")
				}
			}
			if dc.RestrictAnonymous != nil {
				evaluated = true
				if *dc.RestrictAnonymous == 0 && anonInPre2k {
					reasons = append(reasons, "RestrictAnonymous=0 with Anonymous Logon in Pre-Windows 2000 Compatible Access")
				}
			}
			if len(reasons) > 0 {
				affected = append(affected, model.AffectedObject{
					ID:          dc.SID,
					Type:        "dc",
					DisplayName: fmt.Sprintf("%s (%s)", dc.Hostname, strings.Join(reasons, ", ")),
					DN:          dc.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if evaluated {
			return secureOnReadDCs(data, "RestrictAnonymous and RestrictAnonymousSAM", func(dc model.DomainController) bool {
				return dc.RestrictAnonymousSAM != nil || dc.RestrictAnonymous != nil
			})
		}
		const lsa = `MACHINE\System\CurrentControlSet\Control\Lsa\`
		for _, g := range appliedGPOs(data) {
			if g.SecurityOptions == nil {
				continue
			}
			var reasons []string
			ra, raSet := r2SecOpt(lsa + "RestrictAnonymous")(g)
			sam, samSet := r2SecOpt(lsa + "RestrictAnonymousSAM")(g)
			eia, _ := r2SecOpt(lsa + "EveryoneIncludesAnonymous")(g)
			if raSet || samSet {
				evaluated = true
			}
			if samSet && sam == "0" {
				reasons = append(reasons, "RestrictAnonymousSAM=0")
			}
			if raSet && ra == "0" && (eia == "1" || anonInPre2k) {
				reasons = append(reasons, "RestrictAnonymous=0 with anonymous granted Everyone access")
			}
			if len(reasons) > 0 {
				affected = append(affected, model.AffectedObject{
					Type:        "gpo",
					DisplayName: fmt.Sprintf("%s (%s)", g.Name, strings.Join(reasons, ", ")),
					DN:          g.DN,
				})
			}
		}
		if !evaluated {
			return notProbed(data, "RestrictAnonymous", registryDenied, "requires DC registry probe (--profile full) or SYSVOL GPO data")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Domain Controller LDAPS Certificate Expired or Expiring Soon (requires --profile full probe of
	// port 636).
	Registry["kad-cfg-038"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		now := rmRefTime(data)
		for _, dc := range data.DCs {
			if dc.LDAPSCertNotAfter == nil {
				continue
			}
			evaluated = true
			if dc.LDAPSCertNotAfter.Before(now) {
				affected = append(affected, model.AffectedObject{
					ID: dc.SID, Type: "dc",
					DisplayName: fmt.Sprintf("%s (LDAPS cert expired %s)", dc.Hostname, dc.LDAPSCertNotAfter.Format("2006-01-02")),
					DN:          dc.DN,
				})
			} else if dc.LDAPSCertNotAfter.Before(now.AddDate(0, 0, 30)) {
				affected = append(affected, model.AffectedObject{
					ID: dc.SID, Type: "dc",
					DisplayName: fmt.Sprintf("%s (LDAPS cert expires %s)", dc.Hostname, dc.LDAPSCertNotAfter.Format("2006-01-02")),
					DN:          dc.DN,
				})
			}
		}
		if !evaluated {
			return notProbed(data, "LDAPS certificate", ldapsSilent, "requires DC network probe (--profile full)")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// VNC Reachable on Domain-Joined Host (requires --sweep-hosts).
	Registry["kad-cfg-039"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.VNCOpen == nil {
				continue
			}
			evaluated = true
			if *dc.VNCOpen {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (5900/tcp open)", DN: dc.DN})
			}
		}
		for _, c := range data.Computers {
			if c.VNCOpen == nil {
				continue
			}
			evaluated = true
			if *c.VNCOpen {
				affected = append(affected, model.AffectedObject{ID: c.SID, Type: "computer", DisplayName: c.Name + " (5900/tcp open)", DN: c.DN})
			}
		}
		if !evaluated {
			return notEvaluable("VNC reachability requires a host sweep (--sweep-hosts)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "VNC reachability", sweepAnswered)
		}
		return vulnerable(len(affected), affected...)
	}

	// SNMP Default Community String Accepted on Domain-Joined Host (requires --sweep-hosts).
	Registry["kad-cfg-040"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.SNMPPublicCommunity == nil {
				continue
			}
			evaluated = true
			if *dc.SNMPPublicCommunity {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (SNMP community \"public\" accepted)", DN: dc.DN})
			}
		}
		for _, c := range data.Computers {
			if c.SNMPPublicCommunity == nil {
				continue
			}
			evaluated = true
			if *c.SNMPPublicCommunity {
				affected = append(affected, model.AffectedObject{ID: c.SID, Type: "computer", DisplayName: c.Name + " (SNMP community \"public\" accepted)", DN: c.DN})
			}
		}
		if !evaluated {
			return notEvaluable("SNMP reachability requires a host sweep (--sweep-hosts)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "SNMP reachability", sweepAnswered)
		}
		return vulnerable(len(affected), affected...)
	}

	// FTP Anonymous Access Allowed on Domain-Joined Host (requires --sweep-hosts).
	Registry["kad-cfg-041"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.FTPAnonymousAccess == nil {
				continue
			}
			evaluated = true
			if *dc.FTPAnonymousAccess {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (FTP anonymous login accepted)", DN: dc.DN})
			}
		}
		for _, c := range data.Computers {
			if c.FTPAnonymousAccess == nil {
				continue
			}
			evaluated = true
			if *c.FTPAnonymousAccess {
				affected = append(affected, model.AffectedObject{ID: c.SID, Type: "computer", DisplayName: c.Name + " (FTP anonymous login accepted)", DN: c.DN})
			}
		}
		if !evaluated {
			return notEvaluable("FTP reachability requires a host sweep (--sweep-hosts)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "FTP reachability", sweepAnswered)
		}
		return vulnerable(len(affected), affected...)
	}

	// Telnet Service Exposed on Domain-Joined Host (requires --sweep-hosts).
	Registry["kad-cfg-042"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.TelnetOpen == nil {
				continue
			}
			evaluated = true
			if *dc.TelnetOpen {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (23/tcp open)", DN: dc.DN})
			}
		}
		for _, c := range data.Computers {
			if c.TelnetOpen == nil {
				continue
			}
			evaluated = true
			if *c.TelnetOpen {
				affected = append(affected, model.AffectedObject{ID: c.SID, Type: "computer", DisplayName: c.Name + " (23/tcp open)", DN: c.DN})
			}
		}
		if !evaluated {
			return notEvaluable("Telnet reachability requires a host sweep (--sweep-hosts)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "Telnet reachability", sweepAnswered)
		}
		return vulnerable(len(affected), affected...)
	}

	// Outdated or Weak SSH Version Detected (requires --sweep-hosts).
	Registry["kad-cfg-043"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.SSHOutdatedOrWeak == nil {
				continue
			}
			evaluated = true
			if *dc.SSHOutdatedOrWeak {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: sshDisplayName(dc.Hostname, dc.SSHBanner), DN: dc.DN})
			}
		}
		for _, c := range data.Computers {
			if c.SSHOutdatedOrWeak == nil {
				continue
			}
			evaluated = true
			if *c.SSHOutdatedOrWeak {
				affected = append(affected, model.AffectedObject{ID: c.SID, Type: "computer", DisplayName: sshDisplayName(c.Name, c.SSHBanner), DN: c.DN})
			}
		}
		if !evaluated {
			return notEvaluable("SSH reachability requires a host sweep (--sweep-hosts)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "SSH reachability", sweepAnswered)
		}
		return vulnerable(len(affected), affected...)
	}

	// Redis Unauthenticated Access (requires --sweep-hosts).
	Registry["kad-cfg-044"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.RedisUnauthAccess == nil {
				continue
			}
			evaluated = true
			if *dc.RedisUnauthAccess {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (Redis 6379/tcp accepts commands with no AUTH)", DN: dc.DN})
			}
		}
		for _, c := range data.Computers {
			if c.RedisUnauthAccess == nil {
				continue
			}
			evaluated = true
			if *c.RedisUnauthAccess {
				affected = append(affected, model.AffectedObject{ID: c.SID, Type: "computer", DisplayName: c.Name + " (Redis 6379/tcp accepts commands with no AUTH)", DN: c.DN})
			}
		}
		if !evaluated {
			return notEvaluable("Redis reachability requires a host sweep (--sweep-hosts)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "Redis reachability", sweepAnswered)
		}
		return vulnerable(len(affected), affected...)
	}

	// MongoDB Unauthenticated Access (requires --sweep-hosts).
	Registry["kad-cfg-045"] = func(data *model.ScanData) model.CheckResult {
		evaluated := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.MongoDBUnauthAccess == nil {
				continue
			}
			evaluated = true
			if *dc.MongoDBUnauthAccess {
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (MongoDB 27017/tcp listDatabases with no auth)", DN: dc.DN})
			}
		}
		for _, c := range data.Computers {
			if c.MongoDBUnauthAccess == nil {
				continue
			}
			evaluated = true
			if *c.MongoDBUnauthAccess {
				affected = append(affected, model.AffectedObject{ID: c.SID, Type: "computer", DisplayName: c.Name + " (MongoDB 27017/tcp listDatabases with no auth)", DN: c.DN})
			}
		}
		if !evaluated {
			return notEvaluable("MongoDB reachability requires a host sweep (--sweep-hosts)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "MongoDB reachability", sweepAnswered)
		}
		return vulnerable(len(affected), affected...)
	}
}
