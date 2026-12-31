package checks

import (
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const gpLinkGUID = "f30e3bbe-9ff0-11d1-b603-0000f80367c1" // gPLink attribute

func init() {
	registerAdditionalChecks()
	for k, v := range additionalGuidance {
		checkGuidance[k] = v
	}
}

// protectedGroup reports whether sid is a group whose members AdminSDHolder protects.
func protectedGroup(sid string) bool {
	switch sid {
	case "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551", "S-1-5-32-552":
		return true
	}
	// Key Admins (526) and Enterprise Key Admins (527) are AdminSDHolder-protected since 2016.
	for _, rid := range []string{"-512", "-516", "-518", "-519", "-521", "-526", "-527"} {
		if strings.HasSuffix(sid, rid) && strings.HasPrefix(sid, "S-1-5-21-") {
			return true
		}
	}
	return false
}

// protectedMembers returns the lowercase DNs of all (transitive) members of AdminSDHolder-protected groups.
func protectedMembers(groups []model.Group) map[string]bool {
	byDN := map[string]model.Group{}
	for _, g := range groups {
		byDN[strings.ToLower(g.DN)] = g
	}
	members := map[string]bool{}
	visited := map[string]bool{}
	var walk func(g model.Group)
	walk = func(g model.Group) {
		dn := strings.ToLower(g.DN)
		if visited[dn] {
			return
		}
		visited[dn] = true
		for _, m := range g.Members {
			lm := strings.ToLower(m)
			members[lm] = true
			if sub, ok := byDN[lm]; ok {
				walk(sub)
			}
		}
	}
	for _, g := range groups {
		if protectedGroup(g.SID) {
			walk(g)
		}
	}
	return members
}

func registerAdditionalChecks() {

	// Orphaned adminCount: adminCount=1 on an account that is no longer protected by
	// AdminSDHolder (not a transitive or primary-group member of a protected group, honouring the
	// dSHeuristics dwAdminSDExMask exclusions of the operator groups).
	Registry["kad-pam-034"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("group membership not collected")
		}
		protected := r2AdminSDProtected(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.AdminCount == 1 && !protected(a) && !strings.EqualFold(a.SAMAccountName, "krbtgt") {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	Registry["kad-pam-035"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("group membership not collected")
		}
		// Tier 0 as the other privileged rules see it, not adminCount, which kad-pam-034 reports
		// as orphaned once the account left the group. gMSAs (and dMSAs) have long random
		// passwords that rotate, so their service tickets cannot be cracked (as in kad-auth-004).
		tier0 := tier0Accounts(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || len(a.SPNs) == 0 || strings.EqualFold(a.SAMAccountName, "krbtgt") || r1IsGMSA(data, a) {
				continue
			}
			if tier0(a) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	Registry["kad-pam-036"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DCs) == 0 {
			return notEvaluable("domain controllers not collected")
		}
		dcDN := map[string]bool{}
		for _, dc := range data.DCs {
			dcDN[strings.ToLower(dc.DN)] = true
		}
		tier0 := tier0Accounts(data)
		var affected []model.AffectedObject
		// A live LDAP scan keeps DC accounts out of data.Computers and stores their RBCD list on
		// the DomainController; a BloodHound import can carry it on either. Report each DC once.
		reported := map[string]bool{}
		for _, dc := range data.DCs {
			if len(dc.AllowedToActPrincipals) > 0 {
				reported[strings.ToLower(dc.DN)] = true
				affected = append(affected, fpDCObj(dc, fmt.Sprintf("RBCD allows %s", rbcdPrincipalList(data, dc.AllowedToActPrincipals))))
			}
		}
		for _, c := range data.Computers {
			dn := strings.ToLower(c.DN)
			// The Seamless SSO computer: its key signs users in to Entra ID, and Microsoft wants no
			// account to have delegation permissions on it.
			sso := strings.EqualFold(strings.TrimSuffix(c.Name, "$"), "AZUREADSSOACC")
			if (dcDN[dn] || sso) && !reported[dn] && len(c.AllowedToActPrincipals) > 0 {
				reported[dn] = true
				affected = append(affected, computerObjText(c, c.Name+" (RBCD allows "+rbcdPrincipalList(data, c.AllowedToActPrincipals)+")"))
			}
		}
		for _, a := range data.Accounts {
			if len(a.AllowedToActPrincipals) > 0 && tier0(a) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Unprivileged Control over OUs and GPO Links: explicit grants on an OU (or grants that flow to
	// its child OUs) that let a non-Tier-0 principal take over the OU, link a GPO or block
	// inheritance; unscoped grants that skip the OU itself and flow to the users, computers and
	// groups below it; plus delegations on an OU that flow to computer objects when domain
	// controllers sit beneath it. Grants inherited from a parent are reported on that parent. The
	// default Users and Computers containers are judged like an OU, except that no GPO links to them.
	Registry["kad-cfg-031"] = func(data *model.ScanData) model.CheckResult {
		withACL := false
		privOn := privilegedSIDsOn(data)
		below := ouContents(data)
		var dcDNs []string
		for _, dc := range data.DCs {
			if dc.DN != "" {
				dcDNs = append(dcDNs, strings.ToLower(dc.DN))
			}
		}
		var affected []model.AffectedObject
		boxes := data.OUs[:len(data.OUs):len(data.OUs)]
		for _, o := range data.ACLs {
			if o.ObjectType == "container" && defaultContainer(o.ObjectDN) {
				boxes = append(boxes, model.OU{DN: o.ObjectDN, Name: fdShortDN(o.ObjectDN), ACEs: o.ACEs, InheritableACEs: o.InheritableACEs})
			}
		}
		for i, ou := range boxes {
			if len(ou.ACEs) == 0 && len(ou.InheritableACEs) == 0 {
				continue
			}
			typ, control := "ou", r2OUControl
			if i >= len(data.OUs) {
				typ, control = "container", r2OUTakeover
			} else {
				withACL = true
			}
			priv := privOn(ou.DN)
			ouDN := strings.ToLower(ou.DN)
			holdsDC := false
			for _, d := range dcDNs {
				if ouDN != "" && strings.HasSuffix(d, ","+ouDN) {
					holdsDC = true
					break
				}
			}
			seen := map[string]bool{} // one line per principal and OU
			report := func(a model.ACE, what string) {
				seen[a.PrincipalSID] = true
				affected = append(affected, model.AffectedObject{ID: a.PrincipalSID, Type: typ, DisplayName: r2PrincipalName(a) + " -> " + ou.Name + what, DN: ou.DN})
			}
			for _, a := range ou.ACEs {
				if !seen[a.PrincipalSID] && a.IsAllow && !a.IsInherited && untrustedPrincipal(a.PrincipalSID, priv) && control(a) {
					report(a, "")
				}
			}
			for _, a := range ou.InheritableACEs {
				if seen[a.PrincipalSID] || !a.IsAllow || a.IsInherited || !untrustedPrincipal(a.PrincipalSID, priv) {
					continue
				}
				iot := strings.ToLower(a.InheritedObjectType)
				inOU := below[ouDN]
				if typ == "container" {
					if iot == "" && r2OUTakeover(a) {
						report(a, " (what is in the container, not the container itself)")
					}
					continue
				}
				if (iot == "" || iot == "organizationalunit") && r2OUControl(a) && inOU.childOUInherits(a.PrincipalSID) {
					report(a, " (child OUs)")
					continue
				}
				// AdminSDHolder blocks inheritance on protected users and groups, but not on DC
				// computer objects.
				if holdsDC && (iot == "" || iot == "computer") && r2DangerousControl(a) {
					report(a, " (domain controller objects)")
					continue
				}
				// Without a child OU there is no gPLink to write, only the objects below. A grant
				// scoped to one class is ordinary delegation.
				if iot == "" && r2OUTakeover(a) {
					report(a, inOU.objectNote())
				}
			}
		}
		if !withACL {
			return notEvaluable("OU ACLs not collected")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	Registry["kad-auth-025"] = func(data *model.ScanData) model.CheckResult {
		// "Never authenticated" needs logon times: without lastLogonTimestamp every
		// PASSWD_NOTREQD computer would look never used.
		logons := r1HasLastLogon(data)
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			// WORKSTATION_TRUST_ACCOUNT + PASSWD_NOTREQD and never authenticated: matches pre-staged "pre-Windows 2000" accounts
			if c.IsEnabled && c.UAC&0x20 != 0 && (c.LastLogon == nil || c.LastLogon.IsZero()) {
				if !logons {
					return notEvaluable("lastLogonTimestamp not collected: cannot tell which PASSWD_NOTREQD computers never logged on")
				}
				affected = append(affected, computerObj(c))
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if fromBloodHound(data) && !data.Coverage.ComputerUAC {
			return notEvaluable("this BloodHound data does not carry the computers' userAccountControl (useraccountcontrol, written by newer SharpHound CE), so PASSWD_NOTREQD is unknown")
		}
		return secure()
	}

	// Enrollable Certificate Templates with Weak Key Size: RSA templates below 2048 bits, or ECC
	// templates below 256 bits (msPKI-Minimal-Key-Size is the curve size for ECDSA/ECDH).
	Registry["kad-cfg-032"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		if fromBloodHound(data) {
			return notEvaluable("msPKI-Minimal-Key-Size is not in BloodHound data")
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if t.MinKeySize <= 0 || !templatePublished(data, t) || t.RequiresManagerApproval {
				continue
			}
			alg := r2TemplateKeyAlg(t)
			min := 2048
			if alg == "ECC" {
				min = 256
			}
			if t.MinKeySize < min && templateHasAuthEKU(t) && templateEnrollableByLowPriv(data, t, false) {
				o := escTemplateObj(data, t, false)
				o.DisplayName += fmt.Sprintf(" [%s %d-bit]", alg, t.MinKeySize)
				affected = append(affected, o)
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Non-Default SMB Share Readable Without Credentials: an anonymous/Guest session that can list
	// and read a custom share exposes whatever is on it (credential vaults, backups, scripts) to
	// anyone on the network with no account at all.
	Registry["kad-cfg-033"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.GuestReadableShares == nil {
				continue
			}
			probed = true
			for _, share := range *dc.GuestReadableShares {
				affected = append(affected, model.AffectedObject{
					Type:        "share",
					DisplayName: `\\` + dc.Hostname + `\` + share,
				})
			}
		}
		if !probed {
			return notProbed(data, "Guest/anonymous SMB shares", guestRefused, "not probed (use --profile full)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "Guest share access", func(dc model.DomainController) bool { return dc.GuestReadableShares != nil })
		}
		return vulnerable(len(affected), affected...)
	}

	// Non-Default SMB Share Writable Without Credentials: an anonymous/Guest session that can
	// create files on a custom share lets an attacker plant a malicious file (a .lnk/.scf/.url
	// for NetNTLM capture, a backdoored script someone else will run) with no account at all -
	// strictly worse than the read-only exposure kad-cfg-033 checks for.
	Registry["kad-cfg-035"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.GuestWritableShares == nil {
				continue
			}
			probed = true
			for _, share := range *dc.GuestWritableShares {
				affected = append(affected, model.AffectedObject{
					Type:        "share",
					DisplayName: `\\` + dc.Hostname + `\` + share,
				})
			}
		}
		if !probed {
			return notProbed(data, "Guest/anonymous SMB share write access", guestRefused, "not probed (use --profile full)")
		}
		if len(affected) == 0 {
			return secureOnReadDCs(data, "Guest share write access", func(dc model.DomainController) bool { return dc.GuestWritableShares != nil })
		}
		return vulnerable(len(affected), affected...)
	}

	// BitLocker Recovery Passwords Readable by Non-Tier0 Principal. msFVE-RecoveryPassword is a
	// confidential attribute: reading it needs ReadProperty and Control Access on it (or on all
	// properties / all extended rights), or full control. GenericRead alone is not enough.
	Registry["kad-cfg-034"] = func(data *model.ScanData) model.CheckResult {
		if data.BitLockerRecoveryACLs == nil {
			return notEvaluable("BitLocker recovery (msFVE-RecoveryInformation) ACLs not collected")
		}
		if len(data.BitLockerRecoveryACLs) == 0 && !scannerIsAdmin(data) {
			return notEvaluable("no BitLocker recovery object is visible to the scanning account; by default only administrators can see them (rescan with a Domain Admin account)")
		}
		privOn := privilegedSIDsOn(data)
		var affected []model.AffectedObject
		for _, o := range data.BitLockerRecoveryACLs {
			priv := privOn(o.ObjectDN)
			read := map[string]bool{}
			ctrl := map[string]bool{}
			full := map[string]bool{}
			names := map[string]string{}
			var order []string
			for _, a := range o.ACEs {
				if !a.IsAllow || !untrustedPrincipal(a.PrincipalSID, priv) {
					continue
				}
				m := a.AccessMask
				ot := strings.ToLower(a.ObjectType)
				onAttr := ot == "" || strings.Contains(ot, bitlockerGUID)
				sid := a.PrincipalSID
				if !read[sid] && !ctrl[sid] && !full[sid] {
					order = append(order, sid)
				}
				if names[sid] == "" {
					names[sid] = a.PrincipalName
				}
				if m&aceGenericAll != 0 || m&0xF01FF == 0xF01FF {
					full[sid] = true
				}
				if onAttr && (m&aceReadProp != 0 || m&aceGenericRead != 0) {
					read[sid] = true
				}
				if onAttr && m&aceExtRight != 0 {
					ctrl[sid] = true
				}
			}
			for _, sid := range order {
				if full[sid] || (read[sid] && ctrl[sid]) {
					affected = append(affected, model.AffectedObject{
						ID: sid, Type: "bitlocker",
						DisplayName: aclPrincipalName(data, sid, names[sid]) + " can read " + o.ObjectDN,
						DN:          o.ObjectDN,
					})
					break
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}

var additionalGuidance = map[string]guidanceEntry{
	"Non-Privileged Principal Can Create DNS Records in an AD-Integrated Zone": {
		Description:   "A non-Tier-0 principal (often Authenticated Users by default) holds CreateChild on an AD-integrated DNS zone, letting it add or take over DNS records, including wildcard or service-discovery names.",
		HackerInsight: "bloodyAD -u <user> -p <pass> -d <domain> --host <dc> add dnsRecord <zone> <name> <ip>; used to stand up a rogue host for relay/coercion or to shadow a legitimate service name.",
		Remediation:   "Restrict CreateChild on the zone object to Domain Admins/DnsAdmins, or move untrusted zones out of the AD-integrated namespace.",
	},
	"Non-Default SMB Share Readable Without Credentials": {
		Description:   "A custom SMB share beyond the built-in defaults can be listed and read by an anonymous or Guest session, handing out its contents to anyone on the network with no account at all.",
		HackerInsight: "nxc smb <dc> -u Guest -p '' --shares, then smbclient.py '<domain>/Guest:@<dc>' to pull files; credential vaults, scripts and backups left on such shares are a common initial foothold.",
		Remediation:   "Disable the Guest account and null-session access (RestrictAnonymous=1 or higher), and set the share ACL to require authentication.",
	},
	"Non-Default SMB Share Writable Without Credentials": {
		Description:   "A custom SMB share beyond the built-in defaults can be written to by an anonymous or Guest session with no account at all - worse than read-only exposure, since an attacker can plant files rather than just read them.",
		HackerInsight: "nxc smb <dc> -u Guest -p '' --shares, then smbclient.py '<domain>/Guest:@<dc>' to upload a malicious .lnk/.scf/.url (NetNTLM hash capture when someone browses the folder) or a backdoored script that another user or scheduled task will later execute.",
		Remediation:   "Disable the Guest account and null-session access (RestrictAnonymous=1 or higher), and set the share ACL to require authentication and deny Everyone/Guest write access.",
	},
	"BitLocker Recovery Passwords Readable by Non-Tier0 Principal": {
		Description:   "A non-Tier-0 principal holds ReadProperty plus Control Access (or full control) on an msFVE-RecoveryInformation object, letting it read the BitLocker recovery password stored for that computer. msFVE-RecoveryPassword is confidential, so ReadProperty or GenericRead alone is not enough.",
		HackerInsight: "bloodyAD ... get search --filter '(objectClass=msFVE-RecoveryInformation)' --attr msFVE-RecoveryPassword lets an attacker who compromises that principal unlock the drive without ever touching the machine's TPM or local admin credentials.",
		Remediation:   "Restrict delegation of 'Read msFVE-RecoveryInformation' / ReadProperty on these objects to Tier-0 admin groups only; review OU-level delegation that may have granted it more broadly (e.g. Help Desk).",
	},
	"Group-Managed Service Account in an Operator Group With a Readable Password": {
		Description:   "A gMSA sits in Backup/Server/Account/Print Operators (or another privileged group) and a principal that is not an administrator is listed to retrieve its password; each line names the readers. For a reader outside that group, reading the password is equivalent to joining it. When the readers are already in the same privileged groups the password gives them nothing new, and the membership itself is what to remove.",
		HackerInsight: "nxc ldap <dc> -u <reader> -p <pass> --gmsa, then nxc smb <dc> -u '<gmsa>$' -H <hash> -M backup_operator to dump SAM/NTDS without ever touching local admin.",
		Remediation:   "Remove the gMSA from the operator group, or shrink PrincipalsAllowedToRetrievePassword to Tier-0-only principals.",
	},
	"Orphaned adminCount Accounts": {
		Description:   "Accounts keep adminCount=1 and a locked-down ACL after leaving every AdminSDHolder-protected group (nested and primary-group membership count; Key Admins and Enterprise Key Admins are protected; operator groups excluded by dSHeuristics dwAdminSDExMask are not). They look privileged to attackers and tooling, have inheritance disabled, and are often skipped by delegation and cleanup.",
		HackerInsight: "Get-ADUser -LDAPFilter '(adminCount=1)' | where not a member of protected groups; orphaned accounts often retain old SPNs or weak passwords.",
		Remediation:   "Confirm the account is no longer privileged, set adminCount to 0, and re-enable ACL inheritance (dsacls <dn> /resetDefaultDACL or the Security tab).",
	},
	"Kerberoastable Privileged Accounts": {
		Description:   "Privileged accounts with a ServicePrincipalName let any domain user request a service ticket and crack it offline, turning a password guess into domain compromise.",
		HackerInsight: "nxc ldap <dc> -u user -p pass --kerberoasting tgs.txt; prioritise hashes of privileged accounts.",
		Remediation:   "Remove the SPN or move the service to a gMSA. Never run services under Tier-0 accounts; use 25+ character random passwords where unavoidable.",
	},
	"RBCD Configured on Domain Controllers, Privileged Accounts or the Seamless SSO Account": {
		Description:   "msDS-AllowedToActOnBehalfOfOtherIdentity on a DC or privileged account lets the listed principals impersonate any user to it, including Domain Admins.",
		HackerInsight: "impacket-getST -spn cifs/<dc> -impersonate Administrator -dc-ip <dc> <domain>/<controlled$>:<pass>",
		Remediation:   "Clear the attribute (Set-ADComputer <dc> -Clear msDS-AllowedToActOnBehalfOfOtherIdentity) and mark privileged accounts 'sensitive and cannot be delegated'.",
	},
	"Unprivileged Control over OUs and GPO Links": {
		Description:   "Non-admin principals with write rights on an OU (or on its child OUs through an inheritable grant), its gPLink or gPOptions, or its DACL can link a malicious GPO, block inheritance or grant themselves control of every object beneath it. A grant on every kind of object that skips the OU itself is reported for the users, computers and groups it reaches. Delegations that flow to computer objects under an OU holding domain controllers are reported too.",
		HackerInsight: "Check for WriteProperty on gPLink or GenericAll/WriteDacl on OUs, then link an attacker-controlled GPO or take over child objects.",
		Remediation:   "Remove direct ACEs for non-admin principals on OUs; use scoped delegation groups limited to the intended object classes.",
	},
	"Accounts with Cleartext Passwords or Credential Hints in AD Attributes": {
		Description:   "Enabled accounts have userPassword/unixUserPassword populated or contain password-related keywords in their description attribute, exposing credentials to any authenticated LDAP reader.",
		HackerInsight: "nxc ldap <dc> -u user -p pass --users; any domain user can read description and often userPassword/unixUserPassword.",
		Remediation:   "Clear password strings from description and userPassword/unixUserPassword attributes and rotate every affected account immediately.",
	},
	"Nested Groups Inside Privileged Groups": {
		Description:   "One or more non-privileged AD groups are nested directly or transitively inside privileged Tier-0 or Operator groups, granting unintended administrative access to downstream members.",
		HackerInsight: "Unravel nested group chains into Domain Admins / Enterprise Admins / Administrators; compromising any leaf account escalates via inherited group membership.",
		Remediation:   "Remove nested non-Tier-0 groups from privileged groups (Remove-ADGroupMember) and manage Tier-0 memberships directly.",
	},
	"Privileged Accounts with Active Sessions on Non-DC Hosts": {
		Description:   "A Domain Admin or other privileged account holds an active logon session on a workstation or member server, leaving credentials or Kerberos TGTs exposed in LSASS memory if that host is compromised.",
		HackerInsight: "With local admin on the workstation, dump LSASS or Kerberos tickets (nxc smb <host> -M lsassy) to pivot directly to Tier-0.",
		Remediation:   "Prohibit Tier-0 logons on workstations/member servers via Authentication Policies/Silos and GPO Deny logon rules, place admins in Protected Users, and clear cached sessions.",
	},
	"Pre-Created Computer Accounts with Default Password": {
		Description:   "Computer accounts staged as 'pre-Windows 2000' have PASSWD_NOTREQD and a password equal to the lowercase hostname until first use, letting an attacker authenticate as the machine.",
		HackerInsight: "pre2k auth -d <domain> -u user -p pass; or try <host$>:<lowercase hostname> via nxc/kerbrute.",
		Remediation:   "Join or delete unused pre-staged accounts, reset their passwords, and clear PASSWD_NOTREQD (Set-ADAccountControl -PasswordNotRequired $false).",
	},
	"Enrollable Certificate Templates with Weak Key Size": {
		Description:   "Published templates that let low-privileged users request authentication certificates with RSA keys under 2048 bits (or ECC keys under 256 bits) weaken the trust placed in issued certificates.",
		HackerInsight: "certipy find -u user -p pass -dc-ip <dc> and review minimum key size on enrollable templates.",
		Remediation:   "Raise the template minimum key size to 2048 bits or higher (preferably 3072/ECDSA P-256+) and re-issue affected certificates.",
	},
}

// rbcdPrincipalList names the principals in an msDS-AllowedToActOnBehalfOfOtherIdentity list
// (account, computer or group name when known, else the SID), at most five.
func rbcdPrincipalList(data *model.ScanData, sids []string) string {
	names := map[string]string{}
	for _, a := range data.Accounts {
		if a.SID != "" {
			names[a.SID] = a.SAMAccountName
		}
	}
	for _, c := range data.Computers {
		if c.SID != "" {
			names[c.SID] = c.Name + "$"
		}
	}
	for _, g := range data.Groups {
		if g.SID != "" {
			names[g.SID] = g.SAMAccountName
		}
	}
	out := make([]string, 0, len(sids))
	for i, s := range sids {
		if i == 5 {
			out = append(out, fmt.Sprintf("+%d more", len(sids)-5))
			break
		}
		if n := names[s]; n != "" {
			out = append(out, n)
		} else {
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}
