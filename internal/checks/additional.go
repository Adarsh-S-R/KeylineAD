package checks

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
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
	for _, rid := range []string{"-512", "-516", "-518", "-519", "-521"} {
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

	Registry["kad-pam-034"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("group membership not collected")
		}
		members := protectedMembers(data.Groups)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.AdminCount == 1 && !members[strings.ToLower(a.DN)] && !strings.EqualFold(a.SAMAccountName, "krbtgt") {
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
		members := protectedMembers(data.Groups)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || len(a.SPNs) == 0 || strings.EqualFold(a.SAMAccountName, "krbtgt") {
				continue
			}
			if a.AdminCount == 1 || members[strings.ToLower(a.DN)] {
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
		members := protectedMembers(data.Groups)
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if dcDN[strings.ToLower(c.DN)] && len(c.AllowedToActPrincipals) > 0 {
				affected = append(affected, computerObj(c))
			}
		}
		for _, a := range data.Accounts {
			if len(a.AllowedToActPrincipals) > 0 && (a.AdminCount == 1 || members[strings.ToLower(a.DN)]) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	Registry["kad-cfg-031"] = func(data *model.ScanData) model.CheckResult {
		withACL := false
		priv := privilegedSIDs(data)
		var affected []model.AffectedObject
		for _, ou := range data.OUs {
			if len(ou.ACEs) == 0 {
				continue
			}
			withACL = true
			for _, a := range ou.ACEs {
				if !a.IsAllow || a.IsInherited || !untrustedPrincipal(a.PrincipalSID, priv) {
					continue
				}
				m := a.AccessMask
				linkRight := m&aceWriteProp != 0 && (a.ObjectType == "" || strings.Contains(a.ObjectType, gpLinkGUID))
				if m&(aceGenericAll|aceGenericWrit|aceWriteDacl|aceWriteOwner) != 0 || linkRight {
					name := a.PrincipalName
					if name == "" {
						name = acl.WellKnownSIDName(a.PrincipalSID)
					}
					affected = append(affected, model.AffectedObject{ID: a.PrincipalSID, Type: "ou", DisplayName: name + " -> " + ou.Name, DN: ou.DN})
					break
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
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			// WORKSTATION_TRUST_ACCOUNT + PASSWD_NOTREQD and never authenticated: matches pre-staged "pre-Windows 2000" accounts
			if c.IsEnabled && c.UAC&0x20 != 0 && c.LastLogon == nil {
				affected = append(affected, computerObj(c))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	Registry["kad-cfg-032"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if t.MinKeySize > 0 && t.MinKeySize < 2048 && !t.RequiresManagerApproval &&
				templateHasAuthEKU(t) && templateEnrollableByLowPriv(data, t, false) {
				affected = append(affected, escTemplateObj(data, t, false))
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
					DisplayName: `\` + dc.Hostname + `\` + share,
				})
			}
		}
		if !probed {
			return notEvaluable("Guest/anonymous SMB share probe not run (use --profile full)")
		}
		if len(affected) == 0 {
			return secure()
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
					DisplayName: `\` + dc.Hostname + `\` + share,
				})
			}
		}
		if !probed {
			return notEvaluable("Guest/anonymous SMB share write probe not run (use --profile full)")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// BitLocker Recovery Passwords Readable by Non-Tier0 Principal
	Registry["kad-cfg-034"] = func(data *model.ScanData) model.CheckResult {
		if data.BitLockerRecoveryACLs == nil {
			return notEvaluable("BitLocker recovery (msFVE-RecoveryInformation) ACLs not collected")
		}
		priv := privilegedSIDs(data)
		var affected []model.AffectedObject
		for _, o := range data.BitLockerRecoveryACLs {
			for _, a := range o.ACEs {
				if !a.IsAllow || !untrustedPrincipal(a.PrincipalSID, priv) {
					continue
				}
				m := a.AccessMask
				readRecovery := m&aceReadProp != 0 && (a.ObjectType == "" || strings.Contains(strings.ToLower(a.ObjectType), bitlockerGUID))
				if m&(aceGenericAll|aceGenericRead) != 0 || readRecovery || (m&aceExtRight != 0 && a.ObjectType == "") {
					affected = append(affected, model.AffectedObject{
						ID: a.PrincipalSID, Type: "bitlocker",
						DisplayName: acl.WellKnownSIDName(a.PrincipalSID) + " can read " + o.ObjectDN,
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
		Description:   "A non-Tier-0 principal holds ReadProperty, ExtendedRight, or GenericAll on an msFVE-RecoveryInformation object, letting it read the BitLocker recovery password stored for that computer.",
		HackerInsight: "bloodyAD ... get search --filter '(objectClass=msFVE-RecoveryInformation)' --attr msFVE-RecoveryPassword lets an attacker who compromises that principal unlock the drive without ever touching the machine's TPM or local admin credentials.",
		Remediation:   "Restrict delegation of 'Read msFVE-RecoveryInformation' / ReadProperty on these objects to Tier-0 admin groups only; review OU-level delegation that may have granted it more broadly (e.g. Help Desk).",
	},
	"Group-Managed Service Account in an Operator Group With a Readable Password": {
		Description:   "A gMSA sits in Backup/Server/Account/Print Operators (or another privileged group) while a non-Tier-0 principal is listed to retrieve its password. Reading the password is equivalent to joining that operator group directly.",
		HackerInsight: "nxc ldap <dc> -u <reader> -p <pass> --gmsa, then nxc smb <dc> -u '<gmsa>$' -H <hash> -M backup_operator to dump SAM/NTDS without ever touching local admin.",
		Remediation:   "Remove the gMSA from the operator group, or shrink PrincipalsAllowedToRetrievePassword to Tier-0-only principals.",
	},
	"Orphaned adminCount Accounts": {
		Description:   "Accounts keep adminCount=1 and a locked-down ACL after leaving every AdminSDHolder-protected group. They look privileged to attackers and tooling, have inheritance disabled, and are often skipped by delegation and cleanup.",
		HackerInsight: "Get-ADUser -LDAPFilter '(adminCount=1)' | where not a member of protected groups; orphaned accounts often retain old SPNs or weak passwords.",
		Remediation:   "Confirm the account is no longer privileged, set adminCount to 0, and re-enable ACL inheritance (dsacls <dn> /resetDefaultDACL or the Security tab).",
	},
	"Kerberoastable Privileged Accounts": {
		Description:   "Privileged accounts with a ServicePrincipalName let any domain user request a service ticket and crack it offline, turning a password guess into domain compromise.",
		HackerInsight: "nxc ldap <dc> -u user -p pass --kerberoasting tgs.txt; prioritise hashes of privileged accounts.",
		Remediation:   "Remove the SPN or move the service to a gMSA. Never run services under Tier-0 accounts; use 25+ character random passwords where unavoidable.",
	},
	"RBCD Configured on Domain Controllers or Privileged Accounts": {
		Description:   "msDS-AllowedToActOnBehalfOfOtherIdentity on a DC or privileged account lets the listed principals impersonate any user to it, including Domain Admins.",
		HackerInsight: "impacket-getST -spn cifs/<dc> -impersonate Administrator -dc-ip <dc> <domain>/<controlled$>:<pass>",
		Remediation:   "Clear the attribute (Set-ADComputer <dc> -Clear msDS-AllowedToActOnBehalfOfOtherIdentity) and mark privileged accounts 'sensitive and cannot be delegated'.",
	},
	"Unprivileged Control over OUs and GPO Links": {
		Description:   "Non-admin principals with write rights on an OU, its gPLink, or its DACL can link a malicious GPO or grant themselves control of every object beneath it.",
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
		Description:   "Templates that let low-privileged users request authentication certificates with keys under 2048 bits weaken the trust placed in issued certificates.",
		HackerInsight: "certipy find -u user -p pass -dc-ip <dc> and review minimum key size on enrollable templates.",
		Remediation:   "Raise the template minimum key size to 2048 bits or higher (preferably 3072/ECDSA P-256+) and re-issue affected certificates.",
	},
}
