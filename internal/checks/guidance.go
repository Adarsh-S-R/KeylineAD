package checks

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

//go:embed rule_guidance.json
var ruleGuidanceJSON []byte

// RuleGuidance holds structured executive & technical remediation guidance for a rule.
type RuleGuidance struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Description        string   `json:"description"`
	HackerInsight      string   `json:"hacker_insight"`
	VerificationCmd    string   `json:"verification_cmd"`
	RemediationSummary string   `json:"remediation_summary"`
	RemediationCLI     string   `json:"remediation_cli"`
	RemediationGUI     string   `json:"remediation_gui"`
	ValidationCmd      string   `json:"validation_cmd"`
	References         []string `json:"references"`
}

var (
	richByID   = map[string]RuleGuidance{}
	richByName = map[string]RuleGuidance{}
)

func init() {
	var list []RuleGuidance
	if err := json.Unmarshal(ruleGuidanceJSON, &list); err == nil {
		for _, g := range list {
			if g.ID != "" {
				richByID[g.ID] = g
			}
			if g.Name != "" {
				richByName[g.Name] = g
			}
		}
	}
}

// guidanceEntry holds clean-room analyst descriptions, pentest verification hints,
// and defender remediations for check rendering in HTML, JSON, and the Web UI.
type guidanceEntry struct {
	Description   string
	HackerInsight string
	Remediation   string
}

var checkGuidance = map[string]guidanceEntry{
	"AS-REP Roastable Accounts": {
		Description:   "Accounts with DONT_REQ_PREAUTH (UAC 0x400000) allow attackers to request Kerberos AS-REP tickets without knowing the password and crack the encrypted part offline.",
		HackerInsight: "nxc ldap <dc> -u user -p pass --asreproast asrep.txt && hashcat -m 18200 asrep.txt wordlist.txt",
		Remediation:   "Set-ADAccountControl -Identity <user> -DoesNotRequirePreAuth $false",
	},
	"Kerberoastable Service Accounts": {
		Description:   "Enabled user accounts with registered ServicePrincipalNames (SPNs) allow any authenticated domain user to request TGS tickets encrypted with the account's password hash for offline cracking.",
		HackerInsight: "nxc ldap <dc> -u user -p pass --kerberoasting tgs.txt && hashcat -m 13100 tgs.txt wordlist.txt",
		Remediation:   "Migrate service accounts to gMSA (New-ADServiceAccount) or enforce 25+ char random passwords and AES-only msDS-SupportedEncryptionTypes=24.",
	},
	"Accounts with Password Not Required": {
		Description:   "Accounts with PASSWD_NOTREQD (UAC 0x20) bypass domain minimum password length and complexity requirements and may hold blank passwords.",
		HackerInsight: "nxc smb <dc> -u <target_user> -p '' --shares",
		Remediation:   "Set-ADAccountControl -Identity <user> -PasswordNotRequired $false",
	},
	"KRBTGT Password Age": {
		Description:   "If the krbtgt password is not rotated periodically, compromised krbtgt NTLM/AES keys remain valid indefinitely for Golden Ticket forging.",
		HackerInsight: "impacket-ticketer -nthash <krbtgt_nt> -domain-sid <sid> -domain <domain> Administrator",
		Remediation:   "Rotate krbtgt twice (at least 10 hours apart) using Microsoft's official New-KrbtgtKeys.ps1 workflow.",
	},
	"Risky DCSync Permissions": {
		Description:   "Non-privileged principals hold DS-Replication-Get-Changes-All or GenericAll on the domain naming context, allowing full domain credential extraction via DRSUAPI.",
		HackerInsight: "secretsdump.py '<domain>/<user>:<pass>@<dc>' -just-dc-ntlm",
		Remediation:   "Remove non-DC/non-Enterprise-Admin replication ACEs on the domain root object ACL.",
	},
	"Unconstrained Delegations Detected": {
		Description:   "Non-DC systems/accounts configured for unconstrained Kerberos delegation cache incoming TGTs in LSASS memory, enabling privilege escalation via coercion (PrinterBug/PetitPotam).",
		HackerInsight: "Coerce DC auth to compromised unconstrained host and extract DC$ TGT from LSASS, then DCSync.",
		Remediation:   "Disable TrustedForDelegation (Set-ADAccountControl -Identity <obj> -TrustedForDelegation $false) or move to constrained delegation.",
	},
	"Privileged Users Allowed to Be Delegated": {
		Description:   "Privileged accounts are not marked 'Account is sensitive and cannot be delegated', allowing captured TGTs/S4U transitions to impersonate them.",
		HackerInsight: "Add-ADGroupMember / S4U2Self impersonation when constrained delegation trusts target services.",
		Remediation:   "Set-ADUser -Identity <user> -AccountNotDelegated $true and add to Protected Users.",
	},
	"Non-Administrative Users Can Add Computer Accounts": {
		Description:   "ms-DS-MachineAccountQuota > 0 lets standard authenticated users join up to 10 arbitrary machine accounts for RBCD, Kerberos relay, or SPN-based attacks.",
		HackerInsight: "bloodyAD -u <user> -p '<pass>' -d <domain> --host <dc> add computer 'FAKEPC$' 'Pass123!'",
		Remediation:   "Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota'='0'}",
	},
	"LAPS Not in Use": {
		Description:   "Computers lack Local Administrator Password Solution (LAPS) expiry metadata, risking shared static local administrator credentials across endpoints.",
		HackerInsight: "Check local admin hash reuse across subnets: nxc smb <cidr> -u Administrator -H <nt_hash> --local-auth",
		Remediation:   "Deploy Windows LAPS (msLAPS) via GPO and restrict ReadPassword rights to Tiered admin groups.",
	},
	"Certificate Templates with Enrollee-Supplied Subject in ADCS (ESC1)": {
		Description:   "ADCS template allows low-privileged enrollment, sets CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, requires no manager approval, and includes an authentication EKU.",
		HackerInsight: "certipy req -u <user>@<domain> -p '<pass>' -ca <ca> -template <tmpl> -upn Administrator@<domain>",
		Remediation:   "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT or require Manager Approval and restrict Enroll ACLs.",
	},
	"Unrestricted Certificate Template Modification Rights in ADCS (ESC4)": {
		Description:   "Non-privileged principals have GenericAll/WriteDacl/WriteOwner/WriteProperty on a certificate template and can reconfigure it into an ESC1 template.",
		HackerInsight: "certipy template -u <user>@<domain> -p '<pass>' -template <tmpl> -save-old",
		Remediation:   "Remove non-admin write ACEs from the template under CN=Certificate Templates,CN=Public Key Services.",
	},
	"Certificate Authority Allows Arbitrary SAN in ADCS (ESC6)": {
		Description:   "The CA sets EDITF_ATTRIBUTESUBJECTALTNAME2, enabling enrollees on any client-auth template to specify arbitrary SANs for impersonation.",
		HackerInsight: "certipy req -u <user>@<domain> -p '<pass>' -ca <ca> -template User -upn Administrator@<domain>",
		Remediation:   "certutil -config '<host>\\<ca>' -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 && net stop certsvc && net start certsvc",
	},
	"Web Enrollment Allows NTLM Relay in ADCS (ESC8)": {
		Description:   "ADCS HTTP/HTTPS web enrollment (/certsrv/) accepts NTLM authentication without Extended Protection for Authentication (EPA), permitting NTLM relay.",
		HackerInsight: "impacket-ntlmrelayx -t http://<ca>/certsrv/certfnsh.asp -smb2support --adcs --template DomainController",
		Remediation:   "Disable unused Web Enrollment or enforce HTTPS + Extended Protection for Authentication (EPA) in IIS.",
	},
}

// RichGuidanceFor returns full structured guidance (overview, verification CLI, CLI/GUI fix, validation, references).
func RichGuidanceFor(testID, name string) (RuleGuidance, bool) {
	rg, ok := richByID[testID]
	if !ok {
		rg, ok = richByName[name]
	}
	// Preserve hand-verified commands/prose from checkGuidance when present.
	if g, curated := checkGuidance[name]; curated {
		if g.Description != "" && rg.Description == "" {
			rg.Description = g.Description
		}
		if g.HackerInsight != "" && rg.VerificationCmd == "" {
			rg.VerificationCmd = g.HackerInsight
		}
		if g.Remediation != "" && rg.RemediationCLI == "" {
			rg.RemediationCLI = g.Remediation
		}
		ok = true
	}
	return rg, ok
}

// GuidanceFor returns the curated description, verification hint and remediation for a rule.
func GuidanceFor(name string) (description, hackerInsight, remediation string) {
	if g, ok := checkGuidance[name]; ok {
		return g.Description, g.HackerInsight, g.Remediation
	}
	if rg, ok := richByName[name]; ok {
		insight := rg.VerificationCmd
		if insight == "" {
			insight = rg.HackerInsight
		}
		remed := rg.RemediationCLI
		if remed == "" {
			remed = rg.RemediationSummary
		}
		return rg.Description, insight, remed
	}
	return "", "", ""
}

func applyGuidance(res *model.CheckResult) {
	if res == nil {
		return
	}
	if g, ok := checkGuidance[res.Name]; ok {
		if res.Description == "" {
			res.Description = g.Description
		}
		if res.HackerInsight == "" {
			res.HackerInsight = g.HackerInsight
		}
		if res.Remediation == "" {
			res.Remediation = g.Remediation
		}
		return
	}
	if rg, ok := RichGuidanceFor(res.TestID, res.Name); ok {
		if res.Description == "" {
			res.Description = rg.Description
		}
		if res.HackerInsight == "" {
			if rg.VerificationCmd != "" {
				res.HackerInsight = rg.VerificationCmd
			} else {
				res.HackerInsight = rg.HackerInsight
			}
		}
		if res.Remediation == "" {
			if rg.RemediationCLI != "" {
				res.Remediation = rg.RemediationCLI
			} else {
				res.Remediation = rg.RemediationSummary
			}
		}
		if res.Description != "" && res.HackerInsight != "" && res.Remediation != "" {
			return
		}
	}
	if res.Description == "" {
		res.Description = fmt.Sprintf("Evaluates Active Directory posture rule '%s' (%s).", res.Name, res.Category)
	}
	if res.HackerInsight == "" {
		res.HackerInsight = inferDefaultInsight(res)
	}
	if res.Remediation == "" {
		res.Remediation = inferDefaultRemediation(res)
	}
}

func inferDefaultInsight(res *model.CheckResult) string {
	n := strings.ToLower(res.Name)
	switch {
	case strings.Contains(n, "adcs") || strings.Contains(n, "esc"):
		return "certipy find -u <user>@<domain> -p '<pass>' -dc-ip <dc> -vulnerable"
	case strings.Contains(n, "gpo"):
		return "Inspect GPO ACLs/links via bloodyAD or SYSVOL \\\\<domain>\\SYSVOL\\<domain>\\Policies"
	case strings.Contains(n, "smb"):
		return "nxc smb <dc_or_subnet> --gen-relay-list relay_targets.txt"
	case strings.Contains(n, "ldap"):
		return "Run NTLM relay checks against LDAP/LDAPS when signing or channel binding is disabled."
	case strings.Contains(n, "delegat"):
		return "bloodyAD / impacket-findDelegation <domain>/<user>:<pass> -target-domain <domain>"
	default:
		return fmt.Sprintf("Review affected %s objects in KeylineAD Graph & verify permissions with nxc / bloodyAD.", strings.ToLower(res.Category))
	}
}

func inferDefaultRemediation(res *model.CheckResult) string {
	n := strings.ToLower(res.Name)
	switch {
	case strings.Contains(n, "adcs") || strings.Contains(n, "esc"):
		return "Harden PKI template/CA ACLs and disable legacy enrollment flags per Microsoft KB5014754."
	case strings.Contains(n, "smb"):
		return "Enable GPO: Microsoft network server/client: Digitally sign communications (always); disable SMBv1."
	case strings.Contains(n, "ldap"):
		return "Set LDAPServerIntegrity=2 (Require Signing) and LdapEnforceChannelBinding=2 on all Domain Controllers."
	case strings.Contains(n, "gpo"):
		return "Restrict GPO Edit/Write permissions to Tier-0 administrators and enable Hardened UNC Paths."
	default:
		return fmt.Sprintf("Remediate affected objects under '%s' and re-run KeylineAD scan to confirm.", res.Name)
	}
}
