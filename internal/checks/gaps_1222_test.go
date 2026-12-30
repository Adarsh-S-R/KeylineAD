package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Gaps found by the Dec 22 tool comparison (Samba lab aurora.lab).

func TestRBCDOnDCFromDomainControllerRecord(t *testing.T) {
	d := fdLab()
	// Live LDAP scans keep DCs out of data.Computers; the RBCD list sits on the DC record.
	d.DCs[0].AllowedToActPrincipals = []string{fdDom + "-1300"}
	res := Registry["kad-pam-036"](d)
	if res.Outcome != model.OutcomeVulnerable || res.AffectedCount != 1 {
		t.Fatalf("want 1 Vulnerable, got %s %d", res.Outcome, res.AffectedCount)
	}
	if !strings.Contains(res.AffectedObjects[0].DisplayName, "WS01$") {
		t.Fatalf("RBCD principal not named: %q", res.AffectedObjects[0].DisplayName)
	}
	// The same DC present as a computer too (BloodHound import) is reported once.
	d.Computers = append(d.Computers, model.Computer{Name: "DC01", DN: d.DCs[0].DN, SID: d.DCs[0].SID, AllowedToActPrincipals: []string{fdDom + "-1300"}})
	if res := Registry["kad-pam-036"](d); res.AffectedCount != 1 {
		t.Fatalf("DC reported %d times", res.AffectedCount)
	}
	d.DCs[0].AllowedToActPrincipals = nil
	d.Computers = d.Computers[:1]
	if got := run(t, "kad-pam-036", d); got != model.OutcomeSecure {
		t.Fatalf("clean DC: want Secure, got %s", got)
	}
}

func TestWeakEncOnComputerAccounts(t *testing.T) {
	d := fdLab()
	d.Accounts[1].EncTypesSet, d.Accounts[1].SupportedEncTypes = true, 0x18
	d.Computers = append(d.Computers,
		model.Computer{Name: "APP-RC4", SID: fdDom + "-1301", IsEnabled: true, EncTypesSet: true, SupportedEncTypes: 0x4},
		model.Computer{Name: "APP-OK", SID: fdDom + "-1302", IsEnabled: true, EncTypesSet: true, SupportedEncTypes: 0x1C},
		model.Computer{Name: "APP-UNSET", SID: fdDom + "-1303", IsEnabled: true},
		model.Computer{Name: "APP-OFF", SID: fdDom + "-1304", EncTypesSet: true, SupportedEncTypes: 0x4})
	res := Registry["kad-auth-005"](d)
	if res.Outcome != model.OutcomeVulnerable || res.AffectedCount != 1 || !strings.HasPrefix(res.AffectedObjects[0].DisplayName, "APP-RC4$") {
		t.Fatalf("want only APP-RC4, got %s %+v", res.Outcome, res.AffectedObjects)
	}
}

func TestMemberComputersEndOfSupport(t *testing.T) {
	old := fpNow
	fpNow = func() time.Time { return time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC) }
	defer func() { fpNow = old }()
	d := fdLab()
	d.Computers = []model.Computer{
		{Name: "SRV-OLD2008", IsEnabled: true, OperatingSystem: "Windows Server 2008 R2 Enterprise"},
		{Name: "WKS-OLD7", IsEnabled: true, OperatingSystem: "Windows 7 Professional", OperatingSystemVer: "6.1 (7601)"},
		{Name: "WKS-W10", IsEnabled: true, OperatingSystem: "Windows 10 Enterprise", OperatingSystemVer: "10.0 (19045)"},
		{Name: "SRV-2016", IsEnabled: true, OperatingSystem: "Windows Server 2016 Standard"},
		{Name: "SRV-2012R2", IsEnabled: true, OperatingSystem: "Windows Server 2012 R2 Standard", OperatingSystemVer: "6.3 (9600)"},
		{Name: "WKS-LTSC19", IsEnabled: true, OperatingSystem: "Windows 10 Enterprise LTSC", OperatingSystemVer: "10.0 (17763)"},
		{Name: "WKS-W11-22H2", IsEnabled: true, OperatingSystem: "Windows 11 Enterprise", OperatingSystemVer: "10.0 (22621)"},
		{Name: "WKS-W11-24H2", IsEnabled: true, OperatingSystem: "Windows 11 Enterprise", OperatingSystemVer: "10.0 (26100)"},
		{Name: "SRV-2022", IsEnabled: true, OperatingSystem: "Windows Server 2022 Standard"},
		{Name: "LNX01", IsEnabled: true, OperatingSystem: "Ubuntu 24.04", OperatingSystemVer: "24.04"},
		{Name: "SMB-NAS", IsEnabled: true, OperatingSystem: "Samba-4.19.5"},
		{Name: "SRV-RETIRED", OperatingSystem: "Windows Server 2008 R2 Standard"}, // disabled
	}
	res := Registry["kad-cfg-071"](d)
	got := map[string]string{}
	for _, o := range res.AffectedObjects {
		got[strings.Fields(o.DisplayName)[0]] = o.DisplayName
	}
	want := []string{"SRV-OLD2008", "WKS-OLD7", "WKS-W10", "SRV-2016", "SRV-2012R2", "WKS-W11-22H2"}
	if res.Outcome != model.OutcomeVulnerable || len(got) != len(want) {
		t.Fatalf("got %s %v", res.Outcome, got)
	}
	for _, w := range want {
		if got[w] == "" {
			t.Errorf("%s not reported", w)
		}
	}
	if !strings.Contains(got["SRV-2016"], "support ends 2027-01-12, still supported until then") || !strings.Contains(got["WKS-W10"], "Extended Security Updates") {
		t.Errorf("wording: %q / %q", got["SRV-2016"], got["WKS-W10"])
	}
	// The DC is kad-cfg-051's even when it sits in Computers.
	d.Computers = []model.Computer{{Name: "DC01", DN: d.DCs[0].DN, IsEnabled: true, OperatingSystem: "Windows Server 2012 R2"}}
	if got := run(t, "kad-cfg-071", d); got != model.OutcomeSecure {
		t.Fatalf("DC in Computers: want Secure, got %s", got)
	}
}

func TestEndOfSupportDCSambaNotJudgedAsWindows(t *testing.T) {
	d := fdLab()
	// Samba's winreg reports CurrentBuildNumber 7600; a build that made kad call the DC
	// "Windows Server 2008 R2 or older".
	d.DCs[0].OperatingSystem, d.DCs[0].OSBuild = "Samba-4.19.5-Ubuntu", "7600"
	res := Registry["kad-cfg-051"](d)
	if res.Outcome != model.OutcomeNotEvaluable || !strings.Contains(res.NotEvaluableReason, "Samba") {
		t.Fatalf("want NotEvaluable naming Samba, got %s %q %+v", res.Outcome, res.NotEvaluableReason, res.AffectedObjects)
	}
	// A CA on the Samba DC is not judged as Windows either.
	d.CAs = []model.CertificateAuthority{{Name: "CORP-CA", DNSName: "dc01.corp.local", DN: "CN=CORP-CA"}}
	if res := Registry["kad-cfg-051"](d); res.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("CA on Samba DC: want NotEvaluable, got %s %+v", res.Outcome, res.AffectedObjects)
	}
	if res := Registry["kad-auth-027"](d); res.Outcome != model.OutcomeNotEvaluable || !strings.Contains(res.NotEvaluableReason, "Samba") {
		t.Fatalf("kad-auth-027 on Samba: %s %q", res.Outcome, res.NotEvaluableReason)
	}
	d.CAs = nil
	// A Windows DC beside it is still judged.
	d.DCs = append(d.DCs, model.DomainController{Hostname: "dc02.corp.local", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local",
		OperatingSystem: "Windows Server 2008 R2 Standard", OSBuild: "7601"})
	res = Registry["kad-cfg-051"](d)
	if res.Outcome != model.OutcomeVulnerable || res.AffectedCount != 1 || !strings.HasPrefix(res.AffectedObjects[0].DisplayName, "dc02") {
		t.Fatalf("want dc02 only, got %s %+v", res.Outcome, res.AffectedObjects)
	}
}

func TestNetlogonScriptCredentials(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-cfg-072", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("NETLOGON not read: want NotEvaluable, got %s", got)
	}
	d.NetlogonScanned, d.NetlogonScripts = true, 3
	if got := run(t, "kad-cfg-072", d); got != model.OutcomeSecure {
		t.Fatalf("clean NETLOGON: want Secure, got %s", got)
	}
	d.Accounts[1].ScriptPath = `\\corp.local\NETLOGON\Map-Drives.bat`
	d.Accounts = append(d.Accounts, model.Account{SAMAccountName: "u2", IsEnabled: true, ScriptPath: "map-drives.bat"})
	d.LogonScriptCredentials = []model.LogonScriptCredential{
		{File: "map-drives.bat", LineNum: 3, Reason: "net use with /user: and a password", Line: `net use S: \\fs01\finance /user:CORP\svc.files S******* & echo Summer2`},
		{File: "map-drives.bat", LineNum: 4, Reason: "net use with /user: and a password", Line: `net use T: \\fs01\t /user:CORP\svc.files S*******`},
		{File: "sub/setup.ps1", LineNum: 9, Reason: "ConvertTo-SecureString from a plain-text literal", Line: `$p = ConvertTo-SecureString "H*******" -AsPlainText -Force`},
	}
	res := Registry["kad-cfg-072"](d)
	if res.Outcome != model.OutcomeVulnerable || res.AffectedCount != 2 {
		t.Fatalf("want 2 files, got %s %+v", res.Outcome, res.AffectedObjects)
	}
	first := res.AffectedObjects[0].DisplayName
	for _, w := range []string{`NETLOGON\map-drives.bat line 3`, "+1 more line", "logon script of 2 enabled account(s)"} {
		if !strings.Contains(first, w) {
			t.Errorf("missing %q in %q", w, first)
		}
	}
	if strings.Contains(first, "Summer") {
		t.Errorf("secret leaked: %q", first)
	}
}

func TestNetlogonRelPath(t *testing.T) {
	for in, want := range map[string]string{
		"logon.bat": "logon.bat", `Sub\Logon.BAT`: "sub/logon.bat", `\\corp.local\NETLOGON\x\y.cmd`: "x/y.cmd",
		`\\corp.local\SYSVOL\corp.local\scripts\a.vbs`: "a.vbs", `\\fs01\scripts\a.bat`: "//fs01/scripts/a.bat",
	} {
		if got := lcNetlogonRel(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestGuestAccountEnabled(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-auth-034", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("no Guest collected: want NotEvaluable, got %s", got)
	}
	d.Accounts = append(d.Accounts, model.Account{SAMAccountName: "Guest", SID: fdDom + "-501", UAC: 0x220})
	if got := run(t, "kad-auth-034", d); got != model.OutcomeSecure {
		t.Fatalf("disabled Guest: want Secure, got %s", got)
	}
	d.Accounts[len(d.Accounts)-1].IsEnabled = true
	res := Registry["kad-auth-034"](d)
	if res.Outcome != model.OutcomeVulnerable || !strings.Contains(res.AffectedObjects[0].DisplayName, "password not required") {
		t.Fatalf("enabled Guest: %s %+v", res.Outcome, res.AffectedObjects)
	}
	// A Guest of another domain (other SID prefix) is not this domain's.
	d.Accounts[len(d.Accounts)-1].SID = "S-1-5-21-1-1-1-501"
	if got := run(t, "kad-auth-034", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("foreign Guest: want NotEvaluable, got %s", got)
	}
}

// Microsoft: no other account may have delegation permissions on the Seamless SSO account, whose
// key signs users in to Entra ID. An RBCD entry there is as bad as one on a DC.
func TestRBCDOnSeamlessSSOAccount(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{SID: "S-1-5-21-1-2-3"}, DCs: []model.DomainController{{Hostname: "dc1", DN: "CN=DC1,DC=corp,DC=local"}},
		Computers: []model.Computer{{Name: "AZUREADSSOACC", DN: "CN=AZUREADSSOACC,CN=Computers,DC=corp,DC=local", SID: "S-1-5-21-1-2-3-1500", IsEnabled: true},
			{Name: "WEB1", DN: "CN=WEB1,DC=corp,DC=local", SID: "S-1-5-21-1-2-3-1501", IsEnabled: true, AllowedToActPrincipals: []string{"S-1-5-21-1-2-3-1500"}}}}
	if r := Registry["kad-pam-036"](d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("RBCD on an ordinary server: %s %+v", r.Outcome, r.AffectedObjects)
	}
	d.Computers[0].AllowedToActPrincipals = []string{"S-1-5-21-1-2-3-1501"}
	r := Registry["kad-pam-036"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "RBCD allows WEB1$") {
		t.Fatalf("RBCD on AZUREADSSOACC: %s %+v", r.Outcome, r.AffectedObjects)
	}
}
