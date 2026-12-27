package model

import "testing"

func TestScriptLineCredential(t *testing.T) {
	hits := []string{
		`net use S: \\fs01\finance /user:AURORA\svc.files Summer2026!Fs /persistent:no`,
		`net use \\fs01\share "Pa ss1" /user:corp\bob`,
		`NET USE Z: \\srv\d$ Winter99 /USER:admin`,
		`psexec \\host -u corp\adm -p Secr3t! cmd`,
		`schtasks /create /tn x /tr c:\a.bat /ru corp\svc /rp Backup#2026`,
		`cmdkey /add:srv /user:corp\x /pass:Welcome1!`,
		`wmic /node:srv /user:admin /password:Qwerty123 process list`,
		`$pw = ConvertTo-SecureString "Herbst2026!" -AsPlainText -Force`,
		`$pw = ConvertTo-SecureString -String 'Spring#2026' -AsPlainText -Force`,
		`New-PSDrive -Name X -Root \\srv\s -Password "Hunter22x"`,
		`set ADMINPASS=Sommer2026!`,
		`$SvcPassword = "correcthorse"`,
		`$password = "correcthorse"`,
		`$password = "_S0meth1ng_"`,
		`$pass = 'Winter2026!'`,
		`[string]$password = "Winter2026!"`,
		`$script:password="Winter2026!"`,
		`set PASSWORD=Winter2026!`,
		`set "PASSWORD=Winter2026!"`,
		`Const PASSWORD = "Winter2026!"`,
		`objUser.SetPassword "Temp1234!"`,
		`rem password: Kennwort2026`,
		`:: pwd is Winter2026!`,
	}
	for _, l := range hits {
		if r, s, ok := ScriptLineCredential(l); !ok || s == "" {
			t.Errorf("missed %q (reason %q secret %q)", l, r, s)
		}
	}
	misses := []string{
		`net use S: \\fs01\finance /persistent:no`,
		`net use S: \\fs01\finance %PASS% /user:%USERDOMAIN%\%USERNAME%`,
		`net use S: \\fs01\finance * /user:corp\bob`,
		`net use S: /delete /y`,
		`net use S: \\fs01\finance /user:corp\bob`,
		`net use \\fs01\ipc$ "" /user:""`,
		`set PASSWORD=%1`,
		`set PASSWORD=!pw!`,
		`$pwd = Get-Location`,
		`$password = Read-Host -AsSecureString`,
		`$cred = Get-Credential`,
		`$password = $null`,
		`$password = ""`,
		`$password = "password"`,
		`$password = $args[0]`,
		`if ($password -eq "Winter2026!") { exit }`,
		`$passwords = @()`,
		`$pass = 0`,
		`$pw = ConvertTo-SecureString $plain -AsPlainText -Force`,
		`Invoke-X -Password $secret`,
		`$PasswordLastSet = (Get-ADUser x).PasswordLastSet`,
		`echo Password reset portal: https://sspr.corp.local`,
		`rem the password policy is 14 characters`,
		`rem Password never expires for kiosk accounts`,
		`if "%BYPASS%"=="1" goto end`,
		`set passfile=\\fs01\secure\pw.txt`,
		`copy \\fs01\netlogon\pass.txt %TEMP%`,
		`@echo off`,
	}
	for _, l := range misses {
		if r, s, ok := ScriptLineCredential(l); ok {
			t.Errorf("false positive %q (reason %q secret %q)", l, r, s)
		}
	}
}

func TestRedactSecret(t *testing.T) {
	got := RedactSecret(`net use S: \\fs01\finance /user:AURORA\svc.files Summer2026!Fs /persistent:no`, "Summer2026!Fs")
	want := `net use S: \\fs01\finance /user:AURORA\svc.files S******* /persistent:no`
	if got != want {
		t.Fatalf("got %q", got)
	}
}
