package telemetry

import (
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/evtx"
)

func ev(prov string, id int, ch string, data map[string]string) evtx.Event {
	e := evtx.Event{Provider: prov, EventID: id, Channel: ch, Computer: "DC01.corp.local", Time: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Data: data}
	for k := range data {
		e.DataOrder = append(e.DataOrder, k)
	}
	return e
}

func TestAggregator(t *testing.T) {
	a := NewAggregator()
	sec := "Microsoft-Windows-Security-Auditing"
	for i := 0; i < 3; i++ {
		a.Add(ev(sec, 4624, "Security", map[string]string{"TargetUserName": "svc_scan", "TargetDomainName": "CORP", "WorkstationName": "OLDBOX", "AuthenticationPackageName": "NTLM", "LmPackageName": "NTLM V1"}))
	}
	a.Add(ev(sec, 4624, "Security", map[string]string{"TargetUserName": "ANONYMOUS LOGON", "TargetUserSid": "S-1-5-7", "LmPackageName": "NTLM V1", "AuthenticationPackageName": "NTLM"}))
	a.Add(ev(sec, 4624, "Security", map[string]string{"TargetUserName": "bob", "LmPackageName": "-", "AuthenticationPackageName": "Kerberos"}))
	ds := "Microsoft-Windows-ActiveDirectory_DomainService"
	a.Add(ev(ds, 2889, "Directory Service", map[string]string{"Data0": "10.0.0.5:51234", "Data1": `CORP\printer`, "Data2": "1"}))
	a.Add(ev(ds, 2887, "Directory Service", map[string]string{"Data0": "12", "Data1": "4"}))
	a.Add(ev("Microsoft-Windows-Kerberos-Key-Distribution-Center", 205, "System", map[string]string{"AccountName": "svc_old", "ServiceName": "HTTP/web01"}))
	r := a.Result()
	if r.Events != 8 || r.LogonEvents != 5 || r.NTLMLogons != 4 || len(r.LegacyAuth) != 1 || r.LegacyAuth[0].Count != 3 || r.LegacyAuth[0].User != `CORP\svc_scan` {
		t.Fatalf("logons: %+v", r)
	}
	if len(r.InsecureLDAPBinds) != 1 || r.InsecureLDAPBinds[0].Source != "10.0.0.5" || r.InsecureLDAPBinds[0].Detail != "simple bind without TLS" || r.UnsignedLDAPSimple != 12 {
		t.Fatalf("ldap: %+v", r.InsecureLDAPBinds)
	}
	if len(r.KerberosRC4) != 1 || r.KerberosRC4[0].User != "svc_old" || r.KDCEvents != 1 || r.Channels["Directory Service"] != 2 {
		t.Fatalf("rc4: %+v %v", r.KerberosRC4, r.Channels)
	}
}
