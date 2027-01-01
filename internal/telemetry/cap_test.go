package telemetry

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Adarsh-S-R/KeylineAD/internal/evtx"
)

// The group cap used to be shared by all four lists, so 2,500 distinct NTLMv1 sources read from
// Security.evtx filled it and every later Kerberos RC4 event (System.evtx) was dropped. The RC4
// rule then saw KDC events and no RC4 groups and said Secure.
func TestGroupCapIsPerList(t *testing.T) {
	a := NewAggregator()
	for i := 0; i < maxGroups*5+10; i++ {
		a.Add(evtx.Event{EventID: 4624, Provider: "Microsoft-Windows-Security-Auditing",
			Data: map[string]string{"LmPackageName": "NTLM V1", "TargetUserName": fmt.Sprintf("user%d", i), "TargetDomainName": "CORP", "WorkstationName": "WS1"}})
	}
	a.Add(evtx.Event{EventID: 205, Provider: "Microsoft-Windows-Kerberos-Key-Distribution-Center",
		Data: map[string]string{"AccountName": "svc_sql", "ServiceName": "MSSQLSvc/sql01"}})
	r := a.Result()
	if len(r.KerberosRC4) != 1 || r.KerberosRC4[0].User != "svc_sql" {
		t.Fatalf("RC4 event dropped after the NTLMv1 list filled: %+v", r.KerberosRC4)
	}
	if len(r.LegacyAuth) != maxGroups {
		t.Fatalf("legacy list length = %d, want %d", len(r.LegacyAuth), maxGroups)
	}
	// 2,510 sources of one event each; 500 are listed, the other 2,010 events are not.
	if got := r.Truncated["legacyAuth"]; got != maxGroups*5+10-maxGroups {
		t.Fatalf("legacy truncated = %d (map %v)", got, r.Truncated)
	}
	if _, ok := r.Truncated["kerberosRc4"]; ok {
		t.Fatalf("RC4 list flagged as truncated: %v", r.Truncated)
	}
}

// A crafted record can name a user with a megabyte of text; the summary keeps the start of it.
func TestLongNamesAreCut(t *testing.T) {
	a := NewAggregator()
	long := strings.Repeat("é", 500000)
	a.Add(evtx.Event{Provider: "Microsoft-Windows-Security-Auditing", EventID: 4624, Computer: long, Channel: long,
		Data: map[string]string{"TargetUserName": long, "WorkstationName": long, "LmPackageName": "NTLM V1"}})
	got := a.Result().LegacyAuth
	if len(got) != 1 {
		t.Fatalf("groups = %d, want 1", len(got))
	}
	for _, v := range []string{got[0].User, got[0].Source, got[0].Computer} {
		if len(v) > maxName || !utf8.ValidString(v) {
			t.Errorf("a name of %d bytes was kept (valid UTF-8: %v)", len(v), utf8.ValidString(v))
		}
	}
}
