package collector

import "testing"

func TestParseReplNeighbor(t *testing.T) {
	v := `<DS_REPL_NEIGHBOR>
	<pszNamingContext>DC=corp,DC=local</pszNamingContext>
	<pszSourceDsaDN>CN=NTDS Settings,CN=DC2,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local</pszSourceDsaDN>
	<ftimeLastSyncSuccess>2026-12-01T10:00:00Z</ftimeLastSyncSuccess>
	<dwLastSyncResult>8453</dwLastSyncResult>
	<cNumConsecutiveSyncFailures>4</cNumConsecutiveSyncFailures>
</DS_REPL_NEIGHBOR>` + "\n\x00"
	n, ok := parseReplNeighbor(v)
	if !ok || n.Source != "DC2" || n.NC != "DC=corp,DC=local" || n.Failures != 4 || n.LastResult != 8453 {
		t.Fatalf("%v %+v", ok, n)
	}
	if _, ok := parseReplNeighbor("not xml"); ok {
		t.Error("junk parsed")
	}
}

func TestParseGPTVersion(t *testing.T) {
	if v, ok := parseGPTVersion([]byte("[General]\r\nVersion=65539\r\n")); !ok || v != 65539 {
		t.Errorf("%d %v", v, ok)
	}
	if _, ok := parseGPTVersion([]byte("[General]\r\n")); ok {
		t.Error("no version")
	}
}
