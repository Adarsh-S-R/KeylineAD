//go:build go1.27

package model

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"testing"
)

var _ json.MarshalerTo = ScanData{}

// streamTestScan builds a scan with n objects. Every third object shares one list, the rest
// carry lists of their own.
func streamTestScan(n int) *ScanData {
	shared := []ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x10, Rights: []string{"ReadProperty"}}}
	d := &ScanData{Domain: &DomainInfo{FQDN: "corp.local"}}
	for i := range n {
		o := ObjectACL{ObjectDN: fmt.Sprintf("CN=u%d,DC=corp,DC=local", i), ObjectType: "user", OwnerSID: "S-1-5-32-544"}
		if i%3 == 0 {
			o.ACEs = shared
			o.InheritableACEs = shared
		} else {
			for j := range 6 {
				o.ACEs = append(o.ACEs, ACE{PrincipalSID: fmt.Sprintf("S-1-5-21-1-2-3-%d", 1000+i*10+j), PrincipalName: "<user & co>",
					IsAllow: true, AccessType: "Allow", AccessMask: 0x20, Rights: []string{"WriteProperty", "ExtendedRight"},
					ObjectType: "bf967a68-0de6-11d0-a285-00aa003049e2"})
			}
		}
		d.ACLs = append(d.ACLs, o)
	}
	return d
}

// The v2 streaming method must write exactly what MarshalJSON writes, so a scan saved by either
// toolchain reads the same.
func TestScanDataMarshalJSONToMatchesMarshalJSON(t *testing.T) {
	cases := map[string]*ScanData{
		"built":   streamTestScan(30),
		"empty":   {},
		"noLists": {ACLs: []ObjectACL{{ObjectDN: "CN=a"}}},
	}
	if raw, err := os.ReadFile("../../examples/corp-local.json"); err == nil {
		var d ScanData
		if err := jsonv1.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		cases["example"] = &d
	}
	for name, d := range cases {
		want, err := jsonv1.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(d, jsonv1.DefaultOptionsV1())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: v2 output differs from MarshalJSON:\n got  %.300s\n want %.300s", name, got, want)
		}
		var buf bytes.Buffer
		if err := json.MarshalWrite(&buf, *d, jsonv1.DefaultOptionsV1()); err != nil || !bytes.Equal(buf.Bytes(), want) {
			t.Fatalf("%s: by value: %v", name, err)
		}
	}
}

// A file written before lists were shared (v0.4) and one written with shared lists (v0.5) must
// both read back to the same objects, by encoding/json and by v2 in v1 mode.
func TestScanDataRoundTripOldAndNewForms(t *testing.T) {
	d := streamTestScan(12)
	v04, err := jsonv1.Marshal(scanDataJSON(*d))
	if err != nil {
		t.Fatal(err)
	}
	v05, err := jsonv1.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(v04, v05) || !bytes.Contains(v05, []byte(`"aceSets"`)) {
		t.Fatal("test scan has no shared lists")
	}
	for name, b := range map[string][]byte{"v0.4": v04, "v0.5": v05} {
		var a, c ScanData
		if err := jsonv1.Unmarshal(b, &a); err != nil {
			t.Fatal(name, err)
		}
		if err := json.UnmarshalRead(bytes.NewReader(b), &c, jsonv1.DefaultOptionsV1()); err != nil {
			t.Fatal(name, err)
		}
		for which, got := range map[string]ScanData{"v1": a, "v2": c} {
			if !reflect.DeepEqual(got.ACLs, d.ACLs) || got.ACESets != nil {
				t.Errorf("%s read by %s: permission lists differ", name, which)
			}
		}
	}
}

// Saving a scan streams it: the v2 encoder must not build the whole document, nor keep the
// text of every permission list while counting the shared ones.
func TestScanDataMarshalStreams(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts are not meaningful under -race")
	}
	d := streamTestScan(20000)
	size, err := countingWrite(d)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := countingWrite(d); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("document %d bytes, allocated %d bytes", size, alloc)
	if alloc > uint64(size)/2 {
		t.Errorf("writing a %d byte scan allocated %d bytes: it is built in memory", size, alloc)
	}
}

func countingWrite(d *ScanData) (int64, error) {
	var n countWriter
	enc := jsontext.NewEncoder(&n, jsonv1.DefaultOptionsV1())
	err := json.MarshalEncode(enc, d)
	return int64(n), err
}

type countWriter int64

func (c *countWriter) Write(p []byte) (int, error) { *c += countWriter(len(p)); return len(p), nil }

var _ io.Writer = (*countWriter)(nil)
