package krb

import (
	"encoding/binary"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/krb/krbtest"
	"github.com/jcmturner/gokrb5/v8/credentials"
)

func ccache(t *testing.T, end time.Time) []byte {
	t.Helper()
	b, err := krbtest.CCache("auditor", "CORP.LOCAL",
		krbtest.Ticket{Service: []string{"krbtgt", "CORP.LOCAL"}, End: end},
		krbtest.Ticket{Service: []string{"ldap", "dc01.corp.local"}, End: end.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoadCCache(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	good := ccache(t, now.Add(time.Hour))
	noTicket, err := krbtest.CCache("auditor", "CORP.LOCAL")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		file []byte
		want string // part of the error, "" for a file that can be used
	}{
		{"valid", good, ""},
		{"empty", nil, "is empty"},
		{"one byte", good[:1], "cut off"},
		{"text", []byte("not a ticket"), "not a Kerberos credential cache"},
		{"half", good[:len(good)/2], "cut off"},
		{"last byte missing", good[:len(good)-1], "cut off"},
		{"no ticket", noTicket, "holds no ticket"},
		{"expired", ccache(t, now.Add(-time.Minute)), "expired at 2026-12-30 11:59 UTC"},
	} {
		path := filepath.Join(t.TempDir(), "krb5cc")
		if err := os.WriteFile(path, tc.file, 0o600); err != nil {
			t.Fatal(err)
		}
		cc, err := LoadCCache(path, now)
		if tc.want == "" {
			if err != nil || cc.GetClientRealm() != "CORP.LOCAL" {
				t.Errorf("%s: %v", tc.name, err)
			}
			if h := RealmHint(cc, "corp.local"); h != "" {
				t.Errorf("same realm: hint %q", h)
			}
			if h := RealmHint(cc, "child.corp.local"); !strings.Contains(h, "CORP.LOCAL") {
				t.Errorf("other realm: hint %q", h)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: error %v, want %q and the file name", tc.name, err, tc.want)
		}
	}
}

// Whatever intact lets through, the library reads without a panic or an allocation the size of a
// broken count. It must also let through what the library can read.
func TestBrokenCCacheNeverReachesTheLibrary(t *testing.T) {
	good := ccache(t, time.Now().Add(time.Hour))
	read := func(b []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("the library panics on a file that passed: %v", r)
			}
		}()
		_ = new(credentials.CCache).Unmarshal(b)
	}
	passed := 0
	try := func(b []byte) {
		if intact(b) {
			passed++
			read(b)
		}
	}
	for i := range good {
		try(good[:i])
		for _, v := range []uint32{0, 1, 0x7fffffff, 0x80000000, 0xffffffff} {
			b := append([]byte{}, good...)
			if i+4 <= len(b) {
				binary.BigEndian.PutUint32(b[i:], v)
				try(b)
			}
		}
	}
	rnd := rand.New(rand.NewSource(1))
	for range 20000 {
		b := append([]byte{}, good...)
		for range 1 + rnd.Intn(4) {
			b[rnd.Intn(len(b))] = byte(rnd.Intn(256))
		}
		if b[1] >= 1 && b[1] <= 4 {
			try(b)
		}
	}
	if !intact(good) || passed < 1000 {
		t.Fatalf("only %d changed files passed: the check refuses too much", passed)
	}
}
