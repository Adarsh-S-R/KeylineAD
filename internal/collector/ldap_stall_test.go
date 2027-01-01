package collector

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// stallClient is a client of a DC that answers the searches answer allows, and no others.
func stallClient(t *testing.T, answer func(n int, base string) bool) *Client {
	t.Helper()
	n := 0
	conn := ldapPeer(t, func(id int64, op *ber.Packet, send func(*ber.Packet)) {
		if op.Tag != ldap.ApplicationSearchRequest {
			return
		}
		n++
		base := op.Children[0].Data.String()
		if !answer(n, base) {
			return
		}
		send(ldapEntry(id, base, replMetaAttr, "<DS_REPL_ATTR_META_DATA><pszAttributeName>cn</pszAttributeName></DS_REPL_ATTR_META_DATA>"))
		send(ldapResult(id, ldap.ApplicationSearchResultDone, 0, ""))
	})
	const timeout = 200 * time.Millisecond
	conn.SetTimeout(timeout)
	return &Client{conn: &liveConn{Conn: conn, timeout: timeout, ping: timeout}, baseDN: "DC=corp,DC=local"}
}

// After a DC stalled, every later query waited for its own timeout, up to 3,000 times 30 seconds
// for the replication metadata alone.
func TestScanStopsWaitingForAStalledDC(t *testing.T) {
	var targets []ReplTarget
	for i := range 300 {
		targets = append(targets, ReplTarget{DN: fmt.Sprintf("CN=u%d,DC=corp,DC=local", i)})
	}
	c := stallClient(t, func(n int, _ string) bool { return n <= 3 })
	start := time.Now()
	meta, err := c.CollectReplMetadata(targets)
	if len(meta) != 3 || err == nil || !strings.Contains(err.Error(), "stopped answering") {
		t.Errorf("%d objects, err %v; want the 3 that were read and an error", len(meta), err)
	}
	if _, err := c.CollectAccounts(); err == nil {
		t.Error("a later collector did not report that it read nothing")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	if c.Lost() == nil {
		t.Error("the scan does not know that the DC stopped answering")
	}
}

// One query that takes too long does not end the scan while the DC answers others.
func TestSlowQueryDoesNotEndTheScan(t *testing.T) {
	c := stallClient(t, func(_ int, base string) bool { return base != "CN=slow" })
	if _, err := c.searchBase("CN=slow", nil); err == nil {
		t.Fatal("the slow query did not time out")
	}
	if e, err := c.searchBase("CN=next", []string{replMetaAttr}); err != nil || e == nil || c.Lost() != nil {
		t.Errorf("next query: %v, lost %v", err, c.Lost())
	}
}

// An LDAP error is an answer; a closed connection is the end.
func TestLostConnectionIsNotAnLDAPError(t *testing.T) {
	conn := ldapPeer(t, func(id int64, _ *ber.Packet, send func(*ber.Packet)) {
		send(ldapResult(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultNoSuchObject, "gone"))
	})
	c := &Client{conn: &liveConn{Conn: conn, timeout: time.Second, ping: time.Second}}
	if _, err := c.searchBase("CN=x", nil); !colIsNoSuchObject(err) || c.Lost() != nil {
		t.Errorf("LDAP error: %v, lost %v", err, c.Lost())
	}
	conn.Close()
	if _, err := c.searchBase("CN=x", nil); err == nil || c.Lost() == nil || !errors.Is(c.Lost(), err) {
		t.Errorf("closed connection: %v, lost %v", err, c.Lost())
	}
}
