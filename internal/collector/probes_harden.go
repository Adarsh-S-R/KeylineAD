package collector

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// colHostBudget is the most time any one SMB/RPC session to a single host may take in total;
// colMinOpTimeout is the floor for a single read or write on it.
const (
	colHostBudget   = 3 * time.Minute
	colMinOpTimeout = 15 * time.Second
)

// colOpTimeout derives the per-operation deadline from a dial timeout.
func colOpTimeout(dial time.Duration) time.Duration {
	if d := 4 * dial; d > colMinOpTimeout {
		return d
	}
	return colMinOpTimeout
}

// colDeadlineConn puts a deadline on every Read and Write of a TCP connection, capped by an
// overall budget. go-smb2 runs its session and share requests with context.Background() and
// blocks on the socket, so without this a host that accepts a session and then stalls an RPC
// or pipe read would hang the scan forever. When a deadline fires the read fails, go-smb2 shuts
// the connection down and every pending request returns an error.
type colDeadlineConn struct {
	net.Conn
	op   time.Duration
	hard time.Time
	mu   sync.Mutex
}

// colWrapDeadline wraps c with a per-operation timeout op and a total budget (0 = none).
func colWrapDeadline(c net.Conn, op, budget time.Duration) net.Conn {
	dc := &colDeadlineConn{Conn: c, op: op}
	if budget > 0 {
		dc.hard = time.Now().Add(budget)
	}
	return dc
}

func (c *colDeadlineConn) next() time.Time {
	d := time.Now().Add(c.op)
	if !c.hard.IsZero() && c.hard.Before(d) {
		d = c.hard
	}
	return d
}

func (c *colDeadlineConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	_ = c.Conn.SetReadDeadline(c.next())
	c.mu.Unlock()
	return c.Conn.Read(p)
}

// Write also pushes the read deadline out: the reply to this request is what the reader waits for.
func (c *colDeadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	_ = c.Conn.SetDeadline(c.next())
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// colZerologonPatchUBR is the first update revision, per build, of the February 2021 cumulative
// update that made Netlogon secure-RPC enforcement mandatory (CVE-2020-1472 enforcement phase):
// 14393 KB4601318, 17763 KB4601345, 18363 KB4601315, 19041/19042 KB4601319. Builds from 20348
// (Server 2022) on shipped after it.
var colZerologonPatchUBR = map[int]int{
	14393: 4225,
	17763: 1757,
	18363: 1377,
	19041: 804,
	19042: 804,
}

// colZerologonPatched says whether an OS build string ("17763.1757", "20348") includes the
// February 2021 enforcement update. nil = cannot tell (unknown build, or no UBR).
func colZerologonPatched(osBuild string) *bool {
	osBuild = strings.TrimSpace(osBuild)
	if osBuild == "" {
		return nil
	}
	parts := strings.SplitN(osBuild, ".", 2)
	build, err := strconv.Atoi(parts[0])
	if err != nil {
		return nil
	}
	if build >= 20348 {
		t := true
		return &t
	}
	need, known := colZerologonPatchUBR[build]
	if !known || len(parts) < 2 {
		return nil
	}
	ubr, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil
	}
	patched := ubr >= need
	return &patched
}

// colZerologonEnforced decides DomainController.ZerologonEnforced from the
// FullSecureChannelProtection value (present/val) and the OS build. On a DC with the
// February 2021 update enforcement is always on. Otherwise an explicit 1 means enforced and an
// explicit 0 means not; an absent value on a DC whose patch level is unknown is nil (unknown),
// never "not enforced".
func colZerologonEnforced(present bool, val uint32, osBuild string) *bool {
	if p := colZerologonPatched(osBuild); p != nil && *p {
		t := true
		return &t
	}
	if present {
		b := val != 0
		return &b
	}
	if p := colZerologonPatched(osBuild); p != nil && !*p {
		f := false // known pre-Feb-2021 build without the registry opt-in
		return &f
	}
	return nil
}
