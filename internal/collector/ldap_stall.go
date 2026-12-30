package collector

import (
	"fmt"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/term"
	"github.com/go-ldap/ldap/v3"
)

const (
	ldapTimeout = 30 * time.Second // for one query, or one page of it
	ldapPing    = 10 * time.Second // for the question whether the DC still answers
)

// liveConn is the LDAP connection of a scan. Once the DC has stopped answering, every further
// query fails at once instead of waiting for its own timeout: the scan ends within a minute with
// what was read, and each collector reports its part as not read. A query that timed out on a DC
// that still answers a simple one was only slow, and the scan goes on.
type liveConn struct {
	*ldap.Conn
	timeout, ping time.Duration
	lost          error
}

func (c *liveConn) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if c.lost != nil {
		return nil, c.lost
	}
	res, err := c.Conn.Search(r)
	if err == nil || !c.IsClosing() && (!ldap.IsErrorWithCode(err, ldap.ErrorNetwork) || c.answers()) {
		return res, err
	}
	c.lost = fmt.Errorf("the DC stopped answering: %w", err)
	term.Printf("[!] %v; going on with what was read so far\n", c.lost)
	return res, err
}

// answers asks for the rootDSE, which costs the DC nothing.
func (c *liveConn) answers() bool {
	c.SetTimeout(c.ping)
	defer c.SetTimeout(c.timeout)
	_, err := c.Conn.Search(&ldap.SearchRequest{Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)", Attributes: []string{"dnsHostName"}})
	return err == nil
}

// Lost returns the error that ended the connection during the scan, or nil.
func (c *Client) Lost() error {
	if l, ok := c.conn.(*liveConn); ok {
		return l.lost
	}
	return nil
}
