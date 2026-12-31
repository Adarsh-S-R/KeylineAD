// Package krb holds the Kerberos client steps shared by the LDAP logon and kad kerberoast.
package krb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/credentials"
)

// LoadCCache reads a Kerberos credential cache file and refuses one that cannot be used: empty or
// cut off, without a ticket, or with expired tickets only.
func LoadCCache(path string, now time.Time) (*credentials.CCache, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	// The Kerberos library trusts every length in the file: a broken one stops the program.
	if !intact(b) {
		return nil, fmt.Errorf("%s is not a Kerberos credential cache, or is cut off", path)
	}
	cc := new(credentials.CCache)
	if err := cc.Unmarshal(b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	tickets := cc.GetEntries()
	if len(tickets) == 0 {
		return nil, fmt.Errorf("%s holds no ticket", path)
	}
	var last time.Time
	for _, t := range tickets {
		if t.EndTime.After(last) {
			last = t.EndTime
		}
	}
	if !last.After(now) {
		return nil, fmt.Errorf("the Kerberos ticket in %s expired at %s; get a new one", path, last.UTC().Format("2006-01-02 15:04 MST"))
	}
	return cc, nil
}

// RealmHint explains a failed logon with a ticket from another realm than the domain's ("" when it
// is the same).
func RealmHint(cc *credentials.CCache, domain string) string {
	realm := cc.GetClientRealm()
	if strings.EqualFold(realm, strings.TrimSuffix(domain, ".")) {
		return ""
	}
	return fmt.Sprintf(" (the ticket is from the realm %s, but --domain is %s)", realm, domain)
}

var errShort = errors.New("short")

// intact walks a credential cache the way the library reads it and reports whether every length
// and count stays inside the file.
// Format: https://web.mit.edu/kerberos/krb5-latest/doc/formats/ccache_file_format.html
func intact(b []byte) (ok bool) {
	if len(b) < 2 || b[0] != 5 || b[1] < 1 || b[1] > 4 {
		return false
	}
	version, pos := b[1], 2
	order := binary.ByteOrder(binary.BigEndian)
	if version < 3 {
		order = binary.NativeEndian
	}
	defer func() {
		if r := recover(); r != nil {
			if r != errShort {
				panic(r)
			}
			ok = false
		}
	}()
	skip := func(n int) int {
		if n < 0 || n > len(b)-pos {
			panic(errShort)
		}
		pos += n
		return pos - n
	}
	u16 := func() int { return int(order.Uint16(b[skip(2):])) }
	i32 := func() int { return int(int32(order.Uint32(b[skip(4):]))) }
	data := func() { skip(i32()) }
	// count reads how many entries of at least size bytes follow.
	count := func(size int) int {
		n := i32()
		if n < 0 || n > (len(b)-pos)/size {
			panic(errShort)
		}
		return n
	}
	principal := func() {
		if version > 1 {
			skip(4) // name type
		}
		n := count(4)
		if version == 1 {
			n-- // the realm is counted too
		}
		data() // realm
		for range n {
			data()
		}
	}
	if version == 4 {
		for end := u16(); pos <= end; {
			skip(2) // tag
			skip(u16())
		}
	}
	principal()
	for pos < len(b) {
		principal() // client
		principal() // server
		skip(2)     // key type
		if version == 3 {
			skip(2)
		}
		data()        // key
		skip(16 + 5)  // times, session key flag, ticket flags
		for range 2 { // addresses, authorization data
			for range count(6) {
				skip(2)
				data()
			}
		}
		data() // ticket
		data() // second ticket
	}
	return true
}
