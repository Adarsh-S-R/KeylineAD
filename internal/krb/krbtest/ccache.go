// Package krbtest builds Kerberos credential cache files for tests.
package krbtest

import (
	"encoding/binary"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Ticket is one entry of the cache.
type Ticket struct {
	Service []string // {"krbtgt", "CORP.LOCAL"} for a TGT
	End     time.Time
}

// CCache returns a version 4 credential cache of user in realm.
func CCache(user, realm string, tickets ...Ticket) ([]byte, error) {
	be := binary.BigEndian
	b := []byte{5, 4, 0, 0}
	data := func(v []byte) { b = append(be.AppendUint32(b, uint32(len(v))), v...) }
	principal := func(names ...string) {
		b = be.AppendUint32(b, 1)
		b = be.AppendUint32(b, uint32(len(names)))
		data([]byte(realm))
		for _, n := range names {
			data([]byte(n))
		}
	}
	principal(user)
	for _, t := range tickets {
		tkt := messages.Ticket{TktVNO: 5, Realm: realm, SName: types.PrincipalName{NameType: 2, NameString: t.Service},
			EncPart: types.EncryptedData{EType: 18, Cipher: []byte("0123456789abcdef")}}
		raw, err := tkt.Marshal()
		if err != nil {
			return nil, err
		}
		principal(user)
		principal(t.Service...)
		b = be.AppendUint16(b, 18)
		data(make([]byte, 32))
		for _, at := range []time.Time{t.End.Add(-10 * time.Hour), t.End.Add(-10 * time.Hour), t.End, t.End} {
			b = be.AppendUint32(b, uint32(at.Unix()))
		}
		b = append(b, 0, 0, 0, 0, 0)
		b = be.AppendUint32(b, 0) // addresses
		b = be.AppendUint32(b, 0) // authorization data
		data(raw)
		data(nil)
	}
	return b, nil
}
