package model

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"
)

// Most objects in a domain carry one of a few permission lists: 10,000 users of the same kind
// repeat the same forty entries. In JSON each list that is used more than once is written once, in
// aceSets, and the objects refer to it by number. Reading puts the lists back, so nothing outside
// this file knows about it.
//
// Built with Go 1.27 or later, scandata_json_stream.go adds the encoding/json/v2 methods, so the
// store streams a scan into its gzip writer instead of building the whole document in memory.
// Both paths write the same bytes (scandata_json_stream_test.go).

type scanDataJSON ScanData // without the methods below

// listKey identifies a permission list by the SHA-256 of its JSON. Keeping the hash rather than
// the text keeps the memory used for counting small on large domains.
type listKey [sha256.Size]byte

type listHasher struct {
	h   hash.Hash
	enc *json.Encoder
}

func newListHasher() *listHasher {
	h := sha256.New()
	return &listHasher{h: h, enc: json.NewEncoder(h)}
}

func (lh *listHasher) key(aces []ACE) (listKey, error) {
	var k listKey
	lh.h.Reset()
	if err := lh.enc.Encode(aces); err != nil {
		return k, err
	}
	lh.h.Sum(k[:0])
	return k, nil
}

// shared returns d in the form it is written: lists used by more than one object moved to
// ACESets, the objects pointing at them. d itself is not changed.
func (d ScanData) shared() (scanDataJSON, error) {
	out := scanDataJSON(d)
	lh := newListHasher()
	keys := make(map[listKey]int, 64) // list -> times used
	type pair struct {
		aces, inh       listKey
		hasAces, hasInh bool
	}
	pairs := make([]pair, len(d.ACLs))
	for i, o := range d.ACLs {
		var err error
		if len(o.ACEs) > 0 {
			if pairs[i].aces, err = lh.key(o.ACEs); err != nil {
				return out, err
			}
			pairs[i].hasAces = true
			keys[pairs[i].aces]++
		}
		if len(o.InheritableACEs) > 0 {
			if pairs[i].inh, err = lh.key(o.InheritableACEs); err != nil {
				return out, err
			}
			pairs[i].hasInh = true
			keys[pairs[i].inh]++
		}
	}
	out.ACLs = append([]ObjectACL(nil), d.ACLs...)
	out.ACESets = nil
	index := map[listKey]int{}
	ref := func(has bool, key listKey, aces []ACE) int {
		if !has || keys[key] < 2 {
			return 0
		}
		if index[key] == 0 {
			out.ACESets = append(out.ACESets, aces)
			index[key] = len(out.ACESets)
		}
		return index[key]
	}
	for i := range out.ACLs {
		o := &out.ACLs[i]
		if o.ACESet = ref(pairs[i].hasAces, pairs[i].aces, o.ACEs); o.ACESet > 0 {
			o.ACEs = nil
		}
		if o.InheritableSet = ref(pairs[i].hasInh, pairs[i].inh, o.InheritableACEs); o.InheritableSet > 0 {
			o.InheritableACEs = nil
		}
	}
	if d.ACLs == nil {
		out.ACLs = nil
	}
	return out, nil
}

// MarshalJSON writes shared permission lists once.
func (d ScanData) MarshalJSON() ([]byte, error) {
	out, err := d.shared()
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// afterRead puts the shared lists back on each object, and cuts logon script lines stored by
// v0.4.0 down to their mask (see ScriptLineMask).
func (in *scanDataJSON) afterRead() error {
	for i := range in.LogonScriptCredentials {
		c := &in.LogonScriptCredentials[i]
		c.Line = ScriptLineMask(c.Line)
	}
	// Every object gets its own copy: later steps fill in names on each one.
	get := func(o *ObjectACL, set int, own []ACE) ([]ACE, error) {
		if set == 0 {
			return own, nil
		}
		if set < 0 || set > len(in.ACESets) {
			return nil, fmt.Errorf("%s refers to permission list %d of %d", o.ObjectDN, set, len(in.ACESets))
		}
		return append([]ACE(nil), in.ACESets[set-1]...), nil
	}
	for i := range in.ACLs {
		o := &in.ACLs[i]
		var err error
		if o.ACEs, err = get(o, o.ACESet, o.ACEs); err != nil {
			return err
		}
		if o.InheritableACEs, err = get(o, o.InheritableSet, o.InheritableACEs); err != nil {
			return err
		}
		o.ACESet, o.InheritableSet = 0, 0
	}
	in.ACESets = nil
	return nil
}

// UnmarshalJSON reads both forms: lists written per object, and shared ones.
func (d *ScanData) UnmarshalJSON(b []byte) error {
	in := scanDataJSON(*d)
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	if err := in.afterRead(); err != nil {
		return err
	}
	*d = ScanData(in)
	return nil
}
