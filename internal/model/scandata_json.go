package model

import (
	"encoding/json"
	"fmt"
)

// Most objects in a domain carry one of a few permission lists: 10,000 users of the same kind
// repeat the same forty entries. In JSON each list that is used more than once is written once, in
// aceSets, and the objects refer to it by number. Reading puts the lists back, so nothing outside
// this file knows about it.

type scanDataJSON ScanData // without the methods below

// MarshalJSON writes shared permission lists once.
func (d ScanData) MarshalJSON() ([]byte, error) {
	out := scanDataJSON(d)
	keys := make(map[string]int, 64) // list -> times used
	keyOf := func(aces []ACE) (string, error) {
		b, err := json.Marshal(aces)
		return string(b), err
	}
	type pair struct{ aces, inh string }
	pairs := make([]pair, len(d.ACLs))
	for i, o := range d.ACLs {
		var err error
		if len(o.ACEs) > 0 {
			if pairs[i].aces, err = keyOf(o.ACEs); err != nil {
				return nil, err
			}
			keys[pairs[i].aces]++
		}
		if len(o.InheritableACEs) > 0 {
			if pairs[i].inh, err = keyOf(o.InheritableACEs); err != nil {
				return nil, err
			}
			keys[pairs[i].inh]++
		}
	}
	out.ACLs = append([]ObjectACL(nil), d.ACLs...)
	out.ACESets = nil
	index := map[string]int{}
	ref := func(key string, aces []ACE) int {
		if key == "" || keys[key] < 2 {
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
		if o.ACESet = ref(pairs[i].aces, o.ACEs); o.ACESet > 0 {
			o.ACEs = nil
		}
		if o.InheritableSet = ref(pairs[i].inh, o.InheritableACEs); o.InheritableSet > 0 {
			o.InheritableACEs = nil
		}
	}
	if d.ACLs == nil {
		out.ACLs = nil
	}
	return json.Marshal(out)
}

// UnmarshalJSON reads both forms: lists written per object, and shared ones.
func (d *ScanData) UnmarshalJSON(b []byte) error {
	in := scanDataJSON(*d)
	if err := json.Unmarshal(b, &in); err != nil {
		return err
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
	*d = ScanData(in)
	return nil
}
