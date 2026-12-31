package gofp

import (
	"fmt"
	"slices"
)

// ChangeKind is what happened to one key or record between two archives.
type ChangeKind uint8

// The kinds. Unexplained means the files differ and no record says where.
const (
	Unexplained ChangeKind = iota
	Added
	Removed
	Changed
	Doubtful // nothing is known to differ, and equality cannot be told either
)

func (k ChangeKind) String() string {
	return [...]string{"unexplained", "added", "removed", "changed", "doubtful"}[k]
}

// Change is one line of the difference between two builds of a package.
type Change struct {
	Key     Key
	Record  bool // Key.Name is the name of a Record, not of a definition
	Repeats bool // the Record only says again what others say, or is the build id
	Kind    ChangeKind
	Parts   Parts // for Changed: the parts that certainly differ
	Why     []Reason
}

// Changes lists what differs from a to b, sorted by key, records last.
func Changes(a, b *Archive) []Change {
	res := symChanges(a, b)
	res = append(res, sharingChanges(a, b, res)...)
	res = append(res, recordChanges(a, b)...)
	slices.SortStableFunc(res, func(x, y Change) int {
		if x.Record != y.Record {
			if x.Record {
				return 1
			}
			return -1
		}
		return compareKeys(x.Key, y.Key)
	})
	// Neither the build id nor a repeating record explains anything.
	explained := slices.ContainsFunc(res, func(c Change) bool { return c.Kind != Doubtful && !c.Repeats })
	rebuilt := slices.ContainsFunc(res, func(c Change) bool { return c.Record && c.Key.Name == buildIDRecord })
	// Two files that differ only in their build ids have nothing left to explain.
	differs := a.rest != b.rest || a.Hash != b.Hash && !rebuilt
	if differs && !explained {
		why := Reason{Code: "unexplained", Off: -1, Detail: "the files differ and no record does"}
		res = append(res, Change{Record: true, Kind: Unexplained, Why: []Reason{why}})
	}
	return res
}

func byKey(a *Archive) map[Key][]*Sym {
	m := make(map[Key][]*Sym, len(a.Syms))
	for _, s := range a.Syms {
		m[s.Key] = append(m[s.Key], s)
	}
	return m
}

func symChanges(a, b *Archive) []Change {
	var res []Change
	old, cur := byKey(a), byKey(b)
	for k, x := range old {
		y, ok := cur[k]
		if !ok {
			res = append(res, Change{Key: k, Kind: Removed})
		} else if c, ok := symChange(k, x, y); ok {
			res = append(res, c)
		}
	}
	for k := range cur {
		if _, ok := old[k]; !ok {
			res = append(res, Change{Key: k, Kind: Added})
		}
	}
	return res
}

func symChange(k Key, a, b []*Sym) (Change, bool) {
	all := CompareAll(a, b, everyPart)
	switch all.Answer {
	case Same:
		return Change{}, false
	case Unknown:
		return Change{Key: k, Kind: Doubtful, Why: all.Why}, true
	}
	c := Change{Key: k, Kind: Changed, Why: all.Why}
	for _, p := range allParts {
		if CompareAll(a, b, p).Answer == Different {
			c.Parts |= p
		}
	}
	return c, true
}

// sharingChanges finds definitions that started or stopped to share unnamed data, which no single definition shows.
func sharingChanges(a, b *Archive, done []Change) []Change {
	groups := func(x *Archive) map[string][]Key {
		m := map[string][]Key{}
		for _, g := range x.SharedAnon() {
			m[fmt.Sprintf("%q", g)] = g
		}
		return m
	}
	old, cur := groups(a), groups(b)
	seen := map[Key]bool{}
	for _, c := range done {
		seen[c.Key] = c.Kind != Doubtful
	}
	var res []Change
	add := func(from, other map[string][]Key) {
		for name, keys := range from {
			if _, ok := other[name]; ok {
				continue
			}
			for _, k := range keys {
				if !seen[k] {
					seen[k] = true
					why := Reason{Code: "shared", Off: -1, Detail: "it shares unnamed data with other definitions than before"}
					res = append(res, Change{Key: k, Kind: Changed, Parts: Content, Why: []Reason{why}})
				}
			}
		}
	}
	add(old, cur)
	add(cur, old)
	return res
}

func recordChanges(a, b *Archive) []Change {
	repeats := map[string]bool{}
	collect := func(x *Archive) map[string][]Digest {
		m := map[string][]Digest{}
		for _, r := range slices.Concat(x.Foreign, x.Other) {
			m[r.Name] = append(m[r.Name], r.Hash)
			repeats[r.Name] = r.Repeats
		}
		for _, v := range m {
			slices.SortFunc(v, func(p, q Digest) int { return slices.Compare(p[:], q[:]) })
		}
		return m
	}
	old, cur := collect(a), collect(b)
	var res []Change
	add := func(name string, k ChangeKind) {
		res = append(res, Change{Key: Key{Name: name}, Record: true, Repeats: repeats[name], Kind: k})
	}
	for name, x := range old {
		if y, ok := cur[name]; !ok {
			add(name, Removed)
		} else if !slices.Equal(x, y) {
			add(name, Changed)
		}
	}
	for name := range cur {
		if _, ok := old[name]; !ok {
			add(name, Added)
		}
	}
	return res
}
