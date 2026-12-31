package gofp

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// Set is all archives of one program.
type Set struct {
	names map[string][]member
}

type member struct {
	a *Archive
	s *Sym
}

// NewSet indexes the archives by name. Every definition of a name is kept.
func NewSet(as ...*Archive) *Set {
	set := &Set{names: map[string][]member{}}
	for _, a := range as {
		for _, s := range a.Syms {
			set.names[s.Key.Name] = append(set.names[s.Key.Name], member{a, s})
		}
	}
	return set
}

// Named returns all definitions with this name in all archives.
func (s *Set) Named(name string) []*Sym {
	var res []*Sym
	for _, m := range s.names[name] {
		res = append(res, m.s)
	}
	return res
}

// Reached is all a definition can get to without calling.
type Reached struct {
	Keys   []Key  // sorted
	Digest Digest // over each key with the content of its definition, and over which unnamed objects are shared
}

// find returns the definitions that a key can mean. An unknown ABI means any.
func (s *Set) find(k Key) []member {
	var res []member
	for _, m := range s.names[k.Name] {
		x := m.s.Key
		if (k.ABI == ABIUnknown || x.ABI == k.ABI) && x.Pkg == k.Pkg {
			res = append(res, m)
		}
	}
	// The order of the archives must not matter.
	slices.SortStableFunc(res, func(p, q member) int {
		if c := compareKeys(p.s.Key, q.s.Key); c != 0 {
			return c
		}
		return bytes.Compare(p.s.Content[:], q.s.Content[:])
	})
	return res
}

type anonAt struct {
	a *Archive
	n int
}

// reach is the state of one walk.
type reach struct {
	set   *Set
	queue []member
	seen  map[*Sym]bool
	anon  map[anonAt]int
	keys  map[Key]bool
	pairs map[string]bool
	share []byte
	why   []Reason
	told  map[Reason]bool
}

// Reach walks the references of the definitions of from. It goes into data and into a function that is entered in the
// middle; a function called or pointed at by its start is only listed by name. The reasons say what is missing or
// unknown: with any reason, an equal digest does not mean "same".
func (s *Set) Reach(from Key) (Reached, []Reason) {
	r := &reach{set: s, seen: map[*Sym]bool{}, anon: map[anonAt]int{}, keys: map[Key]bool{},
		pairs: map[string]bool{}, told: map[Reason]bool{}}
	start := s.find(from)
	if len(start) == 0 {
		r.tell("missing", from.Name+" has no definition")
	}
	for _, m := range start {
		r.enter(m)
	}
	for i := 0; i < len(r.queue); i++ {
		m := r.queue[i]
		r.refs(m, m.s.Refs)
	}
	return r.result(), r.why
}

func (r *reach) tell(code, detail string) {
	why := Reason{Code: code, Off: -1, Detail: detail}
	if !r.told[why] {
		r.told[why] = true
		r.why = append(r.why, why)
	}
}

// enter takes one definition with its content.
func (r *reach) enter(m member) {
	if r.seen[m.s] {
		return
	}
	r.seen[m.s] = true
	r.queue = append(r.queue, m)
	r.keys[m.s.Key] = true
	r.pairs[pair(m.s.Key, m.s.Content)] = true
	for _, why := range m.s.doubts(Content) {
		r.tell(why.Code, m.s.Key.Name+": "+why.Detail)
	}
}

func pair(k Key, d Digest) string {
	b := appendString(nil, k.Name)
	b = appendString(append(b, byte(k.ABI)), k.Pkg)
	return string(append(b, d[:]...))
}

// refs goes through the references of one definition and of the unnamed objects behind them, depth first in the order
// of the fields. It keeps its own stack, so a long chain of objects is no problem.
func (r *reach) refs(m member, refs []Ref) {
	stack := [][]Ref{refs}
	for len(stack) > 0 {
		top := len(stack) - 1
		if len(stack[top]) == 0 {
			stack = stack[:top]
			continue
		}
		ref := stack[top][0]
		stack[top] = stack[top][1:]
		switch {
		case ref.Anon != 0:
			if next := r.unnamed(m.a, ref.Anon-1); next != nil {
				stack = append(stack, next)
			}
		case !ref.Known:
			r.tell("data-name", m.s.Key.Name+": a reference has no name")
		default:
			r.named(ref)
		}
	}
}

// unnamed meets an unnamed object and returns what it points at, the first time. Its content is already in the digest of whoever points at it. What is added here
// is the order in which objects are met, so that one shared object and two equal ones differ.
func (r *reach) unnamed(a *Archive, n int) []Ref {
	at := anonAt{a, n}
	id, seen := r.anon[at]
	if !seen {
		id = len(r.anon) + 1
		r.anon[at] = id
	}
	if !a.equal[n] {
		r.share = binary.AppendUvarint(r.share, uint64(id))
	}
	if seen {
		return nil
	}
	return a.anon[n].Refs
}

func (r *reach) named(ref Ref) {
	// A call, or the address of the start of a function, only counts by name.
	if ref.Kind == RefCall {
		r.byName(ref.Target)
		return
	}
	defs := r.set.find(ref.Target)
	if len(defs) == 0 {
		r.keys[ref.Target] = true
		if !ref.Weak {
			r.tell("missing", ref.Target.Name+" has no definition")
		}
		return
	}
	for _, d := range defs {
		if d.s.Kind == Func && ref.Add == 0 {
			r.byName(ref.Target)
		} else {
			r.enter(d)
		}
	}
}

func (r *reach) byName(k Key) {
	r.keys[k] = true
	r.pairs[pair(k, Digest{})] = true
}

func (r *reach) result() Reached {
	var res Reached
	for k := range r.keys {
		res.Keys = append(res.Keys, k)
	}
	slices.SortFunc(res.Keys, compareKeys)
	pairs := make([]string, 0, len(r.pairs))
	for p := range r.pairs {
		pairs = append(pairs, p)
	}
	slices.Sort(pairs)
	var b []byte
	for _, p := range pairs {
		b = appendString(b, p)
	}
	res.Digest = sum(append(b, r.share...))
	return res
}
