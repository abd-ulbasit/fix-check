package gofp

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"fixcheck/internal/objfile"
)

// ErrConflict says that what one function says about variables contradicts what others said. One of them is not the
// compiled function. It does not say which.
var ErrConflict = errors.New("two functions do not agree where a variable is")

// Names holds what is known about where the variables of one program are. Inside one program a variable has one
// address and two variables have two, so functions that are already trusted say something about all others. This is
// how a swap of two variables shows in a stripped program. The same holds for objects without a lasting name: two equal
// objects are not one shared object, and the program can tell the difference as soon as it writes to one.
type Names struct {
	p    *Program
	addr map[varID]uint64
	at   map[uint64][]varRef      // only objects that are known to take up room, each once
	from map[string][]*LinkedFunc // who named it: at most two, that is enough to know whether another one agrees
}

// varID says which object a reference means. A variable is known by its name, whichever build of its package says it.
// For an unnamed object (pkg..stmp_N) and a variable local to one file only the definition itself is certain: the
// numbers move with unrelated edits, and two files may use one name.
type varID struct {
	name string
	def  *objfile.Sym
}

// varRef is one reference to a variable or to a writable object without a name. sized is false if the size is not
// known: a variable without size may share its address with another one.
type varRef struct {
	id    varID
	from  *Archive // whose function refers to it
	label string   // for people
	addr  uint64
	off   int32
	sized bool
}

// NewNames returns an empty collection for this program.
func (p *Program) NewNames() *Names {
	return &Names{p: p, addr: map[varID]uint64{}, at: map[uint64][]varRef{}, from: map[string][]*LinkedFunc{}}
}

// add records one reference and returns what contradicts it.
func (n *Names) add(x varRef) error {
	if at, ok := n.addr[x.id]; ok && at != x.addr {
		return fmt.Errorf("%s is at %#x here and at %#x elsewhere", x.label, x.addr, at)
	}
	n.addr[x.id] = x.addr
	if !x.sized {
		return nil
	}
	for _, other := range n.at[x.addr] {
		if other.id == x.id {
			return nil
		}
		// Definitions of two builds of one package are never the same definition, so they say nothing about each other.
		if other.id.def == nil && x.id.def == nil || other.from == x.from {
			return fmt.Errorf("%s and %s would be at one address", x.label, other.label)
		}
	}
	n.at[x.addr] = append(slices.Clip(n.at[x.addr]), x)
	return nil
}

// Learn takes the addresses of the variables that f uses, on the word of the caller that f is s. It refuses if the two
// are Different or if anything but the names of variables is in doubt. If what f says contradicts what was learned
// before, the error is ErrConflict, and f may still have taught some names: this collection is not to be trusted then.
//
// What f taught never settles a doubt about f itself. That takes another function that agrees.
func (n *Names) Learn(f *LinkedFunc, s *Sym) error {
	c := &linkCmp{p: n.p, f: f, s: s, seen: map[seenKey]bool{}}
	c.run()
	c.checkNames(nil)
	res := c.result()
	if res.Answer == Different {
		return fmt.Errorf("learning from %s: it is not the compiled function: %s", f.Name, res.Why[0])
	}
	for _, why := range res.Why {
		if why.Code != "data-name" {
			return fmt.Errorf("learning from %s: it may not be the compiled function: %s", f.Name, why)
		}
	}
	for _, x := range c.pairs {
		if err := n.add(x); err != nil {
			return fmt.Errorf("learning from %s: %w: %w", f.Name, ErrConflict, err)
		}
		if by := n.from[x.id.name]; x.id.def == nil && len(by) < 2 && !slices.Contains(by, f) {
			n.from[x.id.name] = append(by, f)
		}
	}
	return nil
}

// agreed says whether a function other than f said where the variable is.
func (n *Names) agreed(name string, f *LinkedFunc) bool {
	return slices.ContainsFunc(n.from[name], func(by *LinkedFunc) bool { return by != f })
}

// checkNames holds the references of one function against each other and against n, and drops the doubts that n
// settles.
func (c *linkCmp) checkNames(n *Names) {
	if c.p == nil || n != nil && n.p != c.p {
		return
	}
	all := c.p.NewNames()
	if n != nil {
		maps.Copy(all.addr, n.addr)
		maps.Copy(all.at, n.at)
	}
	for _, x := range c.pairs {
		if err := all.add(x); err != nil {
			c.differ("data-name", x.off, "%v", err)
		}
	}
	if n != nil {
		c.doubts = slices.DeleteFunc(c.doubts, func(d Reason) bool {
			return d.Name != "" && n.agreed(d.Name, c.f)
		})
	}
}
