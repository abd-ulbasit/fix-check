package gofp

import (
	"errors"
	"fmt"
	"slices"
)

// ErrConflict says that what one function says about variables contradicts what others said. One of them is not the
// compiled function. It does not say which.
var ErrConflict = errors.New("two functions do not agree where a variable is")

// Names holds what is known about where the variables of one program are. Inside one program a variable has one
// address and two variables have two, so functions that are already trusted say something about all others. This is
// how a swap of two variables shows in a stripped program.
type Names struct {
	p    *Program
	addr map[string]uint64
	name map[uint64]string        // only variables that are known to take up room
	from map[string][]*LinkedFunc // who said so: at most two, that is enough to know whether another one agrees
}

// varRef is one reference to a variable. sized is false if the size of the variable is not known: a variable without
// size may share its address with another one.
type varRef struct {
	name  string
	addr  uint64
	off   int32
	sized bool
}

// NewNames returns an empty collection for this program.
func (p *Program) NewNames() *Names {
	return &Names{p: p, addr: map[string]uint64{}, name: map[uint64]string{}, from: map[string][]*LinkedFunc{}}
}

// add records one pair and returns what contradicts it.
func (n *Names) add(x varRef) error {
	if at, ok := n.addr[x.name]; ok && at != x.addr {
		return fmt.Errorf("%s is at %#x here and at %#x elsewhere", x.name, x.addr, at)
	}
	n.addr[x.name] = x.addr
	if !x.sized {
		return nil
	}
	if other, ok := n.name[x.addr]; ok && other != x.name {
		return fmt.Errorf("%s and %s would be at one address", x.name, other)
	}
	n.name[x.addr] = x.name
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
		if by := n.from[x.name]; len(by) < 2 && !slices.Contains(by, f) {
			n.from[x.name] = append(by, f)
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
		for name, at := range n.addr {
			all.addr[name] = at
		}
		for at, name := range n.name {
			all.name[at] = name
		}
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
