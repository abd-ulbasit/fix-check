package gofp

import (
	"fmt"
	"slices"
)

// Names holds what is known about where the variables of one program are. Inside one program a variable has one
// address and two variables have two, so functions that are already trusted say something about all others. This is
// how a swap of two variables shows in a stripped program.
type Names struct {
	p    *Program
	addr map[string]uint64
	name map[uint64]string // only variables that are known to take up room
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
	return &Names{p: p, addr: map[string]uint64{}, name: map[uint64]string{}}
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

// Learn takes the addresses of the variables that f uses, on the word of the caller that f is s. It refuses, and
// learns nothing, if the two are Different, if anything but the names of variables is in doubt, or if what f says
// contradicts what was learned before.
func (n *Names) Learn(f *LinkedFunc, s *Sym) error {
	c := &linkCmp{p: n.p, f: f, s: s, seen: map[seenKey]bool{}}
	c.run()
	c.checkNames(n)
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
			return fmt.Errorf("learning from %s: %w", f.Name, err)
		}
	}
	return nil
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
		c.doubts = slices.DeleteFunc(c.doubts, func(d finding) bool {
			_, known := n.addr[d.sym]
			return d.sym != "" && known
		})
	}
}
