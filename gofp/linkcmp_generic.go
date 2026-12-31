package gofp

import (
	"fmt"

	"fixcheck/internal/objfile"
)

// A stripped program of Go 1.18 to 1.20 calls every instance of a generic function F[...]. Which one a call leads to can
// then only be told by its body. The body in the program is held against every instance that the package compiled.
//
// That does not prove much. The linker keeps one copy of each instance, perhaps from a package that was compiled with
// other flags, and the generic function itself may have changed while its caller did not. So a body that does not fit is
// a doubt about the caller and no difference, and what is in doubt about the body is in doubt about the caller too.

// maxDepth bounds how many generic bodies are compared inside one another. Real chains are far shorter.
const maxDepth = 500

// genericBody is one function of the program held against one definition.
type genericBody struct {
	f *LinkedFunc
	s *Sym
}

// instance settles which instance of a generic function is called when the program does not say. The function that compares
// two arrays, type:.eq.[3]T, is written with [...] too. The definitions come from this package and from the ones it refers
// to. Several can have the wanted name: the linker takes any of them.
func (c *linkCmp) instance(t objfile.Target, f *LinkedFunc, field int32) {
	own, best := (*Sym)(nil), Result{Answer: Different}
	exact := false // another instance has exactly this body
	for _, s := range c.s.from.instances(shorten(t.Name)) {
		r := c.body(f, s)
		switch {
		case s.Key.Name != t.Name:
			exact = exact || r.Answer == Same
		case s.Key.Name == t.Name && (own == nil || r.Answer == Same || best.Answer == Different):
			own, best = s, r
		}
	}
	name := shorten(t.Name)
	switch {
	case own == nil:
		c.doubt("generic", field, "the package does not have the instance %s", t.Name)
	case best.Answer == Same: // if another instance has this body too, it does the same
	case best.Answer == Different && exact && c.elsewhere(f, own):
		c.differ("call", field, "leads to another instance of %s than %s", name, t.Name)
	case best.Answer == Different:
		c.doubt("generic", field, "the body of %s is not the one compiled for %s: %s", name, t.Name, best.Why[0])
	default:
		c.doubt("generic", field, "this may not be the instance %s: %s", t.Name, best.Why[0])
	}
}

// elsewhere says whether another function of the program is exactly the instance s. An instance is in a program once.
// So if s is elsewhere, and what f holds is exactly another instance, f is not s.
func (c *linkCmp) elsewhere(f *LinkedFunc, s *Sym) bool {
	return c.p.twins(f, func(g *LinkedFunc) bool { return c.body(g, s).Answer == Same })
}

// body compares one generic body, once for the whole comparison: with a few calls in each function the number of ways to
// reach the last one explodes. The result keeps one reason.
func (c *linkCmp) body(f *LinkedFunc, s *Sym) Result {
	if c.bodies == nil {
		c.bodies = map[genericBody]Result{{c.f, c.s}: undecided("it leads back to the function it is called from")}
	}
	k := genericBody{f, s}
	if r, ok := c.bodies[k]; ok {
		return r
	}
	if c.depth == maxDepth {
		c.bodies[k] = undecided("too many generic functions call one another")
		return c.bodies[k]
	}
	c.bodies[k] = undecided("it leads back to itself") // until more is known
	sub := &linkCmp{p: c.p, f: f, s: s, seen: map[seenKey]bool{}, bodies: c.bodies, depth: c.depth + 1}
	sub.run()
	sub.checkNames(nil)
	r := sub.result()
	r.Why = r.Why[:min(1, len(r.Why))]
	c.bodies[k] = r
	return r
}

func undecided(format string, args ...any) Result {
	return Result{Why: []Reason{{Code: "generic", Off: -1, Detail: fmt.Sprintf(format, args...)}}}
}
