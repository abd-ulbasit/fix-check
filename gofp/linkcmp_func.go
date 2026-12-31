package gofp

import (
	"slices"
	"strings"

	"fixcheck/internal/objfile"
)

// target judges what one address field of the function points at. s is the start of the target symbol: the field
// holds s plus the addend of the relocation.
func (c *linkCmp) target(r objfile.Reloc, s uint64) {
	t, at := r.Target, s+uint64(r.Add)
	if t.Nil {
		return
	}
	kind := relocKind(c.p.minor, r.Type)
	call := kind == relCall || kind == relCallA64
	switch {
	case !t.Known:
		code := "data-name"
		if call {
			code = "call"
		}
		c.doubt(code, r.Off, "the target has no name: %s", t.Why)
	case definitionOf(t) == c.s.def:
		if at != c.f.lf.Entry+uint64(r.Add) {
			c.differ("call", r.Off, "leads elsewhere, compiled leads to the function itself")
		}
	case call || c.isFunc(t, at):
		c.funcTarget(t, at, uint64(r.Add), r.Off, r.Type&weakReloc != 0)
	default:
		c.data(dataItem{t: t, addr: s, off: r.Off})
	}
}

// isFunc says whether t is a function. Without its definition the address tells: data is never inside a function.
func (c *linkCmp) isFunc(t objfile.Target, at uint64) bool {
	if definitionOf(t) != nil || isTypeName(t.Name) {
		return isText(t)
	}
	_, _, ok := c.p.funcAt(at)
	return ok
}

// shorten cuts the type arguments out of a name, as the program's pc table does.
func shorten(name string) string {
	i, j := strings.IndexByte(name, '['), strings.LastIndexByte(name, ']')
	if i < 0 || j < i {
		return name
	}
	return name[:i] + "[...]" + name[j+1:]
}

// funcTarget checks that at is offset off of the function t names.
func (c *linkCmp) funcTarget(t objfile.Target, at, off uint64, field int32, weak bool) {
	f, inside, ok := c.p.funcAt(at)
	if ok && f.lf.Trampoline && inside == 0 {
		if at, ok = c.p.lp.Leads(f.lf); !ok {
			c.doubt("call", field, "leads to %s, which cannot be read", f.Name)
			return
		}
		f, inside, ok = c.p.funcAt(at)
	}
	if !ok {
		if isText(t) {
			c.differ("call", field, "leads to no function, compiled leads to %s", t.Name)
		} else {
			c.doubt("call", field, "leads outside the Go functions, compiled leads to %s", t.Name)
		}
		return
	}
	if weak && strings.Contains(t.Name, "map.init.") && f.Name == "runtime.mapinitnoop" && inside == 0 {
		return // the linker found the map unused and dropped its set-up
	}
	if inside != off {
		c.differ("call", field, "leads to %s+%#x, compiled to %s+%#x", f.Name, inside, t.Name, off)
		return
	}
	c.funcName(t, f, field)
}

func (c *linkCmp) funcName(t objfile.Target, f *LinkedFunc, field int32) {
	full := fullName(f)
	switch {
	case full != "" && full != symbolName(t.Name), full == "" && shorten(f.Name) != shorten(t.Name):
		c.differ("call", field, "leads to %s, compiled to %s", f.Name, t.Name)
		return
	case full == "" && strings.Contains(t.Name, "["):
		c.instance(t, f, field)
	}
	want := ABIUnknown
	if t.ABIKnown {
		want = abiOf(t.ABI)
	}
	if want != ABIUnknown && f.ABI != ABIUnknown {
		if want != f.ABI && !t.Static {
			c.differ("abi", field, "leads to the other calling convention of %s", t.Name)
		}
	} else if c.p.twins(f, func(g *LinkedFunc) bool { return g.Wrapper != f.Wrapper }) {
		c.doubt("abi", field, "%s has a body and a wrapper, and this may be either", t.Name)
	}
	if t.Static && c.p.twins(f, func(g *LinkedFunc) bool { return g.Wrapper == f.Wrapper }) {
		c.doubt("local", field, "several functions are called %s", t.Name)
	}
}

// maxDepth bounds the chain of generic bodies that are compared to tell instances apart.
const maxDepth = 4

// instance settles which instance of a generic function is called when the program calls them all F[...]: of the
// instances that this package and the ones it refers to hold, the body there must fit the one compiled for t and no other.
// "Fit" is "not Different": what that body itself uses is judged when the caller compares it. The function that compares
// two arrays, type:.eq.[3]T, is written with [...] too.
func (c *linkCmp) instance(t objfile.Target, f *LinkedFunc, field int32) {
	fits, wanted := map[string]bool{}, false
	if c.depth < maxDepth {
		for _, s := range c.s.from.instances(shorten(t.Name)) {
			sub := &linkCmp{p: c.p, f: f, s: s, seen: map[seenKey]bool{}, depth: c.depth + 1}
			sub.run()
			wanted = wanted || s.Key.Name == t.Name
			if sub.result().Answer != Different {
				fits[s.Key.Name] = true
			}
		}
	}
	switch {
	case wanted && !fits[t.Name]:
		c.differ("call", field, "leads to another instance of %s than %s", shorten(t.Name), t.Name)
	case !wanted || len(fits) != 1:
		c.doubt("generic", field, "the program cannot say which instance of %s this is", shorten(t.Name))
	}
}

// instances returns the functions with this shortened name, in this package and in the ones that it refers to.
func (a *Archive) instances(name string) []*Sym {
	res := slices.Clone(a.short[name])
	for _, d := range a.deps {
		res = append(res, d.short[name]...)
	}
	return res
}

// twins says whether another function has the name of f and passes the test.
func (p *Program) twins(f *LinkedFunc, test func(*LinkedFunc) bool) bool {
	for _, g := range p.named[f.Name] {
		if g != f && test(g) {
			return true
		}
	}
	return false
}
