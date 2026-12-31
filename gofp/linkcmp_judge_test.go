package gofp

import (
	"slices"
	"testing"

	"fixcheck/internal/objfile"
)

const judgeSrc = `package main

var sink any

func add(a, b int) int

//go:noinline
func box(n int) { sink = n }

func main() {
	f := add
	box(f(1, 2))
}
`

// The single judgements, asked one at a time about a real program.
func TestJudgements(t *testing.T) {
	tc := lcLocal(t)
	o := opts{arch: "amd64", strip: true}
	src := asmTrap().before
	src["main.go"] = judgeSrc
	b := tc.build(t, o, src)
	box := b.p.Named("main.box")[0]
	ask := func(judge func(*linkCmp)) string {
		c := &linkCmp{p: b.p, f: box, s: &Sym{def: &objfile.Sym{}, from: &Archive{}}, seen: map[seenKey]bool{}}
		judge(c)
		return codes(c.result())
	}
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	target := func(name string) objfile.Target { return objfile.Target{Name: name, Known: true} }
	start := box.lf.Entry
	check("start of a function", ask(func(c *linkCmp) { c.funcTarget(target("main.box"), start, 0, 0, false) }), "")
	check("inside a function", ask(func(c *linkCmp) { c.funcTarget(target("main.box"), start+4, 0, 0, false) }), "call")
	check("no function", ask(func(c *linkCmp) { c.funcTarget(target("main.box"), 1, 0, 0, false) }), "call")
	// The assembly body and its wrapper share a name, and a stripped program does not say which is which.
	add := b.p.Named("main.add")
	if len(add) != 2 {
		t.Fatalf("%d functions called main.add", len(add))
	}
	for _, f := range add {
		check("body or wrapper", ask(func(c *linkCmp) { c.funcTarget(target("main.add"), f.lf.Entry, 0, 0, false) }), "abi")
	}
	check("another constant", ask(func(c *linkCmp) {
		c.byName(dataItem{t: target("$f64.3ff0000000000000"), addr: start})
	}), "data-content")

	var intType uint64
	c := &linkCmp{p: b.p, f: box, s: b.pkgs["main"].Named("main.box")[0], seen: map[seenKey]bool{}}
	c.run()
	for _, it := range c.queue {
		if it.t.Name == "type:int" {
			intType = it.addr
		}
	}
	if intType == 0 {
		t.Fatalf("main.box does not use type:int: %v", c.queue)
	}
	for name, want := range map[string]string{"type:int": "", "type:string": "data-content", "type:main.T": "data-content", "type:main.T[int]": "type"} {
		check(name, ask(func(c *linkCmp) { c.typeData(dataItem{t: target(name), addr: intType}) }), want)
	}
}

// A function that is shorter than the compiled one must not pass, even if what follows it looks the same.
func TestShorterFunction(t *testing.T) {
	b := lcLocal(t).build(t, opts{arch: "amd64"}, map[string]string{"main.go": plainSrc})
	pkg := b.pkgs["main"]
	tried := 0
	for name, syms := range funcSyms(pkg) {
		for _, f := range b.p.Named(name) {
			room := 32 - f.Size%32
			if room < 4 || room == 32 || CompareLinked(b.p, f, syms[0]).Answer != Same {
				continue
			}
			tried++
			def := *syms[0].def
			def.Data = append(slices.Clone(def.Data[:f.Size]), 0xcc, 0xcc, 0xcc, 0xcc)
			longer := *syms[0]
			longer.def, longer.Size = &def, f.Size+4
			if r := CompareLinked(b.p, f, &longer); r.Answer != Different {
				t.Errorf("%s: %v %v", name, r.Answer, r.Why)
			}
		}
	}
	if tried == 0 {
		t.Fatal("no function has padding behind it")
	}
}

// A function that could not be compared teaches nothing.
func TestLearnRefusesDoubt(t *testing.T) {
	b := lcLocal(t).build(t, opts{arch: "amd64"}, map[string]string{"main.go": plainSrc})
	f, s := b.p.Named("main.scale")[0], *b.pkgs["main"].Named("main.scale")[0]
	s.def = nil
	if err := b.p.NewNames().Learn(f, &s); err == nil {
		t.Error("learned from a definition without code")
	}
}
