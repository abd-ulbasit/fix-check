package gofp

import (
	"slices"
	"strings"
	"testing"
	"time"

	"fixcheck/internal/objfile"
)

func TestUnmistakable(t *testing.T) {
	src := `package main

import "sync"

type pair struct{ a, b int }

var (
	one     = []byte("one")
	two     = []byte("two")
	twoB    = []byte("two")
	twoLong = []byte("twofold")
	number  = 77
	inside  = pair{5, 78}
	number2 = 78
	zero    int
	small   int8 = 99
	long    = [3]int64{99, 1, 2}
	poolA   = sync.Pool{New: func() any { return new(int) }}
	poolB   = sync.Pool{New: func() any { return new(int8) }}
	fnA     = h
	fnB     = h
	toZero  = &zero
	toOne   = &one
	text    = "some text"
	text2   = "some texts"
	list    = []*pair{{1, 2}, {3, 4}}
	list2   = []*pair{{1, 2}, {3, 5}}
	ring    = &loop{}
	nilPtr  = pair3{nil, 41}
	setPtr  = pair3{&number, 41}
)

type pair3 struct {
	p *int
	n int
}

type loop struct{ next *loop }

func h() {}

func main() {
	fnA()
	fnB()
	println(one, two, twoB, twoLong, number, &inside, number2, zero, small, &long, poolA.Get(), poolB.Get(), toZero, toOne, text, text2, list, list2, ring, &nilPtr, &setPtr)
}
`
	want := map[string]bool{
		"one": true, "two": false, "twoB": false,
		"twoLong": false, // starts with "two"
		"number":  false, "inside": false, "zero": false, "small": false, "long": false,
		"poolA": true, "poolB": true, "fnA": false, "fnB": false,
		"toZero": false, // ring leads to a zero too
		"toOne":  true,
		"text":   false, "text2": false, // one is the start of the other
		"list": true, "list2": true, "nilPtr": false,
		"setPtr":  true,
		"nothing": false,
	}
	for _, tc := range lcToolchains(t) {
		pkg := tc.compiled(t, opts{arch: "amd64"}, lcModule(t, map[string]string{"main.go": src}))["main"]
		for name, is := range want {
			if pkg.Unmistakable("main."+name) != is {
				t.Errorf("%s: %s: %v, want %v", tc.name, name, !is, is)
			}
		}
		if pkg.Unmistakable("main.main") {
			t.Errorf("%s: a function is no variable", tc.name)
		}
	}
}

// Pieces of data as a damaged or crafted archive can hold them.
func TestMayEqualOfDamage(t *testing.T) {
	steps := 1000
	ask := func(o, x *objfile.Sym) bool { return mayEqual(o, x, 0, &steps) }
	fn := func(name string) objfile.Target { return objfile.Target{Name: name, Known: true} }
	at := func(off int32, size uint8, name string) objfile.Reloc {
		return objfile.Reloc{Off: off, Size: size, Target: fn(name)}
	}
	bytes := &objfile.Sym{Size: 4, Data: []byte{1, 2, 3, 4}}
	for name, c := range map[string]struct {
		o, x *objfile.Sym
		want bool
	}{
		"equal":           {bytes, &objfile.Sym{Size: 4, Data: []byte{1, 2, 3, 4}}, true},
		"last byte":       {bytes, &objfile.Sym{Size: 4, Data: []byte{1, 2, 3, 5}}, false},
		"zeros left out":  {bytes, &objfile.Sym{Size: 4, Data: []byte{1, 2, 3}}, false},
		"start":           {bytes, &objfile.Sym{Size: 2, Data: []byte{1, 2}}, true},
		"negative size":   {bytes, &objfile.Sym{Size: -5, Data: []byte{9}}, true},
		"negative offset": {&objfile.Sym{Size: 4, Data: []byte{1, 2, 3, 4}, Relocs: []objfile.Reloc{at(-3, 4, "a\u00b7f")}}, bytes, false},
		"huge":            {&objfile.Sym{Size: 1 << 50}, &objfile.Sym{Size: 1 << 50}, true},
		"pointer far out": {&objfile.Sym{Size: 1 << 40, Relocs: []objfile.Reloc{at(1<<30, 8, "a\u00b7f")}}, &objfile.Sym{Size: 1 << 40}, false},
		"a mark at the place of a pointer": {&objfile.Sym{Size: 8, Relocs: []objfile.Reloc{at(0, 8, "a\u00b7f"), at(0, 0, "x")}},
			&objfile.Sym{Size: 8, Relocs: []objfile.Reloc{at(0, 0, "x"), at(0, 8, "b\u00b7f")}}, false},
	} {
		if got := ask(c.o, c.x); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A jump table points into the middle of a function. That is no place where data can be, whatever stands there.
	code := &objfile.Sym{Kind: objfile.KindText, Size: 4, Data: []byte{1, 2, 3, 4}}
	into := func(s *objfile.Sym, add int64) objfile.Reloc {
		return objfile.Reloc{Size: 8, Add: add, Target: objfile.Target{Name: "x", Known: true, Local: s}}
	}
	if targetsMayEqual(into(code, 2), into(bytes, 0), 0, &steps) || targetsMayEqual(into(bytes, 0), into(code, 2), 0, &steps) {
		t.Error("the middle of a function and data")
	}
	if !targetsMayEqual(into(bytes, 2), into(bytes, 0), 0, &steps) || !targetsMayEqual(into(code, 2), into(code, 0), 0, &steps) {
		t.Error("two places in one thing: nobody looked at what stands there")
	}
	// With no steps left everything may be the same.
	if steps = 3; !ask(bytes, &objfile.Sym{Size: 4, Data: []byte{9, 9, 9, 9}}) {
		t.Error("an answer after the last step")
	}
	// Two lists that hold themselves many times: each level would multiply the work.
	list := &objfile.Sym{Size: 8 * 1000}
	for i := range int32(1000) {
		list.Relocs = append(list.Relocs, objfile.Reloc{Off: 8 * i, Size: 8, Target: objfile.Target{Name: "l", Known: true, Local: list}})
	}
	copied := *list
	steps = alikeSteps
	start := time.Now()
	if !ask(list, &copied) || time.Since(start) > 10*time.Second {
		t.Errorf("a list of itself: %v", time.Since(start))
	}
}

// A value of a type without content has an address, but no byte there belongs to it.
func TestEmptyValue(t *testing.T) {
	src := map[string]string{"main.go": `package main

import (
	"io"
	"os"
)

type none struct{}

func (none) Write(b []byte) (int, error) { return len(b), nil }

var empty none

//go:noinline
func drain(r io.Reader) (int64, error) { return io.Copy(io.Discard, r) }

//go:noinline
func own(r io.Reader) (int64, error) { return io.Copy(none{}, r) }

//go:noinline
func address() *none { return &empty }

func main() {
	println(drain(os.Stdin))
	println(own(os.Stdin))
	println(address())
}
`}
	for _, tc := range lcToolchains(t) {
		for _, o := range modes() {
			b := tc.build(t, o, src)
			for _, f := range []string{"main.drain", "main.own"} {
				r := CompareLinked(b.p, b.p.Named(f)[0], b.pkgs["main"].Named(f)[0])
				if r.Answer != Same && !(o.strip && r.Answer == Unknown && codes(r) == "data-name") {
					t.Errorf("%s %s: %s: %v %v", tc.name, o, f, r.Answer, r.Why)
				}
			}
			if r := CompareLinked(b.p, b.p.Named("main.address")[0], b.pkgs["main"].Named("main.address")[0]); r.Answer == Different {
				t.Errorf("%s %s: address: %v", tc.name, o, r.Why)
			}
		}
	}
}

func TestDeps(t *testing.T) {
	pkgs := lcLocal(t).compiled(t, opts{arch: "amd64"}, lcModule(t, map[string]string{"main.go": "package main\n\nimport \"os\"\n\nfunc main() { println(len(os.Args)) }\n"}))
	if d := pkgs["main"].Deps(); !slices.Contains(d, pkgs["os"]) || slices.Contains(d, pkgs["main"]) {
		t.Errorf("%d packages, os is not one of them, or main is", len(d))
	}
}

// A package that was not resolved says less, but it must not contradict its own program.
func TestUnresolved(t *testing.T) {
	src := map[string]string{"main.go": "package main\n\nimport (\n\t\"bufio\"\n\t\"os\"\n)\n\nfunc main() {\n\tline, _, err := bufio.NewReader(os.Stdin).ReadLine()\n\tprintln(line, err)\n}\n"}
	for _, tc := range lcToolchains(t) {
		o := opts{arch: "amd64", strip: true}
		dir := lcModule(t, src)
		p, _ := tc.link(t, o, dir)
		file, err := tc.run(o, dir, append(append([]string{"list", "-export", "-f", "{{.Export}}"}, tc.flags(o)...), "bufio")...)
		if err != nil {
			t.Fatal(err)
		}
		builtins, err := LoadBuiltins(tc.goroot)
		if err != nil {
			t.Fatal(err)
		}
		a, err := ReadArchive(strings.TrimSpace(file), builtins)
		if err != nil {
			t.Fatal(err)
		}
		a.SetPath("bufio")
		seen := 0
		for name, syms := range funcSyms(a) {
			for _, f := range p.Named(name) {
				seen++
				if r := best(p, nil, f, syms); r.Answer == Different {
					t.Errorf("%s: %s: %v", tc.name, name, r.Why)
				}
			}
		}
		if seen < 3 {
			t.Errorf("%s: only %d functions of bufio in the program", tc.name, seen)
		}
		// This one has other functions inside, and shows where all errors of the package are. New compilers do without it.
		if f := p.Named("bufio.init"); len(f) == 1 {
			if err := p.NewNames().Learn(f[0], a.Named("bufio.init")[0]); err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
		}
	}
}

// The function that compares two arrays has the length in its name, and the program writes [...] for it.
func TestArraysOfAnotherPackage(t *testing.T) {
	lib := "package lib\n\ntype Item struct {\n\tName string\n\tN int\n}\n\nfunc Use(a, b [2]Item, c, d [3]Item) bool { return any(a) == any(b) && any(c) == any(d) }\n"
	main := func(n string) string {
		return "package main\n\nimport (\n\t\"main/lib\"\n\t\"os\"\n)\n\n//go:noinline\nfunc same(a, b *[" + n + "]lib.Item) bool { return *a == *b }\n\n" +
			"func main() {\n\tvar x, y [" + n + "]lib.Item\n\tx[0].N = len(os.Args)\n\tprintln(same(&x, &y), lib.Use([2]lib.Item{}, [2]lib.Item{{\"a\", 1}}, [3]lib.Item{}, [3]lib.Item{{\"a\", 1}}))\n}\n"
	}
	for _, tc := range lcToolchains(t) {
		for _, o := range modes() {
			b := tc.build(t, o, map[string]string{"main.go": main("2"), "lib/lib.go": lib})
			c := tc.compiled(t, o, lcModule(t, map[string]string{"main.go": main("3"), "lib/lib.go": lib}))
			f := b.p.Named("main.same")[0]
			if r := CompareLinked(b.p, f, b.pkgs["main"].Named("main.same")[0]); r.Answer != Same {
				t.Errorf("%s %s: %v %v", tc.name, o, r.Answer, r.Why)
			}
			if r := CompareLinked(b.p, f, c["main"].Named("main.same")[0]); r.Answer != Different {
				t.Errorf("%s %s: another length: %v %v", tc.name, o, r.Answer, r.Why)
			}
		}
	}
}
