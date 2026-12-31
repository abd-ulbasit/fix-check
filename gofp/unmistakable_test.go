package gofp

import (
	"testing"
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
