package gofp

import (
	"testing"
)

const swapSrc = `package p
var A = "first"
var B = "second"
//go:noinline
func ReadA() string { return A }
//go:noinline
func Other() int { return len(B) }
`

// Planted: two variables swap their values, and a function starts to use the other variable.
func TestSwappedValues(t *testing.T) {
	a := compile(t, swapSrc)
	b := compile(t, replace(swapSrc, `"first"`, `"tmp"`, `"second"`, `"first"`, `"tmp"`, `"second"`))
	got := changed(a, b)
	for _, name := range []string{"p.A", "p.B"} {
		if got[name].Kind != Changed || got[name].Parts&Content == 0 {
			t.Errorf("%s: %+v", name, got[name])
		}
	}
	// The function itself is the same code with the same name in it. Only the walk sees the value.
	want(t, "ReadA alone", CompareSym(one(t, a, "p.ReadA"), one(t, b, "p.ReadA"), Content), Same)
	if reachOf(t, "p.ReadA", a).Digest == reachOf(t, "p.ReadA", b).Digest {
		t.Error("Reach does not see the swapped value")
	}
	if reachOf(t, "p.ReadA", a).Digest != reachOf(t, "p.ReadA", compile(t, swapSrc)).Digest {
		t.Error("Reach differs between two builds of one source")
	}

	c := compile(t, replace(swapSrc, "return A }", "return B }"))
	r := CompareSym(one(t, a, "p.ReadA"), one(t, c, "p.ReadA"), Content)
	want(t, "other variable", r, Different)
	if len(r.Why) == 0 || r.Why[0].Code != "data-name" {
		t.Errorf("reasons %v", r.Why)
	}
}

const calls = `package p
//go:noinline
func one() int { return 1 }
//go:noinline
func two() int { return 2 }
func F() int { return one() + 3 }
`

// Planted: the same code calls another function.
func TestOtherCall(t *testing.T) {
	a, b := compile(t, calls), compile(t, replace(calls, "one() + 3", "two() + 3"))
	r := CompareSym(one(t, a, "p.F"), one(t, b, "p.F"), Content)
	want(t, "call", r, Different)
	if len(r.Why) == 0 || r.Why[0].Code != "call" {
		t.Errorf("reasons %v", r.Why)
	}
}

const twins = `package p
import "runtime"
func alpha(pc []uintptr) int { return runtime.Callers(1, pc) }
func bravo(pc []uintptr) int { return runtime.Callers(1, pc) }
func F(pc []uintptr) int { return alpha(pc) }
`

// Planted: a function inlines a twin of what it inlined before. Only runtime.Callers can tell, and it does.
func TestInliningOnly(t *testing.T) {
	a, b := compile(t, twins), compile(t, replace(twins, "return alpha(pc) }", "return bravo(pc) }"))
	x, y := one(t, a, "p.F"), one(t, b, "p.F")
	want(t, "content", CompareSym(x, y, Content), Same)
	want(t, "inline", CompareSym(x, y, Inline), Different)
	want(t, "both", CompareSym(x, y, Content|Inline), Different)
	want(t, "twins", CompareSym(one(t, a, "p.alpha"), one(t, a, "p.bravo"), Content|Inline), Same)
}

const lined = `package p
import "fmt"
//go:noinline
func F(n int) string {
	return fmt.Sprint(n)
}
`

// Planted: an empty line and a comment on top, and then only another version number in the path.
func TestLineTables(t *testing.T) {
	a := compile(t, lined)
	b := compile(t, replace(lined, "package p\n", "// a comment\n\npackage p\n"))
	x, y := one(t, a, "p.F"), one(t, b, "p.F")
	want(t, "content and co", CompareSym(x, y, Content|Meta|Inline), Same)
	want(t, "lines", CompareSym(x, y, Lines), Different)
	want(t, "lines without version", CompareSym(x, y, LinesNoVersion), Different)

	c := archParse(t, compileBytes(t, "example.com/m@v1.9.4", map[string]string{"p.go": lined}))
	z := one(t, c, "p.F")
	want(t, "new version, all else", CompareSym(x, z, Content|Meta|Inline|LinesNoVersion), Same)
	want(t, "new version, lines", CompareSym(x, z, Lines), Different)
}

// Planted: a new file in front shifts the numbers in the file table, which must not matter for the lines.
func TestFileNumbers(t *testing.T) {
	other := "package p\nfunc G(n int) int { return n * 7 }\n"
	a := archParse(t, compileBytes(t, "m", map[string]string{"p.go": lined}))
	b := archParse(t, compileBytes(t, "m", map[string]string{"a.go": other, "p.go": lined}))
	x, y := one(t, a, "p.F"), one(t, b, "p.F")
	want(t, "lines", CompareSym(x, y, everyPart), Same)
	// The same code from another file is another line table.
	c := archParse(t, compileBytes(t, "m", map[string]string{"q.go": lined}))
	want(t, "file name", CompareSym(x, one(t, c, "p.F"), Lines), Different)
}

const unnamed = `package p
import "fmt"
type T struct{ a, b, c, d, e int; s string }
var V = &T{1, 2, 3, 4, 5, "x"}
//go:noinline
func F() *[]T {
	v := []T{{1, 2, 3, 4, 5, "one"}, {5, 4, 3, 2, 1, "two"}}
	return &v
}
//go:noinline
func G(x any) string {
	if s, ok := x.(fmt.Stringer); ok {
		return s.String()
	}
	switch v := x.(type) {
	case fmt.Formatter:
		_ = v
		return "f"
	case error:
		return "e"
	}
	return ""
}
`

// Planted: an unrelated literal and type assertion earlier in the file move every counter.
func TestRenumbering(t *testing.T) {
	early := `type E struct{ a, b, c, d, e int; s string }
var V0 = &E{9, 9, 9, 9, 9, "z"}
//go:noinline
func F0(x any) (int, *[]E) {
	v := []E{{7, 7, 7, 7, 7, "seven"}}
	_, _ = x.(interface{ Z() })
	switch x.(type) {
	case interface{ Y() }:
	case interface{ W() }:
	}
	return 0, &v
}
type T struct`
	a := compile(t, unnamed)
	b := compile(t, replace(unnamed, "type T struct", early))
	for _, name := range []string{"p.F", "p.G", "p.V"} {
		want(t, name, CompareSym(one(t, a, name), one(t, b, name), Content|Meta|Inline), Same)
	}
	got := changed(a, b)
	if got["p.V0"].Kind != Added || got["p.V"].Parts&Content != 0 {
		t.Errorf("V0 %+v, V %+v", got["p.V0"], got["p.V"])
	}
	// And the content behind a renumbered name still counts.
	c := compile(t, replace(unnamed, `"two"`, `"owt"`))
	want(t, "content of a temporary", CompareSym(one(t, a, "p.F"), one(t, c, "p.F"), Content), Different)
	d := compile(t, replace(unnamed, "x.(fmt.Stringer)", "x.(interface{ String() string; Q() })"))
	want(t, "target of an assertion", CompareSym(one(t, a, "p.G"), one(t, d, "p.G"), Content), Different)
	for _, s := range a.Syms {
		if isPositional(s.Key.Name, false) {
			t.Errorf("%q is listed as a definition", s.Key.Name)
		}
	}
}

// Planted: a hand-made pair whose targets have no names.
func TestUnknownIsNotEqual(t *testing.T) {
	doubt := []Doubt{{Content, Reason{Code: "call", Off: 4, Detail: "no name"}}}
	mk := func() *Sym { return &Sym{Kind: Func, Size: 8, Refs: []Ref{{Off: 4, Kind: RefCall}}, Unknown: doubt} }
	x, y := mk(), mk()
	want(t, "equal digests, unknown target", CompareSym(x, y, Content), Unknown)
	want(t, "with itself", CompareSym(x, x, Content), Unknown)
	want(t, "a part without doubt", CompareSym(x, y, Meta), Same)
	y.Size = 9
	want(t, "other size wins over the doubt", CompareSym(x, y, Content), Different)
	y.Size, y.Content[20] = 8, 1
	want(t, "other second half proves nothing", CompareSym(x, y, Content), Unknown)
	y.Content[0] = 1
	want(t, "other shape", CompareSym(x, y, Content), Different)
	want(t, "a certain part wins", CompareSym(x, mk(), Content|Meta), Unknown)
	want(t, "nothing", CompareSym(x, nil, Content), Unknown)
	// The same holds for the parts of a function: with a doubt, the second half proves nothing.
	z, w := mk(), mk()
	z.Unknown = []Doubt{{Meta | Inline, Reason{Code: "funcdata", Off: -1}}}
	w.Meta[20], w.Inline[20] = 1, 1
	want(t, "other second half of a doubtful part", CompareSym(z, w, Meta), Unknown)
	want(t, "and of the inline table", CompareSym(z, w, Inline), Unknown)
	want(t, "without the doubt", CompareSym(mk(), w, Meta), Different)
	z, w = mk(), mk()
	w.Kind = Data
	want(t, "another kind", CompareSym(z, w, Content), Different)
	want(t, "no part", CompareSym(x, y, 0), Unknown)
}

// Planted: the same archive read without the list of numbered runtime calls.
func TestWithoutBuiltins(t *testing.T) {
	src := "package p\n//go:noinline\nfunc F(a, b string) string { return a + b + a }\n"
	data := compileBytes(t, "m", map[string]string{"p.go": src})
	bare, err := ParseArchive(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	full := archParse(t, data)
	x := one(t, bare, "p.F")
	r := CompareSym(x, x, Content)
	want(t, "without against without", r, Unknown)
	if len(r.Why) == 0 || r.Why[0].Code != "call" {
		t.Errorf("reasons %v", r.Why)
	}
	want(t, "without against with", CompareSym(x, one(t, full, "p.F"), Content), Unknown)
	other := compile(t, replace(src, "a + b + a", "a + b"))
	want(t, "other bytes", CompareSym(x, one(t, other, "p.F"), Content), Different)
	if c := changed(bare, bare)["p.F"]; c.Kind != Doubtful {
		t.Errorf("changes of an archive with doubts against itself: %+v", c)
	}
}

func TestCompareAll(t *testing.T) {
	mk := func(n byte, abi ABI) *Sym { return &Sym{Key: Key{ABI: abi}, Kind: Data, Content: Digest{n}} }
	unsure := mk(1, ABI0)
	unsure.Unknown = []Doubt{{Content, Reason{Code: "data-name", Off: -1}}}
	a, b, c := mk(1, ABI0), mk(2, ABI0), mk(1, ABIInternal)
	for _, x := range []struct {
		name string
		l, r []*Sym
		want Answer
	}{
		{"order", []*Sym{a, b}, []*Sym{b, a}, Same},
		{"count", []*Sym{a}, []*Sym{a, a}, Different},
		{"both empty", nil, nil, Unknown},
		{"twice the same against two others", []*Sym{a, a}, []*Sym{a, b}, Different},
		{"abi", []*Sym{a}, []*Sym{c}, Different},
		{"doubt", []*Sym{a, b}, []*Sym{b, unsure}, Unknown},
		// The doubtful one could be taken by either, so the matching has to move it.
		{"matching", []*Sym{unsure, a}, []*Sym{a, unsure}, Unknown},
		{"certain beside a doubt", []*Sym{unsure, b}, []*Sym{unsure, a}, Different},
	} {
		want(t, x.name, CompareAll(x.l, x.r, Content), x.want)
	}
}

// Planted: the doubtful definition takes the partner that the sure one needs, and has to give it back.
func TestMatchingMovesAPartner(t *testing.T) {
	mk := func(n byte, doubt bool) *Sym {
		s := &Sym{Kind: Data}
		s.Content[20] = n
		if doubt {
			s.Unknown = []Doubt{{Content, Reason{Code: "data-name", Off: -1}}}
		}
		return s
	}
	r := CompareAll([]*Sym{mk(9, true), mk(1, false)}, []*Sym{mk(1, false), mk(2, false)}, Content)
	want(t, "matching", r, Unknown)
}

// Planted: equal digests, but one side has a reference more.
func TestMissingReference(t *testing.T) {
	x := &Sym{Refs: []Ref{{Known: true}}}
	want(t, "fewer", CompareSym(x, &Sym{}, Content), Different)
	want(t, "more", CompareSym(&Sym{}, x, Content), Different)
}

// Planted: two packages have a file-local definition of one name.
func TestFileLocalNamesOfTwoPackages(t *testing.T) {
	mk := func(pkg string) *Archive {
		a := &Archive{Syms: []*Sym{{Key: Key{Name: "tbl", ABI: ABI0, Pkg: pkg}, Content: Digest{pkg[0]}}}}
		a.index()
		return a
	}
	r, why := NewSet(mk("p"), mk("q")).Reach(Key{Name: "tbl", Pkg: "p"})
	if len(why) != 0 || len(r.Keys) != 1 || r.Keys[0].Pkg != "p" {
		t.Errorf("%+v %v", r.Keys, why)
	}
}
