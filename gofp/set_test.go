package gofp

import (
	"slices"
	"strings"
	"testing"
)

func asmFiles(asm, second string) map[string]string {
	return map[string]string{
		"p.go": "package p\nfunc F() int\nfunc G() int\n//go:noinline\nfunc CallF() int { return F() }\n",
		"a.s": "#include \"textflag.h\"\nDATA tbl<>(SB)/8, $1\nGLOBL tbl<>(SB), RODATA, $8\n" +
			"TEXT ·F(SB),NOSPLIT,$0-8\n\tMOVD\ttbl<>(SB), R0\n\t" + asm + "\n\tMOVD\tR0, ret+0(FP)\n\tRET\n",
		"b.s": "#include \"textflag.h\"\nDATA tbl<>(SB)/8, $" + second + "\nGLOBL tbl<>(SB), RODATA, $8\n" +
			"TEXT ·G(SB),NOSPLIT,$0-8\n\tMOVD\ttbl<>(SB), R0\n\tMOVD\tR0, ret+0(FP)\n\tRET\n",
	}
}

// Planted: only the assembly body changes; then only which of the two is called.
func TestAssemblyAndWrapper(t *testing.T) {
	t.Setenv("GOARCH", "arm64")
	a := buildModule(t, asmFiles("ADD\t$1, R0", "2"))
	b := buildModule(t, asmFiles("ADD\t$2, R0", "2"))
	two := a.Named("p.F")
	if len(two) != 2 || two[0].Key.ABI == two[1].Key.ABI {
		t.Fatalf("p.F: %d records", len(two))
	}
	want(t, "body and wrapper against themselves", CompareAll(two, a.Named("p.F"), everyPart), Same)
	got := changed(a, b)
	if c := got["p.F"]; c.Kind != Changed || c.Key.ABI != ABI0 || c.Parts&Content == 0 {
		t.Errorf("p.F: %+v", c)
	}
	if _, ok := got["p.CallF"]; ok {
		t.Errorf("the caller changed: %+v", got["p.CallF"])
	}
	want(t, "all of the name", CompareAll(two, b.Named("p.F"), Content), Different)
	// Body and wrapper have one name. Calling the other one is a change of ABI only.
	x := one(t, a, "p.CallF")
	i := slices.IndexFunc(x.Refs, func(r Ref) bool { return r.Target.Name == "p.F" })
	if i < 0 || x.Refs[i].Target.ABI != ABI0 {
		t.Fatalf("refs %+v", x.Refs)
	}
	y := *x
	y.Refs = slices.Clone(x.Refs)
	y.Refs[i].Target.ABI = ABIInternal
	want(t, "other ABI", CompareSym(x, &y, Content), Different)
}

// Planted: two file-local tables of one name swap their values. The two records stay, as a set, what they were.
func TestFileLocalDuplicates(t *testing.T) {
	t.Setenv("GOARCH", "arm64")
	a := buildModule(t, asmFiles("ADD\t$1, R0", "2"))
	tables := a.Named("tbl")
	if len(tables) != 2 {
		t.Fatalf("%d records of tbl, %v", len(tables), a.Syms)
	}
	for _, s := range tables {
		if s.Key.Pkg != "p" || len(s.Unknown) != 0 {
			t.Errorf("tbl: %+v", s)
		}
	}
	swapped := asmFiles("ADD\t$1, R0", "1")
	swapped["a.s"] = strings.Replace(swapped["a.s"], "$1\nGLOBL", "$2\nGLOBL", 1)
	b := buildModule(t, swapped)
	want(t, "the two tables as a set", CompareAll(tables, b.Named("tbl"), Content), Same)
	got := changed(a, b)
	for _, f := range []string{"p.F", "p.G"} {
		if got[f].Kind != Changed {
			t.Errorf("%s reads another value and did not change: %+v", f, got[f])
		}
	}
}

const generic = `package p
type Pair struct{ a, b string }
//go:noinline
func Max[T int | string](a, b T) T {
	if a > b {
		return a
	}
	return b
}
func Use(x, y Pair) (bool, int) { return x == y, Max(1, 2) }
`

// Planted: a definition that two packages both have must be listed twice, and counted.
func TestDuplicatesAcrossPackages(t *testing.T) {
	a, b := compile(t, generic), compile(t, generic)
	set := NewSet(a, b)
	var dup []string
	for _, s := range a.Syms {
		if strings.Contains(s.Key.Name, "Max[") || strings.HasPrefix(s.Key.Name, "type:.eq.") {
			dup = append(dup, s.Key.Name)
			if n := len(set.Named(s.Key.Name)); n != 2 {
				t.Errorf("%s: %d definitions in the set", s.Key.Name, n)
			}
		}
	}
	if len(dup) < 2 {
		t.Fatalf("no generic instance and equality helper: %v", dup)
	}
	want(t, "one against two", CompareAll(a.Named(dup[0]), set.Named(dup[0]), Content), Different)
	// The order of the archives does not matter, and twice the same is once.
	if reachOf(t, "p.Use", a, b).Digest != reachOf(t, "p.Use", b, a).Digest {
		t.Error("the order of the archives changes the digest")
	}
	if reachOf(t, "p.Use", a, b).Digest != reachOf(t, "p.Use", a).Digest {
		t.Error("the same definition twice changes the digest")
	}
}

const tables = `package p
type N struct{ f func() int; next *int; s []byte }
var x, y = 1, 2
//go:noinline
func one() int { return x }
var Root = N{f: one, next: &y}
var Outer = &Root
//go:noinline
func F() *N { return Outer }
`

// Planted: a change two steps away from the function, and one behind a function value.
func TestReachWalks(t *testing.T) {
	a := compile(t, tables)
	r, why := NewSet(a).Reach(Key{Name: "p.F"})
	var names []string
	for _, k := range r.Keys {
		names = append(names, k.Name)
	}
	for _, n := range []string{"p.F", "p.Outer", "p.Root", "p.y"} {
		if !slices.Contains(names, n) {
			t.Errorf("%s not reached: %v", n, names)
		}
	}
	// The function in the table is listed but its data (x) is not walked.
	if slices.Contains(names, "p.x") {
		t.Errorf("walked into a function: %v", names)
	}
	if len(why) != 0 {
		t.Errorf("reasons %v", why)
	}
	b := compile(t, replace(tables, "x, y = 1, 2", "x, y = 1, 3"))
	if r.Digest == reachOf(t, "p.F", b).Digest {
		t.Error("a value two steps away changed and the digest did not")
	}
	if _, why := NewSet(a).Reach(Key{Name: "p.nothing"}); len(why) != 1 || why[0].Code != "missing" {
		t.Errorf("missing start: %v", why)
	}
}

// Planted: a referenced definition is not in the set, and a reference has no name.
func TestReachReasons(t *testing.T) {
	a := compile(t, "package p\nimport \"os\"\n//go:noinline\nfunc F() *os.File { return os.Stdout }\n")
	_, why := NewSet(a).Reach(Key{Name: "p.F"})
	if !slices.ContainsFunc(why, func(r Reason) bool { return r.Code == "missing" }) {
		t.Errorf("os is not in the set and nothing says so: %v", why)
	}
	s := &Sym{Key: Key{Name: "q"}, Refs: []Ref{{}}, Unknown: []Doubt{{Content, Reason{Code: "call", Off: -1}}}}
	b := &Archive{Syms: []*Sym{s}}
	_, why = NewSet(b).Reach(Key{Name: "q"})
	var codes []string
	for _, r := range why {
		codes = append(codes, r.Code)
	}
	if !slices.Equal(codes, []string{"call", "data-name"}) {
		t.Errorf("unknown is not carried through: %v", why)
	}
}

const duff = `package p
var big, other [200]byte
//go:noinline
func F() { big = other; other = [200]byte{} }
`

// A function entered in the middle counts with its body.
func TestReachIntoTheMiddle(t *testing.T) {
	body := &Sym{Key: Key{Name: "dz", ABI: ABI0}, Kind: Func, Content: Digest{1}}
	f := &Sym{Key: Key{Name: "f"}, Kind: Func, Refs: []Ref{
		{Kind: RefFuncMiddle, Target: Key{Name: "dz"}, Add: 32, Known: true}}}
	set := func(d byte) Digest {
		c := *body
		c.Content = Digest{d}
		a := &Archive{Syms: []*Sym{f, &c}}
		a.index()
		r, _ := NewSet(a).Reach(Key{Name: "f"})
		return r.Digest
	}
	if set(1) == set(2) {
		t.Error("the body behind an address in the middle is not counted")
	}
	f.Refs[0].Kind, f.Refs[0].Add = RefCall, 0
	if set(1) != set(2) {
		t.Error("a call is walked into")
	}
	a := compile(t, duff)
	middle := slices.ContainsFunc(one(t, a, "p.F").Refs, func(r Ref) bool { return r.Kind == RefFuncMiddle })
	t.Log("the compiled example enters a function in the middle:", middle)
}

// Planted: two variables point at one object against two equal objects. No compiler output of ordinary source does
// this, so the archives are made by hand.
func TestSharedUnnamed(t *testing.T) {
	obj := &Sym{Kind: Data, Content: Digest{7}}
	mk := func(first, second int) *Archive {
		v := func(name string, n int) *Sym {
			return &Sym{Key: Key{Name: name}, Refs: []Ref{{Anon: n, Known: true}}}
		}
		f := &Sym{Key: Key{Name: "f"}, Kind: Func, Refs: []Ref{
			{Kind: RefData, Target: Key{Name: "p"}, Known: true}, {Target: Key{Name: "q"}, Known: true}}}
		a := &Archive{Syms: []*Sym{v("p", first), v("q", second), f},
			anon: []*Sym{obj, obj}, equal: []bool{false, false}, Hash: [32]byte{byte(second)}}
		a.index()
		return a
	}
	shared, apart := mk(1, 1), mk(1, 2)
	if g := shared.SharedAnon(); len(g) != 1 || len(g[0]) != 2 {
		t.Errorf("shared: %v", g)
	}
	if g := apart.SharedAnon(); len(g) != 0 {
		t.Errorf("apart: %v", g)
	}
	got := changed(shared, apart)
	if got["p"].Kind != Changed || got["q"].Kind != Changed || got["p"].Why[0].Code != "shared" {
		t.Errorf("changes: %+v", got)
	}
	if got := changed(apart, shared); len(got) != 2 {
		t.Errorf("other way: %+v", got)
	}
	x, y := reachOf(t, "f", shared), reachOf(t, "f", apart)
	if x.Digest == y.Digest {
		t.Error("Reach does not tell one object from two equal ones")
	}
	shared.equal = []bool{true, true}
	if g := shared.SharedAnon(); len(g) != 0 {
		t.Errorf("objects the linker merges: %v", g)
	}
}

// Planted: a self-referring unnamed structure must neither loop nor hide a change.
func TestUnnamedCycleAndSharingInside(t *testing.T) {
	src := `package p
type N struct{ a, b *int; next *N; v int }
//go:noinline
func F() *[]*int {
	x, y := 1, 2
	s := []*int{&x, &x, &y}
	return &s
}
`
	a := compile(t, src)
	b := compile(t, replace(src, "[]*int{&x, &x, &y}", "[]*int{&x, &y, &y}"))
	want(t, "other sharing", CompareSym(one(t, a, "p.F"), one(t, b, "p.F"), Content), Different)
}

// Planted: two definitions of one name, listed in another order, meet the unnamed objects in another order.
func TestOrderOfDuplicatesDoesNotMatter(t *testing.T) {
	mk := func(n byte, anon ...int) *Archive {
		s := &Sym{Key: Key{Name: "d"}, Content: Digest{n}}
		for _, id := range anon {
			s.Refs = append(s.Refs, Ref{Anon: id, Known: true})
		}
		a := &Archive{Syms: []*Sym{s}, anon: []*Sym{{}, {}}, equal: []bool{false, false}}
		a.index()
		return a
	}
	a, b := mk(1, 1), mk(2, 1, 1)
	x, _ := NewSet(a, b).Reach(Key{Name: "d"})
	y, _ := NewSet(b, a).Reach(Key{Name: "d"})
	if x.Digest != y.Digest {
		t.Error("the order of the archives changes the digest")
	}
}

// A called function is known by its name, so its definition does not have to be there.
func TestCalledFunctionNeedNotBeThere(t *testing.T) {
	a := &Archive{Syms: []*Sym{{Key: Key{Name: "f"}, Kind: Func,
		Refs: []Ref{{Kind: RefCall, Target: Key{Name: "g"}, Known: true}}}}}
	a.index()
	r, why := NewSet(a).Reach(Key{Name: "f"})
	if len(why) != 0 || len(r.Keys) != 2 {
		t.Errorf("%+v %v", r.Keys, why)
	}
}
