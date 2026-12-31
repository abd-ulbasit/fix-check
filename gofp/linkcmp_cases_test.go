package gofp

import (
	"testing"

	"fixcheck/internal/objfile"
)

const flagSrc = `package main

var version = "dev"
var other = "dev"

//go:noinline
func get() string { return version }

//go:noinline
func second() string { return other }

func main() { println(get(), second()) }
`

// A string variable that -X set is not a difference of the source. With -trimpath the program does not record the
// flags, so there it cannot be told.
func TestSetWithX(t *testing.T) {
	tc := lcLocal(t)
	for _, strip := range []bool{false, true} {
		plain := opts{arch: "amd64", strip: strip}
		set := plain
		set.ldflags = "-X main.version=v1.2.3"
		src := map[string]string{"main.go": flagSrc}
		b := tc.build(t, set, src)
		if r := b.named(t, b.pkgs["main"], "main.get", nil); r.Answer != Unknown || codes(r) != "x-flag" &&
			codes(r) != "data-name,x-flag" {
			t.Errorf("%s with -X: %v %v", set, r.Answer, r.Why)
		}
		// Flags are recorded and do not name "other": a changed text there is a change of the source.
		changed := tc.build(t, set, map[string]string{"main.go": flagSrc})
		changed.pkgs = tc.compiled(t, plain, lcModule(t, map[string]string{
			"main.go": replaced(flagSrc, `var other = "dev"`, `var other = "rel"`)}))
		if r := changed.named(t, changed.pkgs["main"], "main.second", nil); r.Answer != Different {
			t.Errorf("%s: other variable: %v %v", set, r.Answer, r.Why)
		}
		trimmed := set
		trimmed.flags = []string{"-trimpath"}
		b = tc.build(t, trimmed, src)
		if r := b.named(t, b.pkgs["main"], "main.get", nil); r.Answer != Unknown {
			t.Errorf("%s with -X and -trimpath: %v %v", trimmed, r.Answer, r.Why)
		}
	}
}

const instanceSrc = `package main

var sink, n int
var flag, other bool

//go:noinline
func under[T int64 | uint64](v T) bool { return v < 5 }

//go:noinline
func use() { flag = under(int64(n)) }

func main() {
	use()
	other = under(uint64(n)) || under(int64(sink))
}
`

// Two instances whose code differs. Go 1.18 to 1.20 call both under[...], so the body behind the address settles which
// one it is.
func TestGenericInstances(t *testing.T) {
	for _, tc := range lcToolchains(t) {
		for _, o := range []opts{{arch: "amd64"}, {arch: "amd64", strip: true}, {arch: "arm64", strip: true}} {
			b := tc.build(t, o, map[string]string{"main.go": instanceSrc})
			use := b.p.Named("main.use")[0]
			want := b.pkgs["main"].Named("main.use")[0]
			r := CompareLinked(b.p, use, want)
			if r.Answer == Different || o.strip == false && r.Answer != Same {
				t.Errorf("%s %s: unchanged: %v %v", tc.name, o, r.Answer, r.Why)
			}
			changed := tc.compiled(t, o, lcModule(t, map[string]string{
				"main.go": replaced(instanceSrc, "under(int64(n))", "under(uint64(n))")}))["main"].Named("main.use")[0]
			r = CompareLinked(b.p, use, changed)
			t.Logf("%s %s: %v %v", tc.name, o, r.Answer, r.Why)
			if r.Answer != Different {
				t.Errorf("%s %s: other instance: %v %v", tc.name, o, r.Answer, r.Why)
			}
		}
	}
}

func TestProgramFacts(t *testing.T) {
	for _, o := range []opts{{arch: "amd64"}, {arch: "arm64", strip: true}} {
		p := lcLocal(t).build(t, o, map[string]string{"main.go": inlineSrc}).p
		if p.HasSymbols() == o.strip || p.Build().GoVersion == "" || !p.Mentions("main.alpha") {
			t.Errorf("%s: symbols %v, version %q", o, p.HasSymbols(), p.Build().GoVersion)
		}
		hosts := map[string]bool{}
		for _, f := range p.HostsOf("main.alpha") {
			hosts[f.Name] = true
		}
		if !hosts["main.main"] || hosts["main.bravo"] {
			t.Errorf("%s: hosts of alpha: %v", o, hosts)
		}
		f := p.Named("main.main")[0]
		if f.Size <= 0 || len(f.Inlined) == 0 || f.Wrapper {
			t.Errorf("%s: main.main: %+v", o, f)
		}
		if _, err := p.InitOrder(); (err == nil) == o.strip {
			t.Errorf("%s: init order: %v", o, err)
		}
		if len(p.Funcs()) < 100 || p.types == 0 || p.text == 0 {
			t.Errorf("%s: %d functions, types %#x, text %#x", o, len(p.Funcs()), p.types, p.text)
		}
	}
	if _, err := OpenProgram("linkcmp_cases_test.go"); err == nil {
		t.Error("a text file was opened as a program")
	}
}

// instance is what tells apart the instances of a program that calls them all F[...]. It is run here on the local
// toolchain too, which writes the names in full.
func TestInstanceByBody(t *testing.T) {
	b := lcLocal(t).build(t, opts{arch: "amd64", strip: true}, map[string]string{"main.go": instanceSrc})
	syms := b.pkgs["main"].Syms
	var int64s, uint64s *Sym
	for _, s := range syms {
		switch s.Key.Name {
		case "main.under[go.shape.int64]":
			int64s = s
		case "main.under[go.shape.uint64]":
			uint64s = s
		}
	}
	f := b.p.Named("main.under[go.shape.int64]")[0]
	hideInstances(b.p)
	run := func(name string, depth int) string {
		c := &linkCmp{p: b.p, f: b.p.Named("main.use")[0], s: b.pkgs["main"].Named("main.use")[0], depth: depth}
		c.instance(objfile.Target{Name: name, Known: true}, f, 0)
		return codes(c.result())
	}
	// The instance for uint64 is another function of the program, so that this one is not it can be proven.
	for name, want := range map[string]string{int64s.Key.Name: "", uint64s.Key.Name: "call",
		"main.under[go.shape.int32]": "generic"} {
		if got := run(name, 0); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if got := run(int64s.Key.Name, maxDepth); got != "generic" {
		t.Errorf("too deep: %q", got)
	}
	b.p.named[f.Name] = []*LinkedFunc{f}
	if got := run(uint64s.Key.Name, 0); got != "generic" {
		t.Errorf("no other function has this name: %q", got)
	}
}
