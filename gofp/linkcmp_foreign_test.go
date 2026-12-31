package gofp

import (
	"slices"
	"strings"
	"testing"
)

var foreignSrc = map[string]string{
	"main.go": `package main

import "main/yaml.v2"

//go:noinline
func over(n int) bool { return n > yaml.Limit }

func main() { println(yaml.Get(), over(5)); yaml.Set(3) }
`,
	"yaml.v2/y.go": `package yaml

var Limit int

//go:noinline
func Get() int { return Limit }

//go:noinline
func Set(n int) { Limit = n }
`}

// alone is a function of a package that was never resolved: it knows no definition of another package.
func alone(s *Sym) *Sym {
	c, def := *s, *s.def
	def.Relocs = slices.Clone(def.Relocs)
	for i := range def.Relocs {
		def.Relocs[i].Target.Dep = nil
	}
	c.def = &def
	return &c
}

// The variable of another package has another start value. Found in review: without its definition nothing was said,
// and with a dot in the package path the definition was asked for under a name that nobody knows.
func TestVariableOfAnotherPackage(t *testing.T) {
	changed := clone(foreignSrc)
	changed["yaml.v2/y.go"] = strings.Replace(changed["yaml.v2/y.go"], "Limit int", "Limit int = 10", 1)
	tc := lcLocal(t)
	for _, o := range []opts{{arch: "amd64"}, {arch: "arm64", strip: true}} {
		b := built{pkgs: tc.compiled(t, o, lcModule(t, clone(foreignSrc)))}
		b.p, _ = tc.link(t, o, lcModule(t, changed))
		f, s := b.p.Named("main.over")[0], b.pkgs["main"].Named("main.over")[0]
		// The variable had no value and could have got one with go:linkname, so this is a doubt and no difference.
		if r := CompareLinked(b.p, f, s); r.Answer != Unknown || !strings.Contains(codes(r), "data-content") {
			t.Errorf("%s: with the definition: %v %v", o, r.Answer, r.Why)
		}
		if r := CompareLinked(b.p, f, alone(s)); r.Answer != Unknown || !strings.Contains(codes(r), "data-content") {
			t.Errorf("%s: without the definition: %v %v", o, r.Answer, r.Why)
		}
		// The other way round there is a value to compare.
		b = built{pkgs: tc.compiled(t, o, lcModule(t, clone(changed)))}
		b.p, _ = tc.link(t, o, lcModule(t, clone(foreignSrc)))
		if r := b.named(t, b.pkgs["main"], "main.over", nil); r.Answer != Different || codes(r) != "data-content" {
			t.Errorf("%s: the value was dropped: %v %v", o, r.Answer, r.Why)
		}
	}
}

func TestResolveAsksForPlainPaths(t *testing.T) {
	tc, o := lcLocal(t), opts{arch: "amd64"}
	pkgs := tc.compiled(t, o, lcModule(t, clone(foreignSrc)))
	a, err := ParseArchive(pkgs["main"].data, nil)
	if err != nil {
		t.Fatal(err)
	}
	asked := map[string]bool{}
	if err := a.Resolve(func(path string) *Archive { asked[path] = true; return pkgs[path] }); err != nil {
		t.Fatal(err)
	}
	if !asked["main/yaml.v2"] || asked["main/yaml%2ev2"] {
		t.Errorf("asked for %v", asked)
	}
	for _, r := range a.Named("main.over")[0].def.Relocs {
		if strings.HasSuffix(r.Target.Name, ".Limit") && (r.Target.Dep == nil || r.Target.Pkg != "main/yaml.v2") {
			t.Errorf("the variable has no definition: %+v", r.Target)
		}
	}
}

// References by name cross packages too: assembly, go:linkname, and variables of the runtime that the compiler knows.
func TestResolveFollowsNames(t *testing.T) {
	src := map[string]string{
		"main.go": `package main

import (
	"main/own"
	_ "unsafe"
)

//go:linkname secret main/own.secret
var secret int

var own2 *int

//go:noinline
func peek() int { return secret }

//go:noinline
func store(p *int) { own2 = p }

func main() { println(peek(), own.Get()); store(new(int)) }
`,
		"own/own.go": "package own\n\nvar secret = 10\n\n//go:noinline\nfunc Get() int { secret++; return secret }\n",
	}
	changed := clone(src)
	changed["own/own.go"] = strings.Replace(src["own/own.go"], "10", "20", 1)
	tc, o := lcLocal(t), opts{arch: "amd64", ldflags: "-checklinkname=0"}
	b := built{pkgs: tc.compiled(t, o, lcModule(t, clone(src)))}
	for want, files := range map[Answer]map[string]string{Same: src, Different: changed} {
		b.p, _ = tc.link(t, o, lcModule(t, clone(files)))
		if r := b.named(t, b.pkgs["main"], "main.peek", nil); r.Answer != want {
			t.Errorf("main.peek: %v %v, want %v", r.Answer, r.Why, want)
		}
		// This one stores a pointer, so it asks runtime.writeBarrier.
		if r := b.named(t, b.pkgs["main"], "main.store", nil); r.Answer != Same {
			t.Errorf("main.store: %v %v", r.Answer, r.Why)
		}
	}
	s := alone(b.pkgs["main"].Named("main.peek")[0])
	if r := CompareLinked(b.p, b.p.Named("main.peek")[0], s); r.Answer != Unknown || codes(r) != "data-content" {
		t.Errorf("a declaration without its value: %v %v", r.Answer, r.Why)
	}
}

// The value of a variable of another package leads on to empty memory in that package. There it is the definition, and
// no declaration of something else.
func TestEmptyMemoryBehindAnotherPackage(t *testing.T) {
	src := map[string]string{
		"main.go":    "package main\n\nimport \"main/own\"\n\n//go:noinline\nfunc peek() int { return *own.Out }\n\nfunc main() { println(peek(), own.Get()) }\n",
		"own/own.go": "package own\n\nvar Out = &inner\n\nvar inner int\n\n//go:noinline\nfunc Get() int { inner++; return inner }\n",
	}
	changed := clone(src)
	changed["own/own.go"] = strings.Replace(src["own/own.go"], "inner int", "inner int = 7", 1)
	tc := lcLocal(t)
	for _, o := range []opts{{arch: "amd64"}, {arch: "arm64", strip: true}} {
		b := built{pkgs: tc.compiled(t, o, lcModule(t, clone(src)))}
		b.p, _ = tc.link(t, o, lcModule(t, clone(src)))
		for _, w := range b.named(t, b.pkgs["main"], "main.peek", nil).Why {
			if !o.strip || w.Code != "data-name" || strings.Contains(w.Detail, "at hand") {
				t.Errorf("%s: %v", o, w)
			}
		}
		b.p, _ = tc.link(t, o, lcModule(t, clone(changed)))
		if r := b.named(t, b.pkgs["main"], "main.peek", nil); r.Answer == Same || !strings.Contains(codes(r), "data-content") {
			t.Errorf("%s: another start value: %v %v", o, r.Answer, r.Why)
		}
	}
}
