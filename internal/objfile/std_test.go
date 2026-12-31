package objfile

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

var stdPkgs = []string{"net/http", "runtime", "reflect", "crypto/tls"}

// knownAll checks that every reference in the archive has a name or content.
func knownAll(t *testing.T, pkg string, a *Archive) (refs int) {
	t.Helper()
	bad := map[string]int{}
	check := func(x Target) {
		refs++
		if !x.Known {
			bad[x.Why]++
		} else if !x.Nil && x.Name == "" && x.Local == nil {
			bad["known but empty"]++
		}
	}
	for _, s := range a.Syms {
		for _, r := range s.Relocs {
			check(r.Target)
		}
		for _, x := range s.Aux {
			check(x.Target)
		}
		if f := s.Func; f != nil {
			for _, x := range f.FuncData {
				check(x)
			}
			for _, c := range f.Inl {
				check(c.Func)
			}
		}
	}
	for why, n := range bad {
		t.Errorf("%s: %d references not known: %s", pkg, n, why)
	}
	return refs
}

func stdArchives(t *testing.T, tc toolchain, arch string) map[string]string {
	t.Helper()
	out := tc.run(t, t.TempDir(), arch, append([]string{"list", "-export", "-deps", "-f", "{{.ImportPath}} {{.Export}}"}, stdPkgs...)...)
	res := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		pkg, path, _ := strings.Cut(l, " ")
		res[pkg] = path
	}
	return res
}

// allDeps reads the standard packages and everything they import.
func allDeps(t *testing.T, tc toolchain, arch string) map[string]*Archive {
	t.Helper()
	res := map[string]*Archive{}
	for pkg, path := range stdArchives(t, tc, arch) {
		if path == "" {
			continue // unsafe has no archive
		}
		a := parseFile(t, tc, path)
		a.Expand(pkg)
		res[pkg] = a
	}
	return res
}

// unknown counts the references that have no name, in code and data apart
// from those in inline tables and debug records.
func unknown(a *Archive) (plain, other int, why map[string]int) {
	why = map[string]int{}
	for _, s := range a.Syms {
		for _, r := range s.Relocs {
			if !r.Target.Known {
				why[r.Target.Why]++
				if s.Kind == KindDWARF {
					other++
				} else {
					plain++
				}
			}
		}
		if f := s.Func; f != nil {
			for _, c := range f.Inl {
				if !c.Func.Known {
					why[c.Func.Why]++
					other++
				}
			}
		}
	}
	return plain, other, why
}

func checkStd(t *testing.T, tc toolchain, arch string) {
	deps := allDeps(t, tc, arch)
	for _, pkg := range stdPkgs {
		a := deps[pkg]
		plain, other, why := unknown(a)
		if plain != 0 {
			t.Errorf("%s: %d references in code and data not known before Resolve: %v", pkg, plain, why)
		}
		if err := a.Resolve(func(p string) *Archive { return deps[p] }); err != nil {
			t.Fatal(pkg, err)
		}
		refs := knownAll(t, pkg, a)
		if refs < 1000 {
			t.Errorf("%s: only %d references", pkg, refs)
		}
		t.Logf("%s %s %s: %d symbols, %d references all known; before Resolve %d unknown in inline tables and debug records",
			a.GoVersion, arch, pkg, len(a.Syms), refs, other)
	}
}

func TestStdEveryTargetKnown(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) { checkStd(t, local(), arch) })
	}
}

// Without the builtin list the numbered references must be unknown, not guessed.
func TestNoBuiltins(t *testing.T) {
	path := stdArchives(t, local(), "amd64")["reflect"]
	wrong := builtins(t, local())
	other := *wrong
	other.GoVersion = "go1.1.1"
	for why, b := range map[string]*Builtins{"no builtin list": nil, "builtin list is for go1.1.1": &other} {
		a, err := Read(path, b)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range a.Syms {
			for _, r := range s.Relocs {
				if r.Target.Builtin {
					n++
					if r.Target.Known || r.Target.Name != "" || !strings.Contains(r.Target.Why, why) {
						t.Fatalf("builtin target %+v", r.Target)
					}
				}
			}
		}
		if n == 0 {
			t.Fatal("reflect has no builtin references?")
		}
	}
}

// dump writes everything a reader of an Archive can see.
func dump(a *Archive) string {
	var b strings.Builder
	fmt.Fprint(&b, a.GoVersion, a.GOOS, a.GOARCH, a.Hash, a.Foreign, a.Other, a.Unexpanded)
	tg := func(x Target) {
		l := -1
		if x.Local != nil {
			l = slices.Index(a.Syms, x.Local)
		}
		x.Local = nil
		fmt.Fprint(&b, x, l)
	}
	for _, s := range a.Syms {
		c := *s
		c.Relocs, c.Aux, c.Func = nil, nil, nil
		fmt.Fprintf(&b, "\n%+v", c)
		for _, r := range s.Relocs {
			x := r.Target
			r.Target = Target{}
			fmt.Fprint(&b, r)
			tg(x)
		}
		for _, x := range s.Aux {
			fmt.Fprint(&b, x.Type)
			tg(x.Target)
		}
		if s.Func != nil {
			f := *s.Func
			f.FuncData, f.Inl = nil, nil
			fmt.Fprintf(&b, "%+v", f)
			for _, x := range s.Func.FuncData {
				tg(x)
			}
			for _, c := range s.Func.Inl {
				fmt.Fprint(&b, c.Parent, c.File, c.Line, c.ParentPC)
				tg(c.Func)
			}
		}
	}
	return b.String()
}

func TestSameEveryTime(t *testing.T) {
	path := stdArchives(t, local(), "amd64")["reflect"]
	first := dump(parseFile(t, local(), path))
	for i := range 19 {
		if dump(parseFile(t, local(), path)) != first {
			t.Fatalf("read %d differs from the first", i+2)
		}
	}
}
