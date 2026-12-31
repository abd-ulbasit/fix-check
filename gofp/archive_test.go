package gofp

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func embedFiles(content, big string) map[string]string {
	return map[string]string{
		"p.go": `package p
import "embed"
//go:embed small.txt
var S string
//go:embed big.txt
var B string
//go:embed small.txt
var files embed.FS
//go:noinline
func F() string { b, _ := files.ReadFile("small.txt"); return S + B + string(b) }
type T struct{ n int }
var V any = T{}
`,
		"small.txt": content,
		"big.txt":   strings.Repeat(big, 2000),
	}
}

// Planted: only the content of an embedded file changes.
func TestEmbeddedFiles(t *testing.T) {
	a, b := buildModule(t, embedFiles("one", "x")), buildModule(t, embedFiles("two", "x"))
	kinds := map[Kind]int{}
	for _, s := range a.Syms {
		kinds[s.Kind]++
	}
	for _, k := range []Kind{Data, Func, Type, InitTask, Embed} {
		if (k != InitTask) && kinds[k] == 0 {
			t.Errorf("no definition of kind %d: %v", k, kinds)
		}
	}
	for _, name := range []string{"p.files", "p.S"} {
		r, r2 := reachOf(t, name, a), reachOf(t, name, b)
		if r.Digest == r2.Digest {
			t.Errorf("%s: the changed file is not seen", name)
		}
	}
	c := buildModule(t, embedFiles("one", "y"))
	want(t, "large file", CompareSym(one(t, a, "p.B"), one(t, c, "p.B"), Content), Different)
	if i := slices.IndexFunc(a.Syms, func(s *Sym) bool { return s.Kind == Embed && s.Key.Name != "p.files.files" }); i < 0 {
		t.Error("the large file is not marked as embedded")
	}
}

func TestInitTask(t *testing.T) {
	a := compile(t, "package p\nvar m = map[int]int{}\nfunc init() { m[1] = 2 }\n")
	b := compile(t, "package p\nvar m = map[int]int{}\nfunc init() { m[1] = 2 }\nfunc init() { m[2] = 2 }\n")
	got := changed(a, b)
	task := got["p..inittask"]
	if task.Kind != Changed || one(t, a, "p..inittask").Kind != InitTask {
		t.Errorf("start-up record: %+v", task)
	}
	if got["p.init.1"].Kind != Added {
		t.Errorf("init.1: %+v", got["p.init.1"])
	}
	if c := changed(b, a)["p.init.1"]; c.Kind != Removed {
		t.Errorf("init.1: %+v", c)
	}
	names := []string{Unexplained.String(), Added.String(), Removed.String(), Changed.String(), Doubtful.String()}
	if !slices.Equal(names, []string{"unexplained", "added", "removed", "changed", "doubtful"}) {
		t.Error(names)
	}
}

// Planted: a change that only the parts which are not symbols show.
func TestRecords(t *testing.T) {
	a := compile(t, swapSrc)
	b := *a
	b.Hash[0]++
	b.Foreign = []Record{{Name: "x.o", Hash: Digest{1}}}
	got := Changes(a, &b)
	if len(got) != 1 || !got[0].Record || got[0].Kind != Added {
		t.Errorf("added: %+v", got)
	}
	if got := Changes(&b, a); len(got) != 1 || got[0].Kind != Removed {
		t.Errorf("removed: %+v", got)
	}
	c := b
	c.Foreign = []Record{{Name: "x.o", Hash: Digest{2}}}
	if got := Changes(&b, &c); len(got) != 1 || got[0].Kind != Changed {
		t.Errorf("changed: %+v", got)
	}
	d := *a
	d.Hash[0]++
	if got := Changes(a, &d); len(got) != 1 || got[0].Kind != Unexplained {
		t.Errorf("unexplained: %+v", got)
	}
	// Records come after definitions, and moved lines are a change of the debug data.
	e := compile(t, replace(swapSrc, "package p\n", "package p\n\n", "len(B)", "len(A)"))
	got = Changes(a, e)
	if got[0].Record || !got[len(got)-1].Record {
		t.Errorf("order: %+v", got)
	}
	if !slices.ContainsFunc(got, func(c Change) bool { return c.Key.Name == "debug-data" }) {
		t.Errorf("no debug data record: %+v", got)
	}
}

// An archive without the debug symbol that names it does not say its path. Planted: that must be a doubt, and SetPath must remove it.
func TestPackagePath(t *testing.T) {
	t.Setenv("GOARCH", "arm64")
	files := asmFiles("ADD\t$1, R0", "2")
	dir := t.TempDir()
	archWrite(t, dir, map[string]string{"go.mod": "module p\n\ngo 1.26\n"})
	archWrite(t, dir, files)
	out := archRun(t, dir, "list", "-export", "-trimpath", "-f", "{{.Export}}", ".")
	b, err := archBuiltins()
	if err != nil {
		t.Fatal(err)
	}
	a, err := ReadArchive(strings.TrimSpace(string(out)), b)
	if err != nil {
		t.Fatal(err)
	}
	a.path = ""
	a.build(a.data)
	s := a.Named("tbl")[0]
	if s.Key.Pkg != "" || len(s.Unknown) == 0 {
		t.Fatalf("a file-local name without its package and no doubt: %+v", s)
	}
	want(t, "file-local without a path", CompareSym(s, s, Content), Unknown)
	want(t, "reader of it", CompareSym(body(t, a, "p.G"), body(t, a, "p.G"), Content), Unknown)
	a.SetPath("p")
	s = a.Named("tbl")[0]
	if s.Key.Pkg != "p" || len(s.Unknown) != 0 {
		t.Fatalf("after SetPath: %+v", s)
	}
	want(t, "reader of it", CompareSym(body(t, a, "p.G"), body(t, a, "p.G"), Content), Same)
}

// Planted: the same inlined function read with and without the archive it comes from.
func TestResolve(t *testing.T) {
	a := compile(t, twins)
	bare := one(t, a, "p.F")
	out := archRun(t, t.TempDir(), "list", "-export", "-deps", "-f", "{{.ImportPath}} {{.Export}}", "runtime")
	deps := map[string]*Archive{}
	b, _ := archBuiltins()
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		path, file, _ := strings.Cut(line, " ")
		if file == "" {
			continue
		}
		d, err := ReadArchive(file, b)
		if err != nil {
			t.Fatal(err)
		}
		deps[path] = d
	}
	if err := a.Resolve(func(p string) *Archive { return deps[p] }); err != nil {
		t.Fatal(err)
	}
	x := one(t, a, "p.F")
	want(t, "with against without", CompareSym(bare, x, everyPart), Same)
	// Another build of a dependency is refused.
	wrong := *deps["runtime"].src
	wrong.Fingerprint[0]++
	c := compile(t, twins)
	if err := c.Resolve(func(string) *Archive { return &Archive{src: &wrong} }); err == nil {
		t.Error("the archive of another build is accepted")
	}
}

func TestReadErrors(t *testing.T) {
	if _, err := ReadArchive(filepath.Join(t.TempDir(), "none.a"), nil); !os.IsNotExist(unwrapAll(err)) {
		t.Errorf("missing file: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.a")
	if err := os.WriteFile(bad, []byte("no archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadArchive(bad, nil); err == nil || !strings.Contains(err.Error(), bad) {
		t.Errorf("not an archive: %v", err)
	}
	if _, err := LoadBuiltins(t.TempDir()); err == nil {
		t.Error("an empty GOROOT is accepted")
	}
}

func unwrapAll(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return err
		}
		err = u.Unwrap()
	}
}

// body is the ABI0 definition of an assembly function, not its wrapper.
func body(t testing.TB, a *Archive, name string) *Sym {
	t.Helper()
	i := slices.IndexFunc(a.Named(name), func(s *Sym) bool { return s.Key.ABI == ABI0 })
	if i < 0 {
		t.Fatalf("no body of %s", name)
	}
	return a.Named(name)[i]
}
