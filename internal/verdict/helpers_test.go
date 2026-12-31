package verdict

// The tests build tiny modules with the local Go and only read what comes out. Nothing built here is ever run.

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"fixcheck/gofp"
	"fixcheck/internal/source"
)

// goTool builds the programs and the references. FIXCHECK_GO names the go command of another release: a stripped program
// says less there, and before Go 1.21 every instance of a generic function has one name. The answers that these tests
// want are those of the local release. With another one, "cannot tell" may take the place of an answer, see lookAt.
var goTool = cmp.Or(os.Getenv("FIXCHECK_GO"), "go")

var otherGo = os.Getenv("FIXCHECK_GO") != ""

// files is one version of the sources of a module "m", by path below the module. main.go is given apart.
type files map[string]string

// lib is a module with one package m/lib.
func lib(src string) files { return files{"lib/lib.go": "package lib\n" + src} }

// variant is one way to build the program. The reference packages get the same -trimpath.
type variant struct {
	name         string
	list, linker []string
}

var variants = []variant{
	{"symbols", nil, nil},
	{"stripped", []string{"-trimpath"}, []string{"-ldflags=-s -w"}},
}

// ctxSrc is one context as sources.
type ctxSrc struct{ before, after files }

type build struct {
	contexts []ctxSrc
	built    files
	main     string
	pkgs     []string // packages of the fix, m/lib if empty
	hosts    []string // packages that are in the contexts too, but are not part of the fix
	copies   []string
	systems  []string
	unread   bool // nobody compared the sources
}

var slots = make(chan struct{}, 2) // the machine is shared: two builds at a time

var builtins = sync.OnceValues(func() (*gofp.Builtins, error) {
	out, err := exec.Command(goTool, "env", "GOROOT").Output()
	if err != nil {
		return nil, err
	}
	return gofp.LoadBuiltins(strings.TrimSpace(string(out)))
})

func gocmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command(goTool, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOTOOLCHAIN=local",
		"GOFLAGS=-p=2", "GOPROXY=off", "GOWORK=off")
	var errs strings.Builder
	c.Stderr = &errs
	out, err := c.Output()
	if err != nil {
		if otherGo && strings.Contains(errs.String(), "requires go1.") {
			t.Skipf("LANGUAGE: %s", errs.String())
		}
		t.Fatalf("go %v: %v\n%s", args, err, errs.String())
	}
	return string(out)
}

// needsGo121 skips a test of something that the release under test does not have yet: //go:debug lines, which are plain
// comments there, and -pgo.
func needsGo121(t *testing.T) {
	t.Helper()
	if !otherGo {
		return
	}
	if v := gocmd(t, "", "env", "GOVERSION"); strings.HasPrefix(v, "go1.18.") || strings.HasPrefix(v, "go1.19.") || strings.HasPrefix(v, "go1.20.") {
		t.Skipf("%s does not have this", strings.TrimSpace(v))
	}
}

func goMod() string {
	if otherGo {
		return "module m\n\ngo 1.18\n"
	}
	return "module m\n\ngo 1.26\n"
}

func module(t *testing.T, src files, main string) string {
	t.Helper()
	dir := t.TempDir()
	all := files{"go.mod": goMod(), "main.go": main}
	for name, s := range src {
		all[name] = s
	}
	for name, s := range all {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

var exports sync.Map // sources and flags -> map[import path]export file, which stays in Go's build cache

// archives compiles the packages of one version and loads those that are compared, the way lab/eksd/judge does.
func archives(t *testing.T, src files, pkgs []string, v variant) []*gofp.Archive {
	t.Helper()
	key := fmt.Sprint(src, v.list)
	got, ok := exports.Load(key)
	if !ok {
		// The compiler refers to variables of the runtime, also in a package that imports nothing.
		targets := []string{"runtime"}
		for name := range src {
			targets = append(targets, "./"+filepath.Dir(name))
		}
		args := append([]string{"list"}, v.list...)
		args = append(args, "-export", "-deps", "-f", "{{.ImportPath}} {{.Export}}")
		out := gocmd(t, module(t, src, "package main\n\nfunc main() {}\n"), append(args, targets...)...)
		m := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			if pkg, file, _ := strings.Cut(line, " "); file != "" {
				m[pkg] = file
			}
		}
		got, _ = exports.LoadOrStore(key, m)
	}
	files := got.(map[string]string)
	b, err := builtins()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]*gofp.Archive{}
	load := func(pkg string) *gofp.Archive {
		if a := seen[pkg]; a != nil || files[pkg] == "" {
			return a
		}
		a, err := gofp.ReadArchive(files[pkg], b)
		if err != nil {
			t.Fatalf("%s: %v", pkg, err)
		}
		a.SetPath(pkg)
		seen[pkg] = a
		return a
	}
	var res []*gofp.Archive
	for _, pkg := range pkgs {
		a := load(pkg)
		if a == nil {
			t.Fatalf("no export of %s", pkg)
		}
		if err := a.Resolve(load); err != nil {
			t.Fatal(err)
		}
		res = append(res, a)
	}
	return res
}

// goFiles writes the sources of one package to disk and returns their names.
func goFiles(t *testing.T, src files, pkg string) []string {
	t.Helper()
	dir := t.TempDir()
	var res []string
	for name, text := range src {
		if "m/"+filepath.Dir(name) == pkg && strings.HasSuffix(name, ".go") {
			res = append(res, filepath.Join(dir, filepath.Base(name)))
			if err := os.WriteFile(res[len(res)-1], []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return res
}

// judge builds the program and the references and returns the report.
func judge(t *testing.T, b build, v variant) Report {
	t.Helper()
	slots <- struct{}{}
	defer func() { <-slots }()
	if b.pkgs == nil {
		b.pkgs = []string{"m/lib"}
	}
	fix := Fix{ID: "test", Packages: b.pkgs, OtherCopies: b.copies, Systems: b.systems}
	all := append(append([]string(nil), b.pkgs...), b.hosts...)
	for i, c := range b.contexts {
		x := Context{Name: fmt.Sprint(i), Before: archives(t, c.before, all, v), After: archives(t, c.after, all, v), SourceRead: !b.unread,
			Interfaces: source.Interfaces{Asked: map[string]bool{}, Types: map[string]bool{}}}
		for _, k := range b.pkgs {
			i, err := source.ReadInterfaces(k, append(goFiles(t, c.before, k), goFiles(t, c.after, k)...))
			if err != nil {
				t.Fatal(err)
			}
			maps.Copy(x.Interfaces.Asked, i.Asked)
			maps.Copy(x.Interfaces.Types, i.Types)
			u, err := source.Unseen(k, goFiles(t, c.before, k), goFiles(t, c.after, k))
			if err != nil {
				t.Fatal(err)
			}
			x.Unseen = append(x.Unseen, u...)
		}
		fix.Contexts = append(fix.Contexts, x)
	}
	dir := module(t, b.built, b.main)
	args := append(append([]string{"build"}, v.list...), v.linker...)
	gocmd(t, dir, append(args, "-o", "prog", ".")...)
	p, err := gofp.OpenProgram(filepath.Join(dir, "prog"))
	if err != nil {
		t.Fatal(err)
	}
	return Judge(p, fix)
}

// expect runs a build in both variants and checks the two answers. Both are written to the log.
func expect(t *testing.T, name string, b build, symbols, stripped Answer) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		for i, want := range []Answer{symbols, stripped} {
			r := judge(t, b, variants[i])
			t.Logf("%s: %v: %s", variants[i].name, r.Answer, r.Reason)
			if r.Answer != want && !lookAt(t, r, want) {
				t.Errorf("%s: got %v (%s), want %v", variants[i].name, r.Answer, r.Reason, want)
				for _, e := range r.Evidence {
					t.Logf("  %s: %v: %s", e.Func, e.Side, e.Detail)
				}
			}
		}
	})
}

// lookAt says whether an answer with another release of Go needs no error. It is never one if a definite answer turns into
// the opposite. A definite answer in place of "cannot tell" may be right, and is written down for a person to look at.
func lookAt(t *testing.T, r Report, want Answer) bool {
	t.Helper()
	if !otherGo || r.Answer != CannotTell && want != CannotTell {
		return false
	}
	if want == CannotTell {
		t.Logf("LOOK: got %v (%s), the local release cannot tell", r.Answer, r.Reason)
	}
	return true
}

// one is the usual case: one context, one fix.
func one(before, after, built files, main string) build {
	return build{contexts: []ctxSrc{{before, after}}, built: built, main: main}
}

// large is a function body that is too big to disappear when it is inlined. It uses n.
const large = "\tfor i := 0; i < n; i++ {\n\t\tprintln(\"step\", i, n/(i+1), \"of\", n)\n\t}\n"

// mainWith is a main package that imports m/lib and runs the body.
func mainWith(body string) string {
	return "package main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n)\n\nfunc main() {\n\tn := len(os.Args)\n" + body + "\n}\n"
}
