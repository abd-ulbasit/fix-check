package gofp

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
)

type toolchain struct{ name, goroot string }

// toolchainDir holds other releases of Go, one folder each: .lab/tc, or what FIXCHECK_TOOLCHAINS says.
func toolchainDir() string {
	if dir := os.Getenv("FIXCHECK_TOOLCHAINS"); dir != "" {
		return dir
	}
	return "../.lab/tc"
}

// lcToolchains are the local go and whatever is in toolchainDir.
func lcToolchains(t testing.TB) []toolchain {
	all := allToolchains(t)
	if !slow() {
		return all[:1]
	}
	return all
}

func allToolchains(t testing.TB) []toolchain {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	res := []toolchain{{"local", strings.TrimSpace(string(out))}}
	dirs, _ := filepath.Glob(filepath.Join(toolchainDir(), "go1.*"))
	sort.Strings(dirs)
	for _, d := range dirs {
		abs, err := filepath.Abs(d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(abs, "bin", "go")); err == nil {
			res = append(res, toolchain{filepath.Base(d), abs})
		}
	}
	if len(res) == 1 {
		t.Log("no toolchains in " + toolchainDir() + ": only the local one is tested")
	}
	return res
}

func lcLocal(t testing.TB) toolchain { return lcToolchains(t)[0] }

// opts is how a test program is built.
type opts struct {
	arch       string
	pie, strip bool
	ldflags    string
	flags      []string // more flags for go build, which the compiled packages must share
}

func (o opts) String() string {
	s := o.arch
	if o.pie {
		s += "/pie"
	}
	if o.strip {
		s += "/stripped"
	}
	return s
}

// modes are every way a trap is built. pie is left out for the toolchains that need a C compiler for it.
func modes() []opts {
	if !slow() {
		return []opts{{arch: "amd64"}, {arch: "amd64", strip: true}, {arch: "arm64", pie: true, strip: true}}
	}
	var res []opts
	for _, arch := range []string{"amd64", "arm64"} {
		for _, pie := range []bool{false, true} {
			for _, strip := range []bool{false, true} {
				res = append(res, opts{arch: arch, pie: pie, strip: strip})
			}
		}
	}
	return res
}

// built is a program and the compiled packages it was made of.
type built struct {
	p    *Program
	path string
	pkgs map[string]*Archive
}

func (tc toolchain) run(o opts, dir string, args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(tc.goroot, "bin", "go"), args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOROOT="+tc.goroot, "GOTOOLCHAIN=local", "GOFLAGS=", "CGO_ENABLED=0",
		"GOOS=linux", "GOARCH="+o.arch, "GOWORK=off", "GOEXPERIMENT=")
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("go %v: %v: %s", args, err, errs.String())
	}
	return out.String(), nil
}

var (
	lcMu       sync.Mutex
	lcBuiltins = map[string]*Builtins{}
	lcArchives = map[string]*Archive{}
)

func lcModule(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if files["go.mod"] == "" {
		files["go.mod"] = "module main\n\ngo 1.18\n"
	}
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func (tc toolchain) flags(o opts) []string {
	f := []string{"-p", "2"}
	if o.pie {
		f = append(f, "-buildmode=pie")
	}
	return append(f, o.flags...)
}

// link builds the program of dir.
func (tc toolchain) link(t testing.TB, o opts, dir string) (*Program, string) {
	t.Helper()
	ld := o.ldflags
	if o.strip {
		ld = "-s -w " + ld
	}
	bin := filepath.Join(t.TempDir(), "prog")
	args := append([]string{"build", "-o", bin, "-ldflags=" + ld}, tc.flags(o)...)
	if _, err := tc.run(o, dir, append(args, ".")...); err != nil {
		if o.pie && strings.Contains(err.Error(), "cgo") {
			t.Skipf("%s cannot build %s without cgo", tc.name, o)
		}
		t.Fatal(err)
	}
	p, err := OpenProgram(bin)
	if err != nil {
		t.Fatal(err)
	}
	return p, bin
}

// compiled reads the packages of the program of dir, resolved against each other.
func (tc toolchain) compiled(t testing.TB, o opts, dir string) map[string]*Archive {
	t.Helper()
	lcMu.Lock()
	defer lcMu.Unlock()
	bi := lcBuiltins[tc.goroot]
	if bi == nil {
		var err error
		if bi, err = LoadBuiltins(tc.goroot); err != nil {
			t.Fatal(err)
		}
		lcBuiltins[tc.goroot] = bi
	}
	args := append([]string{"list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}"}, tc.flags(o)...)
	out, err := tc.run(o, dir, append(args, ".")...)
	if err != nil {
		t.Fatal(err)
	}
	if len(lcArchives) > 500 { // the packages of all releases together do not fit into the memory of a small machine
		clear(lcArchives)
	}
	res := map[string]*Archive{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		path, file, ok := strings.Cut(line, "\t")
		if !ok || file == "" {
			continue
		}
		a := lcArchives[tc.goroot+file+path]
		if a == nil {
			if a, err = ReadArchive(file, bi); err != nil {
				t.Fatal(err)
			}
			// The path of the main package is "main" to the linker, whatever its directory says.
			a.SetPath(path)
			lcArchives[tc.goroot+file+path] = a
		}
		res[path] = a
	}
	for path, a := range res {
		if err := a.Resolve(func(p string) *Archive { return res[p] }); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	return res
}

func (tc toolchain) build(t testing.TB, o opts, src map[string]string) built {
	t.Helper()
	dir := lcModule(t, src)
	p, path := tc.link(t, o, dir)
	return built{p, path, tc.compiled(t, o, dir)}
}

// funcSyms are the compiled functions of a package by name, as the program's pc table writes names.
func funcSyms(a *Archive) map[string][]*Sym {
	res := map[string][]*Sym{}
	for _, s := range a.Syms {
		if s.Kind == Func {
			res[shorten(s.Key.Name)] = append(res[shorten(s.Key.Name)], s)
		}
	}
	return res
}

// instances are the functions of the program with this name, whatever their type arguments are.
func instances(p *Program, name string) []*LinkedFunc {
	var res []*LinkedFunc
	for _, f := range p.Funcs() {
		if shorten(f.Name) == shorten(name) {
			res = append(res, f)
		}
	}
	return res
}

// candidates are the compiled definitions that f can be: with the type arguments in its name only those of this very
// instance.
func candidates(syms map[string][]*Sym, f *LinkedFunc) []*Sym {
	all := syms[shorten(f.Name)]
	if full := fullName(f); strings.Contains(f.Name, "[") && full != "" {
		return slices.DeleteFunc(slices.Clone(all), func(s *Sym) bool { return symbolName(s.Key.Name) != full })
	}
	return all
}

// slow says whether the long runs are asked for: every Go version and every way to build.
func slow() bool { return os.Getenv("FIXCHECK_SLOW") != "" }

// best compares every function of the program that has this name with every definition and keeps the best answer.
func best(p *Program, names *Names, f *LinkedFunc, syms []*Sym) Result {
	res := Result{Answer: Different}
	for _, s := range syms {
		r := CompareLinkedNames(p, f, s, names)
		switch {
		case r.Answer == Same:
			return r
		case r.Answer == Unknown, res.Why == nil:
			if res.Answer != Unknown {
				res = r
			}
		}
	}
	return res
}

// named is the answer for the function of the program and of the package that both have this name.
func (b built) named(t testing.TB, pkg *Archive, name string, names *Names) Result {
	t.Helper()
	fs, syms := instances(b.p, name), funcSyms(pkg)[shorten(name)]
	if len(fs) == 0 || len(syms) == 0 {
		t.Fatalf("%s: %d functions in the program, %d compiled", name, len(fs), len(syms))
	}
	res := Result{Answer: Different}
	for _, f := range fs {
		c := candidates(funcSyms(pkg), f)
		if len(c) == 0 {
			continue
		}
		r := best(b.p, names, f, c)
		if r.Answer == Same {
			return r
		}
		if r.Answer == Unknown || res.Why == nil && res.Answer != Unknown {
			res = r
		}
	}
	return res
}

func codes(r Result) string {
	var c []string
	for _, w := range r.Why {
		c = append(c, w.Code)
	}
	slices.Sort(c)
	return strings.Join(slices.Compact(c), ",")
}
