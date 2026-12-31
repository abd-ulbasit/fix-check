package gofp

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

var archBuiltins = sync.OnceValues(func() (*Builtins, error) { return LoadBuiltins(runtime.GOROOT()) })

var archImports = sync.OnceValues(func() (string, error) {
	out, err := exec.Command("go", "list", "-export", "-deps", "-f",
		"{{if .Export}}packagefile {{.ImportPath}}={{.Export}}{{end}}", "runtime", "fmt", "io", "os").Output()
	return string(out), err
})

func archRun(t testing.TB, dir string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func archWrite(t testing.TB, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// compileBytes compiles Go files of package p with the compiler alone. module is what the source directory is called
// in the line tables.
func compileBytes(t testing.TB, module string, files map[string]string) []byte {
	t.Helper()
	dir := t.TempDir()
	archWrite(t, dir, files)
	cfg, err := archImports()
	if err != nil {
		t.Fatal(err)
	}
	archWrite(t, dir, map[string]string{"importcfg": cfg})
	args := []string{"tool", "compile", "-p", "p", "-importcfg", "importcfg", "-pack", "-o", "out.a",
		"-trimpath", dir + "=>" + module}
	for name := range files {
		args = append(args, "./"+name)
	}
	// The order of the files is the order of the unit, so it must not come from a map.
	sortTail(args, len(files))
	archRun(t, dir, args...)
	data, err := os.ReadFile(filepath.Join(dir, "out.a"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sortTail(args []string, n int) {
	tail := args[len(args)-n:]
	for i := 1; i < len(tail); i++ {
		for j := i; j > 0 && tail[j] < tail[j-1]; j-- {
			tail[j], tail[j-1] = tail[j-1], tail[j]
		}
	}
}

func archParse(t testing.TB, data []byte) *Archive {
	t.Helper()
	b, err := archBuiltins()
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseArchive(data, b)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func compile(t testing.TB, src string) *Archive {
	t.Helper()
	return archParse(t, compileBytes(t, "example.com/m@v1.0.0", map[string]string{"p.go": src}))
}

// buildModule builds module p with the go command, for assembly and embedded files.
func buildModule(t testing.TB, files map[string]string) *Archive {
	t.Helper()
	dir := t.TempDir()
	archWrite(t, dir, map[string]string{"go.mod": "module p\n\ngo 1.26\n"})
	archWrite(t, dir, files)
	out := strings.TrimSpace(string(archRun(t, dir, "list", "-export", "-trimpath", "-f", "{{.Export}}", ".")))
	b, err := archBuiltins()
	if err != nil {
		t.Fatal(err)
	}
	a, err := ReadArchive(out, b)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func one(t testing.TB, a *Archive, name string) *Sym {
	t.Helper()
	s := a.Named(name)
	if len(s) != 1 {
		t.Fatalf("%d definitions of %s", len(s), name)
	}
	return s[0]
}

// changed maps each definition key that differs to its change.
func changed(a, b *Archive) map[string]Change {
	m := map[string]Change{}
	for _, c := range Changes(a, b) {
		if !c.Record {
			m[c.Key.Name] = c
		}
	}
	return m
}

func reachOf(t testing.TB, name string, as ...*Archive) Reached {
	t.Helper()
	r, why := NewSet(as...).Reach(Key{Name: name})
	if len(why) > 0 {
		t.Logf("reach %s: %v", name, why)
	}
	return r
}

func want(t testing.TB, what string, got Result, answer Answer) {
	t.Helper()
	if got.Answer != answer {
		t.Errorf("%s: %v %v, want %v", what, got.Answer, got.Why, answer)
	}
}

// replace applies pairs of old and new text one after the other.
func replace(s string, pairs ...string) string {
	for i := 0; i < len(pairs); i += 2 {
		if !strings.Contains(s, pairs[i]) {
			panic("test source lacks " + pairs[i])
		}
		s = strings.Replace(s, pairs[i], pairs[i+1], 1)
	}
	return s
}
