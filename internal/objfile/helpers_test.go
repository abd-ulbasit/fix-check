package objfile

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// toolchain is one Go installation that tests build with.
type toolchain struct{ root string }

func (tc toolchain) gocmd() string { return filepath.Join(tc.root, "bin", "go") }

func (tc toolchain) run(t testing.TB, dir, arch string, args ...string) string {
	t.Helper()
	cmd := exec.Command(tc.gocmd(), args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOROOT="+tc.root, "GOTOOLCHAIN=local", "GOOS=linux", "GOARCH="+arch,
		"GOFLAGS=-mod=mod", "GOPROXY=off", "CGO_ENABLED=0", "GOWORK=off")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, errb.String())
	}
	return out.String()
}

var localRoot = sync.OnceValue(func() string {
	b, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(b))
})

func local() toolchain { return toolchain{localRoot()} }

func builtins(t testing.TB, tc toolchain) *Builtins {
	t.Helper()
	b, err := LoadBuiltins(tc.root)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFiles(t testing.TB, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// export builds a module and returns the path of the archive of its root package.
func export(t testing.TB, tc toolchain, arch string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if files["go.mod"] == "" {
		files["go.mod"] = "module tm\ngo 1.18\n"
	}
	writeFiles(t, dir, files)
	return strings.TrimSpace(tc.run(t, dir, arch, "list", "-export", "-f", "{{.Export}}", "."))
}

func parseFile(t testing.TB, tc toolchain, path string) *Archive {
	t.Helper()
	a, err := Read(path, builtins(t, tc))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func named(a *Archive, name string) (r []*Sym) {
	for _, s := range a.Syms {
		if s.Name == name {
			r = append(r, s)
		}
	}
	return r
}

func one(t testing.TB, a *Archive, name string) *Sym {
	t.Helper()
	s := named(a, name)
	if len(s) != 1 {
		t.Fatalf("%d definitions of %q, want 1", len(s), name)
	}
	return s[0]
}
