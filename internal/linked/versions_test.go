package linked

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// toolchains returns the newest downloaded go command of each release line.
func toolchains(t *testing.T) map[string]string {
	t.Helper()
	gopath := os.Getenv("GOPATH")
	if gopath == "" {
		home, _ := os.UserHomeDir()
		gopath = filepath.Join(home, "go")
	}
	pattern := filepath.Join(gopath, "pkg/mod/golang.org", "toolchain@v0.0.1-go1.*."+runtime.GOOS+"-"+runtime.GOARCH, "bin/go")
	found, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	patch := func(p string) int {
		v := p[strings.Index(p, "-go1.")+len("-go1."):]
		parts := strings.SplitN(v, ".", 3)
		n := 0
		for _, c := range parts[1] {
			n = n*10 + int(c-'0')
		}
		return n
	}
	slices.SortFunc(found, func(a, b string) int { return patch(a) - patch(b) })
	out := map[string]string{}
	for _, p := range found {
		v := p[strings.Index(p, "-go1.")+1:]
		out[v[:strings.Index(v[4:], ".")+4]] = p
	}
	// Older releases, where a project keeps them: in .lab/tc, or where FIXCHECK_TOOLCHAINS says.
	dir := os.Getenv("FIXCHECK_TOOLCHAINS")
	if dir == "" {
		dir = "../../.lab/tc"
	}
	lab, _ := filepath.Glob(filepath.Join(dir, "go1.*", "bin", "go"))
	for _, p := range lab {
		abs, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		v := filepath.Base(filepath.Dir(filepath.Dir(abs)))
		out[v[:strings.LastIndex(v, ".")]] = abs
	}
	return out
}

func TestOtherToolchains(t *testing.T) {
	tcs := toolchains(t)
	if len(tcs) == 0 {
		t.Skip("no other Go toolchain in the module cache")
	}
	for line, gocmd := range tcs {
		for _, arch := range arches {
			t.Run(line+"/"+arch, func(t *testing.T) {
				full, err := buildOne(gocmd, progFiles, line+"-"+arch+"-pie", arch, "-buildmode=pie")
				if err != nil {
					t.Fatal(err)
				}
				p := open(t, full)
				if v := p.Build().GoVersion; !strings.HasPrefix(v, line+".") {
					t.Fatalf("built with %s, not %s", v, line)
				}
				checkAgainstNM(t, p, nm(t, full))
				checkAgainstDWARF(t, full)
				checkAgainstAddr2line(t, full)
				checkInvariants(t, p)
				checkABIsWithoutSymbols(t, p)
				wrappers := 0
				for _, f := range p.Named("prog/asm.Add") {
					if f.Wrapper {
						wrappers++
					}
				}
				if wrappers != 1 || len(p.Named("prog/asm.Add")) != 2 {
					t.Errorf("asm.Add: %d wrappers", wrappers)
				}
			})
		}
	}
}
