package linked

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var testDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "linked")
	if err != nil {
		panic(err)
	}
	testDir = dir
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

var progFiles = map[string]string{
	"go.mod": "module prog\n\ngo 1.18\n",
	"main.go": `package main

import (
	"crypto/tls"
	"fmt"
	"os"
	"runtime"
	"sync"

	"prog/asm"
)

type number interface{ ~int | ~float64 }

func sum[T number](xs []T) (s T) {
	for _, x := range xs {
		s += x
	}
	return s
}

type stack[T any] struct{ v []T }

func (s *stack[T]) push(x T) { s.v = append(s.v, x) }

func inner(x int) int { return x*3 + len(os.Args) }
func middle(x int) int { return inner(x) + inner(x+1) }

//go:noinline
func outer(x int) int { return middle(x) * middle(x+2) }

func alpha(pc []uintptr) int { return runtime.Callers(1, pc) }

var global = map[string]int{"a": 1}
var table = [4]int{1, 2, 3, 4}
var zeroes [4096]byte

func main() {
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			func() { fmt.Println(outer(len(os.Args)), global, table[len(os.Args)%4]) }()
		}()
	}
	wg.Wait()
	s := &stack[string]{}
	s.push("x")
	f := asm.Add
	var pc [4]uintptr
	fmt.Println(sum([]int{1, 2}), sum([]float64{1}), s.v, f(1, 2), asm.Add(3, 4), alpha(pc[:]))
	zeroes[len(os.Args)] = 1
	fmt.Println(zeroes[1], (&tls.Config{ServerName: "x"}).Clone().ServerName)
}
`,
	"asm/asm.go":      "package asm\n\n// Add adds.\nfunc Add(a, b int) int\n",
	"asm/asm_amd64.s": "#include \"textflag.h\"\nTEXT ·Add(SB),NOSPLIT,$0-24\n\tMOVQ a+0(FP), AX\n\tADDQ b+8(FP), AX\n\tMOVQ AX, ret+16(FP)\n\tRET\n",
	"asm/asm_arm64.s": "#include \"textflag.h\"\nTEXT ·Add(SB),NOSPLIT,$0-24\n\tMOVD a+0(FP), R0\n\tMOVD b+8(FP), R1\n\tADD R1, R0\n\tMOVD R0, ret+16(FP)\n\tRET\n",
}

// buildOne builds the files for linux. gocmd "" means the go in PATH.
func buildOne(gocmd string, files map[string]string, name, arch string, args ...string) (string, error) {
	src := filepath.Join(testDir, name+".src")
	for f, text := range files {
		p := filepath.Join(src, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			return "", err
		}
	}
	if gocmd == "" {
		gocmd = "go"
	}
	out := filepath.Join(testDir, name)
	cmd := exec.Command(gocmd, append(append([]string{"build", "-p", "2", "-trimpath", "-o", out}, args...), ".")...)
	cmd.Dir = src
	env := []string{}
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GOROOT=") && !strings.HasPrefix(e, "GOFLAGS=") {
			env = append(env, e)
		}
	}
	cmd.Env = append(env, "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOTOOLCHAIN=local", "GOFLAGS=", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build %s: %v\n%s", name, err, b)
	}
	return out, nil
}

type kind struct {
	name string
	args []string
}

var kinds = []kind{
	{"sym", nil},
	{"stripped", []string{"-ldflags=-s -w"}},
	{"pie", []string{"-buildmode=pie"}},
	{"piestripped", []string{"-buildmode=pie", "-ldflags=-s -w"}},
}

var arches = []string{"amd64", "arm64"}

var (
	progOnce sync.Once
	progs    map[string]string
	progErr  error
)

// testProg returns the shared build "arch/kind".
func testProg(t *testing.T, arch, k string) string {
	t.Helper()
	progOnce.Do(func() {
		progs = map[string]string{}
		for _, a := range arches { // one build at a time, to keep memory low
			for _, k := range kinds {
				p, err := buildOne("", progFiles, a+"-"+k.name, a, k.args...)
				progs[a+"/"+k.name] = p
				if err != nil {
					progErr = err
				}
			}
		}
	})
	if progErr != nil {
		t.Fatal(progErr)
	}
	return progs[arch+"/"+k]
}

func open(t *testing.T, path string) *Program {
	t.Helper()
	p, err := Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", filepath.Base(path), err)
	}
	return p
}
