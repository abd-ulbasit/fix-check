package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The README shows what the example prints. This is the check that it is true.
func TestReadme(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	program := buildDemo(t, "-ldflags=-s -w")
	for _, version := range []string{"old", "fixed"} {
		var out bytes.Buffer
		if err := compare(&out, "../demo/"+version, "demo/limit", program, ""); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(readme), "```text\n"+out.String()+"```\n") {
			t.Errorf("README.md does not show this output for the %s version:\n%s", version, out.String())
		}
	}
}

// With a symbol table nothing is unknown, and a function that was inlined is found in its host.
func TestWithSymbols(t *testing.T) {
	program := buildDemo(t)
	for pkg, want := range map[string]string{
		"demo/limit": "same       demo/limit.Greet\n",
		".":          "same       main.main\n",
		"fmt":        "inlined    fmt.Println: only inside of ",
	} {
		var out bytes.Buffer
		if err := compare(&out, "../demo/fixed", pkg, program, ""); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "different ") {
			t.Errorf("%s: no %q, or something different in\n%s", pkg, want, out.String())
		}
	}
}

// The README has a program that uses the library. It must compile as it stands and print what the README shows.
func TestReadmeOwnCode(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(readme), "cat > main.go <<'EOF'\n")
	code, rest, ok := strings.Cut(rest, "EOF\n")
	_, rest, _ = strings.Cut(rest, "```text\n")
	want, _, _ := strings.Cut(rest, "```")
	if !ok || want == "" {
		t.Fatal("README.md has no such program")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatal(err)
	}
	dir, program := t.TempDir(), buildDemo(t, "-ldflags=-s -w")
	mod := "module mytool\n\ngo 1.26\n\nrequire fixcheck v0.0.0\n\nreplace fixcheck => " + root + "\n"
	for name, text := range map[string]string{"main.go": code, "build.go": string(build), "go.mod": mod} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := exec.Command("go", "run", ".", program, filepath.Join(root, "examples/demo/old"), "demo/limit", "demo/limit.Allowed")
	c.Dir = dir
	got, err := c.CombinedOutput()
	if err != nil || string(got) != want {
		t.Errorf("README.md shows\n%sand the program prints\n%s%v", want, got, err)
	}
}

// One function can be asked for, with or without its package. A name that is not in the source is an error, not "absent".
func TestOneFunction(t *testing.T) {
	program := buildDemo(t)
	for _, name := range []string{"Sum", "demo/limit.Sum"} {
		var out bytes.Buffer
		if err := compare(&out, "../demo/fixed", "demo/limit", program, name); err != nil || out.String() != "same       demo/limit.Sum\n" {
			t.Errorf("%s: %q, %v", name, out.String(), err)
		}
	}
	var out bytes.Buffer
	if err := compare(&out, "../demo/fixed", "net/http", program, ""); err != nil || !strings.HasPrefix(out.String(), "absent     net/http: ") {
		t.Errorf("a package that is not in the program: %q, %v", out.String(), err)
	}
}

func TestErrors(t *testing.T) {
	program := buildDemo(t)
	for what, args := range map[string][4]string{
		"opening program":            {"../demo/old", "demo/limit", "main.go"},
		"demo/nothing":               {"../demo/old", "demo/nothing", program},
		"GOOS=linux":                 {"../demo/old", "demo/limit", "../demo/old/main.go"},
		"has no function Nope":       {"../demo/old", "demo/limit", program, "Nope"},
		"go command of that version": {"../demo/old", "demo/limit", program},
	} {
		if what == "go command of that version" {
			t.Setenv("GO", otherGo(t))
		} else {
			t.Setenv("GO", "")
		}
		if err := compare(&bytes.Buffer{}, args[0], args[1], args[2], args[3]); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("want an error with %q, got %v", what, err)
		}
	}
}

// otherGo is a go command that claims to be another version.
func otherGo(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho go1.2\necho /nowhere\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func buildDemo(t *testing.T, flags ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "program")
	c := exec.Command("go", append(append([]string{"build"}, flags...), "-o", path, ".")...)
	c.Dir, c.Env = "../demo/fixed", append(os.Environ(), "GOOS=linux", "GOARCH=amd64")
	if text, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return path
}
