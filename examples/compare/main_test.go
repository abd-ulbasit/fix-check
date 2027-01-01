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
		if err := compare(&out, "../demo/"+version, "demo/limit", program); err != nil {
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
		if err := compare(&out, "../demo/fixed", pkg, program); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "different ") {
			t.Errorf("%s: no %q, or something different in\n%s", pkg, want, out.String())
		}
	}
}

func TestErrors(t *testing.T) {
	program := buildDemo(t)
	for what, args := range map[string][3]string{
		"opening program":            {"../demo/old", "demo/limit", "main.go"},
		"demo/nothing":               {"../demo/old", "demo/nothing", program},
		"go command of that version": {"../demo/old", "demo/limit", program},
	} {
		if what == "go command of that version" {
			t.Setenv("GO", otherGo(t))
		} else {
			t.Setenv("GO", "")
		}
		if err := compare(&bytes.Buffer{}, args[0], args[1], args[2]); err == nil || !strings.Contains(err.Error(), what) {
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
