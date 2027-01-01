package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"

	"fixcheck/gofp"
)

// This file compiles a package in the way in which a program was built. It can be copied as it is:
//
//	b, err := newBuild(dir, program)
//	a, err := b.compile("net/http")

// build compiles packages in the way in which a program was built.
type build struct {
	dir, command string
	env, flags   []string
	builtins     *gofp.Builtins
}

func newBuild(dir string, p *gofp.Program) (*build, error) {
	b := &build{dir: dir, command: cmp.Or(os.Getenv("GO"), "go"), env: []string{"GOOS=linux"}}
	for _, s := range p.Build().Settings {
		switch s.Key {
		case "GOARCH", "GOAMD64", "GOARM64", "GOFIPS140", "GOEXPERIMENT", "CGO_ENABLED":
			b.env = append(b.env, s.Key+"="+s.Value)
		case "-tags", "-trimpath", "-buildmode", "-race", "-gcflags", "-asmflags":
			b.flags = append(b.flags, s.Key+"="+s.Value)
		}
	}
	text, err := b.run("env", "GOVERSION", "GOROOT")
	if err != nil {
		return nil, err
	}
	version, root, _ := strings.Cut(strings.TrimSpace(string(text)), "\n")
	if want := p.Build().GoVersion; version != want {
		return nil, fmt.Errorf("the program was built with %s and the go command here is %s: set GO to a go command of that version", want, version)
	}
	b.builtins, err = gofp.LoadBuiltins(root)
	return b, err
}

func (b *build) run(args ...string) ([]byte, error) {
	c := exec.Command(b.command, args...)
	c.Dir, c.Env = b.dir, append(os.Environ(), b.env...)
	text, err := c.Output()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		return nil, fmt.Errorf("%s %s: %w\n%s", b.command, strings.Join(args, " "), err, exit.Stderr)
	}
	return text, err
}

// compile returns the compiled package. It knows the packages that it refers to, which brings the values of their variables.
func (b *build) compile(pkg string) (*gofp.Archive, error) {
	args := slices.Concat([]string{"list", "-export", "-deps", "-json=ImportPath,Name,Export"}, b.flags, []string{"--", pkg})
	text, err := b.run(args...)
	if err != nil {
		return nil, err
	}
	files := map[string]string{}
	var last string // -deps lists a package after everything that it needs
	for d := json.NewDecoder(strings.NewReader(string(text))); ; {
		var x struct{ ImportPath, Name, Export string }
		if err := d.Decode(&x); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("reading the answer of go list: %w", err)
		}
		last = x.ImportPath
		if x.Name == "main" {
			last = "main" // its functions have this name in the program
		}
		files[last] = x.Export
	}
	seen := map[string]*gofp.Archive{}
	var bad error
	read := func(path string) *gofp.Archive {
		if a := seen[path]; a != nil || files[path] == "" {
			return a
		}
		a, err := gofp.ReadArchive(files[path], b.builtins)
		if err != nil {
			bad = errors.Join(bad, fmt.Errorf("%s: %w", path, err))
			return nil
		}
		a.SetPath(path)
		seen[path] = a
		return a
	}
	a := read(last)
	if a == nil {
		return nil, cmp.Or(bad, fmt.Errorf("%s has no compiled code", pkg))
	}
	return a, errors.Join(a.Resolve(read), bad)
}
