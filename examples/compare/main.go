// Command compare is an example of the library gofp. It says for each function of a Go package whether a finished program
// holds the version that is in a source folder.
//
//	compare DIR PACKAGE PROGRAM
//
// DIR is a folder inside of a Go module, PACKAGE an import path of it or of anything that it uses, also of the standard
// library. The package is compiled here with the settings that the program records, and nothing is run. The go command in
// PATH must have the version that built the program. If GO is set, that command is used.
//
// A wrong setting makes functions "different" that are not. So a program whose own package differs everywhere was most
// likely built in another way.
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

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: compare DIR PACKAGE PROGRAM")
		os.Exit(2)
	}
	if err := compare(os.Stdout, os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintf(os.Stderr, "compare: %v\n", err)
		os.Exit(1)
	}
}

func compare(out io.Writer, dir, pkg, program string) error {
	p, err := gofp.OpenProgram(program)
	if err != nil {
		return err
	}
	b, err := newBuild(dir, p)
	if err != nil {
		return err
	}
	a, err := b.compile(pkg)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, s := range a.Syms {
		name := s.Key.Name
		if s.Kind != gofp.Func || s.Wrapper || seen[name] || strings.HasPrefix(name, "type:") { // helpers of the compiler
			continue
		}
		seen[name] = true
		answer, why := look(p, name, a.Named(name))
		fmt.Fprintf(out, "%-10s %s%s\n", answer, name, why)
	}
	return nil
}

// look compares a function with every definition of its name: a body and its wrapper share one.
func look(p *gofp.Program, name string, defs []*gofp.Sym) (answer, why string) {
	found := p.Named(name)
	if len(found) == 0 {
		if hosts := p.HostsOf(name); len(hosts) > 0 {
			return "inlined", ": only inside of " + hosts[0].Name
		}
		return "absent", ""
	}
	best := gofp.Result{Answer: gofp.Different}
	for _, f := range found {
		for _, d := range defs {
			switch r := gofp.CompareLinked(p, f, d); {
			case r.Answer == gofp.Same:
				return r.Answer.String(), ""
			case r.Answer == gofp.Unknown || best.Why == nil:
				best = r
			}
		}
	}
	return best.Answer.String(), ": " + best.Why[0].String()
}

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
