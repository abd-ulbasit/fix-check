// Command compare is an example of the library gofp. It says for each function of a Go package whether a finished program
// holds the version that is in a source folder.
//
//	compare DIR PACKAGE PROGRAM [FUNCTION]
//
// DIR is a folder inside of a Go module, PACKAGE an import path of it or of anything that it uses, also of the standard
// library. The main package is "." in its own folder. FUNCTION is a name such as Get, Client.Do or (*Client).Do. The package is
// compiled here with the settings that the program records, and nothing is run. The go command in PATH must have the version
// that built the program. If GO is set, that command is used.
//
// A wrong setting makes functions "different" that are not. So a program whose own package differs everywhere was most
// likely built in another way.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"fixcheck/gofp"
)

func main() {
	if len(os.Args) != 4 && len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: compare DIR PACKAGE PROGRAM [FUNCTION]")
		os.Exit(2)
	}
	function := ""
	if len(os.Args) == 5 {
		function = os.Args[4]
	}
	if err := compare(os.Stdout, os.Args[1], os.Args[2], os.Args[3], function); err != nil {
		fmt.Fprintf(os.Stderr, "compare: %v\n", err)
		os.Exit(1)
	}
}

// compare prints one line for each function of the package, or only for the named one.
func compare(out io.Writer, dir, pkg, program, function string) error {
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
	var lines []string
	found, seen := false, map[string]bool{}
	for _, s := range a.Syms {
		name := s.Key.Name
		short, ours := strings.CutPrefix(name, symbolPrefix(a.Path())) // the compiler adds helpers of other packages
		if s.Kind != gofp.Func || s.Wrapper || seen[name] || !ours || function != "" && short != function && name != function {
			continue
		}
		seen[name] = true
		answer, why := look(p, name, a.Named(name))
		lines = append(lines, fmt.Sprintf("%-10s %s%s", answer, name, why))
		found = found || answer != "absent"
	}
	switch {
	case function != "" && len(lines) == 0:
		return fmt.Errorf("the source of %s has no function %s. Leave the name out to see all", pkg, function)
	case function == "" && !found:
		lines = []string{"absent     " + pkg + ": the program has no function of this package"}
	}
	_, err = fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}

// symbolPrefix is how names of a package start: a dot in the last part of its path, as in yaml.v3, is %2e there.
func symbolPrefix(path string) string {
	cut := strings.LastIndexByte(path, '/') + 1
	return path[:cut] + strings.ReplaceAll(path[cut:], ".", "%2e") + "."
}

// look compares a function with every definition of its name: a body and its wrapper share one.
func look(p *gofp.Program, name string, defs []*gofp.Sym) (answer, why string) {
	found := p.Named(name)
	if len(found) == 0 {
		if hosts := p.HostsOf(name); len(hosts) > 0 {
			return "inlined", ": only inside of " + hosts[0].Name + ", ask about that one"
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
