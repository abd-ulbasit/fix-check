// Command judge asks the library about one fix in one program. run.py calls it. It is a lab tool, not the product.
//
//	judge GOROOT PROGRAM CONTEXTS.json
//
// CONTEXTS.json: {"id": CVE, "packages": [...], "systems": [...], "otherCopies": [...], "contexts": [{"name": ..., "before": ["pkg=/x.a"], "after": [...]}],
// "deps": {"/x.a": {"other/pkg": "/y.a"}}}. deps are the other packages of the same build.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"fixcheck/gofp"
	"fixcheck/internal/verdict"
)

type input struct {
	ID          string
	Packages    []string
	Systems     []string
	OtherCopies []string
	Contexts    []struct {
		Name          string
		Before, After []string
	}
	Deps map[string]map[string]string
}

func main() {
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Println("CANNOT-TELL error:", err)
	}
}

func run(goroot, program, contexts string) error {
	data, err := os.ReadFile(contexts)
	if err != nil {
		return err
	}
	var in input
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	builtins, err := gofp.LoadBuiltins(goroot)
	if err != nil {
		return err
	}
	fix := verdict.Fix{ID: in.ID, Packages: in.Packages, Systems: in.Systems, OtherCopies: in.OtherCopies}
	l := loader{builtins, in.Deps, map[string]*gofp.Archive{}}
	for _, c := range in.Contexts {
		x := verdict.Context{Name: c.Name}
		if x.Before, err = l.judged(c.Before); err != nil {
			return err
		}
		if x.After, err = l.judged(c.After); err != nil {
			return err
		}
		fix.Contexts = append(fix.Contexts, x)
	}
	p, err := gofp.OpenProgram(program)
	if err != nil {
		return err
	}
	show(verdict.Judge(p, fix))
	return nil
}

type loader struct {
	builtins *gofp.Builtins
	deps     map[string]map[string]string
	seen     map[string]*gofp.Archive // by "path=file", because Go's cache can hold two packages in one file
}

func (l loader) one(pkg, file string) (*gofp.Archive, error) {
	key := pkg + "=" + file
	if a := l.seen[key]; a != nil {
		return a, nil
	}
	a, err := gofp.ReadArchive(file, l.builtins)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pkg, err)
	}
	a.SetPath(pkg)
	l.seen[key] = a
	return a, nil
}

// judged reads packages that are compared. They need the names of what they refer to in other packages.
func (l loader) judged(files []string) ([]*gofp.Archive, error) {
	var as []*gofp.Archive
	for _, f := range files {
		pkg, file, _ := strings.Cut(f, "=")
		a, err := l.one(pkg, file)
		if err != nil {
			return nil, err
		}
		var bad error
		err = a.Resolve(func(path string) *gofp.Archive {
			from, ok := l.deps[file][path]
			if !ok {
				return nil
			}
			d, err := l.one(path, from)
			if err != nil {
				bad = err
			}
			return d
		})
		if err != nil || bad != nil {
			return nil, errors.Join(err, bad)
		}
		as = append(as, a)
	}
	return as, nil
}

func show(r verdict.Report) {
	word := map[verdict.Answer]string{verdict.CannotTell: "CANNOT-TELL", verdict.Fixed: "FIXED", verdict.Vulnerable: "VULNERABLE", verdict.NotInProgram: "NOT-IN-PROGRAM"}[r.Answer]
	fmt.Printf("%s %s", word, r.Reason)
	for _, e := range r.Evidence {
		if e.Side != verdict.Absent {
			fmt.Printf(" | %s: %s %s", e.Func, e.Side, e.Detail)
		}
	}
	fmt.Println()
}
