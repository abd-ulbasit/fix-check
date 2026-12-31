// Command judge asks the library about one fix in some programs that were built with the same Go. It prints one line per
// program. run.py calls it. It is a lab tool, not the product.
//
//	judge GOROOT QUESTION.json PROGRAM...
//
// QUESTION.json is the type question below; reference.py writes it.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode"

	"fixcheck/gofp"
	"fixcheck/internal/source"
	"fixcheck/internal/verdict"
)

type question struct {
	ID          string
	Packages    []string
	Systems     []string
	OtherCopies []string
	Contexts    []struct {
		Name                      string
		Before, After             []string            // import/path=archive
		SourceBefore, SourceAfter map[string][]string // import path -> Go files
	}
	Deps map[string]map[string]string // archive -> the archives of the other packages of its build
}

func main() {
	fix, err := load(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "judge: %v\n", err)
		os.Exit(1)
	}
	for _, path := range os.Args[3:] {
		p, err := gofp.OpenProgram(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "judge: %v\n", err)
			os.Exit(1)
		}
		show(verdict.Judge(p, fix))
	}
}

func load(goroot, file string) (fix verdict.Fix, err error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return fix, err
	}
	var q question
	if err := json.Unmarshal(data, &q); err != nil {
		return fix, fmt.Errorf("reading %s: %w", file, err)
	}
	builtins, err := gofp.LoadBuiltins(goroot)
	if err != nil {
		return fix, err
	}
	fix = verdict.Fix{ID: q.ID, Packages: q.Packages, Systems: q.Systems, OtherCopies: q.OtherCopies}
	l := loader{builtins, q.Deps, map[string]*gofp.Archive{}}
	for _, c := range q.Contexts {
		x := verdict.Context{Name: c.Name, SourceRead: true,
			Interfaces: source.Interfaces{Asked: map[string]bool{}, Types: map[string]bool{}}}
		if x.Before, err = l.judged(c.Before); err != nil {
			return fix, err
		}
		if x.After, err = l.judged(c.After); err != nil {
			return fix, err
		}
		for _, k := range q.Packages {
			if len(c.SourceAfter[k]) == 0 {
				return fix, fmt.Errorf("context %s has no source of %s", c.Name, k)
			}
			unseen, err := source.Unseen(k, c.SourceBefore[k], c.SourceAfter[k])
			if err != nil {
				return fix, err
			}
			x.Unseen = append(x.Unseen, unseen...)
			i, err := source.ReadInterfaces(k, append(slices.Clone(c.SourceBefore[k]), c.SourceAfter[k]...))
			if err != nil {
				return fix, err
			}
			maps.Copy(x.Interfaces.Asked, i.Asked)
			maps.Copy(x.Interfaces.Types, i.Types)
		}
		fix.Contexts = append(fix.Contexts, x)
	}
	return fix, nil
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
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s", word, r.Reason)
	for _, e := range r.Evidence[:min(len(r.Evidence), 12)] {
		fmt.Fprintf(&b, " | %s: %s: %s", e.Func, e.Side, e.Detail)
	}
	// One line per program: names of functions come from the file.
	fmt.Println(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, b.String()))
}
