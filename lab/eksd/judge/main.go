// Command judge asks the library about one fix in one program. run.py calls it. It is a lab tool, not the product.
//
//	judge GOROOT PROGRAM CONTEXTS.json
//
// CONTEXTS.json: {"id": CVE, "packages": [...], "systems": [...], "otherCopies": [...], "contexts": [{"name": ..., "before": ["pkg=/x.a"], "after": [...]}]}
package main

import (
	"encoding/json"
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
	seen := map[string]*gofp.Archive{}
	for _, c := range in.Contexts {
		x := verdict.Context{Name: c.Name}
		if x.Before, err = load(c.Before, builtins, seen); err != nil {
			return err
		}
		if x.After, err = load(c.After, builtins, seen); err != nil {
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

func load(files []string, b *gofp.Builtins, seen map[string]*gofp.Archive) ([]*gofp.Archive, error) {
	var as []*gofp.Archive
	for _, f := range files {
		if seen[f] == nil {
			pkg, path, _ := strings.Cut(f, "=")
			a, err := gofp.ReadArchive(path, b)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", pkg, err)
			}
			a.SetPath(pkg)
			seen[f] = a
		}
		as = append(as, seen[f])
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
