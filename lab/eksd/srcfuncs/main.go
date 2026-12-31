// srcfuncs prints which functions differ between two versions of Go source files, by comparing their text.
//
// It is part of the judge: it says what a vendor patch changed without looking at any compiled code. It shares no code
// with the tool that is being measured. If it missed a function, a claim could wrongly be called "not in the program".
//
// usage: srcfuncs IMPORTPATH OLDFILE NEWFILE   ("-" for a file that does not exist)
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"sort"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: srcfuncs IMPORTPATH OLDFILE NEWFILE")
		os.Exit(2)
	}
	a, b := decls(os.Args[1], os.Args[2]), decls(os.Args[1], os.Args[3])
	var out []string
	for k, v := range a {
		if w, ok := b[k]; !ok {
			out = append(out, "removed\t"+k)
		} else if v != w {
			out = append(out, "changed\t"+k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, "added\t"+k)
		}
	}
	sort.Strings(out)
	for _, l := range out {
		fmt.Println(l)
	}
}

func decls(pkg, file string) map[string]string {
	m := map[string]string{}
	if file == "-" {
		return m
	}
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, file, nil, 0) // comments dropped: they do not change code
	if err != nil {
		fmt.Fprintf(os.Stderr, "parsing %s: %v\n", file, err)
		os.Exit(1)
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			m["func "+pkg+"."+recv(d)+d.Name.Name] += text(d)
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.ValueSpec:
					for _, n := range s.Names {
						m["value "+pkg+"."+n.Name] += text(s)
					}
				case *ast.TypeSpec:
					m["type "+pkg+"."+s.Name.Name] += text(s)
				}
			}
		}
	}
	return m
}

func recv(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return ""
	}
	t, star := d.Recv.List[0].Type, false
	if s, ok := t.(*ast.StarExpr); ok {
		t, star = s.X, true
	}
	if i, ok := t.(*ast.IndexExpr); ok { // a generic receiver
		t = i.X
	}
	n := "?"
	if id, ok := t.(*ast.Ident); ok {
		n = id.Name
	}
	if star {
		return "(*" + n + ")."
	}
	return n + "."
}

func text(n ast.Node) string {
	var b bytes.Buffer
	// A fresh file set drops the old positions, so moved lines do not count as a change.
	if err := printer.Fprint(&b, token.NewFileSet(), n); err != nil {
		fmt.Fprintf(os.Stderr, "printing a declaration: %v\n", err)
		os.Exit(1)
	}
	return b.String()
}
