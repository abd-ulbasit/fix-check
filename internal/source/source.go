// Package source finds changes in Go source that a finished program does not show.
//
// The compiler puts the value of a constant wherever it is used, copies a small or generic function into its callers, and
// keeps a struct tag only in the description of the type. If a fix changes one of these and another package uses it, the
// functions of the fixed package can all be new while the old value is still in the program. This package lists such
// changes from the public source, so that internal/verdict can say "cannot tell". If it missed one, a program with half of
// a fix could be called fixed.
package source

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

// Change is one thing that a fix changes and a finished program does not show.
type Change struct {
	Name string // as in a program: import/path.Name, or import/path.Type.Method
	Why  string
}

// Unseen compares two versions of one package, each given as the names of its Go files, and lists what other packages can
// use without leaving a trace.
func Unseen(pkg string, before, after []string) ([]Change, error) {
	b, err := read(before)
	if err != nil {
		return nil, fmt.Errorf("source of %s without the fix: %w", pkg, err)
	}
	a, err := read(after)
	if err != nil {
		return nil, fmt.Errorf("source of %s with the fix: %w", pkg, err)
	}
	changed := differing(b, a)
	spread(changed, b, a)
	var res []Change
	for n := range changed {
		// What only the fixed version has cannot be in use anywhere else.
		if d, ok := b[n]; ok && d.why != "" && exported(n) {
			res = append(res, Change{pkg + "." + n, d.why})
		}
	}
	for n := range union(b, a) {
		if _, blank := strings.CutPrefix(n, importMark); blank && changed[n] {
			res = append(res, Change{pkg, "the list of packages that are only imported for their start-up code changes"})
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res, nil
}

// decl is a declaration at the top of a file.
type decl struct {
	text  string // everything that counts, in one form for all layouts
	shape *shape // for a struct type: compared instead of the text
	uses  map[string]bool
	kind  kind
	why   string // why other packages can use it without a trace. Empty: they cannot
}

type kind int

const (
	function kind = iota
	constant
	typ
	other
)

// importMark starts the entry of an import that is there for its start-up code.
const importMark = "import _ "

func read(files []string) (map[string]decl, error) {
	res := map[string]decl{}
	for _, f := range files {
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range file.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				addFunc(res, d)
			case *ast.GenDecl:
				addGroup(res, d)
			}
		}
	}
	return res, nil
}

func addFunc(res map[string]decl, f *ast.FuncDecl) {
	name, generic := f.Name.Name, f.Type.TypeParams != nil
	if f.Recv != nil && len(f.Recv.List) == 1 {
		t, params := receiver(f.Recv.List[0].Type)
		name, generic = t+"."+name, params
	}
	d := decl{text: text(f), uses: names(f), kind: function}
	if generic {
		d.why = "a generic function is compiled in the package that uses it"
	}
	if old, twice := res[name]; twice { // several init functions, or _
		d.text, d.uses = old.text+d.text, merge(old.uses, d.uses)
	}
	res[name] = d
}

// receiver returns the name of the type and whether it has type parameters.
func receiver(x ast.Expr) (string, bool) {
	switch x := x.(type) {
	case *ast.StarExpr:
		return receiver(x.X)
	case *ast.ParenExpr:
		return receiver(x.X)
	case *ast.IndexExpr:
		n, _ := receiver(x.X)
		return n, true
	case *ast.IndexListExpr:
		n, _ := receiver(x.X)
		return n, true
	case *ast.Ident:
		return x.Name, false
	}
	return "?", false
}

func addGroup(res map[string]decl, g *ast.GenDecl) {
	var last *ast.ValueSpec // a constant without a value repeats the one above it
	for i, s := range g.Specs {
		switch s := s.(type) {
		case *ast.ImportSpec:
			if s.Name != nil && s.Name.Name == "_" {
				res[importMark+s.Path.Value] = decl{kind: other}
			}
		case *ast.TypeSpec:
			res[s.Name.Name] = decl{text: text(s), shape: shapeOf(s), uses: names(s.Type), kind: typ,
				why: "a type is described where it is used, with its fields and tags"}
		case *ast.ValueSpec:
			if g.Tok != token.CONST {
				continue // a variable has a place of its own in the compiled package
			}
			if len(s.Values) > 0 { // the parser insists on a value for the one at the top
				last = s
			}
			addConstants(res, s, last, i)
		}
	}
}

func addConstants(res map[string]decl, s, from *ast.ValueSpec, iota int) {
	for i, n := range s.Names {
		if i >= len(from.Values) {
			break // no compiler takes this
		}
		d := decl{text: text(from.Values[i]), uses: names(from.Values[i]), kind: constant,
			why: "the value of a constant is copied to where it is used"}
		if from.Type != nil {
			d.text += " " + text(from.Type)
			d.uses = merge(d.uses, names(from.Type))
		}
		if d.uses["iota"] {
			d.text += fmt.Sprintf(" iota=%d", iota)
		}
		res[n.Name] = d
	}
}

// differing lists the names whose declarations are not the same on both sides.
func differing(b, a map[string]decl) map[string]bool {
	res := map[string]bool{}
	for n := range union(b, a) {
		x, inB := b[n]
		y, inA := a[n]
		same := x.text == y.text
		if x.shape != nil && y.shape != nil {
			same = x.shape.grewInto(y.shape)
		}
		if inB != inA || !same {
			res[n] = true
		}
	}
	return res
}

// spread adds what changes because something it uses changes: a constant that is computed from another one, a type with
// such a constant or type in it, a generic function that calls a changed function.
func spread(changed map[string]bool, sides ...map[string]decl) {
	for again := true; again; {
		again = false
		for _, side := range sides {
			for n, d := range side {
				if changed[n] || d.why == "" {
					continue
				}
				for u := range d.uses {
					if from, ok := side[u]; ok && changed[u] && passes(from.kind, d.kind) {
						changed[n], again = true, true
					}
				}
			}
		}
	}
}

// passes says whether a change of one kind of declaration changes what uses it.
func passes(from, to kind) bool {
	switch to {
	case constant: // from a type: unsafe.Sizeof
		return from == constant || from == typ
	case typ:
		return from == constant || from == typ
	}
	return from != typ // the fields of a type show in the code of every function that touches them
}

func union(b, a map[string]decl) map[string]bool {
	u := map[string]bool{}
	for n := range b {
		u[n] = true
	}
	for n := range a {
		u[n] = true
	}
	return u
}

func merge(a, b map[string]bool) map[string]bool {
	for n := range b {
		a[n] = true
	}
	return a
}

// exported says whether other packages can use Name or Type.Name. The type itself may have a small letter: a function can
// hand out its values.
func exported(name string) bool { return ast.IsExported(name[strings.LastIndexByte(name, '.')+1:]) }
