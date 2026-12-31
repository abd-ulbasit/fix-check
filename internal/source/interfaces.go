package source

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
)

// Interfaces is what the interfaces of a package tell about its methods. Names are import/path.name.
type Interfaces struct {
	// Asked are the methods that some interface here has. An interface with a method that starts with a small letter can
	// only be written in the package of that method. So if the method is not here, no code can find out whether a type has it.
	Asked map[string]bool
	// Types are the names that stand for an interface wherever they are declared. No value has an interface as its own type,
	// so nobody can find out what methods it has.
	Types map[string]bool
}

// ReadInterfaces reads the interfaces of one package. files can be those of several versions together.
func ReadInterfaces(pkg string, files []string) (Interfaces, error) {
	res := Interfaces{map[string]bool{}, map[string]bool{}}
	other := map[string]bool{}
	for _, f := range files {
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.SkipObjectResolution)
		if err != nil {
			return res, fmt.Errorf("interfaces of %s: %w", pkg, err)
		}
		for _, d := range file.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.TYPE {
				for _, s := range g.Specs {
					t := s.(*ast.TypeSpec)
					if _, ok := t.Type.(*ast.InterfaceType); ok && t.TypeParams == nil {
						res.Types[pkg+"."+t.Name.Name] = true
					} else {
						other[pkg+"."+t.Name.Name] = true
					}
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if i, ok := n.(*ast.InterfaceType); ok {
				for _, field := range i.Methods.List {
					for _, name := range field.Names {
						res.Asked[pkg+"."+name.Name] = true
					}
				}
			}
			return true
		})
	}
	for name := range other {
		delete(res.Types, name)
	}
	return res, nil
}
