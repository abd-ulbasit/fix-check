package source

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/printer"
	"go/token"
)

// shape is what reflection sees of a struct type. encoding/json and the like act on it.
type shape struct {
	head   string // type parameters, or "=" for an alias
	fields []field
}

type field struct{ name, typ, tag string }

// shapeOf returns nil for a type that is not a struct.
func shapeOf(s *ast.TypeSpec) *shape {
	st, ok := s.Type.(*ast.StructType)
	if !ok {
		return nil
	}
	res := &shape{}
	if s.TypeParams != nil {
		res.head = text(s.TypeParams)
	}
	if s.Assign.IsValid() {
		res.head += "="
	}
	for _, f := range st.Fields.List {
		tag := ""
		if f.Tag != nil {
			tag = f.Tag.Value
		}
		if len(f.Names) == 0 {
			res.fields = append(res.fields, field{"embedded", text(f.Type), tag})
		}
		for _, n := range f.Names {
			res.fields = append(res.fields, field{n.Name, text(f.Type), tag})
		}
	}
	return res
}

// grewInto says whether t is s with nothing but more fields without tags. New fields move the others, but every function
// that touches them shows that. Without this exception, each fix that adds a counter to a struct would end as "cannot
// tell".
func (s *shape) grewInto(t *shape) bool {
	if s.head != t.head {
		return false
	}
	i := 0
	for _, f := range t.fields {
		switch {
		case i < len(s.fields) && s.fields[i] == f:
			i++
		case f.tag != "" || f.name == "embedded":
			return false
		}
	}
	return i == len(s.fields)
}

// text prints a piece of source without comments and in one layout.
func text(n ast.Node) string {
	var b bytes.Buffer
	if fl, ok := n.(*ast.FieldList); ok { // printer.Fprint does not take a bare list
		n = &ast.FuncType{Params: fl}
	}
	// An empty file set drops all positions, so the printer cannot follow the old line breaks.
	if err := printer.Fprint(&b, token.NewFileSet(), n); err != nil {
		return fmt.Sprintf("cannot print %p: %v", n, err) // the address makes it differ from everything else
	}
	return b.String()
}

// names returns every identifier in a piece of source. Too many only cost an answer.
func names(n ast.Node) map[string]bool {
	res := map[string]bool{}
	ast.Inspect(n, func(x ast.Node) bool {
		if id, ok := x.(*ast.Ident); ok {
			res[id.Name] = true
		}
		return true
	})
	return res
}
