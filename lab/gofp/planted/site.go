package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
)

// site is one change: the bytes from..to of a file become text.
type site struct {
	pkg, file string
	line      int
	from, to  int
	text      string
	what      string
}

var swapped = map[token.Token]string{token.EQL: "!=", token.NEQ: "==", token.LSS: "<=", token.LEQ: "<", token.GTR: ">=",
	token.GEQ: ">", token.LAND: "||", token.LOR: "&&", token.ADD: "-", token.SUB: "+"}

// sitesOf lists the small changes that can be made inside the functions of a file: a comparison, a sum or a logical word
// swapped, a number one higher, true and false exchanged, a statement left out. These are the size of many security fixes.
func sitesOf(pkg, file string) ([]site, error) {
	set := token.NewFileSet()
	tree, err := parser.ParseFile(set, file, nil, 0)
	if err != nil {
		return nil, err
	}
	var res []site
	add := func(from token.Pos, length int, text, what string) {
		at := set.PositionFor(from, false)
		res = append(res, site{pkg, file, at.Line, at.Offset, at.Offset + length, text, what})
	}
	leaveOut := func(s ast.Stmt) {
		add(s.Pos(), int(s.End()-s.Pos()), "", "left out")
	}
	inside := func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BinaryExpr:
			if to := swapped[n.Op]; to != "" {
				add(n.OpPos, len(n.Op.String()), to, n.Op.String()+" to "+to)
			}
		case *ast.BasicLit:
			if v, err := strconv.ParseInt(n.Value, 0, 32); n.Kind == token.INT && err == nil {
				add(n.Pos(), len(n.Value), strconv.FormatInt(v+1, 10), n.Value+" plus 1")
			}
		case *ast.Ident:
			if to := map[string]string{"true": "false", "false": "true"}[n.Name]; to != "" {
				add(n.Pos(), len(n.Name), to, n.Name+" to "+to)
			}
		case *ast.ExprStmt:
			leaveOut(n)
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE {
				leaveOut(n)
			}
		}
		return true
	}
	for _, d := range tree.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Body != nil {
			ast.Inspect(f.Body, inside)
		}
	}
	return res, nil
}
