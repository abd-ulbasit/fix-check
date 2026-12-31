package gofp

import (
	"strings"

	"fixcheck/internal/objfile"
)

// The inline table names a function of another package only by number, and the archive holds no name for it. The
// debug record of the caller does: it has one "inlined subroutine" entry for every row of the table, each pointing at
// go:info.<name>$abstract. The entries are written as a tree, parents before children and children in the order of the
// table (cmd/internal/dwarf, putInlinedFunc). A record that does not match the table in number, or that disagrees with
// a name the archive does hold, is not used. Names that two functions give differently are dropped. What is left
// unnamed is a doubt. TestInlineNamesAgainstResolve checks all this against the definitions themselves.

const auxDwarfInfo = 3

type numbered struct {
	pkg   string
	index uint32
}

// learnInlined fills the table from all functions of the archive.
func (b *builder) learnInlined() {
	b.inlined = map[numbered]string{}
	bad := map[numbered]bool{}
	for _, s := range b.a.src.Syms {
		if s.Func == nil || len(s.Func.Inl) == 0 {
			continue
		}
		for i, name := range debugNames(s) {
			t := s.Func.Inl[i].Func
			if t.Known || t.Pkg == "" {
				continue
			}
			k := numbered{t.Pkg, t.Index}
			if old, ok := b.inlined[k]; ok && old != name {
				bad[k] = true
			}
			b.inlined[k] = name
		}
	}
	for k := range bad {
		delete(b.inlined, k)
	}
}

// debugNames maps rows of the inline table to names, nil if the debug record does not fit the table.
func debugNames(s *objfile.Sym) map[int]string {
	var names []string
	for _, x := range s.Aux {
		if x.Type != auxDwarfInfo || x.Target.Local == nil {
			continue
		}
		for _, r := range x.Target.Local.Relocs {
			name, ok := strings.CutSuffix(r.Target.Name, "$abstract")
			if !ok || r.Add != 0 {
				continue
			}
			plain, ok := strings.CutPrefix(name, "go:info.")
			if !ok {
				if plain, ok = strings.CutPrefix(name, "go.info."); !ok { // before Go 1.20
					return nil
				}
			}
			names = append(names, plain)
		}
	}
	rows := treeOrder(s.Func.Inl)
	if len(names) != len(rows) {
		return nil
	}
	res := map[int]string{}
	for k, i := range rows {
		if t := s.Func.Inl[i].Func; t.Known && t.Name != names[k] {
			return nil
		}
		res[i] = names[k]
	}
	return res
}

// treeOrder lists the rows of an inline table with every parent before its children.
func treeOrder(inl []objfile.InlCall) []int {
	children := make([][]int, len(inl)+1) // index 0 holds the rows without a parent
	for i, c := range inl {
		p := int(c.Parent) + 1
		children[p] = append(children[p], i)
	}
	var res, stack []int
	push := func(list []int) {
		for i := len(list) - 1; i >= 0; i-- {
			stack = append(stack, list[i])
		}
	}
	push(children[0])
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		res = append(res, i)
		push(children[i+1])
	}
	return res
}

// inlinedName is the name of an inlined function, or why there is none.
func (b *builder) inlinedName(t objfile.Target) (string, string) {
	if t.Known {
		return t.Name, ""
	}
	if name, ok := b.inlined[numbered{t.Pkg, t.Index}]; ok && t.Pkg != "" {
		return name, ""
	}
	return "", t.Why
}
