package gofp

import (
	"strings"

	"fixcheck/internal/objfile"
)

// Unmistakable says whether a variable of this package can be recognized by its start value. A stripped program does not
// say which variable a function uses. But if the variable holds a pointer to something, and nothing else in the package
// points to that or to anything that looks like it, then a program with this pointer at that place means this variable.
//
// A doubt counts as "looks like it". A variable without a pointer in its start value is never unmistakable: numbers repeat.
func (a *Archive) Unmistakable(name string) bool {
	defs := a.Named(name)
	if len(defs) != 1 || defs[0].def == nil || defs[0].Kind != Data {
		return false
	}
	for i, r := range defs[0].def.Relocs {
		if r.Size == 8 && !r.Target.Nil && a.onlyPointer(defs[0].def, i) {
			return true
		}
	}
	return false
}

// onlyPointer says whether no other pointer in the data of the package can be taken for number i of x.
func (a *Archive) onlyPointer(x *objfile.Sym, i int) bool {
	for _, list := range [][]*Sym{a.Syms, a.anon} {
		for _, s := range list {
			if s.def == nil || s.Kind == Func || s.Kind == InitTask || madeByCompiler(s.Key.Name) {
				continue
			}
			for k, q := range s.def.Relocs {
				if (s.def != x || k != i) && q.Size == 8 && targetsMayEqual(q, x.Relocs[i], 0) {
					return false
				}
			}
		}
	}
	return true
}

// valueDepth bounds the chain of pointers that is followed to tell two values apart.
const valueDepth = 4

// targetsMayEqual says whether two pointers may lead to things that look the same.
func targetsMayEqual(q, r objfile.Reloc, depth int) bool {
	o, x := definitionOf(q.Target), definitionOf(r.Target)
	switch {
	case q.Target.Known && r.Target.Known && (selfNamed(q.Target.Name) || selfNamed(r.Target.Name)):
		return q.Target.Name == r.Target.Name && q.Add == r.Add
	case o == nil || x == nil || q.Add != r.Add || depth == valueDepth:
		return true
	}
	return o == x || mayEqual(o, x, depth+1)
}

// madeByCompiler says whether this is no variable: a type, a function value, an interface table.
func madeByCompiler(name string) bool {
	_, helper := cutType(name)
	return helper || selfNamed(name) || strings.HasPrefix(name, "go:") || strings.HasPrefix(name, "go.")
}

// selfNamed says whether a program keeps the name of such a thing: it has the names of its types, and of the functions
// behind its function values.
func selfNamed(name string) bool { return isTypeName(name) || strings.HasSuffix(name, "\u00b7f") }

// mayEqual says whether two pieces of data look the same as far as both go. What comes behind the shorter one is not known.
func mayEqual(o, x *objfile.Sym, depth int) bool {
	end := min(o.Size, x.Size)
	filled := make([]bool, end) // the bytes that the linker fills in, on either side
	at := map[int32]objfile.Reloc{}
	for _, q := range o.Relocs {
		at[q.Off] = q
		mark(filled, q)
	}
	for _, r := range x.Relocs {
		q, both := at[r.Off]
		if both && !targetsMayEqual(q, r, depth) {
			return false
		}
		if !both && int64(r.Off) < end && r.Size > 0 && !r.Target.Nil {
			return false // an address on one side only
		}
		delete(at, r.Off)
		mark(filled, r)
	}
	for off, q := range at {
		if int64(off) < end && q.Size > 0 && !q.Target.Nil {
			return false
		}
	}
	for i := range end {
		if !filled[i] && byteAt(o, i) != byteAt(x, i) {
			return false
		}
	}
	return true
}

func mark(filled []bool, r objfile.Reloc) {
	for k := int(r.Off); k < min(int(r.Off)+int(r.Size), len(filled)); k++ {
		filled[k] = true
	}
}

// byteAt reads one byte of a definition. What the file leaves out is zero.
func byteAt(s *objfile.Sym, i int64) byte {
	if i < int64(len(s.Data)) {
		return s.Data[i]
	}
	return 0
}
