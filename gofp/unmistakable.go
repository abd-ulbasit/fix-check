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
	steps := alikeSteps
	for i, r := range defs[0].def.Relocs {
		if r.Size == 8 && !r.Target.Nil && a.onlyPointer(defs[0].def, i, &steps) {
			return true
		}
	}
	return false
}

// alikeSteps bounds the work for one variable, in comparisons of pointers and of bytes. Without a bound a crafted archive
// could ask for the square of its size. When it is used up, everything may be the same.
const alikeSteps = 1 << 24

// onlyPointer says whether no other pointer in the data of the package can be taken for number i of x.
func (a *Archive) onlyPointer(x *objfile.Sym, i int, steps *int) bool {
	for _, list := range [][]*Sym{a.Syms, a.anon} {
		for _, s := range list {
			if s.def == nil || s.Kind == Func || s.Kind == InitTask || madeByCompiler(s.Key.Name) {
				continue
			}
			for k, q := range s.def.Relocs {
				if (s.def != x || k != i) && q.Size == 8 && targetsMayEqual(q, x.Relocs[i], 0, steps) {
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
func targetsMayEqual(q, r objfile.Reloc, depth int, steps *int) bool {
	if *steps--; *steps < 0 {
		return true
	}
	o, x := definitionOf(q.Target), definitionOf(r.Target)
	switch {
	case q.Target.Known && r.Target.Known && (selfNamed(q.Target.Name) || selfNamed(r.Target.Name)):
		return q.Target.Name == r.Target.Name && q.Add == r.Add
	case o == nil || x == nil:
		return true
	case o.Kind.IsText() != x.Kind.IsText() && o.Size > 0 && x.Size > 0:
		return false // data is never inside a function, and content checks that
	case q.Add != r.Add || depth == valueDepth:
		return true
	}
	return o == x || mayEqual(o, x, depth+1, steps)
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
func mayEqual(o, x *objfile.Sym, depth int, steps *int) bool {
	end := min(o.Size, x.Size)
	// Behind the bytes in the file both are zero, apart from the pointers.
	filled := make([]bool, max(0, min(end, int64(max(len(o.Data), len(x.Data))))))
	if *steps -= len(filled); *steps < 0 {
		return true
	}
	at := map[int32]objfile.Reloc{}
	for _, q := range o.Relocs {
		if q.Size > 0 { // the others are only marks for the linker
			at[q.Off] = q
			mark(filled, q)
		}
	}
	for _, r := range x.Relocs {
		if r.Size == 0 {
			continue
		}
		q, both := at[r.Off]
		if both && !targetsMayEqual(q, r, depth, steps) {
			return false
		}
		if !both && int64(r.Off) < end && !r.Target.Nil {
			return false // an address on one side only
		}
		delete(at, r.Off)
		mark(filled, r)
	}
	for off, q := range at {
		if int64(off) < end && !q.Target.Nil {
			return false
		}
	}
	for i := range filled {
		if !filled[i] && byteAt(o, i) != byteAt(x, i) {
			return false
		}
	}
	return true
}

func mark(filled []bool, r objfile.Reloc) {
	for k := max(int(r.Off), 0); k < min(int(r.Off)+int(r.Size), len(filled)); k++ {
		filled[k] = true
	}
}

// byteAt reads one byte of a definition. What the file leaves out is zero.
func byteAt(s *objfile.Sym, i int) byte {
	if i < len(s.Data) {
		return s.Data[i]
	}
	return 0
}
