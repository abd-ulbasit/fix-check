package gofp

import (
	"bytes"

	"fixcheck/internal/objfile"
)

// What the runtime knows about the stack of a function. The code can be equal while this differs: a pointer kept as a
// number, or a missing runtime.KeepAlive, changes only the pointer maps, and the garbage collector then frees memory
// that is in use.
//
// The linker (cmd/link/internal/ld/pcln.go, writeFuncs) copies the size of the arguments, the flags, the frame size
// table and the PCDATA tables as they are. FUNCDATA entries become offsets of copies that may be shared. It adds one
// table and one FUNCDATA entry for inlining, which linkcmp_inline.go judges, and it fills shorter lists up to them. For
// an assembly function without a declaration in Go it drops the two entries about arguments (from Go 1.22 on).
//
// Not compared: the size of the locals, which the program does not hold (the frame size table says the same), the place
// of the call to deferreturn, which the linker takes from the relocations that are compared anyway, and the tables of
// files and lines, which move with every edit above the function.

// The numbers of the entries about inlining and arguments (runtime/symtab.go, later internal/abi/symtab.go).
const (
	pcdataInline     = 2
	funcdataArgs     = 0
	funcdataInline   = 3
	funcdataArgInfo  = 5
	funcdataWrapped  = 7
	funcFlagAssembly = 1 << 2
)

var pcdataNames = []string{"places where the goroutine can be stopped", "choice of pointer map", "inlining",
	"live arguments", "bounds checks"}

var funcdataNames = []string{"pointer map of the arguments", "pointer map of the locals", "stack objects", "inlining",
	"open-coded defers", "argument list", "live arguments", "wrapped function"}

func nameOf(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return "an unknown table"
}

func (c *linkCmp) meta() {
	want := c.s.def.Func
	got, err := c.p.lp.Meta(c.f.lf)
	if err != nil {
		c.doubt("meta", -1, "the function data of the program cannot be read: %v", err)
		return
	}
	if got.Args != want.Args {
		c.differ("meta", -1, "%d bytes of arguments, compiled %d", got.Args, want.Args)
	}
	if c.f.lf.Flag != want.Flags {
		c.differ("meta", -1, "function flags %#x, compiled %#x", c.f.lf.Flag, want.Flags)
	}
	c.pcTable("frame size", got.PCSP, want.PCSP)
	c.pcData(got.PCData, want)
	c.funcData(got.FuncData, want)
}

// pcTable compares one table byte by byte. A table ends where its bytes say so, so equal bytes are equal tables.
func (c *linkCmp) pcTable(what string, off uint32, want []byte) {
	if len(want) == 0 {
		if off != 0 {
			c.differ("meta", -1, "%s: a table, compiled none", what)
		}
		return
	}
	if got, ok := c.p.lp.PCTable(off, len(want)); !ok || !bytes.Equal(got, want) {
		c.differ("meta", -1, "%s: another table", what)
	}
}

func (c *linkCmp) pcData(got []uint32, want *objfile.FuncInfo) {
	inlined, n := len(want.Inl) > 0, len(want.PCData)
	if inlined {
		n = max(n, pcdataInline+1)
	}
	if len(got) != n {
		c.differ("meta", -1, "%d pc tables, compiled %d", len(got), n)
		return
	}
	for i, off := range got {
		if inlined && i == pcdataInline {
			continue
		}
		var table []byte
		if i < len(want.PCData) {
			table = want.PCData[i]
		}
		c.pcTable(nameOf(pcdataNames, i), off, table)
	}
}

func (c *linkCmp) funcData(got []uint64, want *objfile.FuncInfo) {
	inlined, n := len(want.Inl) > 0, len(want.FuncData)
	if inlined {
		n = max(n, funcdataInline+1)
	}
	if len(got) != n {
		c.differ("meta", -1, "%d entries of function data, compiled %d", len(got), n)
		return
	}
	for i, addr := range got {
		if inlined && i == funcdataInline {
			continue
		}
		t := objfile.Target{Nil: true}
		if i < len(want.FuncData) {
			t = want.FuncData[i]
		}
		c.funcDatum(i, addr, t)
	}
}

// funcDatum compares one entry with its compiled content.
func (c *linkCmp) funcDatum(i int, addr uint64, t objfile.Target) {
	what, def := nameOf(funcdataNames, i), definitionOf(t)
	switch {
	case t.Nil:
		if addr != 0 {
			c.differ("meta", -1, "%s: an entry, compiled none", what)
		}
	case !t.Known:
		c.doubt("meta", -1, "%s: %s", what, t.Why)
	case def != nil && addr == 0:
		c.differ("meta", -1, "%s: no entry, compiled has one", what)
	case def != nil:
		// A stack object leads to a pointer mask in the read-only data, the record of a wrapper to a function.
		base := c.p.lp.ROData()
		if i == funcdataWrapped {
			base = c.p.text
		}
		c.content(dataItem{t: t, addr: addr, off: -1, meta: true, base: base}, def)
	case addr == 0 && c.noArguments(i):
	default:
		c.doubt("meta", -1, "%s: the content of %s is not at hand", what, t.Name)
	}
}

// noArguments says whether entry i is one that the linker drops when no package has it: the maps of the arguments of an
// assembly function, which exist only if Go code declares the function (ld/pcln.go, ignoreFuncData).
func (c *linkCmp) noArguments(i int) bool {
	return c.p.minor >= 22 && c.s.def.Func.Flags&funcFlagAssembly != 0 && (i == funcdataArgs || i == funcdataArgInfo)
}
