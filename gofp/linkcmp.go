package gofp

import (
	"fmt"
	"slices"

	"fixcheck/internal/objfile"
)

// Every Reason of CompareLinked has one of these codes. A code can be a certain difference (D), a doubt (U) or both.
//
//	code         D U  the bytes outside the address fields, or the padding after them, differ (U: another form of a
//	                  field that the linker of this kind of program is not known to write)
//	call         D U  a call or a function address leads to another function (U: the target has no name)
//	data-name    D U  another variable is referenced (U: the program does not say which one is)
//	data-content D U  a constant, a string, a float or the initial value of a variable differs
//	inline       D U  other functions were inlined, or at other places
//	abi          D U  the calling convention (U: body and wrapper share the name and the program hides which is which)
//	meta         D U  what the runtime knows about the stack: frame size, pointer maps, stack objects (see linkcmp_meta.go)
//	funcid       D    the runtime treats the function as another special kind
//	type           U  a type descriptor could not be identified
//	generic        U  instances of a generic function share one name in the program (see linkcmp_generic.go)
//	local          U  functions local to one file share one name
//	x-flag         U  a string variable differs, but -X may have set it and the build does not record its flags
//	reloc          U  a relocation type that is not in the table for this Go version, or a form not understood
//	dynimport      U  a symbol of a shared library
//	tls            U  a thread-local offset that is not the usual one
//	version        U  program and package were built by different Go minor versions, or for another system
//	no-bytes       U  the Sym has no bytes: it is not a function, or it came from DecodeArchive or Describe
//	limit          U  too much data hangs on the function
type linkCmp struct {
	p *Program
	f *LinkedFunc
	s *Sym

	got, want []byte // the function as linked and as compiled, both s.Size long
	covered   []bool // bytes that a relocation accounts for

	diffs, doubts []Reason
	queue         []dataItem
	seen          map[seenKey]bool
	pairs         []varRef
	bodies        map[genericBody]Result // of generic functions, shared by all comparisons inside this one
	depth         int                    // of generic bodies compared inside one another
}

// CompareLinked says whether f is the function s of a package that was built with the same Go version and settings.
func CompareLinked(p *Program, f *LinkedFunc, s *Sym) Result {
	return CompareLinkedNames(p, f, s, nil)
}

// CompareLinkedNames is CompareLinked with what is already known about the addresses of variables. n may be nil.
func CompareLinkedNames(p *Program, f *LinkedFunc, s *Sym, n *Names) Result {
	c := &linkCmp{p: p, f: f, s: s, seen: map[seenKey]bool{}}
	c.run()
	c.checkNames(n)
	return c.result()
}

func (c *linkCmp) differ(code string, off int32, format string, args ...any) {
	c.diffs = append(c.diffs, Reason{Code: code, Off: off, Detail: fmt.Sprintf(format, args...)})
}

func (c *linkCmp) doubt(code string, off int32, format string, args ...any) {
	c.doubts = append(c.doubts, Reason{Code: code, Off: off, Detail: fmt.Sprintf(format, args...)})
}

func (c *linkCmp) run() {
	if !c.comparable() {
		return
	}
	c.funcMarks()
	if !c.load() {
		return
	}
	for _, r := range c.s.def.Relocs {
		if r.Size > 0 {
			c.reloc(r)
		}
	}
	c.bytes()
	c.padding()
	c.meta()
	c.drain()
	c.inline()
}

// comparable checks that the two can be compared at all: relocation numbers only mean something for one version.
func (c *linkCmp) comparable() bool {
	switch s := c.s; {
	case c.p == nil || c.f == nil || s == nil || c.f.lf == nil:
		c.doubt("no-bytes", -1, "there is nothing to compare")
	case s.def == nil || s.from == nil || s.Kind != Func || s.def.Func == nil:
		c.doubt("no-bytes", -1, "the definition has no machine code")
	case s.from.GOARCH != c.p.lp.Arch() || s.from.GOOS != "linux" || minorOf(s.from.GoVersion) != c.p.minor:
		c.doubt("version", -1, "package built by %s for %s/%s, program by %s for %s", s.from.GoVersion, s.from.GOOS,
			s.from.GOARCH, c.p.Build().GoVersion, c.p.lp.Arch())
	case s.Size < 0 || s.Size > 1<<26 || int64(len(s.def.Data)) > s.Size:
		c.doubt("no-bytes", -1, "the size of the definition makes no sense")
	default:
		return true
	}
	return false
}

// funcMarks compares what both sides record about the function beside its code.
func (c *linkCmp) funcMarks() {
	if c.f.ABI != ABIUnknown && c.f.ABI != c.s.Key.ABI {
		c.differ("abi", -1, "%s has another calling convention", c.f.Name)
	}
	if id := c.s.def.Func.FuncID; c.f.lf.FuncID != id {
		c.differ("funcid", -1, "funcID %d, compiled %d", c.f.lf.FuncID, id)
	}
}

// load reads both copies of the code.
func (c *linkCmp) load() bool {
	size := int(c.s.Size)
	if c.f.Size < c.s.Size {
		c.differ("code", int32(c.f.Size), "the function is %d bytes long, compiled %d", c.f.Size, size)
		return false
	}
	got, ok := c.p.lp.Bytes(c.f.lf.Entry, size)
	if !ok {
		c.doubt("code", -1, "the file does not hold the code of the function")
		return false
	}
	c.got, c.covered = got, make([]bool, size)
	c.want = make([]byte, size)
	copy(c.want, c.s.def.Data)
	return true
}

// bytes compares everything that no relocation accounts for.
func (c *linkCmp) bytes() {
	for i := range c.want {
		if !c.covered[i] && c.got[i] != c.want[i] {
			c.differ("code", int32(i), "byte %#02x, compiled %#02x", c.got[i], c.want[i])
			return
		}
	}
}

// padding checks that only the filler of the linker follows the code: int3 on amd64, zero on arm64
// (cmd/link/internal/amd64/obj.go CodePad and ld/asmb.go).
func (c *linkCmp) padding() {
	pad, align := byte(0xcc), uint64(32)
	if c.p.lp.Arch() == "arm64" {
		pad, align = 0, 16
	}
	end := (c.f.lf.End + align - 1) &^ (align - 1)
	if next := c.f.index + 1; next < len(c.p.funcs) {
		end = max(c.f.lf.End, min(end, c.p.funcs[next].lf.Entry))
	}
	from := c.f.lf.Entry + uint64(c.s.Size)
	for a := from; a < end; a++ {
		b, ok := c.p.lp.Bytes(a, 1)
		if !ok {
			return
		}
		if b[0] != pad {
			c.differ("code", int32(a-c.f.lf.Entry), "more code follows where padding belongs")
			return
		}
	}
}

// result puts the certain differences first. Without one, any doubt makes the answer Unknown.
func (c *linkCmp) result() Result {
	res, list := Result{Answer: Same}, c.doubts
	if len(c.diffs) > 0 {
		res.Answer, list = Different, c.diffs
	} else if len(list) > 0 {
		res.Answer = Unknown
	}
	for _, x := range list {
		if !slices.Contains(res.Why, x) {
			res.Why = append(res.Why, x)
		}
	}
	return res
}

func isText(t objfile.Target) bool {
	d := definitionOf(t)
	return d != nil && d.Kind.IsText()
}
