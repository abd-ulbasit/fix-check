package gofp

import (
	"slices"
	"strings"

	"fixcheck/internal/objfile"
)

// dataItem is one piece of data still to judge: the target t was found at addr.
type dataItem struct {
	t    objfile.Target
	addr uint64
	off  int32  // the field of the function that led here
	meta bool   // reached from the metadata of the function, not from its code
	base uint64 // with meta: what the offsets in it count from. 0: not known
	set  bool   // reached from a string variable that -X may have set
}

// code is the reason code for content that differs or cannot be read.
func (it dataItem) code() string {
	if it.meta {
		return "meta"
	}
	return "data-content"
}

type seenKey struct {
	name string
	def  *objfile.Sym
	addr uint64
	set  bool
}

// maxData bounds the data that hangs on one function.
const maxData = 20000

func (c *linkCmp) data(it dataItem) {
	k := seenKey{it.t.Name, definitionOf(it.t), it.addr, it.set}
	if !c.seen[k] {
		c.seen[k] = true
		c.queue = append(c.queue, it)
	}
}

// drain judges the queue. A queue and no recursion: types point at each other in circles, and what was seen once is
// taken as equal while it is being judged.
func (c *linkCmp) drain() {
	for i := 0; i < len(c.queue); i++ {
		if i == maxData {
			c.doubt("limit", c.queue[i].off, "too much data hangs on the function")
			return
		}
		c.judge(c.queue[i])
	}
}

// Variables that the linker fills in, whatever the source says (ld/main.go, ld/lib.go). They describe the build and
// not the program. runtime.godebugDefault is not among them: it changes what the program does, see settable.
var linkerSet = []string{"runtime.modinfo", "runtime.buildVersion", "runtime.defaultGOROOT", "runtime.disableMemoryProfiling",
	"runtime.isarchive", "runtime.islibrary", "runtime.goarm", "runtime.goarmsoftfp", "runtime.iscgo",
	"crypto/internal/fips140/check.Linkinfo", "runtime.firstmoduledata", "runtime.runtime_inittasks",
	"go:main.inittasks", "runtime.lastmoduledatap"}

// isVariable says whether the name of a definition identifies it. Everything else is named after its content, or by a
// counter that an unrelated edit changes.
func isVariable(t objfile.Target) bool {
	if d := definitionOf(t); d != nil && (d.ContentAddressed || isUnnamed(d)) {
		return false
	}
	n := t.Name
	for _, p := range []string{"go:", "go.", "type:", "type.", "$", "gclocals"} {
		if strings.HasPrefix(n, p) {
			return false
		}
	}
	return !isPositional(n, false) && !strings.Contains(n, "..dict.") && !strings.HasSuffix(n, "·f")
}

func (c *linkCmp) judge(it dataItem) {
	t, def := it.t, c.dataDef(it.t)
	switch {
	case !t.Known:
		c.doubt("data-name", it.off, "the target has no name: %s", t.Why)
	case isTypeName(t.Name):
		c.typeData(it)
	case isVariable(t) && !t.Static:
		c.variable(it)
	case def != nil:
		c.content(it, def)
		if ownObject(t, def) {
			c.pairs = append(c.pairs, varRef{varID{def: def}, c.s.from, labelOf(t), it.addr, it.off, def.Size > 0})
		}
		if t.Static && isVariable(t) && writable(def) {
			c.doubt("data-name", it.off, "file-local variable %s: another one may hold the same", t.Name)
		}
	default:
		c.byName(it)
	}
}

// dataDef is the definition that the linker takes. A variable that is filled in assembly is defined twice: as empty
// memory in the Go file and with its content in the assembly file.
func (c *linkCmp) dataDef(t objfile.Target) *objfile.Sym {
	d := definitionOf(t)
	if t.Static || d != nil && (len(d.Data) > 0 || len(d.Relocs) > 0 || d.ContentAddressed) {
		return d
	}
	for _, s := range c.s.from.Named(t.Name) {
		if s.def != nil && len(s.def.Data) > 0 {
			return s.def
		}
	}
	if d == nil {
		return nil
	}
	// Empty memory for the name of another package is only a declaration (go:linkname): that package has the value.
	if owner := objfile.Owner(t.Name); t.Local == d && owner != "" && owner != c.s.from.path && !c.s.from.depHas(owner, d) {
		return t.Dep
	}
	return d
}

// depHas says whether d is a definition of this package among the ones that Resolve was given: the value of a variable of
// another package leads on into that package.
func (a *Archive) depHas(path string, d *objfile.Sym) bool {
	for _, dep := range a.deps {
		if dep.path == path && slices.ContainsFunc(dep.names[d.Name], func(s *Sym) bool { return s.def == d }) {
			return true
		}
	}
	return false
}

// ownObject says whether t is memory of its own that its name does not identify. The linker merges equal data only if
// it is read-only or named after its content.
func ownObject(t objfile.Target, def *objfile.Sym) bool {
	return writable(def) && !def.ContentAddressed && (t.Static || isPositional(t.Name, false))
}

func labelOf(t objfile.Target) string {
	if t.Name == "" {
		return "an unnamed object"
	}
	return t.Name
}

func writable(d *objfile.Sym) bool {
	switch d.Kind {
	case objfile.KindROData, objfile.KindRODataFIPS:
		return false
	}
	return true
}

// variable judges a variable or a named table: by its name if the program has one, and by its content.
func (c *linkCmp) variable(it dataItem) {
	t, def := it.t, c.dataDef(it.t)
	named := false
	if name, start, _, ok := c.p.lp.DataSymbol(it.addr); ok && (def == nil || def.Size > 0) {
		if start != it.addr || name != symbolName(t.Name) {
			c.differ("data-name", it.off, "refers to %s+%#x, compiled to %s", name, it.addr-start, t.Name)
			return
		}
		named = true
	}
	// Two names of one address, or one name at two, can only be told across references: see Names.
	c.pairs = append(c.pairs, varRef{varID{name: t.Name}, c.s.from, t.Name, it.addr, it.off, def != nil && def.Size > 0})
	switch {
	case slices.Contains(linkerSet, t.Name):
	case def != nil:
		c.content(it, def)
	default:
		c.doubt(it.code(), it.off, "the start value of %s is not at hand", t.Name)
	}
	if !named && (def == nil || writable(def)) {
		c.doubts = append(c.doubts, Reason{Code: "data-name", Off: it.off, Name: t.Name,
			Detail: "the program does not say that this is " + t.Name})
	}
}

// byName judges data of another package whose name says what it holds.
func (c *linkCmp) byName(it dataItem) {
	name := it.t.Name
	if fn, ok := strings.CutSuffix(name, "·f"); ok { // a function value: a word with the address of the function
		if v, ok := c.p.word(it.addr, 8); ok {
			c.funcTarget(objfile.Target{Name: fn, Known: true}, v, 0, it.off, false)
			return
		}
	}
	if want, ok := constantOfName(name); ok {
		got, ok := c.p.lp.Bytes(it.addr, len(want))
		if !ok {
			c.doubt("data-content", it.off, "the file does not hold %s", name)
		} else if !slices.Equal(got, want) {
			c.differ("data-content", it.off, "%x where %s belongs", got, name)
		}
		return
	}
	c.doubt(it.code(), it.off, "the content of %s is not at hand", name)
}

// constantOfName reads $f32.3f800000, $f64.…, $i64.… and the like: the name is the value (obj/sym.go Float64Sym).
func constantOfName(name string) ([]byte, bool) {
	kind, digits, ok := strings.Cut(name, ".")
	if !ok || !slices.Contains([]string{"$f32", "$f64", "$i32", "$i64"}, kind) || len(digits)%8 != 0 || len(digits) > 16 {
		return nil, false
	}
	res := make([]byte, 0, 8)
	for i := len(digits); i >= 2; i -= 2 {
		var v byte
		for _, d := range []byte(digits[i-2 : i]) {
			n := strings.IndexByte("0123456789abcdef", d)
			if n < 0 {
				return nil, false
			}
			v = v<<4 | byte(n)
		}
		res = append(res, v)
	}
	return res, true
}

// word reads a little endian number at addr. Memory that starts as zero reads as zero.
func (p *Program) word(addr uint64, size int) (uint64, bool) {
	b, ok := p.lp.Bytes(addr, size)
	if !ok {
		return 0, p.lp.InBSS(addr) && p.lp.InBSS(addr+uint64(size)-1)
	}
	var v uint64
	for i := size - 1; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v, true
}
