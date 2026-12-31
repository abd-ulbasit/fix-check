package gofp

import (
	"runtime/debug"
	"slices"
	"strings"

	"fixcheck/internal/objfile"
)

// content compares the data at it.addr with the definition, and queues what the definition points at.
func (c *linkCmp) content(it dataItem, def *objfile.Sym) {
	got, ok := c.read(it.addr, def.Size)
	if !ok || int64(len(def.Data)) > def.Size {
		c.doubt(it.code(), it.off, "cannot read %d bytes of %s", def.Size, it.t.Name)
		return
	}
	if f, _, in := c.p.funcAt(it.addr); in && def.Size > 0 && !def.Kind.IsText() {
		c.differ("data-content", it.off, "%s would be inside the function %s", it.t.Name, f.Name)
		return
	}
	want := make([]byte, len(got))
	copy(want, def.Data)
	shown := slices.Clone(got)
	for _, r := range def.Relocs {
		if off, end := int(r.Off), int(r.Off)+int(r.Size); off >= 0 && end <= len(want) {
			clear(want[off:end])
			clear(shown[off:end])
		}
	}
	if isTypeName(it.t.Name) && ptrToThisOpen(def) {
		c.ptrToThis(it, got)
		clear(want[ptrToThisOff : ptrToThisOff+4])
		clear(shown[ptrToThisOff : ptrToThisOff+4])
	}
	if !slices.Equal(shown, want) {
		if len(def.Data) == 0 && isVariable(it.t) {
			// Two packages may define one variable with go:linkname, and the linker takes the definition that has a
			// value (loader.go, checkdup and addSym: "the one with content wins"). Only this one is at hand.
			c.doubt("data-content", it.off, "%s has a value that this package does not give it", it.t.Name)
			return
		}
		c.contentDiffers(it, def, "bytes of "+it.t.Name+" differ")
		return
	}
	for _, r := range def.Relocs {
		off, size := int(r.Off), int(r.Size)
		if size > 0 && size <= 8 && off >= 0 && off+size <= len(got) && !r.Target.Nil {
			var v uint64
			for i := size - 1; i >= 0; i-- {
				v = v<<8 | uint64(got[off+i])
			}
			c.dataReloc(it, def, r, v)
		}
	}
}

// read returns the memory of a piece of data. Memory that starts as zero is not in the file.
func (c *linkCmp) read(addr uint64, size int64) ([]byte, bool) {
	if size < 0 || size > 1<<24 {
		return nil, false
	}
	if size == 0 { // a value of type struct{}: the linker may put it behind the last byte
		return nil, true
	}
	if b, ok := c.p.lp.Bytes(addr, int(size)); ok {
		return b, true
	}
	if c.p.lp.InBSS(addr) && c.p.lp.InBSS(addr+uint64(size)-1) {
		return make([]byte, size), true
	}
	return nil, false
}

// dataReloc judges a pointer or an offset inside data. v is what the program holds there.
func (c *linkCmp) dataReloc(it dataItem, def *objfile.Sym, r objfile.Reloc, v uint64) {
	kind, weak := relocKind(c.p.minor, r.Type), r.Type&weakReloc != 0
	var at uint64
	switch {
	case kind == relAddr && v == 0:
		// A weak target that was dropped, or a pointer that the loader of a position independent program fills.
		if setting(c.p.Build(), "-buildmode") == "pie" && !weak {
			c.doubt("reloc", it.off, "a pointer in %s is empty in the file", it.t.Name)
		} else if !weak {
			c.contentDiffers(it, def, it.t.Name+" holds no pointer to "+r.Target.Name)
		}
		return
	case kind == relAddr:
		at = v
	case kind == relAddrOff && int(r.Off) == ptrToThisOff && isTypeName(it.t.Name) && uint32(v) == 0:
		return // the copy of another package of the build was kept, one that never made the pointer type
	case kind == relAddrOff || kind == relMethodOff:
		// The linker writes 0 or -1 for what it dropped (ld/data.go relocsym).
		if (weak || kind == relMethodOff) && (uint32(v) == 0 || uint32(v) == ^uint32(0)) {
			return
		}
		// R_METHODOFF leads to a type from the types, or to a function from the text.
		base := c.p.types
		if kind == relMethodOff && !isTypeName(r.Target.Name) {
			base = c.p.text
		}
		code := "type"
		if it.meta {
			base, code = it.base, "meta"
		}
		if base == 0 {
			c.doubt(code, it.off, "the start of what an offset in %s counts from was not found", it.t.Name)
			return
		}
		at = base + uint64(int64(int32(v)))
	default:
		c.doubt("reloc", it.off, "relocation type %d in %s", r.Type&^weakReloc, it.t.Name)
		return
	}
	if weak && c.dropped(at) {
		return
	}
	t := r.Target
	switch {
	case t.Known && c.isFunc(t, at):
		c.funcTarget(t, at, uint64(r.Add), it.off, weak)
	case !t.Known:
		c.doubt(it.code(), it.off, "%s points at something without a name", it.t.Name)
	default:
		c.data(dataItem{t: t, addr: at - uint64(r.Add), off: it.off, meta: it.meta})
	}
}

// dropped says whether the linker redirected a weak pointer to its stand-in for unused methods.
func (c *linkCmp) dropped(at uint64) bool {
	f, off, ok := c.p.funcAt(at)
	return ok && off == 0 && f.Name == "runtime.unreachableMethod"
}

// contentDiffers records a difference, unless the linker may have made it.
func (c *linkCmp) contentDiffers(it dataItem, def *objfile.Sym, why string) {
	if stringVariable(it.t, def) && c.p.mayBeSet(it.t.Name) {
		c.doubt("x-flag", it.off, "%s, and -X may have set it", why)
		return
	}
	c.differ(it.code(), it.off, "%s", why)
}

// stringVariable says whether def has the shape of a string variable: what -X can set.
func stringVariable(t objfile.Target, def *objfile.Sym) bool {
	return def.Size == 16 && writable(def) && isVariable(t) &&
		(len(def.Relocs) == 0 || len(def.Relocs) == 1 && def.Relocs[0].Off == 0)
}

// mayBeSet says whether the build set, or may have set, a variable with -X.
func (p *Program) mayBeSet(name string) bool { return maySet(p.Build(), name) }

// maySet reads the flags from the build information. The go command leaves -ldflags out of it with -trimpath.
func maySet(info *debug.BuildInfo, name string) bool {
	flags := setting(info, "-ldflags")
	if flags == "" {
		return setting(info, "-trimpath") == "true"
	}
	name = strings.ReplaceAll(name, "%2e", ".")
	words := strings.Fields(flags)
	for i, w := range words {
		w = strings.Trim(w, `"'`)
		rest, ok := strings.CutPrefix(w, "-X=")
		if !ok && (w == "-X" || w == "--X") && i+1 < len(words) {
			rest, ok = words[i+1], true
		}
		if ok && strings.HasPrefix(strings.Trim(rest, `"'`), name+"=") {
			return true
		}
	}
	return false
}
