package linked

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The record follows runtime._func. Go 1.20 added startLine.

const pcdataInline, funcdataInline = 2, 3

type rawFunc struct {
	nameOff                  uint32
	pcsp, pcfile, pcln       uint32
	cuOffset                 uint32
	startLine                int32
	funcID, flag             uint8
	inlinePC, inlineFuncdata uint32 // 0 and ^0 if there is none
	args                     uint32
	pcdata, funcdata         []byte // a view of 4 bytes for each table, see Meta
}

func (p *Program) rawFunc(off uint64) (r rawFunc, err error) {
	size := uint64(44)
	if p.minor < 20 {
		size = 40
	}
	h, ok := slice(p.mod.pcln, off, size)
	if !ok {
		return r, errors.New("function record outside pclntab")
	}
	u := func(i int) uint32 { return le.Uint32(h[i:]) }
	r = rawFunc{nameOff: u(4), args: u(8), pcsp: u(16), pcfile: u(20), pcln: u(24), cuOffset: u(32), startLine: -1,
		funcID: h[size-4], flag: h[size-3], inlineFuncdata: ^uint32(0)}
	if size == 44 {
		r.startLine = int32(u(36))
	}
	npc, nfd := uint64(u(28)), uint64(h[size-1])
	if npc > uint64(len(p.mod.pcln))/4 {
		return r, errors.New("function record with too many tables")
	}
	arr, ok := slice(p.mod.pcln, off+size, (npc+nfd)*4)
	if !ok {
		return r, errors.New("function record outside pclntab")
	}
	r.pcdata, r.funcdata = arr[:npc*4], arr[npc*4:]
	if npc > pcdataInline {
		r.inlinePC = le.Uint32(arr[pcdataInline*4:])
	}
	if nfd > funcdataInline {
		r.inlineFuncdata = le.Uint32(arr[(npc+funcdataInline)*4:])
	}
	return r, nil
}

// names cuts NUL-terminated names out of a table, once per start.
type names struct {
	tab  string
	seen map[uint32]string
}

func (n *names) at(off uint32) (string, bool) {
	if s, ok := n.seen[off]; ok {
		return s, true
	}
	// Only the start of a name counts, so all names together are no longer than the table.
	if uint64(off) >= uint64(len(n.tab)) || off > 0 && n.tab[off-1] != 0 {
		return "", false
	}
	end := strings.IndexByte(n.tab[off:], 0)
	if end < 0 {
		return "", false
	}
	s := n.tab[off : int(off)+end]
	n.seen[off] = s
	return s, true
}

// size finds where a function's code ends: where its pc tables end. The next
// function starts after that, behind padding.
func (p *Program) size(r rawFunc, room uint64, b *budget) (uint64, error) {
	size := uint64(0)
	for _, off := range []uint32{r.pcsp, r.pcfile, r.pcln} {
		if off == 0 {
			continue
		}
		runs, err := pcRuns(p.mod.pctab, off, p.quantum, room, b)
		if err != nil {
			return 0, err
		}
		end := uint64(0)
		if len(runs) > 0 {
			end = runs[len(runs)-1].end
		}
		if size != 0 && end != size {
			return 0, fmt.Errorf("pc tables disagree on the size: %d and %d", size, end)
		}
		size = end
	}
	if size == 0 {
		return 0, errors.New("no pc table says how long the function is")
	}
	return size, nil
}

// marker says that the entry is one of the section marks of the linker. They have
// no pc tables, so they are listed as empty.
func marker(name string, r rawFunc) bool {
	return strings.HasPrefix(name, "go:textfips") && r.pcsp == 0 && r.pcfile == 0 && r.pcln == 0
}

// A trampoline is called TARGET+OFFSET-trampNUMBER (cmd/link, arm64/asm.go, trampoline and gentramp).
var trampolineName = regexp.MustCompile(`[+-][0-9a-f]+-tramp[0-9]+$`)

const trampolineSize = 12

// trampoline says whether an entry without pc tables is one. Behind its instructions there may only be padding: a name
// alone must not hide code. Whether the instructions are the right ones is for Leads to say.
func (p *Program) trampoline(name string, r rawFunc, entry, room uint64) bool {
	if p.img.arch != "arm64" || r.pcsp != 0 || r.pcfile != 0 || r.pcln != 0 || room < trampolineSize ||
		!trampolineName.MatchString(name) {
		return false
	}
	rest, ok := p.Bytes(p.mod.text+entry+trampolineSize, int(room-trampolineSize))
	return ok && len(bytes.Trim(rest, "\x00")) == 0
}

// Leads returns the address that a trampoline jumps to. It returns false if the instructions are not the three that the
// linker writes: adrp x16, add x16, br x16.
func (p *Program) Leads(f *Func) (uint64, bool) {
	code, ok := p.Bytes(f.Entry, trampolineSize)
	if !ok || !f.Trampoline {
		return 0, false
	}
	adrp, add, br := le.Uint32(code), le.Uint32(code[4:]), le.Uint32(code[8:])
	if adrp&0x9f00001f != 0x90000010 || add&0xffc003ff != 0x91000210 || br != 0xd61f0200 {
		return 0, false
	}
	pages := int64(int32((adrp>>5&0x7ffff)<<2|adrp>>29&3)<<11) >> 11 // 21 bits with a sign
	return f.Entry&^0xfff + uint64(pages<<12) + uint64(add>>10&0xfff), true
}

// readFuncs reads every entry of ftab.
func (p *Program) readFuncs(b *budget) error {
	m := p.mod
	ftab := m.pcln[:(m.nfunc+1)*8]
	raws := make([]rawFunc, 0, m.nfunc)
	p.funcs = make([]*Func, 0, m.nfunc)
	for i := 0; i < m.nfunc; i++ {
		entry, next := uint64(le.Uint32(ftab[i*8:])), uint64(le.Uint32(ftab[i*8+8:]))
		r, err := p.rawFunc(uint64(le.Uint32(ftab[i*8+4:])))
		if err != nil {
			return fmt.Errorf("function %d: %w", i, err)
		}
		name, ok := p.funcNames.at(r.nameOff)
		if !ok || next < entry || next > m.etext-m.text {
			return fmt.Errorf("function %d: bad name or order in ftab", i)
		}
		size, tramp := uint64(trampolineSize), p.trampoline(name, r, entry, next-entry)
		switch {
		case marker(name, r):
			size = 0
		case !tramp:
			size, err = p.size(r, next-entry, b)
		}
		if err != nil {
			return fmt.Errorf("function %s: %w", name, err)
		}
		f := &Func{Name: name, Entry: m.text + entry, End: m.text + entry + size, FuncID: r.funcID, Flag: r.flag, StartLine: r.startLine, Trampoline: tramp, raw: r}
		f.FullName, f.ABI = p.syms.funcName(name, f.Entry, f.End)
		p.funcs, raws = append(p.funcs, f), append(raws, r)
	}
	return p.markWrappers()
}

// markWrappers finds the funcID of wrappers in the program itself, because the
// number differs between releases. The IDs are in the order of their names and
// wrapper is last: systemstack, systemstack_switch, wrapper. (Before Go 1.21 or
// so the linker gave systemstack_switch no ID, so systemstack is the anchor.)
func (p *Program) markWrappers() error {
	id := 0
	for _, f := range p.funcs {
		// Its own ABI wrapper has the same name and the higher ID.
		if f.Name == "runtime.systemstack" && f.FuncID != 0 && (id == 0 || int(f.FuncID)+2 < id) {
			id = int(f.FuncID) + 2
		}
	}
	if id == 0 {
		return errors.New("cannot tell which functions are wrappers: no runtime.systemstack")
	}
	for _, f := range p.funcs {
		f.Wrapper = int(f.FuncID) == id
	}
	return nil
}
