// Package linked reads a finished Go program (ELF, linux amd64 or arm64, Go 1.18
// to 1.27) and says which functions are in it, what was inlined into them, which
// bytes are at an address and which data symbol is there.
//
// It exists so that a program can be compared with a rebuild function by
// function, stripped or not. If it is wrong, two different functions can be
// called the same, so whatever is not certain is an error or "not known".
//
// The idea of reading pclntab in a stripped file follows the Go runtime and
// debug/gosym.
package linked

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"sort"
)

// Program is one finished program. It is not changed after Parse.
type Program struct {
	img                  *image
	info                 *debug.BuildInfo
	minor                int
	quantum              uint64
	mod                  *module
	syms                 symtab
	funcNames, fileNames names
	funcs                []*Func
	named                map[string][]*Func
	mentioned            map[string]bool
	gofuncErr            error
	unknown              int
}

// Func is one function as the runtime sees it.
type Func struct {
	Name      string // as in pclntab
	FullName  string // from the symbol table, "" if unknown
	ABI       string // "ABI0", "ABIInternal" or "" if unknown
	Entry     uint64
	End       uint64
	Wrapper   bool // made by the compiler or linker, from funcID
	FuncID    uint8
	Flag      uint8
	StartLine int32 // -1 before Go 1.20
	Inline    []InlRange
	// Trampoline: not a function but three instructions of the linker that jump to one, because it is too far away (arm64).
	Trampoline bool
	InlineErr  error // not nil: Inline is not known

	raw rawFunc
}

// InlRange is a part of a function that came from inlined functions.
type InlRange struct {
	Start, End uint64     // offsets in the function
	Stack      []InlFrame // innermost first
}

// InlFrame is one inlined call.
type InlFrame struct {
	Name      string
	ParentPC  int32 // offset of an instruction at the call site
	StartLine int32 // -1 before Go 1.20
}

// Line says that from offset Off the code comes from File at line Line.
type Line struct {
	Off  uint64
	File string
	Line int
}

// Open reads a program from a file.
func Open(path string) (*Program, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading program: %w", err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("reading program %s: %w", path, err)
	}
	return p, nil
}

// Parse reads a program from memory. The caller must not change data later.
func Parse(data []byte) (*Program, error) {
	img, err := parseELF(data)
	if err != nil {
		return nil, err
	}
	p := &Program{img: img, quantum: 1, named: map[string][]*Func{}, mentioned: map[string]bool{}}
	if img.arch == "arm64" {
		p.quantum = 4
	}
	if p.info, err = buildinfo.Read(bytes.NewReader(data)); err != nil {
		return nil, fmt.Errorf("reading build info: %w", err)
	}
	if p.minor, err = minorVersion(p.info.GoVersion); err != nil {
		return nil, err
	}
	if p.mod, err = findModule(img, p.minor); err != nil {
		return nil, err
	}
	p.syms = readSymbols(img)
	p.funcNames = names{string(p.mod.funcnames), map[uint32]string{}}
	p.fileNames = names{string(p.mod.filetab), map[uint32]string{}}
	p.gofuncErr = p.checkGofunc()
	b := p.newBudget()
	if err := p.readFuncs(b); err != nil {
		return nil, err
	}
	p.index(b)
	return p, nil
}

// Real programs use under a tenth of one step per byte.
func (p *Program) newBudget() *budget { return &budget{len(p.img.data) + 1<<16} }

// checkGofunc compares the address of the inline trees with the symbol table.
func (p *Program) checkGofunc() error {
	name := "go:func.*"
	if p.minor < 20 {
		name = "go.func.*"
	}
	if s, ok := p.syms.one(name); ok && s.value != p.mod.gofunc {
		return errors.New("moduledata and the symbol table disagree on where go:func.* is")
	}
	// Externally linked programs have runtime.text twice (the second is local).
	for _, s := range p.syms.byName["runtime.text"] {
		if s.value != p.mod.text {
			return errors.New("moduledata and the symbol table disagree on where the text starts")
		}
	}
	return nil
}

// index reads the inline trees and builds the name lookups.
func (p *Program) index(b *budget) {
	for _, f := range p.funcs {
		p.named[f.Name] = append(p.named[f.Name], f)
		p.mentioned[f.Name] = true
		f.Inline, f.InlineErr = p.inline(f, b)
		if f.InlineErr != nil {
			p.unknown++
		}
	}
	for _, same := range p.named {
		nameABIs(same)
	}
}

// nameABIs fills in what the symbol table leaves out: of two functions with one
// name, the linker renames the ABI0 one and leaves the ABIInternal one as it is.
func nameABIs(same []*Func) {
	if !slices.ContainsFunc(same, func(f *Func) bool { return f.ABI == "ABI0" }) {
		return
	}
	for _, f := range same {
		if f.ABI == "" && f.FullName != "" {
			f.ABI = "ABIInternal"
		}
	}
}

// Build returns the build information recorded in the program.
func (p *Program) Build() *debug.BuildInfo { return p.info }

// Arch returns "amd64" or "arm64".
func (p *Program) Arch() string { return p.img.arch }

// HasSymbols says whether the program still has its symbol table.
func (p *Program) HasSymbols() bool { return p.syms.present }

// Funcs returns all functions, sorted by entry. The caller must not change them.
func (p *Program) Funcs() []*Func { return slices.Clip(p.funcs) }

// Named returns every function with this name.
func (p *Program) Named(name string) []*Func { return slices.Clip(p.named[name]) }

// FuncAt returns the function that holds addr. Padding belongs to none.
func (p *Program) FuncAt(addr uint64) (*Func, uint64, bool) {
	i := sort.Search(len(p.funcs), func(i int) bool { return p.funcs[i].Entry > addr }) - 1
	if i < 0 || addr >= p.funcs[i].End {
		return nil, 0, false
	}
	return p.funcs[i], addr - p.funcs[i].Entry, true
}

// Bytes returns a copy of n bytes at addr, as linked (relocations applied).
// It returns false if the file does not hold all of them.
func (p *Program) Bytes(addr uint64, n int) ([]byte, bool) {
	if n < 0 {
		return nil, false
	}
	b, ok := p.img.at(addr, uint64(n))
	if !ok {
		return nil, false
	}
	return bytes.Clone(b), true
}

// InBSS says whether addr is memory that starts as zero and is not in the file.
func (p *Program) InBSS(addr uint64) bool {
	s := p.img.seg(addr)
	return s != nil && s.flags&pfWrite != 0 && addr-s.vaddr >= s.filesz
}

// DataSymbol returns the data symbol that holds addr. It returns false without
// a symbol table, or if two symbols fit equally well.
func (p *Program) DataSymbol(addr uint64) (name string, start, size uint64, ok bool) {
	s, ok := p.syms.at(addr)
	if !ok {
		return "", 0, 0, false
	}
	return s.name, s.value, s.size, true
}

// Mentions says whether a function with this name exists or was inlined into
// one. False is only certain if InlineUnknown is 0.
func (p *Program) Mentions(name string) bool { return p.mentioned[name] }

// InlineUnknown returns how many functions have an InlineErr.
func (p *Program) InlineUnknown() int { return p.unknown }

// Holds says whether the file contains this text anywhere.
func (p *Program) Holds(text string) bool { return bytes.Contains(p.img.data, []byte(text)) }
