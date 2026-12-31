package linked

import "errors"

// Meta is what a program records about a function for the runtime, beside its lines and what was inlined: how large
// the frame is at each instruction, where pointers are on the stack, where the goroutine can be stopped. The code can
// be equal while these differ, and then the garbage collector frees what is still in use.
type Meta struct {
	Args     uint32
	PCSP     uint32   // the table of frame sizes, an offset for PCTable. 0: there is none
	PCData   []uint32 // tables by PCDATA number, in the same form. Entry 2 is the inline table
	FuncData []uint64 // addresses by FUNCDATA number. 0: there is none. Entry 3 is the inline tree
}

const maxTables = 64

// Meta returns the record of f. It is an error if the program does not say for certain where the function data is.
func (p *Program) Meta(f *Func) (Meta, error) {
	m := Meta{Args: f.raw.args, PCSP: f.raw.pcsp}
	// Real functions have at most five. Many functions of a hostile file could share one huge record.
	if len(f.raw.pcdata) > 4*maxTables {
		return Meta{}, errors.New("function record with too many tables")
	}
	for t := f.raw.pcdata; len(t) >= 4; t = t[4:] {
		m.PCData = append(m.PCData, le.Uint32(t))
	}
	for t := f.raw.funcdata; len(t) >= 4; t = t[4:] {
		addr, off := uint64(0), le.Uint32(t)
		if off != ^uint32(0) {
			if p.gofuncErr != nil {
				return Meta{}, p.gofuncErr
			}
			if addr = p.mod.gofunc + uint64(off); addr == 0 {
				return Meta{}, errors.New("function data at address 0")
			}
		}
		m.FuncData = append(m.FuncData, addr)
	}
	return m, nil
}

// PCTable returns n bytes of the pc table at off. The linker copies these tables as they are.
func (p *Program) PCTable(off uint32, n int) ([]byte, bool) {
	if off == 0 || n < 0 {
		return nil, false
	}
	return slice(p.mod.pctab, uint64(off), uint64(n))
}

// ROData is the start of the read-only data: the base of the offsets in records of stack objects.
func (p *Program) ROData() uint64 { return p.mod.rodata }

// Types is the start of the type descriptors: the base of the offsets inside them. 0: the program does not say.
func (p *Program) Types() uint64 { return p.mod.types }

// Text is the start of the code: the base of the method offsets in type descriptors.
func (p *Program) Text() uint64 { return p.mod.text }
