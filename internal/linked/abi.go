package linked

import (
	"slices"
	"strings"
)

// nameABIs fills in the calling conventions that the program does not name.
func (p *Program) nameABIs() {
	for name, same := range p.named {
		if p.HasSymbols() {
			symbolABIs(same)
		} else if body, wrapper, ok := bodyAndWrapper(name, same); ok && p.writtenInGo(body) {
			body.ABI, wrapper.ABI = "ABIInternal", "ABI0"
		}
	}
}

// symbolABIs fills in what the symbol table leaves out: of two functions with one name, the linker renames the ABI0 one
// and leaves the ABIInternal one as it is.
func symbolABIs(same []*Func) {
	if !slices.ContainsFunc(same, func(f *Func) bool { return f.ABI == "ABI0" }) {
		return
	}
	for _, f := range same {
		if f.ABI == "" && f.FullName != "" {
			f.ABI = "ABIInternal"
		}
	}
}

// bodyAndWrapper finds a function that can be called with both conventions: a body, and what the compiler made to
// translate. Instances of generic functions do not count: without their type arguments several have one name.
func bodyAndWrapper(name string, same []*Func) (body, wrapper *Func, ok bool) {
	if len(same) != 2 || same[0].Wrapper == same[1].Wrapper || strings.Contains(name, "[") {
		return nil, nil, false
	}
	if same[0].Wrapper {
		return same[1], same[0], true
	}
	return same[0], same[1], true
}

// writtenInGo says whether the function starts in a Go file. The compiler makes such a body ABIInternal, always.
// Assembly can hold both, so it says nothing.
func (p *Program) writtenInGo(f *Func) bool {
	lines, err := p.Lines(f)
	return err == nil && len(lines) > 0 && strings.HasSuffix(lines[0].File, ".go")
}
