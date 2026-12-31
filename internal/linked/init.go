package linked

import (
	"errors"
	"fmt"
	"strings"
)

// InitOrder returns the packages in the order in which the program initializes
// them, without the runtime's own. It needs the symbol table and Go 1.21, where
// the linker started to write go:main.inittasks.
func (p *Program) InitOrder() ([]string, error) {
	list, ok := p.syms.one("go:main.inittasks")
	if !ok {
		return nil, errors.New("no go:main.inittasks symbol (needs a symbol table and Go 1.21)")
	}
	words, ok := p.img.at(list.value, list.size)
	if !ok || list.size%8 != 0 {
		return nil, errors.New("go:main.inittasks is not in the file")
	}
	var out []string
	for ; len(words) > 0; words = words[8:] {
		addr := le.Uint64(words)
		s, ok := p.syms.at(addr)
		pkg, isTask := strings.CutSuffix(s.name, "..inittask")
		if !ok || !isTask || s.value != addr {
			return nil, fmt.Errorf("go:main.inittasks points at %#x, which has no ..inittask symbol", addr)
		}
		out = append(out, pkg)
	}
	return out, nil
}
