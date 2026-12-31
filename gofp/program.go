// Reading a finished program. This half of the package answers "is this function of the program the compiled one?".
// The program is read by internal/linked; CompareLinked (linkcmp*.go) lets the relocations of the compiled function
// say where the addresses are, and judges what each address points at. If it is wrong in the direction of "same", a
// vulnerable program is called fixed, so whatever cannot be proven is "unknown".

package gofp

import (
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"fixcheck/internal/linked"
)

// Program is one finished program.
type Program struct {
	lp    *linked.Program
	funcs []*LinkedFunc
	byLF  map[*linked.Func]*LinkedFunc
	named map[string][]*LinkedFunc
	minor int
	// types and text are the bases of the offsets inside type descriptors. 0: not found.
	types, text uint64
}

// LinkedFunc is one function of a program. (Func is taken: it is a Kind.)
type LinkedFunc struct {
	Name    string
	ABI     ABI // ABIUnknown if the program does not say
	Wrapper bool
	Size    int64
	Inlined []string // names of the functions inlined into this one, sorted

	lf    *linked.Func
	index int // in Funcs
}

// OpenProgram reads a finished ELF program for amd64 or arm64.
func OpenProgram(path string) (*Program, error) {
	lp, err := linked.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening program: %w", err)
	}
	p := newProgram(lp)
	p.types, p.text = findBases(path, p)
	return p, nil
}

func newProgram(lp *linked.Program) *Program {
	all := lp.Funcs()
	p := &Program{lp: lp, byLF: make(map[*linked.Func]*LinkedFunc, len(all)), named: map[string][]*LinkedFunc{},
		minor: minorOf(lp.Build().GoVersion)}
	for i, l := range all {
		f := &LinkedFunc{Name: l.Name, ABI: abiNamed(l.ABI), Wrapper: l.Wrapper, Size: int64(l.End - l.Entry), lf: l, index: i}
		for _, r := range l.Inline {
			for _, fr := range r.Stack {
				f.Inlined = append(f.Inlined, fr.Name)
			}
		}
		slices.Sort(f.Inlined)
		f.Inlined = slices.Compact(f.Inlined)
		p.funcs = append(p.funcs, f)
		p.byLF[l] = f
		p.named[f.Name] = append(p.named[f.Name], f)
	}
	return p
}

// minorOf is 18 for "go1.18.10", 0 if the version is not one of Go 1.
func minorOf(version string) int {
	rest, ok := strings.CutPrefix(version, "go1.")
	if !ok {
		return 0
	}
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(rest[:end])
	return n
}

func abiNamed(s string) ABI {
	switch s {
	case "ABI0":
		return ABI0
	case "ABIInternal":
		return ABIInternal
	}
	return ABIUnknown
}

// Build returns the build information recorded in the program.
func (p *Program) Build() *debug.BuildInfo { return p.lp.Build() }

// HasSymbols says whether the program still has its symbol table.
func (p *Program) HasSymbols() bool { return p.lp.HasSymbols() }

// Funcs returns all functions, sorted by address. The caller must not change them.
func (p *Program) Funcs() []*LinkedFunc { return slices.Clip(p.funcs) }

// Named returns every function with this name.
func (p *Program) Named(name string) []*LinkedFunc { return slices.Clip(p.named[name]) }

// Mentions says whether a function with this name exists or was inlined into one.
func (p *Program) Mentions(name string) bool { return p.lp.Mentions(name) }

// InitOrder returns the packages in the order in which the program initializes them.
func (p *Program) InitOrder() ([]string, error) { return p.lp.InitOrder() }

// HostsOf returns the functions into which name was inlined. A program writes type arguments as [...], so they do
// not count.
func (p *Program) HostsOf(name string) []*LinkedFunc {
	name = shorten(name)
	var res []*LinkedFunc
	for _, f := range p.funcs {
		if slices.ContainsFunc(f.Inlined, func(in string) bool { return shorten(in) == name }) {
			res = append(res, f)
		}
	}
	return res
}

// symbolName writes a name as the linker writes it into the symbol table (ld/symtab.go): no middle dot.
func symbolName(name string) string { return strings.ReplaceAll(name, "·", ".") }

// fullName is the name of f with its type arguments, "" if the program does not have it. It is in the symbol table or
// in the pc table. Some releases write [...] for the arguments, which says nothing.
func fullName(f *LinkedFunc) string {
	if n := f.lf.FullName; n != "" && !strings.Contains(n, "[...]") {
		return n
	}
	if strings.Contains(f.Name, "[") && !strings.Contains(f.Name, "[...]") {
		return symbolName(f.Name)
	}
	return ""
}

// funcAt returns the function that holds addr and the offset in it.
func (p *Program) funcAt(addr uint64) (*LinkedFunc, uint64, bool) {
	l, off, ok := p.lp.FuncAt(addr)
	if !ok {
		return nil, 0, false
	}
	return p.byLF[l], off, true
}

// setting returns one build setting, "" if it is not recorded.
func setting(info *debug.BuildInfo, key string) string {
	i := slices.IndexFunc(info.Settings, func(s debug.BuildSetting) bool { return s.Key == key })
	if i < 0 {
		return ""
	}
	return info.Settings[i].Value
}
