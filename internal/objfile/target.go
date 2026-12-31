package objfile

import (
	"fmt"
	"strings"

	"fixcheck/internal/objfile/goobj"
)

const (
	whyExpand  = `the name holds "". for the package path, which is not in the archive`
	auxMax     = 14 // AuxSehUnwindInfo, the highest number of any release in the table
	auxInfo    = 1
	auxData    = 2
	auxPcsp    = 7
	auxPcfile  = 8
	auxPcline  = 9
	auxPcinl   = 10
	auxPcdata  = 11
	whyNoName  = "referenced by name, but the name is empty"
	whyNoList  = "numbered runtime function and no builtin list given"
	whyNoEntry = "symbol of another package without a name in this archive"
)

func definition(s *Sym) Target {
	return Target{Name: s.Name, ABI: s.ABI, ABIKnown: true, Static: s.Static, Local: s, Anon: s.Anon, Known: true}
}

// target turns a symbol reference of object o into a name.
func (r *reader) target(o *object, ref goobj.Ref) (Target, error) {
	if ref.IsZero() {
		return Target{Nil: true, Known: true}, nil
	}
	n := o.o
	base, limit := 0, 0
	switch ref.Pkg {
	case 0:
		return Target{}, fmt.Errorf("reference to package 0, symbol %d", ref.Idx)
	case goobj.PkgSelf:
		limit = n.NDef
	case goobj.PkgHashed64:
		base, limit = n.NDef, n.NHashed64
	case goobj.PkgHashed:
		base, limit = n.NDef+n.NHashed64, n.NHashed
	case goobj.PkgNone:
		base, limit = n.NDef+n.NHashed64+n.NHashed, n.NNonPkg+n.NRef
	case goobj.PkgBuiltin:
		return r.builtin(ref.Idx)
	default:
		return r.indexed(o, ref)
	}
	if uint64(ref.Idx) >= uint64(limit) {
		return Target{}, fmt.Errorf("symbol %d of group %d, which has %d", ref.Idx, ref.Pkg, limit)
	}
	i := base + int(ref.Idx)
	if i < n.NSym() {
		return r.checked(definition(o.syms[i])), nil
	}
	g := n.Sym(i)
	if g.Name == "" {
		return Target{Why: whyNoName}, nil
	}
	return r.named(g.Name, g.ABI), nil
}

// named follows a reference by name to a definition in any object.
func (r *reader) named(name string, abi uint16) Target {
	t := Target{Name: name, ABI: abi, ABIKnown: true, Static: abi == StaticABI, Known: true}
	switch defs := r.byName[nameKey{name, abi}]; len(defs) {
	case 0:
	case 1:
		t.Local = defs[0]
	default:
		t.Several = true
	}
	return r.checked(t)
}

// indexed is a reference by number into another package. Only the name is here.
func (r *reader) indexed(o *object, ref goobj.Ref) (Target, error) {
	if uint64(ref.Pkg) >= uint64(len(o.pkgs)) {
		return Target{}, fmt.Errorf("reference to package %d of %d", ref.Pkg, len(o.pkgs))
	}
	t := Target{Name: o.refNames[ref], Pkg: PlainPath(o.pkgs[ref.Pkg]), Index: ref.Idx, Known: true}
	if t.Name == "" {
		t.Known, t.Why = false, whyNoEntry
	}
	return r.checked(t), nil
}

func (r *reader) builtin(i uint32) (Target, error) {
	t := Target{Builtin: true}
	switch {
	case r.b == nil:
		t.Why = whyNoList
	case r.b.GoVersion != r.a.GoVersion:
		t.Why = fmt.Sprintf("builtin list is for %s, archive is %s", r.b.GoVersion, r.a.GoVersion)
	case uint64(i) >= uint64(len(r.b.list)):
		return t, fmt.Errorf("builtin %d of %d", i, len(r.b.list))
	default:
		x := r.b.list[i]
		t = r.named(x.name, x.abi)
		t.Builtin = true
	}
	return t, nil
}

// checked marks names that still need the package path as unknown.
func (r *reader) checked(t Target) Target {
	if r.a.Unexpanded && strings.Contains(t.Name, placeholder) {
		t.Known, t.Why = false, whyExpand
	}
	return t
}

// references fills in the relocations, aux entries and function info.
func (r *reader) references(o *object) error {
	for i, s := range o.syms {
		for j := range o.o.NReloc(i) {
			x := o.o.Reloc(i, j)
			t, err := r.target(o, x.Sym)
			if err != nil {
				return fmt.Errorf("symbol %d %q, relocation %d: %w", i, s.Name, j, err)
			}
			s.Relocs = append(s.Relocs, Reloc{Off: x.Off, Size: x.Size, Type: x.Type, Add: x.Add, Target: t})
		}
		for j := range o.o.NAux(i) {
			x := o.o.Aux(i, j)
			t, err := r.target(o, x.Sym)
			if err == nil && x.Type > auxMax {
				err = fmt.Errorf("unknown kind %d", x.Type)
			}
			if err != nil {
				return fmt.Errorf("symbol %d %q, aux %d: %w", i, s.Name, j, err)
			}
			s.Aux = append(s.Aux, Aux{Type: x.Type, Target: t})
		}
	}
	// Function info reads aux entries of the function itself, so it comes last.
	for i, s := range o.syms {
		if s.Kind.IsText() {
			if err := r.function(o, s); err != nil {
				return fmt.Errorf("function %d %q: %w", i, s.Name, err)
			}
		}
	}
	return nil
}
