package objfile

import (
	"fmt"

	"fixcheck/internal/objfile/goobj"
)

const (
	flag2ABIWrapper = 1 << 5
)

// function gathers the function info, pc tables and funcdata of s.
func (r *reader) function(o *object, s *Sym) error {
	var f FuncInfo
	var rest []Aux
	found := false
	for _, x := range s.Aux {
		if x.Type != auxInfo {
			rest = append(rest, x)
			continue
		}
		if found || x.Target.Local == nil {
			return fmt.Errorf("function info is given twice or is not in this object")
		}
		base, err := r.info(o, x.Target.Local)
		if err != nil {
			return err
		}
		f, found = *base, true
	}
	if !found {
		return nil // no record, for example a symbol that only reserves a name
	}
	if r.format.wrapperMark {
		f.Wrapper, f.WrapperKnown = s.Flag2&flag2ABIWrapper != 0, true
	}
	for _, x := range rest {
		if err := f.add(x); err != nil {
			return err
		}
	}
	s.Func = &f
	return nil
}

// add takes one aux entry of a function: a pc table or a funcdata.
func (f *FuncInfo) add(x Aux) error {
	if x.Type == auxData {
		f.FuncData = append(f.FuncData, x.Target)
		return nil
	}
	if x.Type < auxPcsp || x.Type > auxPcdata {
		return nil
	}
	var data []byte
	if !x.Target.Nil {
		if x.Target.Local == nil {
			return fmt.Errorf("pc table of kind %d is not in this object", x.Type)
		}
		data = x.Target.Local.Data
	}
	switch x.Type {
	case auxPcsp:
		f.PCSP = data
	case auxPcfile:
		f.PCFile = data
	case auxPcline:
		f.PCLine = data
	case auxPcinl:
		f.PCInline = data
	case auxPcdata:
		f.PCData = append(f.PCData, data)
	}
	return nil
}

// info parses the function info symbol s once; its lists are shared by every
// function that uses it.
func (r *reader) info(o *object, s *Sym) (*FuncInfo, error) {
	if f := o.infos[s]; f != nil {
		return f, nil
	}
	g, err := goobj.ParseFuncInfo(s.Data, r.format.startLine)
	if err != nil {
		return nil, err
	}
	f := &FuncInfo{Args: g.Args, Locals: g.Locals, FuncID: g.FuncID, Flags: g.FuncFlag,
		StartLine: g.StartLine, HasStartLine: r.format.startLine}
	file := func(i uint64) (string, error) {
		if i >= uint64(len(o.files)) {
			return "", fmt.Errorf("file %d of %d", i, len(o.files))
		}
		return o.files[i], nil
	}
	for _, i := range g.Files {
		name, err := file(uint64(i))
		if err != nil {
			return nil, err
		}
		f.Files = append(f.Files, name)
	}
	for k, n := range g.Inl {
		// A parent comes before its child, so walking up always ends.
		if n.Parent < -1 || int(n.Parent) >= k {
			return nil, fmt.Errorf("inlined call %d has parent %d", k, n.Parent)
		}
		name, err := file(uint64(uint32(n.File)))
		if err != nil {
			return nil, err
		}
		t, err := r.target(o, n.Func)
		if err != nil {
			return nil, fmt.Errorf("inlined call %d: %w", k, err)
		}
		f.Inl = append(f.Inl, InlCall{Parent: n.Parent, File: name, Line: n.Line, Func: t, ParentPC: n.ParentPC})
	}
	o.infos[s] = f
	return f, nil
}
