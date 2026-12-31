package linked

import (
	"errors"
	"slices"
)

// Lines returns where each part of the function comes from. A step holds until
// the next one, or until the end of the function.
func (p *Program) Lines(f *Func) ([]Line, error) {
	// The budget is per call, so the answer does not depend on earlier calls.
	b := p.newBudget()
	files, err := pcRuns(p.mod.pctab, f.raw.pcfile, p.quantum, f.End-f.Entry, b)
	if err != nil {
		return nil, err
	}
	lines, err := pcRuns(p.mod.pctab, f.raw.pcln, p.quantum, f.End-f.Entry, b)
	if err != nil {
		return nil, err
	}
	var starts []uint64
	for _, r := range append(slices.Clone(files), lines...) {
		starts = append(starts, r.start)
	}
	slices.Sort(starts)
	var out []Line
	for _, off := range slices.Compact(starts) {
		no, ok1 := valueAt(files, off)
		line, ok2 := valueAt(lines, off)
		name, ok3 := p.fileName(f.raw.cuOffset, no)
		if !ok1 || !ok2 || !ok3 || line < 0 {
			return nil, errors.New("no file or line for a part of " + f.Name)
		}
		if n := len(out); n > 0 && out[n-1].File == name && out[n-1].Line == int(line) {
			continue
		}
		out = append(out, Line{off, name, int(line)})
	}
	return out, nil
}

// fileName resolves a file number of a compilation unit (see runtime.funcfile).
func (p *Program) fileName(cu uint32, no int32) (string, bool) {
	i := uint64(cu) + uint64(uint32(no))
	if no < 0 || i >= uint64(len(p.mod.cutab))/4 {
		return "", false
	}
	off := le.Uint32(p.mod.cutab[i*4:])
	if off == ^uint32(0) {
		return "", false
	}
	return p.fileNames.at(off)
}
