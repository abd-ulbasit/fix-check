package linked

import (
	"errors"
	"fmt"
	"slices"
)

// The records follow runtime.inlinedCall: 20 bytes before Go 1.20, 16 after.

const maxDepth = 100

// errBadTree is a tree that contradicts itself, as a few compiler bugs write.
var errBadTree = errors.New("inline tree is not usable")

type inlineRecord struct {
	name      string
	parentPC  int32
	startLine int32
	parent    int // only if hasParent, before Go 1.20
	hasParent bool
}

func (p *Program) inlineRecord(tree uint64, idx int32) (rec inlineRecord, err error) {
	size := uint64(16)
	if p.minor < 20 {
		size = 20
	}
	bad := errors.New("bad inline tree record")
	b, ok := p.img.at(tree+uint64(idx)*size, size)
	if !ok {
		return rec, bad
	}
	var nameOff uint32
	if size == 20 {
		if b[3] != 0 {
			return rec, bad
		}
		rec = inlineRecord{hasParent: true, parent: int(int16(le.Uint16(b))), parentPC: int32(le.Uint32(b[16:])), startLine: -1}
		nameOff = le.Uint32(b[12:])
	} else {
		if b[1]|b[2]|b[3] != 0 {
			return rec, bad
		}
		rec = inlineRecord{parentPC: int32(le.Uint32(b[8:])), startLine: int32(le.Uint32(b[12:]))}
		nameOff = le.Uint32(b[4:])
	}
	name, ok := p.funcNames.at(nameOff)
	if !ok || name == "" {
		return rec, bad
	}
	rec.name = name
	return rec, nil
}

// stack walks from the inlined call idx out to the function itself, as
// runtime.inlineUnwinder does.
func (p *Program) stack(f *Func, tree uint64, runs []run, idx int32, b *budget) ([]InlFrame, error) {
	var s []InlFrame
	for idx >= 0 {
		if len(s) == maxDepth {
			return nil, fmt.Errorf("%w: it does not end", errBadTree)
		}
		if !b.take(1) {
			return nil, errBudget
		}
		rec, err := p.inlineRecord(tree, idx)
		if err != nil {
			return nil, err
		}
		s = append(s, InlFrame{rec.name, rec.parentPC, rec.startLine})
		p.mentioned[rec.name] = true
		up, ok := valueAt(runs, uint64(rec.parentPC))
		if !ok {
			return nil, fmt.Errorf("%w: a call is outside of the function", errBadTree)
		}
		if rec.hasParent {
			// Go 1.18 and 1.19 write the parent down. The pc table should lead to the same one, but a compiler bug puts a few
			// calls at a wrong place, for example in net/http.readTransfer. The compiled package has the same two.
			if rec.parent < -1 || rec.parent >= int(idx) {
				return nil, fmt.Errorf("%w: call %d says that it is inside call %d", errBadTree, idx, rec.parent)
			}
			up = int32(rec.parent)
		}
		idx = up
	}
	return s, nil
}

func (p *Program) inline(f *Func, b *budget) ([]InlRange, error) {
	r := f.raw
	if r.inlineFuncdata == ^uint32(0) {
		if r.inlinePC != 0 {
			return nil, errors.New("inline pc table without an inline tree")
		}
		return nil, nil
	}
	if p.gofuncErr != nil {
		return nil, p.gofuncErr
	}
	runs, err := pcRuns(p.mod.pctab, r.inlinePC, p.quantum, f.End-f.Entry, b)
	if err != nil {
		return nil, err
	}
	if len(runs) == 0 || runs[len(runs)-1].end != f.End-f.Entry {
		return nil, errors.New("inline pc table does not cover the function")
	}
	tree := p.mod.gofunc + uint64(r.inlineFuncdata)
	// A record says that its function was inlined even if the tree around it is bad.
	for _, u := range runs {
		if u.val >= 0 {
			if rec, err := p.inlineRecord(tree, u.val); err == nil {
				p.mentioned[rec.name] = true
			}
		}
	}
	stacks := map[int32][]InlFrame{}
	var out []InlRange
	for _, u := range runs {
		if u.val < 0 {
			continue
		}
		s, ok := stacks[u.val]
		if !ok {
			if s, err = p.stack(f, tree, runs, u.val, b); err != nil {
				return nil, err
			}
			stacks[u.val] = s
		}
		if n := len(out); n > 0 && out[n-1].End == u.start && slices.Equal(out[n-1].Stack, s) {
			out[n-1].End = u.end
			continue
		}
		out = append(out, InlRange{u.start, u.end, s})
	}
	return out, nil
}
