package goobj

// Taken from the Go source, src/cmd/internal/goobj/funcinfo.go.
// Copyright 2019 The Go Authors, BSD-style license, see the LICENSE file of Go.

import (
	"encoding/binary"
	"fmt"
)

// FuncInfo is the content of a function's info symbol.
type FuncInfo struct {
	Args, Locals     uint32
	FuncID, FuncFlag uint8
	StartLine        int32
	Files            []uint32 // indexes into the object's file table
	Inl              []InlNode
}

// InlNode is one inlined call.
type InlNode struct {
	Parent, File, Line int32
	Func               Ref
	ParentPC           int32
}

const inlSize = 4 * 6

// ParseFuncInfo reads b. Go 1.20 added the start line to the record.
// Every byte has to be used, so that a changed layout is noticed.
func ParseFuncInfo(b []byte, startLine bool) (*FuncInfo, error) {
	all := len(b)
	bad := func() (*FuncInfo, error) { return nil, fmt.Errorf("function info of %d bytes does not add up", all) }
	u32 := func() uint32 {
		v := binary.LittleEndian.Uint32(b)
		b = b[4:]
		return v
	}
	head := 16
	if startLine {
		head = 20
	}
	if len(b) < head {
		return bad()
	}
	f := &FuncInfo{Args: u32(), Locals: u32()}
	f.FuncID, f.FuncFlag = b[0], b[1]
	b = b[4:]
	if startLine {
		f.StartLine = int32(u32())
	}
	n := u32()
	if uint64(n)*4+4 > uint64(len(b)) {
		return bad()
	}
	for range n {
		f.Files = append(f.Files, u32())
	}
	n = u32()
	if uint64(n)*inlSize != uint64(len(b)) {
		return bad()
	}
	for range n {
		f.Inl = append(f.Inl, InlNode{Parent: int32(u32()), File: int32(u32()), Line: int32(u32()),
			Func: Ref{u32(), u32()}, ParentPC: int32(u32())})
	}
	return f, nil
}
