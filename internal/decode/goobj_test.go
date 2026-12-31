// The reading of the object file layout below follows cmd/internal/goobj
// (objfile.go), cut down to what this test needs.
//
// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package decode_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type objReloc struct {
	off  int
	size int
	typ  int
}

type objFunc struct {
	name   string
	code   []byte
	relocs []objReloc
}

// Block numbers and sizes of the object file format "go120ld".
const (
	blkSymdef    = 3 // then hashed64, hashed and non-package definitions
	blkRelocIdx  = 11
	blkDataIdx   = 13
	blkReloc     = 14
	blkData      = 16
	symSize      = 21
	relocSize    = 23
	headerOffset = 8 + 8 + 4 // magic, fingerprint, flags
)

func parseObject(g []byte) ([]objFunc, error) {
	if !bytes.HasPrefix(g, []byte("\x00go120ld")) {
		return nil, fmt.Errorf("not a go120ld object file")
	}
	u32 := func(off int) int { return int(binary.LittleEndian.Uint32(g[off:])) }
	block := func(b int) int { return u32(headerOffset + 4*b) }
	n := 0
	for b := blkSymdef; b < blkSymdef+4; b++ {
		n += (block(b+1) - block(b)) / symSize
	}
	var out []objFunc
	for i := range n {
		sym := block(blkSymdef) + i*symSize
		if kind := g[sym+10]; kind != 1 && kind != 2 { // STEXT, STEXTFIPS
			continue
		}
		name := g[u32(sym+4) : u32(sym+4)+u32(sym)]
		data := block(blkDataIdx) + 4*i
		f := objFunc{name: string(name), code: g[block(blkData)+u32(data) : block(blkData)+u32(data+4)]}
		idx := block(blkRelocIdx) + 4*i
		for j := u32(idx); j < u32(idx+4); j++ {
			r := g[block(blkReloc)+j*relocSize:]
			f.relocs = append(f.relocs, objReloc{
				off:  int(int32(binary.LittleEndian.Uint32(r))),
				size: int(r[4]),
				typ:  int(binary.LittleEndian.Uint16(r[5:])),
			})
		}
		out = append(out, f)
	}
	return out, nil
}

// readArchive returns every function of a compiled package.
func readArchive(path string) ([]objFunc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading a compiled package: %w", err)
	}
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		return nil, fmt.Errorf("reading %s: not an archive", path)
	}
	var out []objFunc
	for p := 8; p+60 <= len(b); {
		size, err := strconv.Atoi(strings.TrimSpace(string(b[p+48 : p+58])))
		if err != nil {
			return nil, fmt.Errorf("reading %s: bad member size: %w", path, err)
		}
		body := b[p+60 : p+60+size]
		p += 60 + size + size&1
		i := bytes.Index(body, []byte("\n!\n"))
		if !bytes.HasPrefix(body, []byte("go object ")) || i < 0 {
			continue
		}
		funcs, err := parseObject(body[i+3:])
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		out = append(out, funcs...)
	}
	return out, nil
}
