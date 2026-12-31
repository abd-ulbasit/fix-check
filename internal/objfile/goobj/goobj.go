// Package goobj reads the bytes of one Go object (the part of an archive
// member that starts with the magic "\x00go1..ld"). It exists so that the
// layout of the format is in one place. If it is wrong, every symbol above it
// is wrong, so it checks every offset and count and returns errors instead of
// panicking.
//
// The layout, the constants and the order of the blocks are taken from the Go
// source, src/cmd/internal/goobj (objfile.go and funcinfo.go):
//
// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
package goobj

import (
	"encoding/binary"
	"fmt"
)

// Predeclared package indexes of a symbol reference. Indexes from 1 up to
// PkgSelf-1 number the imported packages.
const (
	PkgNone     = 1<<31 - 1 - iota // referenced by name
	PkgHashed64                    // content-addressed, short
	PkgHashed                      // content-addressed
	PkgBuiltin                     // numbered runtime function
	PkgSelf                        // defined in this object
)

// The blocks of an object, in file order.
const (
	blkAutolib = iota
	blkPkgIdx
	blkFile
	blkSymdef
	blkHashed64def
	blkHasheddef
	blkNonpkgdef
	blkNonpkgref
	blkRefFlags
	blkHash64
	blkHash
	blkRelocIdx
	blkAuxIdx
	blkDataIdx
	blkReloc
	blkAux
	blkData
	blkRefName
	blkEnd
	nBlk
)

// Sizes of the records.
const (
	headerSize    = 8 + 8 + 4 + 4*nBlk
	stringRefSize = 8
	importSize    = stringRefSize + 8
	symSize       = stringRefSize + 2 + 1 + 1 + 1 + 4 + 4
	relocSize     = 4 + 1 + 2 + 8 + 8
	auxSize       = 1 + 8
	refFlagsSize  = 8 + 1 + 1
	refNameSize   = 8 + stringRefSize
	hash64Size    = 8
)

// Object is a checked view of one object. Strings and data point into it.
type Object struct {
	Magic       string
	Fingerprint [8]byte
	Flags       uint32

	b   []byte
	s   string // the same bytes, so that names are cut out without copies
	off [nBlk]int
	// NDef, NHashed64, NHashed and NNonPkg count the definitions, in this
	// order. NRef counts the references by name that follow them.
	NDef, NHashed64, NHashed, NNonPkg, NRef int
	hashSize                                int
}

// Open checks the block layout of b. hashSize is the length of one content
// hash, which differs between Go versions.
func Open(b []byte, hashSize int) (*Object, error) {
	if len(b) < headerSize {
		return nil, fmt.Errorf("object of %d bytes is shorter than its header", len(b))
	}
	o := &Object{b: b, s: string(b), Magic: string(b[:8]), hashSize: hashSize}
	copy(o.Fingerprint[:], b[8:16])
	o.Flags = binary.LittleEndian.Uint32(b[16:])
	prev := headerSize
	for i := range o.off {
		v := binary.LittleEndian.Uint32(b[20+4*i:])
		if int64(v) < int64(prev) || int64(v) > int64(len(b)) {
			return nil, fmt.Errorf("block %d starts at %d, outside %d..%d", i, v, prev, len(b))
		}
		prev = int(v)
		o.off[i] = prev
	}
	return o, o.check()
}

// End is where the object ends. Bytes after it belong to nobody.
func (o *Object) End() int { return o.off[blkEnd] }

func (o *Object) count(blk, size int) (int, error) {
	n := o.off[blk+1] - o.off[blk]
	if n%size != 0 {
		return 0, fmt.Errorf("block %d has %d bytes, not a multiple of %d", blk, n, size)
	}
	return n / size, nil
}

func (o *Object) check() error {
	var err error
	sizes := map[int]int{blkAutolib: importSize, blkPkgIdx: stringRefSize, blkFile: stringRefSize,
		blkRefFlags: refFlagsSize, blkReloc: relocSize, blkAux: auxSize, blkRefName: refNameSize}
	for blk := range blkEnd {
		if size := sizes[blk]; size != 0 {
			if _, err = o.count(blk, size); err != nil {
				return err
			}
		}
	}
	for i, p := range []*int{&o.NDef, &o.NHashed64, &o.NHashed, &o.NNonPkg, &o.NRef} {
		if *p, err = o.count(blkSymdef+i, symSize); err != nil {
			return err
		}
	}
	if err := o.checkHashes(); err != nil {
		return err
	}
	if err := o.checkStrings(); err != nil {
		return err
	}
	return o.checkIndexes()
}

func (o *Object) checkHashes() error {
	for _, h := range []struct{ blk, n, size int }{{blkHash64, o.NHashed64, hash64Size}, {blkHash, o.NHashed, o.hashSize}} {
		if got := o.off[h.blk+1] - o.off[h.blk]; got != h.n*h.size {
			return fmt.Errorf("hash block %d has %d bytes for %d symbols of %d bytes", h.blk, got, h.n, h.size)
		}
	}
	return nil
}

// checkIndexes makes sure that every definition owns its own slice of the
// relocation, aux and data blocks. Overlapping slices would let a small file
// ask for a huge amount of memory.
func (o *Object) checkIndexes() error {
	n := o.NSym()
	for _, x := range []struct{ blk, of, size int }{{blkRelocIdx, blkReloc, relocSize}, {blkAuxIdx, blkAux, auxSize}, {blkDataIdx, blkData, 1}} {
		if got := o.off[x.blk+1] - o.off[x.blk]; got != 4*(n+1) {
			return fmt.Errorf("index block %d has %d bytes for %d symbols", x.blk, got, n)
		}
		max := uint32((o.off[x.of+1] - o.off[x.of]) / x.size)
		prev := uint32(0)
		for i := 0; i <= n; i++ {
			v := o.u32(o.off[x.blk] + 4*i)
			if v < prev || v > max {
				return fmt.Errorf("index block %d: entry %d is %d, outside %d..%d", x.blk, i, v, prev, max)
			}
			prev = v
		}
	}
	return nil
}

func (o *Object) u32(off int) uint32 { return binary.LittleEndian.Uint32(o.b[off:]) }

// NSym counts the definitions.
func (o *Object) NSym() int { return o.NDef + o.NHashed64 + o.NHashed + o.NNonPkg }
