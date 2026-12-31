package gofp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var errDamaged = errors.New("the stored record is damaged")

// decoder reads the stored form. After the first problem it returns zeros and keeps the error.
type decoder struct {
	b       []byte
	strings []string
	refs    []Ref // one block for many Syms
	err     error
}

// DecodeArchive reads what Encode wrote. A file with any changed byte is an error. A decoded archive cannot SetPath
// or Resolve.
func DecodeArchive(r io.Reader) (*Archive, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("reading a stored record: %w", err)
	}
	n := len(data) - sha256.Size
	if n < len(encodeMagic) || string(data[:len(encodeMagic)]) != encodeMagic {
		return nil, fmt.Errorf("not a stored record: it does not start with %q", encodeMagic)
	}
	if h := sha256.Sum256(data[:n]); !bytes.Equal(h[:], data[n:]) {
		return nil, fmt.Errorf("checksum differs: %w", errDamaged)
	}
	d := &decoder{b: data[len(encodeMagic):n]}
	if v := d.num(); d.err == nil && v != encodeVersion {
		return nil, fmt.Errorf("stored record of format %d, this reads format %d", v, encodeVersion)
	}
	a := d.archive()
	if d.err == nil && len(d.b) > 0 {
		d.err = errDamaged
	}
	if d.err != nil {
		return nil, fmt.Errorf("decoding a stored record: %w", d.err)
	}
	a.index()
	return a, nil
}

func (d *decoder) fail() {
	d.err, d.b = errDamaged, nil
}

func (d *decoder) num() uint64 {
	v, n := binary.Uvarint(d.b)
	if n <= 0 {
		d.fail()
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *decoder) int() int64 {
	v, n := binary.Varint(d.b)
	if n <= 0 {
		d.fail()
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *decoder) bytes(n uint64) []byte {
	if n > uint64(len(d.b)) {
		d.fail()
		return nil
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v
}

func (d *decoder) byte() byte {
	if v := d.bytes(1); v != nil {
		return v[0]
	}
	return 0
}

// The fewest bytes that one element of a list takes: a number, a string or a flag is one byte, a digest 32.
const (
	leastRecord = 34
	leastSym    = 41
	leastRef    = 9
	leastDoubt  = 4
)

// count reads the length of a list. More elements than the rest of the record can hold are an error, so a small record
// cannot ask for much memory.
func (d *decoder) count(least int) int {
	n := d.num()
	if n > uint64(len(d.b)/least) {
		d.fail()
		return 0
	}
	return int(n)
}

func (d *decoder) str() string {
	n := d.num()
	switch {
	case n < uint64(len(d.strings)):
		return d.strings[n]
	case n == uint64(len(d.strings)):
		s := string(d.bytes(d.num()))
		if d.err == nil {
			d.strings = append(d.strings, s)
		}
		return s
	}
	d.fail()
	return ""
}

func (d *decoder) digest() (h Digest) {
	copy(h[:], d.bytes(sha256.Size))
	return h
}

func (d *decoder) records() []Record {
	var rs []Record
	for n := d.count(leastRecord); n > 0 && d.err == nil; n-- {
		rs = append(rs, Record{Name: d.str(), Hash: d.digest(), Repeats: d.byte() != 0})
	}
	return rs
}

func (d *decoder) key() Key {
	return Key{Name: d.str(), ABI: ABI(d.byte()), Pkg: d.str()}
}

func (d *decoder) archive() *Archive {
	a := &Archive{GoVersion: d.str(), GOOS: d.str(), GOARCH: d.str(), path: d.str(), Hash: d.digest(), rest: d.digest()}
	a.Foreign, a.Other = d.records(), d.records()
	for n := d.count(leastSym); n > 0 && d.err == nil; n-- {
		a.Syms = append(a.Syms, d.sym())
	}
	for n := d.count(leastSym + 1); n > 0 && d.err == nil; n-- {
		a.equal = append(a.equal, d.byte() != 0)
		a.anon = append(a.anon, d.sym())
	}
	// Ref.Anon is used as an index, so it is checked here once.
	for _, list := range [][]*Sym{a.Syms, a.anon} {
		for _, s := range list {
			for _, r := range s.Refs {
				if r.Anon < 0 || r.Anon > len(a.anon) {
					d.fail()
				}
			}
		}
	}
	return a
}

func (d *decoder) sym() *Sym {
	s := &Sym{Key: d.key(), Kind: Kind(d.byte()), Size: d.int(), Wrapper: d.byte() != 0, Content: d.digest()}
	if d.byte() != 0 {
		s.Meta, s.Inline, s.Lines, s.LinesNoVersion = d.digest(), d.digest(), d.digest(), d.digest()
	}
	if n := d.count(leastRef); n > 0 {
		s.Refs = d.block(n)
		for i := range s.Refs {
			s.Refs[i] = Ref{Off: int32(d.int()), Kind: RefKind(d.byte()), Target: d.key(), Add: d.int(),
				Anon: int(d.num()), Weak: d.byte() != 0, Known: d.byte() != 0}
		}
	}
	if n := d.count(leastDoubt); n > 0 {
		s.Unknown = make([]Doubt, n)
		for i := range s.Unknown {
			s.Unknown[i] = Doubt{Parts: Parts(d.byte()),
				Reason: Reason{Code: d.str(), Off: int32(d.int()), Detail: d.str()}}
		}
	}
	return s
}

func (d *decoder) block(n int) []Ref {
	if n > len(d.refs) {
		d.refs = make([]Ref, max(n, 4096))
	}
	res := d.refs[:n:n]
	d.refs = d.refs[n:]
	return res
}
