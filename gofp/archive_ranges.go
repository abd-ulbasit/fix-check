package gofp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"slices"
	"strconv"
	"strings"

	"fixcheck/internal/objfile"
)

// Every byte of the file belongs to a definition or to a record, so that a change is reported whatever else changed.
//
// The build id is different in every real rebuild. It has its own record, "build id", is left out of all others, and
// never counts as the explanation of a difference.
//
// A record marked Repeats holds bytes that the compiler derives from what definitions and other records already say:
// member headers and padding, block offsets, the string table, the import, package and file lists, symbol and
// reference tables, content hashes, relocation and aux tables, function records and pc tables, debug data bytes, and
// the data of unnamed objects (it counts in whoever points at it). Not marked: export data (constants, types and
// bodies that other packages compile from), the text header, object flags and fingerprint, reference flags, the
// import list with fingerprints, debug data, data nobody points at, foreign members and anything without a name here.
// Changes does not take a Repeats record as an explanation either: if only such records differ, it says Unexplained.

const (
	buildIDRecord = "build id"
	arHeaderSize  = 60
	objectHeader  = 8 + 8 + 4 // magic, fingerprint, flags
	objectBlocks  = 19        // offsets that follow (cmd/internal/goobj), the last one is the end
)

// The blocks of an object, as cmd/internal/goobj orders them. "" is the data block, which is split by symbol.
var blockNames = [objectBlocks - 1]string{"import table", "package table", "file table", "symbol definitions",
	"hashed64 definitions", "hashed definitions", "named definitions", "named references", "reference flags",
	"hash64 list", "hash list", "relocation index", "aux index", "data index", "relocations", "aux entries", "",
	"reference names"}

type ranges struct {
	data    []byte
	claimed []bool
	names   []string // records in order of first use
	records map[string]hash.Hash
	repeats map[string]bool
	rest    hash.Hash // the whole file without build ids
	ids     []byte
}

func (r *ranges) claim(from, to int) {
	for i := from; i < to; i++ {
		r.claimed[i] = true
	}
}

// add puts bytes under a record.
func (r *ranges) add(name string, repeats bool, b []byte) {
	h := r.records[name]
	if h == nil {
		h = sha256.New()
		r.records[name], r.repeats[name] = h, repeats
		r.names = append(r.names, name)
	}
	var n [binary.MaxVarintLen64]byte
	h.Write(n[:binary.PutUvarint(n[:], uint64(len(b)))])
	h.Write(b)
}

func (r *ranges) take(name string, repeats bool, from, to int) {
	if to > from {
		r.add(name, repeats, r.data[from:to])
		r.claim(from, to)
	}
}

// records builds Other from the bytes of the file, and the hash of the file without its build ids.
func (b *builder) records(data []byte) {
	r := &ranges{data: data, claimed: make([]bool, len(data)), records: map[string]hash.Hash{},
		repeats: map[string]bool{}, rest: sha256.New()}
	syms := map[int][]*objfile.Sym{}
	for _, s := range b.a.src.Syms {
		syms[s.Object] = append(syms[s.Object], s)
	}
	magic := min(len(data), 8)
	r.take("archive:member headers", true, 0, magic)
	r.rest.Write(data[:magic])
	object := 0
	// objfile has parsed the archive, so headers and sizes are known to be sound.
	for p := magic; p+arHeaderSize <= len(data); {
		size, _ := strconv.Atoi(strings.TrimSpace(string(data[p+48 : p+58])))
		name := strings.TrimRight(string(data[p:p+16]), " ")
		body := p + arHeaderSize
		end := min(body+size, len(data))
		idLen := r.member(name, body, end, object, syms, b)
		if bytes.HasPrefix(data[body:end], []byte("go object ")) && name != "__.PKGDEF" {
			object++
		}
		// The size is written without the build id, whose length may change.
		header := fmt.Appendf(nil, "%s%d\x00%s", data[p:p+48], size-idLen, data[p+58:body])
		if string(data[p+48:p+58]) != fmt.Sprintf("%-10d", size) {
			header = data[p:body] // an unusual way to write the number counts as it is
		}
		r.add("archive:member headers", true, header)
		r.claim(p, body)
		next := min(end+size&1, len(data))
		r.take("archive:padding", true, end, next)
		r.rest.Write(header)
		r.rest.Write(data[end:next])
		p = next
	}
	r.finish(b.a)
}

func (r *ranges) finish(a *Archive) {
	for i := 0; i < len(r.data); i++ {
		if !r.claimed[i] {
			j := i
			for j < len(r.data) && !r.claimed[j] {
				j++
			}
			r.take(fmt.Sprintf("uncovered %#x-%#x", i, j), false, i, j)
			i = j
		}
	}
	for _, name := range r.names {
		a.Other = append(a.Other, Record{Name: name, Hash: Digest(r.records[name].Sum(nil)), Repeats: r.repeats[name]})
	}
	if len(r.ids) > 0 {
		a.Other = append(a.Other, Record{Name: buildIDRecord, Hash: sum(r.ids), Repeats: true})
	}
	a.rest = Digest(r.rest.Sum(nil))
}

// member sorts the bytes of one member and returns how long its build id is.
func (r *ranges) member(name string, from, to, object int, syms map[int][]*objfile.Sym, b *builder) int {
	body := r.data[from:to]
	if !bytes.HasPrefix(body, []byte("go object ")) {
		r.claim(from, to) // Foreign has it
		r.rest.Write(body)
		return 0
	}
	textEnd, linker := len(body), false
	if name == "__.PKGDEF" {
		if i := bytes.Index(body, []byte("\n$$")); i >= 0 {
			textEnd = i + 1
		}
	} else if i := bytes.Index(body, []byte("\n!\n")); i >= 0 {
		textEnd, linker = i+3, true
	}
	text, id := cutBuildID(body[:textEnd])
	r.ids = append(append(r.ids, id...), 0)
	r.add(name+":header", false, text)
	r.claim(from, from+textEnd)
	r.rest.Write(text)
	r.rest.Write(body[textEnd:])
	if !linker {
		r.take(name+":export data", false, from+textEnd, to)
		return len(id)
	}
	r.object(name, from+textEnd, to, syms[object], b)
	return len(id)
}

// cutBuildID takes the value out of the line `build id "..."` of a text header.
func cutBuildID(text []byte) (rest, id []byte) {
	const mark = "\nbuild id \""
	i := bytes.Index(text, []byte(mark))
	if i < 0 {
		return text, nil
	}
	i += len(mark)
	n := bytes.Index(text[i:], []byte("\"\n"))
	if n < 0 || bytes.IndexByte(text[i:i+n], '\n') >= 0 {
		return text, nil
	}
	return append(append([]byte(nil), text[:i]...), text[i+n:]...), text[i : i+n]
}

// object names the blocks of a Go object. Flags, fingerprint, reference flags and bytes after the end already have
// records from objfile.
func (r *ranges) object(name string, from, to int, syms []*objfile.Sym, b *builder) {
	head := objectHeader + 4*objectBlocks
	if to-from < head {
		return
	}
	var off [objectBlocks]int
	for i := range off {
		off[i] = from + int(binary.LittleEndian.Uint32(r.data[from+objectHeader+4*i:]))
	}
	r.claim(from, from+objectHeader)
	r.claim(off[objectBlocks-1], to)
	r.take(name+":block offsets", true, from+objectHeader, from+head)
	r.take(name+":string table", true, from+head, off[0])
	for i, block := range blockNames {
		switch block {
		case "":
			index := off[slices.Index(blockNames[:], "data index"):]
			r.symbolData(name, off[i], off[i+1], index[0], syms, b)
		case "reference flags":
			r.claim(off[i], off[i+1])
		default:
			r.take(name+":"+block, true, off[i], off[i+1])
		}
	}
}

// symbolData claims the data of every symbol: by its definition, or by a record that says what kind of data it is.
func (r *ranges) symbolData(name string, from, to, index int, syms []*objfile.Sym, b *builder) {
	for i, s := range syms {
		a := from + int(binary.LittleEndian.Uint32(r.data[index+4*i:]))
		z := from + int(binary.LittleEndian.Uint32(r.data[index+4*i+4:]))
		if a > z || z > to {
			continue // left uncovered
		}
		switch {
		case s.Kind == objfile.KindDWARF || b.debug[s]:
			r.take(name+":debug data bytes", true, a, z)
		case !isPositional(s.Name, s.ContentAddressed):
			r.claim(a, z) // a definition has them
		case b.used[s]:
			r.take(name+":unnamed object data", true, a, z)
		case b.tables[s]:
			r.take(name+":function records and pc tables", true, a, z)
		default:
			r.take(name+":data nobody points at", false, a, z)
		}
	}
}

// tableSyms finds the unnamed symbols that hold function records and pc tables.
func tableSyms(src *objfile.Archive) map[*objfile.Sym]bool {
	res := map[*objfile.Sym]bool{}
	for _, s := range src.Syms {
		for _, x := range s.Aux {
			if x.Target.Local != nil && s.Func != nil {
				res[x.Target.Local] = true
			}
		}
	}
	return res
}
