package gofp

import (
	"encoding/binary"
	"regexp"
	"slices"
	"strings"

	"fixcheck/internal/objfile"
)

// function fills in the parts that only machine code has.
func (b *builder) function(s *objfile.Sym, res *Sym) {
	f := s.Func
	if f == nil {
		res.doubt(Meta|Inline|Lines|LinesNoVersion, "no-info", -1, "the function has no function record")
		return
	}
	res.Wrapper = f.Wrapper
	res.Meta = b.meta(f, res)
	res.Inline = b.inline(f, res)
	res.Lines, res.LinesNoVersion = b.lines(s, res)
}

// meta is the frame, the pc tables without lines and inlining, and the funcdata by content.
func (b *builder) meta(f *objfile.FuncInfo, res *Sym) Digest {
	wrapper := byte(0)
	if f.Wrapper {
		wrapper = 1
	}
	shape := binary.AppendUvarint(nil, uint64(f.Args))
	shape = binary.AppendUvarint(shape, uint64(f.Locals))
	shape = append(shape, f.FuncID, f.Flags, wrapper)
	shape = appendString(shape, string(f.PCSP))
	shape = binary.AppendUvarint(shape, uint64(len(f.PCData)))
	for _, t := range f.PCData {
		shape = appendString(shape, string(t))
	}
	shape = binary.AppendUvarint(shape, uint64(len(f.FuncData)))
	full := append([]byte(nil), shape...)
	for _, t := range f.FuncData {
		switch def := definitionOf(t); {
		case t.Nil:
			full = append(full, 'n')
		case !t.Known:
			full = append(full, '?')
			res.doubt(Meta, "funcdata", -1, t.Why)
		case def == nil:
			full = appendString(append(full, 's'), t.Name)
		default:
			d := b.content(def, res, Meta)
			full = append(append(full, 'c'), d[:]...)
		}
	}
	return halves(shape, full)
}

// inline is, for each pc range, the stack of inlined functions with the place of each call as a pc offset.
func (b *builder) inline(f *objfile.FuncInfo, res *Sym) Digest {
	ranges, ok := pcValues(f.PCInline)
	if !ok {
		res.doubt(Inline, "table", -1, "the inline table cannot be read")
	}
	var shape, full []byte
	for _, r := range ranges {
		shape = binary.AppendUvarint(shape, r.end)
		full = binary.AppendUvarint(full, r.end)
		// A parent has a smaller index than its child (objfile checks it), so this ends.
		for i := int(r.val); i >= 0; i = int(f.Inl[i].Parent) {
			if i >= len(f.Inl) {
				res.doubt(Inline, "table", -1, "the inline table names a call that is not there")
				break
			}
			c := f.Inl[i]
			shape = binary.AppendVarint(append(shape, 'c'), int64(c.ParentPC))
			full = binary.AppendVarint(append(full, 'c'), int64(c.ParentPC))
			name, why := b.inlinedName(c.Func)
			if why != "" {
				res.doubt(Inline, "inline", c.ParentPC, why)
			}
			full = appendString(full, name)
		}
		shape, full = append(shape, 0), append(full, 0)
	}
	return halves(shape, full)
}

type pcLine struct {
	end  uint64
	file string
	line int32
}

// lines is the line table with file paths, and the same with module versions cut out.
func (b *builder) lines(s *objfile.Sym, res *Sym) (Digest, Digest) {
	entries, shape := b.lineEntries(s, res)
	full := append(make([]byte, 0, 2*len(shape)+64), shape...)
	plain := append(make([]byte, 0, 2*len(shape)+64), shape...)
	// A path is written where it is first used and by its number after that.
	var names []string
	for _, e := range entries {
		n := slices.Index(names, e.file)
		if n < 0 {
			n, names = len(names), append(names, e.file)
			full = appendString(full, e.file)
			plain = appendString(plain, withoutVersion(e.file))
		}
		full, plain = binary.AppendUvarint(full, uint64(n)), binary.AppendUvarint(plain, uint64(n))
	}
	return halves(shape, full), halves(shape, plain)
}

var moduleVersion = regexp.MustCompile(`@v\d+\.\d+\.\d+[^/]*`)

func withoutVersion(path string) string {
	if !strings.ContainsRune(path, '@') {
		return path
	}
	return moduleVersion.ReplaceAllString(path, "")
}

// lineEntries merges the file and line tables, then adds the lines of the inlined calls.
func (b *builder) lineEntries(s *objfile.Sym, res *Sym) ([]pcLine, []byte) {
	f := s.Func
	files, ok1 := pcValues(f.PCFile)
	lines, ok2 := pcValues(f.PCLine)
	inl, _ := pcValues(f.PCInline)
	if !ok1 || !ok2 {
		res.doubt(Lines|LinesNoVersion, "table", -1, "the line table cannot be read")
	}
	var entries []pcLine
	for i, j := 0, 0; i < len(files) && j < len(lines); {
		end := min(files[i].end, lines[j].end)
		name, known := b.files[s.Object][files[i].val]
		if !known {
			res.doubt(Lines|LinesNoVersion, "file", -1, "the name of a file number cannot be told")
		}
		e := pcLine{end, name, lines[j].val}
		if n := len(entries); n > 0 && entries[n-1].file == e.file && entries[n-1].line == e.line {
			entries[n-1].end = end
		} else {
			entries = append(entries, e)
		}
		if files[i].end == end {
			i++
		}
		if lines[j].end == end {
			j++
		}
	}
	for _, r := range inl {
		if r.val >= 0 && int(r.val) < len(f.Inl) {
			c := f.Inl[r.val]
			entries = append(entries, pcLine{r.end, c.File, c.Line})
		}
	}
	shape := binary.AppendVarint(nil, int64(f.StartLine))
	for _, e := range entries {
		shape = binary.AppendVarint(binary.AppendUvarint(shape, e.end), int64(e.line))
	}
	return entries, shape
}
