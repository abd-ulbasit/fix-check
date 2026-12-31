package linked

import (
	"debug/buildinfo"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// checkInvariants checks what must hold for any program, with no other tool.
func checkInvariants(t *testing.T, p *Program) {
	t.Helper()
	funcs := p.Funcs()
	pad := byte(0xcc)
	if p.Arch() == "arm64" {
		pad = 0
	}
	used := map[string]bool{"": true}
	for i, f := range funcs {
		if f.End < f.Entry || i > 0 && funcs[i-1].End > f.Entry {
			t.Fatalf("functions out of order at %s", f.Name)
		}
		if _, ok := p.Bytes(f.Entry, int(f.End-f.Entry)); !ok {
			t.Fatalf("%s: bytes not readable", f.Name)
		}
		// Old compilers wrote a few inline trees that contradict themselves.
		// Those are unknown; any other failure is ours.
		if err := f.InlineErr; err != nil {
			if !errors.Is(err, errBadTree) {
				t.Fatalf("%s: %v", f.Name, err)
			}
			t.Logf("unknown inline tree: %s: %v", f.Name, err)
		}
		// Between two functions there is only padding.
		if i > 0 {
			gap, ok := p.Bytes(funcs[i-1].End, int(f.Entry-funcs[i-1].End))
			if !ok || len(gap) >= 64 {
				t.Fatalf("%d bytes before %s", len(gap), f.Name)
			}
			for _, b := range gap {
				if b != pad {
					t.Fatalf("byte %#x before %s is not padding", b, f.Name)
				}
			}
		}
		used[f.Name] = true
		for _, r := range f.Inline {
			if r.Start >= r.End || r.End > f.End-f.Entry || len(r.Stack) == 0 {
				t.Fatalf("%s: bad inline range %+v", f.Name, r)
			}
			for _, fr := range r.Stack {
				used[fr.Name] = true
			}
		}
		if f.End > f.Entry {
			if _, err := p.Lines(f); err != nil {
				t.Fatalf("%v", err)
			}
		}
	}
	if n := p.InlineUnknown(); n > 2 {
		t.Errorf("%d inline trees unknown", n)
	}
	// Every name in the name table belongs to a function or an inlined call.
	unused, total, start := 0, 0, 0
	for i, c := range p.mod.funcnames {
		if c != 0 {
			continue
		}
		total++
		if !used[string(p.mod.funcnames[start:i])] {
			if unused++; unused < 4 {
				t.Logf("name not used: %q", p.mod.funcnames[start:i])
			}
		}
		start = i + 1
	}
	if unused*200 > total {
		t.Errorf("%d of %d names are used by nothing", unused, total)
	}
	// The text start has two sources when the header or the symbols state it.
	sources := ""
	if p.minor <= 25 {
		sources = "pclntab header, checked on reading"
	}
	if s := p.syms.byName["runtime.text"]; len(s) > 0 {
		sources += " symbol table"
		if s[0].value != p.mod.text {
			t.Errorf("runtime.text %#x, moduledata says %#x", s[0].value, p.mod.text)
		}
	}
	t.Logf("%s %s: %d funcs, %d names (%d unused), second source of text start: %q",
		p.Build().GoVersion, p.Arch(), len(funcs), total, unused, sources)
}

// TestLabPrograms reads real programs that were built elsewhere.
func TestLabPrograms(t *testing.T) {
	dir, _ := filepath.Abs("../../.lab/prog")
	if _, err := os.Stat(dir); err != nil {
		t.Skip("no programs in " + dir)
	}
	// One program of each Go version, or all of them with LINKED_ALL_LAB=1.
	seen, versions := 0, map[string]bool{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		magic := make([]byte, 4)
		io.ReadFull(f, magic)
		f.Close()
		if string(magic) != "\x7fELF" {
			return nil
		}
		info, err := buildinfo.ReadFile(path)
		if err != nil || versions[info.GoVersion] && os.Getenv("LINKED_ALL_LAB") == "" {
			return nil // not a Go program, or its version is done
		}
		versions[info.GoVersion] = true
		seen++
		name, _ := filepath.Rel(dir, path)
		t.Run(name, func(t *testing.T) { checkInvariants(t, open(t, path)) })
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Skip("no ELF file in " + dir)
	}
}
