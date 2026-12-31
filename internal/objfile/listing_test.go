package objfile

// Two other views of the same objects: the listing that the compiler prints
// before it writes the file (compile -S) and the disassembly of the file.

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type dumped struct {
	bytes  []byte
	relocs []string
}

var (
	textLine  = regexp.MustCompile(`^TEXT (.+)\(SB\)`)
	instLine  = regexp.MustCompile(`^\s+\S+:\d+\s+0x([0-9a-f]+)\s+([0-9a-f]+)(.*)$`)
	relocMark = regexp.MustCompile(`\[(\d+):(\d+)\](R_[A-Z0-9_]+)`)
)

// objdump returns each function once per name, without the ones that share a name.
func objdump(t *testing.T, path, arch string) map[string]dumped {
	t.Helper()
	res, twice := map[string]dumped{}, map[string]bool{}
	var name string
	start := -1
	for _, l := range strings.Split(local().run(t, ".", arch, "tool", "objdump", path), "\n") {
		if m := textLine.FindStringSubmatch(l); m != nil {
			name, start = abiMark.ReplaceAllString(m[1], ""), -1
			if _, ok := res[name]; ok {
				twice[name] = true
			}
			res[name] = dumped{}
			continue
		}
		m := instLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		addr, _ := strconv.ParseInt(m[1], 16, 64)
		if start < 0 {
			start = int(addr)
		}
		d := res[name]
		b, err := hex.DecodeString(m[2])
		if err != nil {
			t.Fatal(err)
		}
		if arch == "arm64" {
			slices.Reverse(b) // printed as one little-endian word
		}
		d.bytes = append(d.bytes, b...)
		// A target name may hold brackets and spaces, so it is what lies
		// between one mark and the next.
		marks := relocMark.FindAllStringSubmatchIndex(m[3], -1)
		for i, x := range marks {
			end := len(m[3])
			if i+1 < len(marks) {
				end = marks[i+1][0]
			}
			from, _ := strconv.Atoi(m[3][x[2]:x[3]])
			to, _ := strconv.Atoi(m[3][x[4]:x[5]])
			target := strings.TrimPrefix(strings.TrimSpace(m[3][x[1]:end]), ":")
			d.relocs = append(d.relocs, fmt.Sprintf("%d+%d %s %s", int(addr)-start+from, to-from, m[3][x[6]:x[7]], abiMark.ReplaceAllString(target, "")))
		}
		res[name] = d
	}
	for n := range twice {
		delete(res, n)
	}
	return res
}

// relocNames reads the names of the relocation numbers from the Go source.
func relocNames(t *testing.T, tc toolchain) map[int16]string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(tc.root, "src/cmd/internal/objabi/reloctype.go"))
	if err != nil {
		t.Fatal(err)
	}
	res := map[int16]string{}
	n := int16(0)
	on := false
	for _, l := range strings.Split(string(src), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "R_ADDR RelocType") {
			on = true
		}
		if on && strings.HasPrefix(l, "R_") {
			n++
			res[n] = strings.Fields(l)[0]
		}
		if on && l == ")" {
			break
		}
	}
	return res
}

func relocString(names map[int16]string, r Reloc) string {
	typ, ok := names[int16(r.Type)]
	if !ok {
		typ = fmt.Sprintf("RelocType(%d)", int16(r.Type))
	}
	return fmt.Sprintf("%d+%d %s %s", r.Off, r.Size, typ, r.Target.Name)
}

func TestRelocsAgainstObjdump(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			path := export(t, local(), arch, allFiles(arch))
			a := parseFile(t, local(), path)
			names, funcs := relocNames(t, local()), objdump(t, path, arch)
			checked := 0
			for _, fn := range []string{"tm.Use", "tm.Scale", "tm.Words", "tm.alpha", "tm.inlined", "tm.Counter"} {
				s := one(t, a, fn)
				var got []string
				for _, r := range s.Relocs {
					if r.Size == 0 {
						continue // markers without bytes are not printed
					}
					str := relocString(names, r)
					if r.Add != 0 {
						str += "+" + strconv.FormatInt(r.Add, 10)
					}
					got = append(got, strings.TrimSpace(str))
				}
				var want []string
				for _, w := range funcs[fn].relocs {
					if !strings.Contains(w, "+0 ") {
						want = append(want, strings.TrimSpace(w))
					}
				}
				slices.Sort(got)
				slices.Sort(want)
				for _, d := range diff(want, got) {
					t.Error(fn, d)
				}
				checked += len(want)
			}
			if checked < 20 {
				t.Fatalf("only %d relocations compared", checked)
			}
		})
	}
}

type listed struct {
	name   string
	size   int64
	data   []byte
	relocs []string
}

var (
	symLine = regexp.MustCompile(`^(.*?) (S[A-Z_0-9]+)(?: [a-z0-9]+)*? size=(\d+)`)
	hexLine = regexp.MustCompile(`^\t0x[0-9a-f]{4,} ((?:[0-9a-f]{2} |   ){16}) `)
	relLine = regexp.MustCompile(`^\trel (\d+)\+(\d+) t=(\S+) (.*)\+(-?\d+)$`)
)

// listing compiles one Go file and returns the archive and the compiler's own
// account of every symbol in it.
func listing(t *testing.T, tc toolchain, arch string, files map[string]string, deps []string) (string, []listed) {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, files)
	writeFiles(t, dir, map[string]string{"go.mod": "module tm\ngo 1.18\n"})
	cfg := tc.run(t, dir, arch, append([]string{"list", "-export", "-deps", "-f",
		`{{if .Export}}packagefile {{.ImportPath}}={{.Export}}{{end}}`}, deps...)...)
	writeFiles(t, dir, map[string]string{"importcfg": cfg})
	out := tc.run(t, dir, arch, "tool", "compile", "-p=tm", "-importcfg=importcfg", "-S", "-o", "x.a", "a.go")
	var res []listed
	for _, l := range strings.Split(out, "\n") {
		if m := symLine.FindStringSubmatch(l); m != nil && !strings.HasPrefix(l, "\t") {
			n, _ := strconv.ParseInt(m[3], 10, 64)
			res = append(res, listed{name: m[1], size: n})
		} else if m := hexLine.FindStringSubmatch(l); m != nil && len(res) > 0 {
			b, err := hex.DecodeString(strings.ReplaceAll(m[1], " ", ""))
			if err != nil {
				t.Fatal(err)
			}
			res[len(res)-1].data = append(res[len(res)-1].data, b...)
		} else if m := relLine.FindStringSubmatch(l); m != nil && len(res) > 0 {
			e := fmt.Sprintf("%s+%s %s %s %s", m[1], m[2], m[3], m[4], m[5])
			res[len(res)-1].relocs = append(res[len(res)-1].relocs, e)
		}
	}
	return filepath.Join(dir, "x.a"), res
}

const listSrc = `package tm

type T struct{ a, b int; s string }

func (t T) String() string { return t.s }

type S interface{ String() string }

var V S = T{1, 2, "hello world, a string"}

var M = map[string]*T{"k": {a: 3}}

func Pick(k string, x float64) (S, float64) {
	if t, ok := M[k]; ok {
		return t, x * 3.5
	}
	defer func() { recover() }()
	var arr [40]int
	arr[len(k)] = 1
	return T{a: arr[3]}, 0
}

func Gen[K comparable, V any](m map[K]V, k K) V { return m[k] }

var R = Gen(map[int]string{1: "x"}, 1)
`

func compareListing(t *testing.T, tc toolchain, arch string) {
	path, want := listing(t, tc, arch, map[string]string{"a.go": listSrc}, []string{"runtime"})
	a := parseFile(t, tc, path)
	names := relocNames(t, tc)
	n, relocs := 0, 0
	for _, w := range want {
		if w.name == "" {
			continue
		}
		// Go 1.18 and 1.19 list names before the package path is put in.
		if !a.Unexpanded {
			w.name = strings.ReplaceAll(w.name, placeholder, "tm.")
			for i := range w.relocs {
				w.relocs[i] = strings.ReplaceAll(w.relocs[i], placeholder, "tm.")
			}
		}
		// Old releases print the number of a relocation type, not its name.
		for i, rel := range w.relocs {
			f := strings.SplitN(rel, " ", 3)
			if k, err := strconv.Atoi(f[1]); err == nil {
				if name, ok := names[int16(k)]; ok {
					f[1] = name
				} else {
					f[1] = fmt.Sprintf("RelocType(%d)", k)
				}
				w.relocs[i] = strings.Join(f, " ")
			}
		}
		var why []string
		found := false
		for _, s := range named(a, w.name) {
			var got []string
			for _, r := range s.Relocs {
				got = append(got, relocString(names, r)+" "+strconv.FormatInt(r.Add, 10))
			}
			switch {
			case s.Size != w.size:
				why = append(why, fmt.Sprintf("size %d want %d", s.Size, w.size))
			case !slices.Equal(s.Data, w.data) && (len(s.Data) > 0 || len(w.data) > 0):
				why = append(why, fmt.Sprintf("data %x want %x", s.Data, w.data))
			case !slices.Equal(got, w.relocs):
				why = append(why, fmt.Sprintf("relocs %q want %q", got, w.relocs))
			default:
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no definition matches the listing: %v", w.name, why)
		}
		n++
		relocs += len(w.relocs)
	}
	if n < 40 || relocs < 50 {
		t.Fatalf("listing too small: %d symbols, %d relocations", n, relocs)
	}
	t.Logf("%s %s: %d symbols and %d relocations equal the compiler's listing", a.GoVersion, arch, n, relocs)
}

func TestAgainstCompilerListing(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) { compareListing(t, local(), arch) })
	}
}
