package decode_test

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"fixcheck/internal/decode"
)

// The judge of this package is the compiler's own relocation list: every
// function of the standard library is compiled, and what the decoder finds in
// the bytes must be what the compiler says it left to the linker.

// Relocations that have no matching field, and why that is right. Any other
// relocation without a field, or field without a relocation, fails the test.
var leftovers = map[string]map[string]string{
	"amd64": {
		"R_CALLIND":               "marker on an indirect CALL, size 0, no bytes",
		"R_USEIFACE":              "marker for dead code removal, size 0",
		"R_USEIFACEMETHOD":        "marker for dead code removal, size 0",
		"R_USENAMEDMETHOD":        "marker for dead code removal, size 0",
		"R_USETYPE":               "marker for DWARF, size 0",
		"R_USEGENERICIFACEMETHOD": "marker for dead code removal, size 0",
		"R_KEEP":                  "marker that keeps a symbol alive, size 0",
		"R_INITORDER":             "marker for package init order, size 0",
	},
	"arm64": {
		"R_CALLIND":        "marker on an indirect call, size 0, no bytes",
		"R_USEIFACE":       "marker for dead code removal, size 0",
		"R_USEIFACEMETHOD": "marker for dead code removal, size 0",
		"R_USENAMEDMETHOD": "marker for dead code removal, size 0",
		"R_USETYPE":        "marker for DWARF, size 0",
		"R_KEEP":           "marker that keeps a symbol alive, size 0",
		"R_INITORDER":      "marker for package init order, size 0",
		"R_ARM64_TLS_LE":   "thread-local offset in a MOVZ: looks like any constant, not reported",
	},
}

// Functions the decoder must refuse, and why.
var knownUnreadable = map[string]string{
	"crypto/internal/boring/sig.FIPSOnly": "a random marker written as data between a JMP and the RET",
}

// Fields without a relocation that are right. In an object file an unfilled
// arm64 branch and a branch to itself are the same word; in a finished program
// Fields drops the latter because it stays inside the function.
var knownSelfBranch = map[string]string{
	"runtime.exitThread": "JMP 0(PC) is a branch to itself (B .)",
}

// relocNames reads the names of relocation types from the Go tree in use.
func relocNames(t *testing.T) map[int]string {
	src, err := os.ReadFile(filepath.Join(goEnv(t, "GOROOT"), "src/cmd/internal/objabi/reloctype_string.go"))
	if err != nil {
		t.Fatal(err)
	}
	all := string(src)
	name := regexp.MustCompile(`_RelocType_name\w* = "([^"]*)"`).FindStringSubmatch(all)
	index := regexp.MustCompile(`_RelocType_index\w* = \[\.\.\.\]uint16\{([^}]*)\}`).FindStringSubmatch(all)
	if name == nil || index == nil {
		t.Fatal("cannot read reloctype_string.go")
	}
	out := map[int]string{}
	var cuts []int
	for _, s := range strings.Split(index[1], ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			t.Fatal(err)
		}
		cuts = append(cuts, n)
	}
	for i := 0; i+1 < len(cuts); i++ {
		out[i+1] = name[1][cuts[i]:cuts[i+1]] // R_ADDR is 1
	}
	return out
}

func goEnv(t testing.TB, key string) string {
	out, err := exec.Command("go", "env", key).Output()
	if err != nil {
		t.Fatalf("go env %s: %v", key, err)
	}
	return strings.TrimSpace(string(out))
}

func goCommand(t testing.TB, arch string, args ...string) []byte {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOPROXY=off", "GOFLAGS=-p=2")
	out, err := cmd.Output()
	if err != nil {
		var msg []byte
		if e, ok := err.(*exec.ExitError); ok {
			msg = e.Stderr
		}
		t.Fatalf("go %v for %s: %v\n%s", args, arch, err, msg)
	}
	return out
}

type tally struct {
	funcs, readable, fields int
	left                    map[string]int
	bad, refused            []string
}

// structural is what the decoder can say about an object file without the
// relocation list: every field that points outside the function, and every
// field that nothing has filled in yet (all its address bits are zero).
func structural(arch string, f objFunc, l decode.Listing) []decode.Field {
	var out []decode.Field
	for _, r := range l.Refs {
		unfilled := true
		for _, part := range []struct {
			off  int32
			mask uint32
		}{{r.Off, r.Mask}, {r.Off2, r.Mask2}} {
			if part.mask != 0 && binary.LittleEndian.Uint32(f.code[part.off:])&part.mask != 0 {
				unfilled = false
			}
		}
		outside := r.Kind != decode.TLS && r.Target >= uint64(len(f.code))
		// amd64 targets are relative to the next instruction, so a filled
		// field that stays inside is a normal local reference.
		if unfilled || outside {
			out = append(out, r)
		}
	}
	return out
}

func (c *tally) check(arch string, names map[int]string, f objFunc) {
	c.funcs++
	l, err := decode.Scan(arch, f.code, 0)
	if err != nil {
		if knownUnreadable[f.name] == "" {
			c.bad = append(c.bad, f.name+": "+err.Error())
		} else {
			c.refused = append(c.refused, f.name)
		}
		return
	}
	c.readable++
	want := map[int]int{} // offset of a field to its size
	for _, r := range f.relocs {
		kind := names[r.typ]
		if r.typ >= 1<<15 { // R_WEAK is a flag on top of another type
			kind = "R_WEAK|" + names[r.typ-1<<15]
		}
		if kind == "" {
			kind = fmt.Sprintf("type %d", r.typ)
		}
		switch {
		case r.size == 0 || kind == "R_ARM64_TLS_LE":
			c.left[kind]++
		case kind == "R_USEIFACE" || kind == "R_KEEP":
			c.bad = append(c.bad, f.name+": marker with a size: "+kind)
		default:
			want[r.off] = r.size
			c.left["(matched) "+kind]++
		}
	}
	got := map[int]int{}
	for _, r := range structural(arch, f, l) {
		size := int(r.Size)
		if r.Off2 != 0 {
			size += 4
		}
		got[int(r.Off)] = size
		c.fields++
	}
	for off, size := range want {
		if got[off] != size {
			c.bad = append(c.bad, fmt.Sprintf("%s: relocation at %#x size %d, decoder has size %d: % x", f.name, off, size, got[off], f.code[off:min(off+8, len(f.code))]))
		}
	}
	for off := range got {
		if want[off] == 0 {
			if arch == "arm64" && knownSelfBranch[f.name] != "" && binary.LittleEndian.Uint32(f.code[off:]) == 0x14000000 {
				c.left["(no relocation) "+f.name]++
				c.fields--
				continue
			}
			c.bad = append(c.bad, fmt.Sprintf("%s: field at %#x without a relocation: % x", f.name, off, f.code[max(0, off-4):min(off+8, len(f.code))]))
		}
	}
}

func TestStandardLibraryAgainstRelocations(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles the whole standard library")
	}
	names := relocNames(t)
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			t.Parallel()
			list := goCommand(t, arch, "list", "-export", "-f", "{{.Export}}", "std")
			c := &tally{left: map[string]int{}}
			for _, path := range strings.Fields(string(list)) {
				funcs, err := readArchive(path)
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range funcs {
					c.check(arch, names, f)
				}
			}
			keys := make([]string, 0, len(c.left))
			for k := range c.left {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				why := "size and offset agree with a decoded field"
				if !strings.HasPrefix(k, "(matched)") {
					why = leftovers[arch][k]
					if name, ok := strings.CutPrefix(k, "(no relocation) "); ok {
						why = knownSelfBranch[name]
					}
					if why == "" {
						t.Errorf("unexplained leftover %q: %d", k, c.left[k])
					}
				}
				t.Logf("%-34s %8d  %s", k, c.left[k], why)
			}
			t.Logf("functions %d, readable %d, fields %d", c.funcs, c.readable, c.fields)
			for _, name := range c.refused {
				t.Logf("not readable: %s (%s)", name, knownUnreadable[name])
			}
			if c.funcs < 20000 {
				t.Errorf("only %d functions: the standard library was not read", c.funcs)
			}
			slices.Sort(c.bad)
			if len(c.bad) > 0 {
				t.Errorf("%d disagreements, first:\n%s", len(c.bad), strings.Join(c.bad[:min(40, len(c.bad))], "\n"))
			}
		})
	}
}
