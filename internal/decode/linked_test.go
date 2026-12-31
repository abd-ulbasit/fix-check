package decode_test

import (
	"debug/elf"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"fixcheck/internal/decode"
)

const program = `package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

func main() {
	b, _ := json.Marshal(os.Args)
	fmt.Println(sha256.Sum256(b), regexp.MustCompile("a+").FindString(strings.Join(os.Args, " ")))
}
`

// link builds the small program for one architecture.
func link(t *testing.T, arch string) string {
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "main.go"), filepath.Join(dir, "prog")
	if err := os.WriteFile(src, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	goCommand(t, arch, "build", "-o", bin, src)
	return bin
}

// Second judge: the disassembler of the Go tree says where instructions start.
// It cannot read VEX, so functions with VEX or EVEX are left out.
func TestBoundariesAgainstObjdump(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	out := goCommand(t, "amd64", "tool", "objdump", link(t, "amd64"))
	var name string
	var code []byte
	var starts []int32
	var unknownToObjdump bool
	compared, vec, skipped, instructions := 0, 0, 0, 0
	flush := func() {
		defer func() { code, starts, unknownToObjdump = nil, nil, false }()
		if len(code) == 0 {
			return
		}
		l, err := decode.Scan("amd64", code, 0)
		if slices.ContainsFunc(l.Insts, func(i decode.Inst) bool { return i.Vec }) {
			vec++
			return
		}
		if unknownToObjdump {
			skipped++
			return
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			return
		}
		var got []int32
		for _, in := range l.Insts {
			got = append(got, in.Off)
		}
		if !slices.Equal(got, starts) {
			i := 0
			for i < min(len(got), len(starts)) && got[i] == starts[i] {
				i++
			}
			at := int(starts[max(0, i-1)])
			t.Errorf("%s: boundaries differ after offset %#x: % x", name, at, code[at:min(at+16, len(code))])
		}
		compared++
		instructions += len(starts)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "TEXT "); ok {
			flush()
			name, _, _ = strings.Cut(rest, "(SB)")
			continue
		}
		cols := strings.Fields(line)
		if len(cols) < 4 {
			continue
		}
		raw, err := hex.DecodeString(cols[2])
		if err != nil {
			t.Fatalf("objdump line %q: %v", line, err)
		}
		unknownToObjdump = unknownToObjdump || cols[3] == "?"
		starts = append(starts, int32(len(code)))
		code = append(code, raw...)
	}
	flush()
	t.Logf("compared %d functions, %d instructions; left out %d with VEX/EVEX, %d that objdump cannot read", compared, instructions, vec, skipped)
	if compared < 1000 {
		t.Errorf("only %d functions compared", compared)
	}
}

type symbol struct {
	addr uint64
	name string
}

// textSymbols lists the functions of a program in address order, with `go tool nm`.
func textSymbols(t *testing.T, arch, bin string) []symbol {
	var out []symbol
	for _, line := range strings.Split(string(goCommand(t, arch, "tool", "nm", "-n", bin)), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "T" && f[1] != "t" {
			continue
		}
		addr, err := strconv.ParseUint(f[0], 16, 64)
		if err != nil {
			t.Fatalf("nm line %q: %v", line, err)
		}
		out = append(out, symbol{addr, f[2]})
	}
	return out
}

// Third judge: in a finished program every address must lead somewhere sensible.
func TestTargetsInLinkedProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) { checkTargets(t, arch) })
	}
}

func checkTargets(t *testing.T, arch string) {
	bin := link(t, arch)
	f, err := elf.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	text := f.Section(".text")
	code, err := text.Data()
	if err != nil {
		t.Fatal(err)
	}
	syms := textSymbols(t, arch, bin)
	inData := func(a uint64) bool {
		return slices.ContainsFunc(f.Sections, func(s *elf.Section) bool {
			return s.Flags&elf.SHF_ALLOC != 0 && s.Flags&elf.SHF_EXECINSTR == 0 && a >= s.Addr && a < s.Addr+s.Size
		})
	}
	// at finds the function that holds an address.
	at := func(a uint64) symbol {
		i := sort.Search(len(syms), func(i int) bool { return syms[i].addr > a }) - 1
		if i < 0 {
			return symbol{}
		}
		return syms[i]
	}
	funcs, calls, data, funcAddrs, tls := 0, 0, 0, 0, 0
	for i, s := range syms {
		end := text.Addr + text.Size
		if i+1 < len(syms) {
			end = min(end, syms[i+1].addr)
		}
		if s.addr < text.Addr || s.addr >= end || s.name == "go:buildid" {
			continue
		}
		fields, err := decode.Fields(arch, code[s.addr-text.Addr:end-text.Addr], s.addr)
		if err != nil {
			t.Errorf("%s: %v", s.name, err)
			continue
		}
		funcs++
		for _, x := range fields {
			to := at(x.Target)
			switch {
			case x.Kind == decode.TLS:
				tls++
			case x.Kind == decode.Call:
				calls++
				if to.addr != x.Target && to.name != "runtime.duffzero" && to.name != "runtime.duffcopy" {
					t.Errorf("%s+%#x: call to %#x, inside %s", s.name, x.Off, x.Target, to.name)
				}
			case inData(x.Target):
				data++
			case x.Target >= text.Addr && x.Target < text.Addr+text.Size && to.addr == x.Target:
				funcAddrs++ // the address of a function, taken as a value
			case s.name == "gosave_systemstack_switch" && strings.HasPrefix(to.name, "runtime.systemstack_switch") && x.Target-to.addr == 8:
				// The assembly takes a return address inside that function, on purpose.
				funcAddrs++
			default:
				t.Errorf("%s+%#x: data target %#x is in no data section (%s+%#x)", s.name, x.Off, x.Target, to.name, x.Target-to.addr)
			}
		}
	}
	t.Logf("%d functions; %d calls to function starts, %d data targets, %d function addresses, %d thread-local", funcs, calls, data, funcAddrs, tls)
	if funcs < 1000 || calls < 1000 || data < 1000 {
		t.Errorf("too little was checked")
	}
}
