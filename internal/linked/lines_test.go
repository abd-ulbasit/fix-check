package linked

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func lineAt(t *testing.T, p *Program, f *Func, off uint64) string {
	t.Helper()
	lines, err := p.Lines(f)
	if err != nil {
		t.Fatalf("%s: %v", f.Name, err)
	}
	got := ""
	for _, l := range lines {
		if l.Off <= off {
			got = fmt.Sprintf("%s:%d", l.File, l.Line)
		}
	}
	return got
}

func checkAgainstAddr2line(t *testing.T, path string) {
	t.Helper()
	p := open(t, path)
	var in strings.Builder
	var funcs []*Func
	var offs []uint64
	for i, f := range p.Funcs() {
		if i%5 != 0 || f.End-f.Entry < 8 {
			continue
		}
		off := uint64(i*13) % (f.End - f.Entry) &^ 3
		funcs, offs = append(funcs, f), append(offs, off)
		fmt.Fprintf(&in, "%#x\n", f.Entry+off)
	}
	cmd := exec.Command("go", "tool", "addr2line", path)
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(got) != 2*len(funcs) || len(funcs) < 300 {
		t.Fatalf("%d lines for %d addresses", len(got), len(funcs))
	}
	bad := 0
	for i, f := range funcs {
		want := got[2*i+1]
		if have := lineAt(t, p, f, offs[i]); have != want {
			if bad++; bad < 5 {
				t.Errorf("%s+%#x: %s, addr2line says %s", f.Name, offs[i], have, want)
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d addresses differ", bad, len(funcs))
	}
	t.Logf("%d addresses agree with addr2line", len(funcs)-bad)
}

func TestLinesAgainstAddr2line(t *testing.T) {
	for _, arch := range arches {
		t.Run(arch, func(t *testing.T) {
			t.Parallel()
			checkAgainstAddr2line(t, testProg(t, arch, "sym"))
		})
	}
}
