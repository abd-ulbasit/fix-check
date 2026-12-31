package objfile

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var nmLine = regexp.MustCompile(`:\s+([0-9a-f]*)\s+(\d+) (\S) (.*)$`)
var abiMark = regexp.MustCompile(`<\d+>`)

// Names, kinds and sizes of every named definition must be what go tool nm says.
func TestAgainstNM(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			path := export(t, local(), arch, allFiles(arch))
			a := parseFile(t, local(), path)
			if a.GOOS != "linux" || a.GOARCH != arch || !strings.HasPrefix(a.GoVersion, "go1.") {
				t.Errorf("header: %s %s %s", a.GoVersion, a.GOOS, a.GOARCH)
			}
			var want, got []string
			for _, l := range strings.Split(local().run(t, ".", arch, "tool", "nm", "-size", "-type", path), "\n") {
				m := nmLine.FindStringSubmatch(l)
				if m == nil || m[3] == "U" {
					continue
				}
				want = append(want, fmt.Sprintf("%s %s %s", abiMark.ReplaceAllString(m[4], ""), m[2], m[3]))
			}
			for _, s := range a.Syms {
				if s.Name != "" {
					got = append(got, fmt.Sprintf("%s %d %s", s.Name, s.Size, nmCode(s)))
				}
			}
			slices.Sort(want)
			slices.Sort(got)
			if len(want) < 100 {
				t.Fatalf("nm gave only %d lines", len(want))
			}
			for _, d := range diff(want, got) {
				t.Error(d)
			}
		})
	}
}

func nmCode(s *Sym) string {
	code := "?"
	switch s.Kind {
	case KindText, KindTextFIPS:
		code = "T"
	case KindROData, KindRODataFIPS:
		code = "R"
	case KindNoPtrData, KindNoPtrDataFIPS, KindData, KindDataFIPS:
		code = "D"
	case KindBSS, KindNoPtrBSS, KindTLSBSS:
		code = "B"
	}
	if s.Static {
		code = strings.ToLower(code)
		if code == "?" {
			code = "?"
		}
	}
	return code
}

// diff lists the entries that are only on one side of two sorted lists.
func diff(want, got []string) (r []string) {
	n := map[string]int{}
	for _, w := range want {
		n[w]++
	}
	for _, g := range got {
		n[g]--
	}
	for k, v := range n {
		if v > 0 {
			r = append(r, "missing: "+k)
		} else if v < 0 {
			r = append(r, "extra: "+k)
		}
	}
	slices.Sort(r)
	if len(r) > 20 {
		r = append(r[:20], "and "+strconv.Itoa(len(r)-20)+" more")
	}
	return r
}

// The bytes of each function must be what go tool objdump disassembles.
func TestTextBytesAgainstObjdump(t *testing.T) {
	path := export(t, local(), "amd64", allFiles("amd64"))
	a := parseFile(t, local(), path)
	n := 0
	for name, code := range objdump(t, path, "amd64") {
		var ok bool
		for _, s := range named(a, name) {
			ok = ok || bytes.Equal(s.Data, code.bytes)
		}
		if !ok {
			t.Errorf("%s: no definition has the bytes that objdump shows", name)
		}
		n++
	}
	if n < 10 {
		t.Fatalf("only %d functions", n)
	}
}
