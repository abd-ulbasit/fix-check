package objfile

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// kindOfName maps the names in symkind.go to Kind.
func kindOfName(n string) (Kind, bool) {
	if strings.HasPrefix(n, "SDWARF") {
		return KindDWARF, true
	}
	k, ok := map[string]Kind{"Sxxx": KindNone, "STEXT": KindText, "STEXTFIPS": KindTextFIPS, "SRODATA": KindROData,
		"SRODATAFIPS": KindRODataFIPS, "SNOPTRDATA": KindNoPtrData, "SNOPTRDATAFIPS": KindNoPtrDataFIPS, "SDATA": KindData,
		"SDATAFIPS": KindDataFIPS, "SBSS": KindBSS, "SNOPTRBSS": KindNoPtrBSS, "STLSBSS": KindTLSBSS,
		"SLIBFUZZER_8BIT_COUNTER": KindLibfuzzerCounter, "SLIBFUZZER_EXTRA_COUNTER": KindLibfuzzerCounter,
		"SCOVERAGE_COUNTER": KindCoverageCounter, "SCOVERAGE_AUXVAR": KindCoverageAux, "SSEHUNWINDINFO": KindSEHUnwind}[n]
	return k, ok
}

var constName = regexp.MustCompile(`(?m)^\t(S[A-Za-z0-9_]+)`)

// checkSources compares a row of the table with the sources of a toolchain.
func checkSources(t *testing.T, root string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	version, _, _ := strings.Cut(string(raw), "\n")
	f, err := formatOf(version)
	if err != nil {
		t.Fatal(err)
	}
	read := func(p string) string {
		s, err := os.ReadFile(filepath.Join(root, "src/cmd/internal", p))
		if err != nil {
			t.Fatal(err)
		}
		return string(s)
	}
	_, body, _ := strings.Cut(read("objabi/symkind.go"), "\nconst (")
	body, _, _ = strings.Cut(body, "\n)")
	names := constName.FindAllStringSubmatch(body, -1)
	if len(names) != len(f.kinds) {
		t.Fatalf("%s: %d kinds in the sources, %d in the table", version, len(names), len(f.kinds))
	}
	for i, n := range names {
		if k, ok := kindOfName(n[1]); !ok || k != f.kinds[i] {
			t.Errorf("%s: kind %d is %s, table has %d", version, i, n[1], f.kinds[i])
		}
	}
	obj := read("goobj/objfile.go")
	if !strings.Contains(obj, `const Magic = "\x00`+f.magic[1:]+`"`) {
		t.Errorf("%s: magic is not %q", version, f.magic)
	}
	if strings.Contains(obj, "SymFlagABIWrapper") != f.wrapperMark {
		t.Errorf("%s: wrapper mark", version)
	}
	if strings.Contains(read("goobj/funcinfo.go"), "StartLine") != f.startLine {
		t.Errorf("%s: start line", version)
	}
}

// otherToolchains lists the toolchains on this machine besides the local one:
// those the go command downloaded, and those named in OBJFILE_TOOLCHAINS.
func otherToolchains(t *testing.T) []toolchain {
	t.Helper()
	var res []toolchain
	cache := strings.TrimSpace(local().run(t, ".", "amd64", "env", "GOMODCACHE"))
	found, err := filepath.Glob(filepath.Join(cache, "golang.org", "toolchain@*"))
	if err != nil {
		t.Fatal(err)
	}
	latest := map[string]string{} // one per minor version
	for _, root := range found {
		if m := regexp.MustCompile(`-go(1\.\d+)\.`).FindStringSubmatch(root); m != nil {
			latest[m[1]] = root
		}
	}
	for _, root := range latest {
		res = append(res, toolchain{root})
	}
	for _, root := range filepath.SplitList(os.Getenv("OBJFILE_TOOLCHAINS")) {
		res = append(res, toolchain{root})
	}
	return res
}

func TestTableAgainstSources(t *testing.T) {
	for _, tc := range append(otherToolchains(t), local()) {
		checkSources(t, tc.root)
	}
	// Source trees of releases that are not installed, if given.
	for _, root := range filepath.SplitList(os.Getenv("OBJFILE_SOURCES")) {
		checkSources(t, root)
		if _, err := os.Stat(filepath.Join(root, "src/cmd/internal/goobj/builtinlist.go")); err == nil {
			if _, err := LoadBuiltins(root); err != nil {
				t.Error(err)
			}
		}
		t.Log("sources agree with the table:", root)
	}
}

// The main checks again with every other toolchain at hand. Set
// OBJFILE_TOOLCHAINS to the GOROOTs of old releases to include them.
func TestOtherToolchains(t *testing.T) {
	for _, tc := range otherToolchains(t) {
		t.Run(builtins(t, tc).GoVersion, func(t *testing.T) {
			compareListing(t, tc, "amd64")
			compareListing(t, tc, "arm64")
			checkStd(t, tc, "amd64")
		})
	}
}
