package objfile

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
)

// format is what differs between Go minor versions.
type format struct {
	magic       string
	hashSize    int    // bytes of one content hash
	startLine   bool   // function info has the start line
	wrapperMark bool   // symbols carry the ABI wrapper flag
	kinds       []Kind // index is the number in the file
	tested      string // how this row was checked
}

const (
	compiled = "checked against the sources and with archives built by this toolchain"
	sources  = "taken from the sources of this release, not tested with its compiler"
)

// Symbol kinds, from src/cmd/internal/objabi/symkind.go of each release.
var (
	kindsBase = []Kind{KindNone, KindText, KindROData, KindNoPtrData, KindData, KindBSS, KindNoPtrBSS, KindTLSBSS,
		KindDWARF, KindDWARF, KindDWARF, KindDWARF, KindDWARF, KindDWARF, KindDWARF, KindDWARF, KindDWARF,
		KindLibfuzzerCounter}
	kinds120 = slices.Concat(kindsBase, []Kind{KindCoverageCounter, KindCoverageAux})
	kinds122 = slices.Concat(kinds120, []Kind{KindSEHUnwind})
	fipsHead = []Kind{KindNone, KindText, KindTextFIPS, KindROData, KindRODataFIPS, KindNoPtrData,
		KindNoPtrDataFIPS, KindData, KindDataFIPS}
	// 1.24 added a FIPS kind after text and each initialised data kind.
	kinds124 = slices.Concat(fipsHead, kinds122[5:])
	// 1.25 added DWARF addresses after the DWARF line kind.
	kinds125 = slices.Insert(slices.Clone(kinds124), 21, KindDWARF)
)

var formats = map[int]format{
	18: {"\x00go118ld", 20, false, false, kindsBase, compiled},
	19: {"\x00go118ld", 16, false, false, kindsBase, compiled},
	20: {"\x00go120ld", 16, true, false, kinds120, compiled},
	21: {"\x00go120ld", 16, true, false, kinds122, sources},
	22: {"\x00go120ld", 16, true, false, kinds122, sources},
	23: {"\x00go120ld", 16, true, true, kinds122, sources},
	24: {"\x00go120ld", 16, true, true, kinds124, sources},
	25: {"\x00go120ld", 16, true, true, kinds125, sources},
	26: {"\x00go120ld", 16, true, true, kinds125, compiled},
	27: {"\x00go120ld", 16, true, true, kinds125, compiled},
}

// Release versions only. A development or vendor build may have changed the
// format without changing anything that can be seen here.
var release = regexp.MustCompile(`^go1\.(\d+)(\.\d+)?$`)

func formatOf(version string) (format, error) {
	m := release.FindStringSubmatch(version)
	if m != nil {
		minor, err := strconv.Atoi(m[1])
		if f, ok := formats[minor]; ok && err == nil {
			return f, nil
		}
	}
	return format{}, fmt.Errorf("Go version %q is not in the table of tested object formats (go1.18 to go1.27 releases)", version)
}
