package gofp

// Relocation numbers, from cmd/internal/objabi/reloctype.go of Go 1.18.10, 1.19.13, 1.20.14, 1.21.9, 1.22.5,
// 1.25.0, 1.26.2 and 1.27.5.

type relKind uint8

const (
	relUnknown relKind = iota
	relAddr            // R_ADDR: the absolute address
	relPCRel           // R_PCREL: amd64, relative to the end of the field
	relCall            // R_CALL: the same for a call or jump
	relCallA64         // R_CALLARM64: 26 bits of a branch
	relPair            // R_ADDRARM64, R_ARM64_PCREL: ADRP and ADD
	relLdSt8           // R_ARM64_PCREL_LDSTn: ADRP and a load or store, the offset scaled by the size
	relLdSt16
	relLdSt32
	relLdSt64
	relConst
	relTLSLE
	relTLSIE
	relTLSLEA64
	relTLSIEA64
	relGOT
	relAddrOff   // R_ADDROFF: in data, an offset from the start of the types
	relMethodOff // R_METHODOFF: in data, an offset from the types or the text
)

// weakReloc marks a target that the linker may drop.
const weakReloc = 0x8000

// Numbers that are the same in every release from 1.18 to 1.27.
var stableRelocs = map[uint16]relKind{1: relAddr, 3: relPair, 5: relAddrOff, 7: relCall, 9: relCallA64, 13: relConst,
	14: relPCRel, 15: relTLSLE, 16: relTLSIE, 26: relMethodOff, 29: relGOT}

var (
	arm64Relocs118 = map[uint16]relKind{33: relTLSLEA64, 34: relTLSIEA64, 35: relGOT, 36: relGOT, 37: relPair}
	arm64Relocs120 = map[uint16]relKind{33: relTLSLEA64, 34: relTLSIEA64, 35: relGOT, 36: relGOT, 37: relPair,
		38: relLdSt8, 39: relLdSt16, 40: relLdSt32, 41: relLdSt64}
	arm64Relocs125 = map[uint16]relKind{32: relTLSLEA64, 33: relTLSIEA64, 34: relGOT, 35: relGOT, 36: relPair,
		37: relLdSt8, 38: relLdSt16, 39: relLdSt32, 40: relLdSt64}
)

// relocKind tells what a raw relocation type means for one Go minor version. The sources of 1.23 and 1.24 were not at
// hand, so only the stable numbers count for them.
func relocKind(minor int, typ uint16) relKind {
	if minor < 18 || minor > 27 {
		return relUnknown
	}
	typ &^= weakReloc
	if k, ok := stableRelocs[typ]; ok {
		return k
	}
	switch {
	case minor <= 19:
		return arm64Relocs118[typ]
	case minor <= 22:
		return arm64Relocs120[typ]
	case minor >= 25:
		return arm64Relocs125[typ]
	}
	return relUnknown
}
