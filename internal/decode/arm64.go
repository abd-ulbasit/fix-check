package decode

import "encoding/binary"

// Bits of an arm64 instruction that hold an address.
const (
	maskBranch  = 0x03ffffff // B, BL
	maskPCRel   = 0x60ffffe0 // ADR, ADRP
	maskImm12   = 0x003ffc00 // ADD immediate, LDR and STR with unsigned offset
	maskLiteral = 0x00ffffe0 // LDR literal
)

func signExtend(v uint32, bits int) int64 {
	return int64(int32(v<<(32-bits)) >> (32 - bits))
}

// lowPart reads the instruction that finishes an ADRP into register reg: an ADD
// or a load or store whose base is reg. It returns the offset inside the page.
func lowPart(w, reg uint32) (uint64, bool) {
	if w>>5&31 != reg {
		return 0, false
	}
	imm := uint64(w >> 10 & 0xfff)
	if w&0xffc00000 == 0x91000000 { // ADD Xd, Xn, #imm
		return imm, true
	}
	if w&0x3b000000 != 0x39000000 { // load or store, unsigned offset
		return 0, false
	}
	scale := w >> 30
	if w&(1<<26) != 0 && w&(1<<23) != 0 { // 128-bit SIMD
		scale += 4
	}
	return imm << scale, true
}

// literalSize is how many bytes an LDR literal loads; 0 for a prefetch.
func literalSize(w uint32) int {
	opc, simd := w>>30, w&(1<<26) != 0
	if simd {
		return []int{4, 8, 16, 0}[opc]
	}
	return []int{4, 8, 4, 0}[opc]
}

func scanARM64(code []byte, start uint64) (Listing, error) {
	var l Listing
	if len(code)%4 != 0 {
		return l, unreadable(code, len(code)&^3)
	}
	// The assembler keeps constants inside the function, after the loads that
	// use them. Those words are data and must not be read as instructions.
	pool := make([]bool, len(code)/4)
	for pos := 0; pos < len(code); pos += 4 {
		if pool[pos/4] {
			continue
		}
		w := binary.LittleEndian.Uint32(code[pos:])
		pc := start + uint64(pos)
		ref := Field{Off: int32(pos), Size: 4}
		switch {
		case w&0x7c000000 == 0x14000000: // B, BL
			ref.Kind, ref.Mask = Call, maskBranch
			ref.Target = pc + uint64(signExtend(w&maskBranch, 26)*4)
			l.Refs = append(l.Refs, ref)
		case w&0x1f000000 == 0x10000000: // ADR, ADRP
			imm := signExtend(w>>5&0x7ffff<<2|w>>29&3, 21)
			ref.Kind, ref.Mask = Data, maskPCRel
			if w&0x80000000 == 0 {
				ref.Target = pc + uint64(imm)
			} else {
				if pos+8 > len(code) || pool[pos/4+1] {
					return Listing{}, unreadable(code, pos)
				}
				low, ok := lowPart(binary.LittleEndian.Uint32(code[pos+4:]), w&31)
				if !ok {
					return Listing{}, unreadable(code, pos)
				}
				ref.Target = pc&^0xfff + uint64(imm<<12) + low
				ref.Off2, ref.Mask2 = int32(pos+4), maskImm12
				l.Insts = append(l.Insts, Inst{Off: int32(pos), Len: 4})
				pos += 4
			}
			l.Refs = append(l.Refs, ref)
		case w&0x3b000000 == 0x18000000: // LDR literal
			off := int(signExtend(w>>5&0x7ffff, 19) * 4)
			ref.Kind, ref.Mask = Data, maskLiteral
			ref.Target = pc + uint64(off)
			l.Refs = append(l.Refs, ref)
			at := pos + off
			for i := at; off > 0 && i >= 0 && i < at+literalSize(w) && i < len(code); i += 4 {
				pool[i/4] = true
			}
		case w != 0 && (w>>25&15 == 0 || w>>25&15 == 1 || w>>25&15 == 3):
			// Unallocated encodings. All zero is padding (UDF #0).
			return Listing{}, unreadable(code, pos)
		}
		l.Insts = append(l.Insts, Inst{Off: int32(pos), Len: 4})
	}
	return l, nil
}
