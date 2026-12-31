package gofp

import (
	"encoding/binary"

	"fixcheck/internal/objfile"
)

var le = binary.LittleEndian

// reloc accounts for the bytes of one relocation and judges what the program has there.
func (c *linkCmp) reloc(r objfile.Reloc) {
	off, size := int(r.Off), int(r.Size)
	if off < 0 || off+size > len(c.want) {
		c.doubt("reloc", r.Off, "a relocation outside the function")
		return
	}
	kind := relocKind(c.p.minor, r.Type)
	ok := false
	switch arm := c.p.lp.Arch() == "arm64"; {
	case kind == relAddr && (size == 4 || size == 8):
		c.cover(off, size)
		c.target(r, c.abs(off, size)-uint64(r.Add))
		return
	case !arm && size == 4 && (kind == relPCRel || kind == relCall):
		ok = c.pcRel(r, kind)
	case !arm && size == 4 && kind == relGOT:
		c.gotPCRel(r)
		return
	case !arm && size == 4 && (kind == relTLSLE || kind == relTLSIE):
		ok = c.tlsAMD64(r, kind)
	case arm && size == 4 && kind == relCallA64:
		ok = c.branch(r)
	case arm && size == 8 && kind >= relPair && kind <= relLdSt64:
		ok = c.pair(r, kind)
	case arm && (kind == relTLSLEA64 && size == 4 || kind == relTLSIEA64 && size == 8):
		ok = c.tlsARM64(r, kind)
	case kind == relConst && size <= 8:
		c.cover(off, size)
		if v := c.abs(off, size); v != uint64(r.Add)&(^uint64(0)>>(64-8*size)) {
			c.differ("code", r.Off, "constant %d, compiled %d", v, r.Add)
		}
		return
	}
	if !ok {
		c.cover(off, size)
		c.doubt("reloc", r.Off, "relocation type %d is not understood for Go 1.%d on %s", r.Type&^weakReloc, c.p.minor,
			c.p.lp.Arch())
	}
}

func (c *linkCmp) cover(off, size int) {
	for i := max(off, 0); i < off+size && i < len(c.covered); i++ {
		c.covered[i] = true
	}
}

// abs reads a field of up to 8 bytes as a number.
func (c *linkCmp) abs(off, size int) uint64 {
	var v uint64
	for i := size - 1; i >= 0; i-- {
		v = v<<8 | uint64(c.got[off+i])
	}
	return v
}

func (c *linkCmp) pcRel(r objfile.Reloc, kind relKind) bool {
	off := int(r.Off)
	c.cover(off, 4)
	next := c.f.lf.Entry + uint64(off) + 4
	at := next + uint64(int64(int32(le.Uint32(c.got[off:]))))
	// The linker turns LEAQ into MOVQ from the GOT for a symbol of a shared library (amd64/asm.go adddynrel).
	if kind == relPCRel && off >= 2 && c.want[off-2] == 0x8d && c.got[off-2] == 0x8b {
		c.cover(off-2, 1)
		c.doubt("dynimport", r.Off, "%s comes from a shared library", r.Target.Name)
		return true
	}
	// r.Add is the place inside the target, less what follows the field in the instruction.
	c.target(r, at-uint64(r.Add))
	return true
}

// gotPCRel handles R_GOTPCREL: MOVQ through the GOT, which the linker may turn into LEAQ (amd64/asm.go adddynrel).
func (c *linkCmp) gotPCRel(r objfile.Reloc) {
	off := int(r.Off)
	c.cover(off, 4)
	if off >= 2 && c.want[off-2] == 0x8b && c.got[off-2] == 0x8d {
		c.cover(off-2, 1)
	}
	c.doubt("dynimport", r.Off, "%s is used through the global offset table", r.Target.Name)
}

// The runtime keeps the goroutine pointer 8 bytes below the thread pointer on linux/amd64 (ld/sym.go Tlsoffset) and
// 16 bytes above it on linux/arm64 (arm64/asm.go, R_ARM64_TLS_LE).
const tlsAMD64, tlsA64 = -8, 16

func (c *linkCmp) tlsAMD64(r objfile.Reloc, kind relKind) bool {
	off := int(r.Off)
	c.cover(off, 4)
	if v := int32(le.Uint32(c.got[off:])); v != tlsAMD64 {
		c.doubt("tls", r.Off, "thread-local offset %d", v)
	}
	// In a position independent program the linker turns MOVQ sym(IP), REG into MOVQ $off, REG (tlsIEtoLE).
	if kind == relTLSIE && off >= 3 {
		want := [3]byte(c.want[off-3 : off])
		if want[1] == 0x8b {
			if want[0] == 0x4c {
				want[0] = 0x49
			}
			want = [3]byte{want[0], 0xc7, 0xc0 | want[2]>>3&7}
		}
		if [3]byte(c.got[off-3:off]) == want {
			c.cover(off-3, 3)
		}
	}
	return true
}

// branch checks a BL or B and judges its target.
func (c *linkCmp) branch(r objfile.Reloc) bool {
	off := int(r.Off)
	c.cover(off, 4)
	got, want := le.Uint32(c.got[off:]), le.Uint32(c.want[off:])
	if got>>26 != want>>26 {
		c.differ("code", r.Off, "another instruction where the call is")
		return true
	}
	at := c.f.lf.Entry + uint64(off) + uint64(int64(int32(got<<6)>>4))
	c.target(r, at-uint64(r.Add))
	return true
}

// Bits of an ADRP and of the instruction after it that hold the address (arm64/asm.go archreloc).
const (
	adrpBits = 0x60ffffe0
	lo12Bits = 0x003ffc00
	nop      = 0xd503201f
)

func signed21(w uint32) int64 {
	return int64(int32((w>>29&3|w>>3&0x1ffffc)<<11) >> 11)
}

// pair reads ADRP plus ADD, LDR or STR.
func (c *linkCmp) pair(r objfile.Reloc, kind relKind) bool {
	off := int(r.Off)
	c.cover(off, 8)
	g0, g1 := le.Uint32(c.got[off:]), le.Uint32(c.got[off+4:])
	w0, w1 := le.Uint32(c.want[off:]), le.Uint32(c.want[off+4:])
	pc := c.f.lf.Entry + uint64(off)
	var at uint64
	switch {
	case g0&^adrpBits == w0&^adrpBits && g1&^lo12Bits == w1&^lo12Bits:
		scale := 0
		if kind >= relLdSt8 {
			scale = int(kind - relLdSt8)
		} else if w1>>24&0x3b == 0x39 { // a load or store: the size is in the instruction
			if scale = int(w1 >> 30); scale == 0 && w1>>20&0x048 == 0x048 {
				scale = 4
			}
		}
		at = pc&^0xfff + uint64(signed21(g0)<<12) + uint64(g1&lo12Bits>>10)<<scale
	case g0 == nop && g1&0x9f000000 == 0x10000000 && g1&0x1f == w1&0x1f && w1>>22 == 0x244:
		// An external linker may replace ADRP+ADD by NOP+ADR when the target is near (AArch64 ELF relaxation).
		at = pc + 4 + uint64(signed21(g1))
	case w1>>22 == 0x244 && g1>>22 == 0x3e5: // ADD became LDR: the address of a symbol of a shared library
		c.doubt("dynimport", r.Off, "%s comes from a shared library", r.Target.Name)
		return true
	default:
		c.differ("code", r.Off, "other instructions where an address is taken")
		return true
	}
	c.target(r, at-uint64(r.Add))
	return true
}

func (c *linkCmp) tlsARM64(r objfile.Reloc, kind relKind) bool {
	off := int(r.Off)
	c.cover(off, int(r.Size))
	g0, w0 := le.Uint32(c.got[off:]), le.Uint32(c.want[off:])
	if kind == relTLSLEA64 { // MOVZ $offset
		if g0 != w0&^0x001fffe0|tlsA64<<5 {
			c.doubt("tls", r.Off, "thread-local offset is not the usual one")
		}
		return true
	}
	g1, w1 := le.Uint32(c.got[off+4:]), le.Uint32(c.want[off+4:])
	// The linker writes MOVZ and MOVK over ADRP and LDR in a position independent program.
	relaxed := g0 == 0xd2a00000|w0&0x1f && g1 == 0xf2800000|w1&0x1f|tlsA64<<5
	if !relaxed {
		c.doubt("tls", r.Off, "thread-local access in a form that is not understood")
	}
	return true
}
