package decode

// The VEX and EVEX opcodes that the Go assembler can write, taken from the
// tables in cmd/internal/obj/x86. Index is the opcode map (1 = 0F, 2 = 0F38,
// 3 = 0F3A).
var vexOps, evexOps [4][256]attr

func init() {
	set(&vexOps[1], hasModRM, "10-17 28-2f 41 42 44-47 4a 4b 50-6f 74-76 7c-7f 90-93 98 99 ae d0-fe")
	set(&vexOps[1], immNone, "77") // VZEROUPPER, VZEROALL: no ModRM
	set(&vexOps[1], hasModRM|imm8, "70-73 c2 c4-c6")
	set(&vexOps[2], hasModRM, "00-0f 13 16-1a 1c-1e 20-25 28-41 45-47 58-5a 78 79 8c 8e 90-93 96-9f a6-af b6-bf cf db-df f2 f3 f5-f7")
	set(&vexOps[3], hasModRM|imm8, "00-02 04-06 08-0f 14-19 1d 20-22 30-33 38-42 44 46 4a-4c 60-63 ce cf df f0")

	set(&evexOps[1], hasModRM, "10-17 28-2f 51 54-6f 74-76 78-7b 7e 7f d1-d6 d8-ef f1-f6 f8-fe")
	set(&evexOps[1], hasModRM|imm8, "70-73 c2 c4 c6")
	set(&evexOps[2], hasModRM, "00 04 0b-0d 10-16 18-2d 30-40 42-47 4c-55 58-5b 62-66 70-73 75-7f 83 88-8b 8d 8f-93 96-a3 a6-af b4-bf c4 c6-c8 ca-cd cf dc-df")
	set(&evexOps[3], hasModRM|imm8, "00 01 03-05 08-0b 0f 14-1b 1d-23 25-27 38-3b 3e 3f 42-44 50 51 54-57 66 67 70-73 ce cf")
}

// vector reads what follows a C4, C5 or 62 byte. In 64-bit mode these are
// always VEX and EVEX prefixes.
func (d *x86) vector(first byte, p prefixes, r *decoded) bool {
	table, m := &vexOps, byte(1)
	switch first {
	case 0xc5:
		d.byte()
	case 0xc4:
		m = d.byte() & 0x1f
		d.byte()
	case 0x62:
		table = &evexOps
		p0, p1 := d.byte(), d.byte()
		d.byte()
		if p0&0x08 != 0 || p1&0x04 == 0 {
			return false
		}
		m = p0 & 7
	}
	if m < 1 || m > 3 {
		return false
	}
	a := table[m][d.byte()]
	if a&known == 0 {
		return false
	}
	if a&hasModRM != 0 {
		o := d.modrm()
		r.ripOff = o.ripOff
		if p.fs {
			r.tlsOff = o.absOff
		}
	}
	if a&immMask == imm8 {
		d.skip(1)
	}
	return true
}
