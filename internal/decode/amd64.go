package decode

import "encoding/binary"

// prefixes is what came before the opcode and changes lengths or meaning.
type prefixes struct {
	opSize, addrSize, fs, rep, lock bool
	rex                             byte
}

func (p prefixes) wide() bool { return p.rex&8 != 0 }

// x86 reads one instruction starting at pos. n moves forward over its bytes and
// short is set when the code ends too soon.
type x86 struct {
	code  []byte
	n     int
	short bool
}

func (d *x86) byte() byte {
	if d.n >= len(d.code) {
		d.short = true
		return 0
	}
	b := d.code[d.n]
	d.n++
	return b
}

func (d *x86) skip(k int) {
	if k > len(d.code)-d.n {
		d.short = true
		d.n = len(d.code)
		return
	}
	d.n += k
}

func (d *x86) prefixes() (p prefixes, op byte) {
	for {
		op = d.byte()
		switch {
		case op == 0x66:
			p.opSize = true
		case op == 0x67:
			p.addrSize = true
		case op == 0xf2 || op == 0xf3:
			p.rep = true
		case op == 0xf0:
			p.lock = true
		case op == 0x64:
			p.fs = true
		case op == 0x26 || op == 0x2e || op == 0x36 || op == 0x3e || op == 0x65:
		case op >= 0x40 && op <= 0x4f:
			p.rex = op
			continue
		default:
			return p, op
		}
		p.rex = 0 // REX counts only when it is right before the opcode.
		if d.short || d.n > 14 {
			d.short = true
			return p, op
		}
	}
}

// operand is what a ModRM byte and its followers say.
type operand struct {
	reg    byte // the middle three bits, which select inside opcode groups
	ripOff int  // offset of a rip-relative displacement, or -1
	absOff int  // offset of an absolute disp32, or -1
}

func (d *x86) modrm() operand {
	m := d.byte()
	o := operand{reg: m >> 3 & 7, ripOff: -1, absOff: -1}
	mod, rm := m>>6, m&7
	if mod == 3 {
		return o
	}
	disp := []int{0, 1, 4}[mod]
	if rm == 4 {
		sib := d.byte()
		if mod == 0 && sib&7 == 5 {
			disp = 4
			if sib>>3&7 == 4 {
				o.absOff = d.n
			}
		}
	} else if mod == 0 && rm == 5 {
		disp = 4
		o.ripOff = d.n
	}
	d.skip(disp)
	return o
}

// decoded is one instruction with up to two fields.
type decoded struct {
	length int
	vec    bool
	relOff int  // rel32 of a call or jump, or -1
	ripOff int  // rip-relative displacement, or -1
	tlsOff int  // FS-relative absolute disp32, or -1
	ok     bool // false: unknown opcode or cut off
}

func decodeAMD64(code []byte) decoded {
	d := &x86{code: code}
	r := decoded{relOff: -1, ripOff: -1, tlsOff: -1}
	p, op := d.prefixes()
	switch op {
	case 0xc4, 0xc5, 0x62:
		r.vec = true
		r.ok = !p.opSize && !p.rep && !p.lock && p.rex == 0 && d.vector(op, p, &r)
	default:
		r.ok = d.legacy(op, p, &r)
	}
	r.length = d.n
	r.ok = r.ok && !d.short && d.n <= 15
	return r
}

func (d *x86) legacy(op byte, p prefixes, r *decoded) bool {
	a := oneByte[op]
	if op == 0x0f {
		op = d.byte()
		a = twoByte[op]
		switch op {
		case 0x38:
			op = d.byte()
			a = map38[op]
		case 0x3a:
			op = d.byte()
			a = map3A[op]
		case 0xb8: // POPCNT needs F3; without it this is not an x86-64 opcode.
			if !p.rep {
				return false
			}
		}
	}
	if a&known == 0 {
		return false
	}
	imm := a & immMask
	if a&hasModRM != 0 {
		m := d.modrm()
		r.ripOff, r.tlsOff = m.ripOff, -1
		if p.fs {
			r.tlsOff = m.absOff
		}
		switch {
		case a&group3 != 0 && m.reg >= 2: // only TEST has an immediate
			imm = 0
		case a&group0 != 0 && m.reg != 0:
			// Besides /0 there are only XABORT (C6 F8) and XBEGIN (C7 F8).
			if op == 0x8f || d.code[d.n-1] != 0xf8 {
				return false
			}
			if op == 0xc7 {
				imm = immRel32
			}
		}
	}
	switch imm {
	case imm8:
		d.skip(1)
	case imm16:
		d.skip(2)
	case imm16and8:
		d.skip(3)
	case immZ:
		if p.opSize && !p.wide() {
			d.skip(2)
		} else {
			d.skip(4)
		}
	case immV:
		switch {
		case p.wide():
			d.skip(8)
		case p.opSize:
			d.skip(2)
		default:
			d.skip(4)
		}
	case immAddr:
		if p.addrSize {
			d.skip(4)
		} else {
			d.skip(8)
		}
	case immRel32:
		if p.opSize && !p.wide() {
			return false // Intel and AMD disagree about the length.
		}
		r.relOff = d.n
		d.skip(4)
	}
	return true
}

func scanAMD64(code []byte, start uint64) (Listing, error) {
	var l Listing
	for pos := 0; pos < len(code); {
		in := decodeAMD64(code[pos:])
		if !in.ok || in.length <= 0 {
			return Listing{}, unreadable(code, pos)
		}
		next := pos + in.length
		add := func(off int, kind Kind) {
			if off < 0 {
				return
			}
			at := pos + off
			v := int64(int32(binary.LittleEndian.Uint32(code[at:])))
			target := start + uint64(int64(next)+v)
			if kind == TLS {
				target = uint64(v)
			}
			l.Refs = append(l.Refs, Field{Off: int32(at), Size: 4, Kind: kind, Target: target, Mask: ^uint32(0)})
		}
		add(in.ripOff, Data)
		add(in.tlsOff, TLS)
		add(in.relOff, Call)
		l.Insts = append(l.Insts, Inst{Off: int32(pos), Len: uint8(in.length), Vec: in.vec})
		pos = next
	}
	return l, nil
}
