package decode

import (
	"strconv"
	"strings"
)

// attr describes one opcode: what follows it.
type attr uint16

const (
	immNone attr = iota
	imm8
	imm16
	imm16and8
	immZ    // 2 bytes with prefix 66, else 4
	immV    // like immZ, but 8 with REX.W (MOV r64, imm64)
	immAddr // a full address (moffs)
	immRel32
	immMask attr = 15

	known    attr = 16
	hasModRM attr = 32
	group3   attr = 64  // F6, F7: immediate only for /0 and /1
	group0   attr = 128 // only /0 exists (and C6/C7 F8)
)

// The tables hold lists of hexadecimal opcodes and ranges. Anything not listed
// is unknown and makes the function unreadable.
var oneByte, twoByte, map38, map3A [256]attr

func set(t *[256]attr, a attr, list string) {
	for _, item := range strings.Fields(list) {
		lo, hi, isRange := strings.Cut(item, "-")
		if !isRange {
			hi = lo
		}
		from, err1 := strconv.ParseUint(lo, 16, 8)
		to, err2 := strconv.ParseUint(hi, 16, 8)
		if err1 != nil || err2 != nil {
			panic("bad opcode table entry " + item)
		}
		for op := from; op <= to; op++ {
			t[op] = a | known
		}
	}
}

func init() {
	one := func(a attr, list string) { set(&oneByte, a, list) }
	// Arithmetic rows 00-3F.
	one(hasModRM, "00-03 08-0b 10-13 18-1b 20-23 28-2b 30-33 38-3b")
	one(imm8, "04 0c 14 1c 24 2c 34 3c")
	one(immZ, "05 0d 15 1d 25 2d 35 3d")
	one(immNone, "50-5f 6c-6f 90-99 9b-9f a4-a7 aa-af c3 c9 cb cc cf d7 ec-ef f1 f4 f5 f8-fd")
	one(hasModRM, "63 84-8e d0-d3 d8-df fe ff")
	one(hasModRM|group0, "8f")
	one(immZ, "68 a9")
	one(hasModRM|immZ, "69 81")
	one(imm8, "6a 70-7f a8 b0-b7 cd e0-e7 eb")
	one(hasModRM|imm8, "6b 80 83 c0 c1")
	one(immAddr, "a0-a3")
	one(immV, "b8-bf")
	one(imm16, "c2 ca")
	one(imm16and8, "c8")
	one(hasModRM|group0|imm8, "c6")
	one(hasModRM|group0|immZ, "c7")
	one(immRel32, "e8 e9")
	one(hasModRM|group3|imm8, "f6")
	one(hasModRM|group3|immZ, "f7")

	two := func(a attr, list string) { set(&twoByte, a, list) }
	two(immNone, "05-09 0b 30-35 37 77 a0-a2 a8-aa c8-cf")
	two(hasModRM, "00-03 0d 10-1f 28-2f 40-6f 74-76 78 79 7c-7f 90-9f a3 a5 ab ad-b9 bb-c1 c3 c7 d0-fe")
	two(hasModRM|imm8, "70-73 a4 ac ba c2 c4-c6")
	two(immRel32, "80-8f")

	set(&map38, hasModRM, "00-0b 10 14 15 17 1c-1e 20-25 28-2b 30-35 37-41 80-82 c8-cd cf db-df f0 f1 f5 f6 f8 f9")
	set(&map3A, hasModRM|imm8, "08-0f 14-17 20-22 40-42 44 60-63 cc ce cf df")
}
