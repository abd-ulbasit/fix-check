package decode_test

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"fixcheck/internal/decode"
)

func unhex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// One instruction each. A wrong length for any of them breaks the whole rest of
// a function.
func TestAMD64Lengths(t *testing.T) {
	for _, c := range []struct{ name, code string }{
		{"mov r64, imm64 (REX.W)", "48 b8 01 02 03 04 05 06 07 08"},
		{"mov r32, imm32", "b8 01 02 03 04"},
		{"mov r16, imm16", "66 b8 01 02"},
		{"add eax, imm32", "05 01 02 03 04"},
		{"add ax, imm16", "66 05 01 02"},
		{"add rax, imm32 with 66 and REX.W", "66 48 05 01 02 03 04"},
		{"grp1 imm8", "48 83 ec 20"},
		{"grp1 imm32", "48 81 ec 00 01 00 00"},
		{"imul imm8", "6b c0 07"},
		{"imul imm32", "69 c0 07 00 00 00"},
		{"test r/m8, imm8", "f6 c1 01"},
		{"test r/m64, imm32", "48 f7 c1 01 00 00 00"},
		{"neg r64 has no immediate", "48 f7 d8"},
		{"mov r/m64, imm32 with SIB and disp8", "48 c7 44 24 08 01 00 00 00"},
		{"SIB without base", "8b 04 cd 01 00 00 00"},
		{"disp32", "8b 80 01 00 00 00"},
		{"moffs64", "a1 01 02 03 04 05 06 07 08"},
		{"moffs32", "67 a1 01 02 03 04"},
		{"enter", "c8 01 00 02"},
		{"ret imm16", "c2 08 00"},
		{"xabort", "c6 f8 01"},
		{"pop r/m", "8f c0"},
		{"movzx", "0f b6 c0"},
		{"bt imm8", "0f ba e0 03"},
		{"popcnt", "f3 48 0f b8 c1"},
		{"0F38", "66 0f 38 00 c1"},
		{"0F3A", "66 0f 3a 0f c1 04"},
		{"VEX2", "c5 f5 ef c2"},
		{"VEX2 vzeroupper", "c5 f8 77"},
		{"VEX2 shift by imm8", "c5 f5 72 f0 07"},
		{"VEX3 map 2", "c4 e2 7d 58 c0"},
		{"VEX3 map 3 has imm8", "c4 e3 75 0f c2 04"},
		{"VEX3 rorx", "c4 e3 fb f0 c0 07"},
		{"EVEX map 1", "62 f1 75 48 ef c2"},
		{"EVEX map 3 with disp8 and imm8", "62 f3 75 48 25 44 24 01 96"},
	} {
		code := unhex(t, c.code)
		l, err := decode.Scan("amd64", code, 0)
		if err != nil || len(l.Insts) != 1 || int(l.Insts[0].Len) != len(code) {
			t.Errorf("%s: want one instruction of %d bytes, got %v %v", c.name, len(code), l.Insts, err)
		}
		// The same bytes cut short must be refused, never half read.
		for n := 1; n < len(code); n++ {
			if l, err := decode.Scan("amd64", code[:n], 0); err == nil && len(l.Insts) == 1 {
				t.Errorf("%s: %d of %d bytes read as one instruction", c.name, n, len(code))
			}
		}
	}
}

func TestAMD64Unknown(t *testing.T) {
	for name, code := range map[string]string{
		"invalid in 64-bit":        "06",
		"unknown two-byte":         "0f 04",
		"unknown 0F38":             "0f 38 ff c0",
		"unknown 0F3A":             "0f 3a ff c0 00",
		"unknown VEX opcode":       "c4 e2 7d ff c0",
		"VEX map 0":                "c4 e0 7d 58 c0",
		"EVEX map 5":               "62 f5 75 48 58 c2",
		"EVEX reserved bit":        "62 f9 75 48 ef c2",
		"REX before VEX":           "48 c5 f8 77",
		"group of one, other /r":   "8f c8",
		"C7 /7 that is not XBEGIN": "c7 f9 00 00 00 00",
		"JMPE":                     "0f b8 c1",
		"66 before a near call":    "66 e8 00 00 00 00",
		"prefixes without end":     strings.Repeat("66", 40),
		"longer than 15 bytes":     strings.Repeat("2e", 11) + "05 01 02 03 04",
	} {
		full := unhex(t, "90"+code)
		_, err := decode.Fields("amd64", full, 0)
		var u *decode.Unreadable
		if !errors.As(err, &u) || u.Off != 1 || len(u.Bytes) == 0 {
			t.Errorf("%s: want unreadable at offset 1, got %v", name, err)
		} else if !strings.Contains(u.Error(), "offset 0x1") {
			t.Errorf("message %q lacks the offset", u.Error())
		}
	}
}

func fields(t *testing.T, arch, code string, start uint64) []decode.Field {
	t.Helper()
	got, err := decode.Fields(arch, unhex(t, code), start)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAMD64Fields(t *testing.T) {
	const all = ^uint32(0)
	got := fields(t, "amd64", ""+
		"e8 00 01 00 00"+ //           00 call out
		"eb 00"+ //                    05 short jump: never a field
		"e9 f4 ff ff ff"+ //           07 jump back to the start: inside
		"0f 84 00 10 00 00"+ //        0c je out
		"48 8d 05 00 20 00 00"+ //     12 lea rip
		"48 c7 05 00 30 00 00 01 00 00 00"+ // 19 mov rip, imm32
		"c5 fd 6f 05 00 40 00 00"+ //  24 vmovdqa rip
		"64 4c 8b 34 25 f8 ff ff ff"+ // 2c load from thread storage
		"c7 f8 00 50 00 00", //        35 xbegin
		0x1000)
	want := []decode.Field{
		{Off: 1, Size: 4, Kind: decode.Call, Target: 0x1105, Mask: all},
		{Off: 0x0e, Size: 4, Kind: decode.Call, Target: 0x2012, Mask: all},
		{Off: 0x15, Size: 4, Kind: decode.Data, Target: 0x3019, Mask: all},
		{Off: 0x1c, Size: 4, Kind: decode.Data, Target: 0x4024, Mask: all},
		{Off: 0x28, Size: 4, Kind: decode.Data, Target: 0x502c, Mask: all},
		{Off: 0x31, Size: 4, Kind: decode.TLS, Target: ^uint64(7), Mask: all},
		{Off: 0x37, Size: 4, Kind: decode.Call, Target: 0x603b, Mask: all},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
	// A thread-local access inside a VEX instruction is one too.
	if got := fields(t, "amd64", "64 c5 fe 6f 04 25 f8 ff ff ff", 0); len(got) != 1 || got[0].Kind != decode.TLS {
		t.Errorf("VEX with FS: %+v", got)
	}
}

func words(w ...uint32) string {
	var b []byte
	for _, x := range w {
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return hex.EncodeToString(b)
}

func TestARM64Fields(t *testing.T) {
	got := fields(t, "arm64", words(
		0x94000400,             // 00 BL +0x1000
		0x14000000,             // 04 B to itself: inside
		0xb000001b, 0x9104037b, // 08 ADRP x27, +1 page; ADD x27, x27, #0x100
		0xb000001b, 0xf9400b60, // 10 ADRP, +1 page; LDR x0, [x27, #16]
		0xb000001b, 0x3dc00760, // 18 ADRP, +1 page; LDR q0, [x27, #16]
		0x10008000, // 20 ADR x0, +0x1000
		0x58008000, // 24 LDR x0, literal +0x1000
	), 0x10000)
	pair := func(off int32, target uint64) decode.Field {
		return decode.Field{Off: off, Size: 4, Kind: decode.Data, Target: target, Off2: off + 4, Mask: 0x60ffffe0, Mask2: 0x003ffc00}
	}
	want := []decode.Field{
		{Off: 0, Size: 4, Kind: decode.Call, Target: 0x11000, Mask: 0x03ffffff},
		pair(0x08, 0x11100),
		pair(0x10, 0x11010),
		pair(0x18, 0x11010),
		{Off: 0x20, Size: 4, Kind: decode.Data, Target: 0x11020, Mask: 0x60ffffe0},
		{Off: 0x24, Size: 4, Kind: decode.Data, Target: 0x11024, Mask: 0x00ffffe0},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
}

// Words after the last instruction that LDR literal loads are data, even when
// they look like a branch.
func TestARM64LiteralPool(t *testing.T) {
	for _, load := range []uint32{0x18000040, 0x58000040, 0x98000040, 0x1c000040, 0x5c000040, 0x9c000040} {
		code := words(load, 0xd65f03c0, 0x94000400, 0x94000400, 0x94000400, 0x94000400)
		l, err := decode.Scan("arm64", unhex(t, code), 0)
		if err != nil {
			t.Fatal(err)
		}
		size := map[uint32]int{0x18000040: 4, 0x58000040: 8, 0x98000040: 4, 0x1c000040: 4, 0x5c000040: 8, 0x9c000040: 16}[load]
		if len(l.Insts) != 6-size/4 {
			t.Errorf("load %#x: %d instructions, want %d", load, len(l.Insts), 6-size/4)
		}
	}
	// A prefetch loads nothing.
	if l, _ := decode.Scan("arm64", unhex(t, words(0xd8000040, 0xd503201f, 0xd503201f)), 0); len(l.Insts) != 3 {
		t.Errorf("prefetch: %d instructions", len(l.Insts))
	}
}

func TestARM64Unknown(t *testing.T) {
	for name, code := range map[string]string{
		"ADRP at the end":                 words(0xd503201f, 0x9000001b),
		"ADRP then another register":      words(0xd503201f, 0x9000001b, 0x91000000),
		"ADRP then not a use":             words(0xd503201f, 0x9000001b, 0xd503201f),
		"ADRP then a shifted ADD":         words(0xd503201f, 0x9000001b, 0x9140037b),
		"ADRP whose partner is a literal": words(0x18000040, 0x9000001b, 0x9100037b),
		"unallocated word":                words(0xd503201f, 0x00000001),
		"half a word":                     words(0xd503201f) + "1f20",
	} {
		_, err := decode.Fields("arm64", unhex(t, code), 0)
		var u *decode.Unreadable
		if !errors.As(err, &u) || u.Off != 4 {
			t.Errorf("%s: want unreadable at offset 4, got %v", name, err)
		}
	}
}

func TestUnknownArchitecture(t *testing.T) {
	if _, err := decode.Fields("riscv64", nil, 0); err == nil || !strings.Contains(err.Error(), "riscv64") {
		t.Errorf("got %v", err)
	}
}
