package decode_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"fixcheck/internal/decode"
)

// FuzzScan: any bytes give either an *Unreadable or instructions that cover
// the code from start to end, each one moving forward, with every field inside.
func FuzzScan(f *testing.F) {
	for _, seed := range []string{
		"", "e800000000c3", "c4e3750fc20462f3754825442401 96", "48b8010203040506070848c7050000000001000000",
		"646766f0f2488b0425f8ffffff", "1b000090 7b030091 40000058", "0040009400000090000040f9",
	} {
		f.Add(unhex(f, seed), uint64(0x401000))
	}
	f.Fuzz(func(t *testing.T, code []byte, start uint64) {
		for _, arch := range []string{"amd64", "arm64"} {
			l, err := decode.Scan(arch, code, start)
			if err != nil {
				var u *decode.Unreadable
				if !errors.As(err, &u) || u.Off < 0 || u.Off >= len(code) {
					t.Fatalf("%s: bad error %v", arch, err)
				}
				continue
			}
			next := 0
			for _, in := range l.Insts {
				// arm64 skips literal pools; amd64 leaves no gap.
				if in.Len == 0 || int(in.Off) < next || arch == "amd64" && int(in.Off) != next {
					t.Fatalf("%s: instruction %+v after offset %d", arch, in, next)
				}
				next = int(in.Off) + int(in.Len)
			}
			if next > len(code) || arch == "amd64" && next != len(code) {
				t.Fatalf("%s: ended at %d of %d", arch, next, len(code))
			}
			last := int32(-1)
			for _, r := range l.Refs {
				if r.Off < last || int(r.Off)+int(r.Size) > len(code) || int(r.Off2)+4 > len(code) && r.Off2 != 0 {
					t.Fatalf("%s: field %+v outside the code or out of order", arch, r)
				}
				last = r.Off
				_ = binary.LittleEndian.Uint32(code[r.Off:])
			}
		}
	})
}
