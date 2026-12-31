package gofp

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// withBombs adds section headers to a program. All of them point at one small stream that unpacks to size bytes.
func withBombs(t *testing.T, prog []byte, count int, size uint64) []byte {
	t.Helper()
	le := binary.LittleEndian
	var packed bytes.Buffer
	z := zlib.NewWriter(&packed)
	for range size >> 20 {
		if _, err := z.Write(make([]byte, 1<<20)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	pad := func(b []byte) []byte { return append(b, make([]byte, -len(b)&7)...) }
	d := pad(bytes.Clone(prog))
	at := len(d)
	d = le.AppendUint64(le.AppendUint64(le.AppendUint64(d, 1), size), 8) // the header says: zlib
	d = append(d, packed.Bytes()...)
	names := len(d)
	d = pad(append(d, "\x00.x\x00"...))
	table := len(d)
	header := func(typ uint32, flags uint64, off, n int) {
		d = le.AppendUint32(le.AppendUint32(d, 1), typ)
		for _, v := range []uint64{flags, 0, uint64(off), uint64(n), 0, 8, 0} {
			d = le.AppendUint64(d, v)
		}
	}
	d = append(d, make([]byte, 64)...)
	header(3, 0, names, 4)
	for range count {
		header(1, 0x801, at, 24+packed.Len()) // writable and compressed
	}
	le.PutUint64(d[40:], uint64(table))
	le.PutUint16(d[58:], 64)
	le.PutUint16(d[60:], uint16(count+2))
	le.PutUint16(d[62:], 1)
	return d
}

func openCost(t *testing.T, data []byte) uint64 {
	t.Helper()
	path := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	p, err := OpenProgram(path)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if p.types == 0 || p.text == 0 {
		t.Errorf("types %#x, text %#x", p.types, p.text)
	}
	return after.TotalAlloc - before.TotalAlloc
}

// Section headers are not needed to run a program, so anybody can write anything there. Found in review: a file of 2 MB
// took minutes and gigabytes.
func TestHostileSections(t *testing.T) {
	tc, o := lcLocal(t), opts{arch: "amd64", strip: true}
	_, path := tc.link(t, o, lcModule(t, map[string]string{"main.go": plainSrc}))
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	plain, hostile := openCost(t, good), openCost(t, withBombs(t, good, 4, 64<<20))
	if hostile > plain+16<<20 {
		t.Errorf("reading allocates %d MB, without the extra headers %d MB", hostile>>20, plain>>20)
	}
}
