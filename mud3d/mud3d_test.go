package mud3d

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func vectors(t testing.TB) (out struct {
	Hashes []struct{ Text, Hash string }
	Bad    []struct{ Name, Text, Error string }
}) {
	t.Helper()
	if err := json.Unmarshal(file(t, "behaviour.json"), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func file(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The refusals cairn's two libraries share.
func TestVectors(t *testing.T) {
	v := vectors(t)
	for _, h := range v.Hashes {
		if got := Hash([]byte(h.Text)); got != h.Hash {
			t.Errorf("hash %.20q: %s, want %s", h.Text, got, h.Hash)
		}
	}
	if len(v.Bad) != 31 {
		t.Errorf("%d bad files, expected 31", len(v.Bad))
	}
	for _, b := range v.Bad {
		for form, read := range map[string]func([]byte) error{
			"source":  func(s []byte) error { _, err := ParseSource(s); return err },
			"convert": func(s []byte) error { _, err := Convert(s); return err },
		} {
			if err := read([]byte(b.Text)); err == nil || err.Error() != b.Error {
				t.Errorf("%s (%s): %v, want %q", b.Name, form, err, b.Error)
			}
		}
	}
}

func sources(t testing.TB) map[string][]byte {
	out := map[string][]byte{"box": file(t, "box.mud3d"), "ship": file(t, "ship.mud3d")}
	if dir := os.Getenv("MUD3D_MODELS"); dir != "" {
		names, _ := filepath.Glob(filepath.Join(dir, "*.mud3d"))
		for _, n := range names {
			b, err := os.ReadFile(n)
			if err != nil {
				t.Fatal(err)
			}
			out[filepath.Base(n)] = b
		}
	}
	return out
}

// What a .m3b reads back as is what the source reads as. MUD3D_MODELS adds a folder of models.
func TestRoundTrip(t *testing.T) {
	for name, src := range sources(t) {
		want, err := ParseSource(src)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, err := Convert(src)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := Read(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the compiled model differs", name)
		}
		again, _ := Convert(src)
		if !bytes.Equal(again, b) || !IsBinary(b) || len(b) >= len(src) {
			t.Errorf("%s: %d bytes from %d", name, len(b), len(src))
		}
	}
}

func TestWideVerticesAndHalo(t *testing.T) {
	m, err := ParseSource(file(t, "ship.mud3d"))
	if err != nil {
		t.Fatal(err)
	}
	m.Vertices[0], m.Vertices[3], m.Vertices[6] = maxCoord, -maxCoord, 40000
	m.Halo = &Halo{12.5, Colour{1, 2, 3}}
	b, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("%v", err)
	}
	// the narrow form at its edges
	m.Vertices[0], m.Vertices[3], m.Vertices[6] = 32767, -32768, 32767
	b, _ = Encode(m)
	if got, err := Decode(b); err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("narrow: %v", err)
	}
	m.Faces[0].Slot = 999
	if _, err := Encode(m); err == nil {
		t.Error("a model with a bad index was written")
	}
}

// reseal makes the header agree with a changed body, so that the checks past it are reached.
func reseal(b []byte) []byte {
	if len(b) >= headerLen {
		binary.LittleEndian.PutUint32(b[12:], uint32(len(b)-headerLen))
		binary.LittleEndian.PutUint32(b[16:], crc32.ChecksumIEEE(b[headerLen:]))
	}
	return b
}

func consistent(t *testing.T, m *Model) {
	t.Helper()
	nv, nn := len(m.Vertices)/3, len(m.Normals)/3
	used := 0
	for _, f := range m.Faces {
		n := max(int(f.K), 1)
		slots := len(m.Slots)
		if f.K == 0 {
			slots = len(m.Glows)
		}
		if int(f.First) != used || used+n > len(m.Corners) || int(f.Slot) >= slots || int(f.Zone) >= len(m.Zones) || int(f.Normal) >= nn {
			t.Fatalf("inconsistent face %+v", f)
		}
		used += n
	}
	for _, c := range m.Corners {
		if int(c) >= nv {
			t.Fatal("corner out of range")
		}
	}
	faces := 0
	for _, n := range m.Tree {
		faces += max(0, int(n.Items))
	}
	if faces != len(m.Faces) {
		t.Fatal("tree")
	}
}

func TestDamaged(t *testing.T) {
	good, err := Convert(file(t, "ship.mud3d"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range good {
		if _, err := Decode(good[:i]); err == nil {
			t.Fatalf("cut at %d accepted", i)
		}
		flipped := bytes.Clone(good)
		flipped[i] ^= 0x40
		if _, err := Decode(flipped); err == nil {
			t.Fatalf("changed byte %d accepted", i)
		}
		// past the checksum: anything accepted must still be a consistent model
		if i >= headerLen {
			for _, v := range []byte{0, 1, 0x7f, 0x80, 0xff} {
				c := bytes.Clone(good)
				c[i] = v
				if m, err := Decode(reseal(c)); err == nil {
					consistent(t, m)
				} else if !strings.HasPrefix(err.Error(), "mud3d:") || err.Error() == "mud3d: the model cannot be read" {
					t.Fatalf("byte %d = %d: %v", i, v, err)
				}
			}
		}
	}
	if _, err := Decode(reseal(append(bytes.Clone(good), 0))); err == nil {
		t.Error("trailing bytes accepted")
	}
	if _, err := Decode(append(bytes.Clone(good), make([]byte, MaxBytes)...)); err == nil {
		t.Error("too large accepted")
	}
}

func FuzzDecode(f *testing.F) {
	for _, src := range sources(f) {
		b, err := Convert(src)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, in := range [][]byte{b, reseal(bytes.Clone(b))} {
			m, err := Decode(in)
			if err != nil {
				if !strings.HasPrefix(err.Error(), "mud3d:") || err.Error() == "mud3d: the model cannot be read" {
					t.Fatal(err)
				}
				continue
			}
			consistent(t, m)
		}
	})
}

func FuzzParseSource(f *testing.F) {
	for _, b := range vectors(f).Bad {
		f.Add([]byte(b.Text))
	}
	f.Add(file(f, "box.mud3d"))
	f.Add(file(f, "ship.mud3d"))
	f.Fuzz(func(t *testing.T, text []byte) {
		// the JSON reader accepts exactly what encoding/json does (but not endless nesting)
		_, err := readJSON(text)
		if valid := json.Valid(text); err == nil && !valid {
			t.Fatalf("accepted bad JSON %q", text)
		} else if err != nil && valid && bytes.Count(text, []byte("["))+bytes.Count(text, []byte("{")) < maxDepth {
			t.Fatalf("refused good JSON %q", text)
		}
		m, err := ParseSource(text)
		if err != nil {
			if !strings.HasPrefix(err.Error(), "mud3d:") || err.Error() == "mud3d: the model cannot be read" {
				t.Fatalf("%v on %q", err, text)
			}
			return
		}
		consistent(t, m)
		// whatever parses compiles, and reads back the same
		b, err := Encode(m)
		if err != nil {
			if len(text) < MaxBytes/2 {
				t.Fatalf("does not compile: %v: %q", err, text)
			}
			return
		}
		got, err := Decode(b)
		if err != nil || !reflect.DeepEqual(got, m) {
			t.Fatalf("differs: %v: %q", err, text)
		}
	})
}
