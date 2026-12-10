package m3b

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"strings"
	"testing"
)

func recipe(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../mud3de/testdata/dderidex.mud3de")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func art(n int) []byte {
	return []byte(`{"format":1,"viewBox":[0,0,800,600],"layers":[` + strings.Repeat(`{"id":"hull","svg":"<path d=\"M0 0L10 10Z\"/>"},`, n) + `{"id":"end","svg":""}]}`)
}

func sample(t *testing.T) ([]byte, Input) {
	t.Helper()
	in := Input{Recipe: recipe(t), Alt: "a warbird seen from the side", Thumbnail: []byte("\x89PNG\r\n\x1a\nthumb"),
		Views: []View{{ID: "side", Heading: 90, Elevation: 0, Width: 800, Height: 600, Art: art(40)},
			{ID: "top", Heading: 90, Elevation: 90, Width: 800, Height: 600, Art: art(10)},
			{ID: "front", Heading: 0, Elevation: 0, Palette: "karath", Width: 800, Height: 600, Locked: true, Art: art(5)}},
		Bake: &Bake{Tool: "test", Level: 2, Size: 800, SourceSHA256: sum(recipe(t))}}
	b, err := Write(in)
	if err != nil {
		t.Fatal(err)
	}
	return b, in
}

func TestRoundTrip(t *testing.T) {
	b, in := sample(t)
	if !IsContainer(b) {
		t.Fatal("no magic")
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Check(); err != nil {
		t.Fatal(err)
	}
	m := f.Manifest
	if m.Format != "m3b" || m.Version != 1 || m.Name != "dderidex" || m.Kind != "solid" || len(m.Zones) == 0 || len(m.Levels) != 4 || m.Alt != in.Alt {
		t.Fatalf("manifest %+v", m)
	}
	rec, err := f.Recipe()
	if err != nil || !bytes.Equal(rec, in.Recipe) {
		t.Fatalf("recipe: %v", err)
	}
	for _, v := range in.Views {
		got, err := f.View(v.ID)
		if err != nil || !bytes.Equal(got, v.Art) {
			t.Fatalf("view %s: %v", v.ID, err)
		}
	}
	if th, _ := f.Thumbnail(); !bytes.Equal(th, in.Thumbnail) {
		t.Error("thumbnail")
	}
	if len(f.Views()) != 3 || !f.Views()[2].Locked || f.Views()[2].Palette != "karath" {
		t.Errorf("views %+v", f.Views())
	}
	// the repeated art compresses; the file is smaller than its parts
	nm := in
	nm.NoMesh = true
	plain, _ := Write(nm)
	pf, err := Parse(plain)
	if err != nil {
		t.Fatal(err)
	}
	if pf.Size >= len(in.Recipe)+len(art(40))+len(art(10))+len(art(5)) {
		t.Errorf("%d bytes: nothing was compressed", pf.Size)
	}
	// the same input gives the same bytes
	again, _ := Write(in)
	if !bytes.Equal(again, b) {
		t.Error("two writes of the same input differ")
	}
}

func TestNearest(t *testing.T) {
	b, _ := sample(t)
	f, _ := Parse(b)
	for _, c := range []struct {
		h, e    float64
		palette string
		want    string
	}{{80, 5, "", "side"}, {100, 70, "", "top"}, {350, 0, "", "side"}, {0, 0, "karath", "front"}, {275, 10, "", "side"}} {
		got, ok := f.Nearest(c.h, c.e, c.palette)
		if !ok || got.Name != c.want {
			t.Errorf("Nearest(%v, %v, %q) = %q, want %q", c.h, c.e, c.palette, got.Name, c.want)
		}
	}
	if _, ok := (&File{}).Nearest(0, 0, ""); ok {
		t.Error("a file with no view has no nearest one")
	}
}

// reseal makes a damaged file look whole again (the manifest's checksum and the hash of the file), so that the checks
// behind the hash are tried.
func reseal(b []byte, edit func(m *Manifest)) []byte {
	mlen := int(binary.LittleEndian.Uint32(b[12:]))
	var m Manifest
	json.Unmarshal(b[headerLen:headerLen+mlen], &m)
	edit(&m)
	mb, _ := json.Marshal(m)
	blob := b[headerLen+mlen : len(b)-32]
	var out bytes.Buffer
	out.Write(b[:12])
	var h [8]byte
	binary.LittleEndian.PutUint32(h[0:], uint32(len(mb)))
	binary.LittleEndian.PutUint32(h[4:], crc32.ChecksumIEEE(mb))
	out.Write(h[:])
	out.Write(mb)
	out.Write(blob)
	s := sha256.Sum256(out.Bytes())
	out.Write(s[:])
	return out.Bytes()
}

func TestRefusals(t *testing.T) {
	good, _ := sample(t)
	flip := func(i int) []byte { c := bytes.Clone(good); c[i] ^= 0x40; return c }
	for name, b := range map[string][]byte{
		"empty": nil, "text": []byte("not a model"), "truncated": good[:len(good)/2], "no hash": good[:len(good)-1],
		"magic": flip(2), "flipped manifest": flip(headerLen + 5), "flipped data": flip(len(good) - 100), "extra": append(bytes.Clone(good), 0),
	} {
		if _, err := Parse(b); err == nil || !strings.HasPrefix(err.Error(), "m3b:") {
			t.Errorf("%s: %v", name, err)
		}
	}
	bumped := bytes.Clone(good)
	bumped[8] = 2
	if _, err := Parse(reseal(bumped, func(*Manifest) {})); err == nil {
		t.Error("a later version was read")
	}
	for name, edit := range map[string]func(m *Manifest){
		"past the end": func(m *Manifest) { m.Sections[1].Length = 1 << 30 },
		"two recipes":  func(m *Manifest) { m.Sections[1].Kind = KindRecipe },
		"no sections":  func(m *Manifest) { m.Sections = nil },
		"codec":        func(m *Manifest) { m.Sections[0].Codec = "lzma" },
		"huge":         func(m *Manifest) { m.Sections[1].Raw = MaxSection + 1 },
		"format":       func(m *Manifest) { m.Format = "m3d" },
	} {
		if _, err := Parse(reseal(good, edit)); err == nil || !strings.HasPrefix(err.Error(), "m3b:") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a section that does not match its hash is refused when it is opened
	f, err := Parse(reseal(good, func(m *Manifest) { m.Sections[1].SHA256 = strings.Repeat("0", 64) }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Open(1); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("open: %v", err)
	}
	if err := f.Check(); err == nil {
		t.Error("Check passed a damaged section")
	}
}

func TestWriteRefusals(t *testing.T) {
	r := recipe(t)
	for name, in := range map[string]Input{
		"no recipe":     {},
		"not a model":   {Recipe: []byte(`{"nonsense":1}`)},
		"unnamed view":  {Recipe: r, Views: []View{{Art: art(1)}}},
		"empty view":    {Recipe: r, Views: []View{{ID: "side"}}},
		"two views":     {Recipe: r, Views: []View{{ID: "a", Art: art(1)}, {ID: "a", Art: art(1)}}},
		"empty map":     {Recipe: r, Maps: []Map{{Path: "x.webp"}}},
		"too many maps": {Recipe: r, Maps: make([]Map, MaxMaps+1)},
	} {
		if _, err := Write(in); err == nil || !strings.HasPrefix(err.Error(), "m3b:") && !strings.HasPrefix(err.Error(), "mud3de:") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	good, _ := Write(Input{Recipe: func() []byte { b, _ := os.ReadFile("../mud3de/testdata/dderidex.mud3de"); return b }(), Views: []View{{ID: "side", Art: art(2)}}})
	f.Add(good)
	f.Add([]byte("\x89M3E\r\n\x1a\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if fl, err := Parse(b); err == nil {
			fl.Check()
			for i := range fl.Manifest.Sections {
				fl.Open(i)
			}
		}
	})
}

// A view whose heading and elevation are the ones asked for is the nearest, not the farthest.
func TestNearestExact(t *testing.T) {
	vs := []Section{{Kind: KindView, Name: "side", Heading: 90}, {Kind: KindView, Name: "top", Heading: 90, Elevation: 90},
		{Kind: KindView, Name: "front"}, {Kind: KindView, Name: "tq", Heading: 38, Elevation: 22}}
	f := &File{Manifest: Manifest{Sections: vs}}
	for _, c := range []struct {
		h, e float64
		want string
	}{{90, 0, "side"}, {0, 0, "front"}, {90, 90, "top"}, {38, 22, "tq"}, {350, 0, "front"}} {
		if got, _ := f.Nearest(c.h, c.e, ""); got.Name != c.want {
			t.Errorf("Nearest(%v, %v) = %q, want %q", c.h, c.e, got.Name, c.want)
		}
	}
}
