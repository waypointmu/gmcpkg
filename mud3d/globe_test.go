package mud3d

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// globeSource is a version 2 model that is only a globe: no faces at all.
func globeSource(cells []byte, extra string) []byte {
	return []byte(fmt.Sprintf(`{"mud3d":2,"kind":"globe","name":"ball","title":"Ball","q":1,"radius":10,"halo":[10,"#80c0ff"],`+
		`"slots":{"sea":["#80a0ff","#3060c0","#103060"],"land":["#a0d080","#608040","#304020"],"cloud":["#ffffff","#e0e0e0","#808080"],"ring":["#e0d0b0","#b0a080","#605040"]},`+
		`"globe":{"r":10,"rings":4,"seg":8,"cells":"%s","tilt":15%s}}`, deflate(cells), extra))
}

func someCells() []byte {
	c := make([]byte, 32)
	for i := range c {
		c[i] = byte(i % 2)
	}
	return c
}

func TestGlobeRoundTrip(t *testing.T) {
	extra := `,"squash":0.1,"smooth":0.8,"warp":0.25,"limb":0.5,"light":[30,40],` +
		`"clouds":{"slot":"cloud","rings":2,"seg":4,"cells":"` + deflate([]byte{0, 90, 200, 255, 1, 2, 3, 4}) + `"},` +
		`"ring":{"inner":1.3,"outer":2.2,"slot":"ring","bands":"` + base64.StdEncoding.EncodeToString([]byte{255, 0, 128}) + `"}`
	src := globeSource(someCells(), extra)
	m, err := ParseSource(src)
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != 2 || m.Kind != "globe" || m.Globe == nil || len(m.Vertices) != 0 || len(m.Faces) != 0 || len(m.Zones) != 0 {
		t.Fatalf("%+v", m)
	}
	g := m.Globe
	if g.Rings != 4 || g.Seg != 8 || g.Squash != 0.1 || g.Light[1] != 40 || g.Clouds.Slot != 2 || g.Ring.Slot != 3 || !bytes.Equal(g.Ring.Bands, []byte{255, 0, 128}) {
		t.Fatalf("%+v", g)
	}
	b, err := Convert(src)
	if err != nil {
		t.Fatal(err)
	}
	if b[8] != 2 {
		t.Errorf("version %d", b[8])
	}
	got, err := Read(b)
	if err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("%v", err)
	}
	if again, _ := Convert(src); !bytes.Equal(again, b) {
		t.Error("the same source gave other bytes")
	}
}

func TestGlobeRefused(t *testing.T) {
	for name, src := range map[string]string{
		"cell past the slots": string(globeSource(append(someCells()[:31:31], 9), "")),
		"short grid":          string(globeSource(someCells()[:30], "")),
		"bad radius":          strings.Replace(string(globeSource(someCells(), "")), `"r":10`, `"r":0`, 1),
		"bad squash":          string(globeSource(someCells(), `,"squash":0.9`)),
		"bad base64":          strings.Replace(string(globeSource(someCells(), "")), `"cells":"`, `"cells":"!!`, 1),
		"unknown kind":        strings.Replace(string(globeSource(someCells(), "")), `"globe","name"`, `"cube","name"`, 1),
		"ring in a hole":      string(globeSource(someCells(), `,"ring":{"inner":2,"outer":1.5,"slot":"ring"}`)),
		"cloud slot unknown":  string(globeSource(someCells(), `,"clouds":{"slot":"nope","rings":1,"seg":1,"cells":"`+deflate([]byte{1})+`"}`)),
		"no section no faces": `{"mud3d":2,"q":1,"slots":{"a":["#000000","#111111","#222222"]}}`,
	} {
		if _, err := ParseSource([]byte(src)); err == nil || !strings.HasPrefix(err.Error(), "mud3d:") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// an inflate bomb: more bytes than the grid holds
	bomb := string(globeSource(bytes.Repeat([]byte{0}, 4000), ""))
	if _, err := ParseSource([]byte(bomb)); err == nil {
		t.Error("a grid of the wrong size was taken")
	}
}

// A version 1 file ignores the globe, as it ignores any key it does not know: its readers do.
func TestGlobeIgnoredInVersionOne(t *testing.T) {
	box := string(file(t, "box.mud3d"))
	withGlobe := strings.Replace(box, `{"mud3d":1,`, `{"mud3d":1,"globe":{"r":1},`, 1)
	m, err := ParseSource([]byte(withGlobe))
	if err != nil || m.Globe != nil || m.Format != 1 {
		t.Fatalf("%v %+v", err, m)
	}
	b, _ := Encode(m)
	if b[8] != 1 {
		t.Errorf("a version 1 model compiled as version %d", b[8])
	}
}

// A model with a globe and faces: both are kept.
func TestGlobePlusSolids(t *testing.T) {
	box := string(file(t, "box.mud3d"))
	src := strings.Replace(box, `{"mud3d":1,`, fmt.Sprintf(`{"mud3d":2,"globe":{"r":5,"rings":1,"seg":2,"cells":"%s"},`, deflate([]byte{0, 1})), 1)
	m, err := ParseSource([]byte(src))
	if err != nil || m.Globe == nil || len(m.Faces) == 0 {
		t.Fatalf("%v", err)
	}
	b, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(b); err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("%v", err)
	}
}

func TestGlobeDamaged(t *testing.T) {
	good, err := Convert(globeSource(someCells(), `,"ring":{"inner":1.3,"outer":2.2,"slot":"ring"}`))
	if err != nil {
		t.Fatal(err)
	}
	for i := range good {
		if _, err := Decode(good[:i]); err == nil {
			t.Fatalf("cut at %d accepted", i)
		}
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
}

func TestShading(t *testing.T) {
	box := string(file(t, "box.mud3d"))
	src := strings.Replace(box, `{"mud3d":1,`, `{"mud3d":2,"shading":{"smooth":["hull"],"crease":40},`, 1)
	m, err := ParseSource([]byte(src))
	if err != nil || m.Shading == nil || m.Shading.All || len(m.Shading.Zones) != 1 || m.Shading.Crease != 40 || !m.SmoothZone(0) || m.SmoothZone(1) {
		t.Fatalf("%v %+v", err, m.Shading)
	}
	b, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(b); err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("%v", err)
	}
	all := strings.Replace(box, `{"mud3d":1,`, `{"mud3d":2,"shading":{"smooth":"all"},`, 1)
	if m, err := ParseSource([]byte(all)); err != nil || !m.Shading.All || m.Shading.Crease != 50 || !m.SmoothZone(1) {
		t.Fatalf("%v", err)
	}
	for name, bad := range map[string]string{
		"unknown zone": `"shading":{"smooth":["nope"]}`, "empty": `"shading":{"smooth":[]}`, "bad word": `"shading":{"smooth":"some"}`,
		"crease": `"shading":{"smooth":"all","crease":0}`, "not an object": `"shading":3`} {
		if _, err := ParseSource([]byte(strings.Replace(box, `{"mud3d":1,`, `{"mud3d":2,`+bad+`,`, 1))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// version 1 ignores it, as it ignores any key it does not know
	if m, err := ParseSource([]byte(strings.Replace(box, `{"mud3d":1,`, `{"mud3d":1,"shading":{"smooth":"all"},`, 1))); err != nil || m.Shading != nil {
		t.Errorf("version 1: %v", err)
	}
}

func vortexSource(extra string) []byte {
	return []byte(`{"mud3d":2,"kind":"vortex","name":"v","title":"V","q":1,` +
		`"slots":{"a":["#ffffff","#8080ff","#202080"],"b":["#ffffff","#ff8080","#802020"]},` +
		`"vortex":{"r":50,"arms":3,"twist":4,"funnel":0.5,"ramp":[[0,"a"],[1,"b"]],` +
		`"ring":{"slot":"a","at":0.5,"width":0.1,"strength":0.9,"zone":"shockwave"},"flash":{"slot":"b","strength":0.7,"zone":"flash"}` + extra + `}}`)
}

func TestVortexRoundTrip(t *testing.T) {
	src := vortexSource(`,"core":{"slot":"a","size":0.2,"strength":1}`)
	m, err := ParseSource(src)
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != "vortex" || m.Vortex == nil || m.Vortex.Arms != 3 || len(m.Vortex.Stops) != 2 || !reflect.DeepEqual(m.Zones, []string{"flash", "shockwave"}) {
		t.Fatalf("%+v %v", m.Vortex, m.Zones)
	}
	b, err := Convert(src)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Read(b)
	if err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("%v", err)
	}
	for name, bad := range map[string]string{
		"stops out of order": strings.Replace(string(src), `[[0,"a"],[1,"b"]]`, `[[0.5,"a"],[0.2,"b"]]`, 1),
		"one stop":           strings.Replace(string(src), `[[0,"a"],[1,"b"]]`, `[[0,"a"]]`, 1),
		"unknown slot":       strings.Replace(string(src), `[1,"b"]`, `[1,"zz"]`, 1),
		"too many arms":      strings.Replace(string(src), `"arms":3`, `"arms":99`, 1),
		"no radius":          strings.Replace(string(src), `"r":50,`, ``, 1),
	} {
		if _, err := ParseSource([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for i := range b {
		if _, err := Decode(b[:i]); err == nil {
			t.Fatalf("cut at %d accepted", i)
		}
		if i >= headerLen {
			c := bytes.Clone(b)
			c[i] ^= 0x55
			if m, err := Decode(reseal(c)); err == nil {
				consistent(t, m)
			} else if !strings.HasPrefix(err.Error(), "mud3d:") || err.Error() == "mud3d: the model cannot be read" {
				t.Fatalf("byte %d: %v", i, err)
			}
		}
	}
}

func TestFieldAndSprite(t *testing.T) {
	field := []byte(`{"mud3d":2,"kind":"field","name":"f","title":"F","q":1,"slots":{"a":["#ffffff","#888888","#222222"],"b":["#ffffff","#884444","#222222"]},` +
		`"field":{"shape":"ring","count":200,"seed":5,"r":60,"inner":0.4,"thickness":0.1,"size":[1,4],"slots":["a","b"]}}`)
	m, err := ParseSource(field)
	if err != nil || m.Field == nil || m.Field.Count != 200 || len(m.Field.Slots) != 2 || m.Field.Seed != 5 {
		t.Fatalf("%v %+v", err, m.Field)
	}
	b, err := Convert(field)
	if err != nil || len(b) > 1200 {
		t.Fatalf("%v: %d bytes for two hundred rocks", err, len(b))
	}
	if got, err := Read(b); err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("%v", err)
	}
	for name, bad := range map[string]string{"shape": `"shape":"ring"`, "count": `"count":200`, "size order": `"size":[1,4]`, "slot": `["a","b"]`} {
		repl := map[string]string{"shape": `"shape":"cone"`, "count": `"count":99999`, "size order": `"size":[4,1]`, "slot": `["a","zz"]`}[name]
		if _, err := ParseSource([]byte(strings.Replace(string(field), bad, repl, 1))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	cells := make([]byte, 2*4*4)
	for i := range cells {
		cells[i] = SpriteClear
	}
	cells[5], cells[20] = 0, 1
	sprite := []byte(fmt.Sprintf(`{"mud3d":2,"kind":"sprite","name":"s","title":"S","q":1,"slots":{"a":["#ffffff","#888888","#222222"],"b":["#ffffff","#884444","#222222"]},`+
		`"sprite":{"w":4,"h":4,"frames":2,"size":5,"cells":"%s","zones":["lit"]}}`, deflate(cells)))
	sm, err := ParseSource(sprite)
	if err != nil || sm.Sprite == nil || !reflect.DeepEqual(sm.Zones, []string{"lit"}) {
		t.Fatalf("%v", err)
	}
	sb, err := Convert(sprite)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Read(sb); err != nil || !reflect.DeepEqual(got, sm) {
		t.Fatalf("%v", err)
	}
	for name, bad := range map[string]string{
		"slot past": strings.Replace(string(sprite), `"zones":["lit"]`, `"zones":["lit","x"]`, 1),
		"no zones":  strings.Replace(string(sprite), `,"zones":["lit"]`, ``, 1),
		"too big":   strings.Replace(string(sprite), `"w":4`, `"w":400`, 1),
	} {
		if _, err := ParseSource([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for i := range sb {
		if _, err := Decode(sb[:i]); err == nil {
			t.Fatalf("cut at %d accepted", i)
		}
	}
}
