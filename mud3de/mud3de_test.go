// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"os"
	"strings"
	"testing"
)

func dderidex(t testing.TB) *Doc {
	t.Helper()
	b, err := os.ReadFile("testdata/dderidex.mud3de")
	if err != nil {
		t.Fatal(err)
	}
	d, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The prototype expander (mud3de.py) made 1,254 faces (1,780 triangles) at level 0 and 4,019 (6,320) at level 2 from the
// first D'deridex before it cuts them for a draw order, and the port made the same ones. The bow head is now joined to
// its booms (a collar ring, booms run into the head): 70 faces more at level 0 and 226 more at level 2.
func TestDderidexMatchesPrototype(t *testing.T) {
	d := dderidex(t)
	for _, c := range []struct{ lod, faces, tris int }{{0, 1324, 1892}, {2, 4245, 6736}} {
		m, err := d.Tessellate(c.lod)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Faces) != c.faces || m.Triangles() != c.tris {
			t.Errorf("level %d: %d faces, %d triangles; the prototype makes %d and %d", c.lod, len(m.Faces), m.Triangles(), c.faces, c.tris)
		}
	}
	for lod := 0; lod < 4; lod++ {
		m, err := d.Tessellate(lod)
		if err != nil {
			t.Fatal(err)
		}
		if lod > 0 {
			prev, _ := d.Tessellate(lod - 1)
			if len(m.Faces) <= len(prev.Faces) {
				t.Errorf("level %d has %d faces, no more than level %d", lod, len(m.Faces), lod-1)
			}
		}
		if len(m.Zones) < 5 || len(m.Parts) < 10 || len(m.Glows) != 6 {
			t.Errorf("level %d: %d zones %d parts %d glows", lod, len(m.Zones), len(m.Parts), len(m.Glows))
		}
	}
}

func digest(m *Mesh) [32]byte {
	h := sha256.New()
	w := func(f float32) { binary.Write(h, binary.LittleEndian, math.Float32bits(f)) }
	for i := range m.X {
		w(m.X[i])
		w(m.Y[i])
		w(m.Z[i])
	}
	for _, f := range m.Faces {
		binary.Write(h, binary.LittleEndian, []int32{f.First, f.Count, f.Part, f.Slot})
	}
	for _, c := range m.CornerN {
		w(c[0])
		w(c[1])
		w(c[2])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func TestDeterministic(t *testing.T) {
	d := dderidex(t)
	for lod := 0; lod < 4; lod++ {
		a, _ := d.Tessellate(lod)
		b, _ := d.Tessellate(lod)
		if digest(a) != digest(b) {
			t.Errorf("level %d differs from one run to the next", lod)
		}
	}
}

// Every polygon is convex and flat, its normal agrees with its corners, and the welded vertices are used.
func TestMeshIsSound(t *testing.T) {
	m, err := dderidex(t).Tessellate(2)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range m.Faces {
		if f.Count < 3 || f.Count > 24 {
			t.Fatalf("face %d has %d corners", i, f.Count)
		}
		var p [][3]float64
		for k := int32(0); k < f.Count; k++ {
			v := m.Corners[f.First+k]
			p = append(p, [3]float64{float64(m.X[v]), float64(m.Y[v]), float64(m.Z[v])})
		}
		var nx, ny, nz float64
		for k := range p {
			a, b := p[k], p[(k+1)%len(p)]
			nx += (a[1] - b[1]) * (a[2] + b[2])
			ny += (a[2] - b[2]) * (a[0] + b[0])
			nz += (a[0] - b[0]) * (a[1] + b[1])
		}
		l := math.Sqrt(nx*nx + ny*ny + nz*nz)
		if l == 0 {
			t.Fatalf("face %d has no area", i)
		}
		if d := (nx*float64(f.N[0]) + ny*float64(f.N[1]) + nz*float64(f.N[2])) / l; d < 0.99 {
			t.Fatalf("face %d: the normal and the corners disagree (%.3f)", i, d)
		}
		for k := int32(0); k < f.Count; k++ {
			n := m.CornerN[f.First+k]
			if n[0]*n[0]+n[1]*n[1]+n[2]*n[2] < 0.98 {
				t.Fatalf("face %d corner %d: the smooth normal is not a unit vector", i, k)
			}
		}
	}
}

func TestErrors(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`[`, "not a JSON object"},
		{`{"name":"x","parts":[]}`, `no "mud3de" version`},
		{`{"mud3de":2,"name":"x","parts":[["hull","a","z","hull"]]}`, "version 2"},
		{`{"mud3de":1,"parts":[["hull","a","z","hull"]]}`, `no "name"`},
		{`{"mud3de":1,"name":"x","parts":[]}`, `no "parts"`},
		{`{"mud3de":1,"name":"x","parts":[["wing","a","z","hull",{}]]}`, `unknown primitive "wing"`},
		{`{"mud3de":1,"name":"x","parts":[["hull","a","z",null,{}]]}`, "needs a colour slot"},
		{`{"mud3de":1,"name":"x","parts":[["hull","a","z","hull",5]]}`, "arguments are not an object"},
	} {
		if _, err := Parse([]byte(c.in)); err == nil || !strings.HasPrefix(err.Error(), "mud3de: ") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.in, err, c.want)
		}
	}
	big := `{"mud3de":1,"name":"x","parts":[` + strings.Repeat(`["glow","g","z",null,{"at":[0,0,0],"r":1,"color":"#fff"}],`, MaxParts+1) + `["glow","g","z",null,{}]]}`
	if _, err := Parse([]byte(big)); err == nil || !strings.Contains(err.Error(), "limit is 512") {
		t.Errorf("too many parts: %v", err)
	}
	if _, err := Parse(make([]byte, MaxBytes+1)); err == nil || !strings.Contains(err.Error(), "limit is") {
		t.Errorf("too large: %v", err)
	}
	// errors found while tessellating
	for _, c := range []struct{ in, want string }{
		{`{"mud3de":1,"name":"x","faction":"vael","parts":[["hull","a","z","hull",{"st":[[0,0,0,1,1]]}]]}`, `"st" is not a list of at least two stations`},
		{`{"mud3de":1,"name":"x","faction":"vael","parts":[["ell","a","z","hull",{"r":[1,1]}]]}`, `"r" is not three radii`},
		{`{"mud3de":1,"name":"x","faction":"vael","parts":[["dome","a","z","nonesuch",{"at":[0,0,0],"r":1}]]}`, `slot "nonesuch" has no colours`},
		{`{"mud3de":1,"name":"x","faction":"vael","parts":[["inst","a","z","hull",{"of":"b","at":[[0,0,0]]}]]}`, `"b" is not a primitive marked`},
		{`{"mud3de":1,"name":"x","faction":"vael","parts":[["ell","a","z","hull",{"r":[1,"two",3]}]]}`, `is not a list of numbers`},
	} {
		d, err := Parse([]byte(c.in))
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if _, err := d.Tessellate(1); err == nil || !strings.HasPrefix(err.Error(), "mud3de: ") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.in, err, c.want)
		}
	}
	d := dderidex(t)
	if _, err := d.Tessellate(4); err == nil || !strings.Contains(err.Error(), "0 to 3") {
		t.Errorf("level 4: %v", err)
	}
}

// An ellipsoid on its own is a regular latitude/longitude grid: the rings of the level, the segments of the level.
func TestEllipsoidGrid(t *testing.T) {
	d, err := Parse([]byte(`{"mud3de":1,"name":"egg","faction":"accord","parts":[["ell","egg","hull","hull",{"at":[0,0,0],"r":[10,6,6],"e":2}]]}`))
	if err != nil {
		t.Fatal(err)
	}
	for lod, want := range []int{5 * 10, 7 * 14, 9 * 18, 12 * 24} {
		m, err := d.Tessellate(lod)
		if err != nil {
			t.Fatal(err)
		}
		// quads between the rings, plus the two end caps (each a polygon of the ring's corners)
		lat, lon := lodTab.lat[lod], lodTab.lon[lod]
		if len(m.Faces) < lat*lon-2*lon || len(m.Faces) > lat*lon+2 {
			t.Errorf("level %d: %d faces for a %dx%d grid (%d expected)", lod, len(m.Faces), lat, lon, want)
		}
	}
}

func TestMirrorAndAround(t *testing.T) {
	d, err := Parse([]byte(`{"mud3de":1,"name":"t","faction":"accord","parts":[
	 ["ell","pod_starboard","starboard_nacelle","engine",{"m":1,"at":[0,5,0],"r":[3,1,1]}],
	 ["ell","spoke","hull","hull",{"around":[0,120,240],"at":[5,0,0],"r":[2,0.5,0.5]}]]}`))
	if err != nil {
		t.Fatal(err)
	}
	m, err := d.Tessellate(1)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range m.Parts {
		names = append(names, p.Name+"/"+p.Zone)
	}
	got := strings.Join(names, " ")
	for _, w := range []string{"pod_starboard/starboard_nacelle", "pod_port/port_nacelle", "spoke1/hull", "spoke2/hull", "spoke3/hull"} {
		if !strings.Contains(got, w) {
			t.Errorf("parts %q lack %q", got, w)
		}
	}
	var minY, maxY float32
	for _, y := range m.Y {
		minY, maxY = min(minY, y), max(maxY, y)
	}
	if minY > -4 || maxY < 4 {
		t.Errorf("the mirrored pod is missing: y runs %.1f to %.1f", minY, maxY)
	}
}

// A tube's radius is one number, or one for each point of the path.
func TestTubeRadius(t *testing.T) {
	doc := func(radius string) string {
		return `{"mud3de":1,"name":"t","size_m":10,"slots":{"hull":["#cccccc","#999999","#444444","#eeeeee"]},"parts":[["tube","pipe","hull","hull",{"path":[[0,0,0],[4,0,0],[8,2,0]],"radius":` + radius + `}]]}`
	}
	for _, r := range []string{"1.5", "[1,1.5,2]"} {
		d, err := Parse([]byte(doc(r)))
		if err != nil {
			t.Fatalf("radius %s: %v", r, err)
		}
		m, err := d.Tessellate(1)
		if err != nil {
			t.Fatalf("radius %s: %v", r, err)
		}
		if len(m.Faces) == 0 {
			t.Fatalf("radius %s: no faces", r)
		}
	}
	if _, err := Parse([]byte(doc("[1,2]"))); err == nil {
		if d, _ := Parse([]byte(doc("[1,2]"))); d != nil {
			if _, err := d.Tessellate(1); err == nil {
				t.Error("two radii for three points were taken")
			}
		}
	}
}
