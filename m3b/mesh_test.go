package m3b

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/waypointmu/gmcpkg/mud3de"
)

const earthLike = `{"mud3de":1,"kind":"planet","name":"t","size_m":12742000,"planet":{"seed":7,"tilt":18,
"terrain":{"freq":1.7,"oct":6,"sea":0.5,"relief":0.8},"water":["#0a2350","#2f78c0"],
"land":[[0,"#3f7a3a"],[1,"#d8d4c8"]],"ice":{"lat":0.8,"soft":0.1,"noise":0.2},
"clouds":{"cover":0.45,"freq":2.6},"atmo":{"color":"#7fb4ff","thick":0.09,"scatter":0.7}}}`

func TestMeshRoundTrip(t *testing.T) {
	b, _ := sample(t)
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Check(); err != nil {
		t.Fatal(err)
	}
	m, ok, err := f.Mesh(0)
	if err != nil || !ok {
		t.Fatalf("mesh: %v %v", ok, err)
	}
	if m.Info.Level != 0 || m.Info.Encoding != MeshEncoding || m.Info.Tessellator != Tessellator || !m.Info.Normals || m.Info.IndexBits != 16 {
		t.Errorf("info %+v", m.Info)
	}
	// the polygons of the Go tessellator at that level, as triangles
	doc, _ := mud3de.Parse(recipe(t))
	ref, err := doc.Tessellate(0)
	if err != nil {
		t.Fatal(err)
	}
	if m.Info.Triangles != ref.Triangles() || len(m.Indices) != 3*ref.Triangles() || len(m.Positions) != 3*m.Info.Vertices {
		t.Errorf("%d triangles, the tessellator made %d", m.Info.Triangles, ref.Triangles())
	}
	// every position is within one quantisation step of a vertex of the tessellator
	step := m.Info.Step()
	near := func(x, y, z float32) bool {
		for i := range ref.X {
			if math.Abs(float64(ref.X[i]-x)) <= step[0]+1e-6 && math.Abs(float64(ref.Y[i]-y)) <= step[1]+1e-6 && math.Abs(float64(ref.Z[i]-z)) <= step[2]+1e-6 {
				return true
			}
		}
		return false
	}
	for i := 0; i < m.Info.Vertices; i++ {
		if !near(m.Positions[3*i], m.Positions[3*i+1], m.Positions[3*i+2]) {
			t.Fatalf("vertex %d (%v) is not within a step of any tessellator vertex", i, m.Positions[3*i:3*i+3])
		}
	}
	// the box is the tessellator's
	var lo, hi [3]float32
	lo = [3]float32{math.MaxFloat32, math.MaxFloat32, math.MaxFloat32}
	hi = [3]float32{-math.MaxFloat32, -math.MaxFloat32, -math.MaxFloat32}
	for i := range ref.X {
		for a, v := range [3]float32{ref.X[i], ref.Y[i], ref.Z[i]} {
			lo[a], hi[a] = min(lo[a], v), max(hi[a], v)
		}
	}
	for a := 0; a < 3; a++ {
		if float32(m.Info.Bounds[a]) != lo[a] || float32(m.Info.Bounds[3+a]) != hi[a] {
			t.Errorf("bounds %v, the tessellator %v %v", m.Info.Bounds, lo, hi)
		}
	}
	// slot and zone indexes name the manifest's lists; the normals are unit; every index is a vertex
	zoneOK := map[string]bool{}
	for _, z := range ref.Zones {
		zoneOK[z] = true
	}
	for i := 0; i < m.Info.Vertices; i++ {
		if !zoneOK[f.Manifest.Zones[m.Zone[i]]] {
			t.Fatalf("vertex %d: zone %q", i, f.Manifest.Zones[m.Zone[i]])
		}
		n := m.Normals[3*i : 3*i+3]
		if l := math.Sqrt(float64(n[0]*n[0] + n[1]*n[1] + n[2]*n[2])); l < 0.97 || l > 1.03 {
			t.Fatalf("vertex %d: normal of length %v", i, l)
		}
	}
	if len(m.Glows) != len(ref.Glows) || len(m.Ramps) < 2 || len(m.Ramps[""]) != len(ref.Slots) {
		t.Errorf("glows %d (want %d), ramps %d palettes", len(m.Glows), len(ref.Glows), len(m.Ramps))
	}
	for _, g := range m.Glows {
		if g.Zone < -1 || g.Zone >= len(f.Manifest.Zones) {
			t.Errorf("glow zone %d", g.Zone)
		}
	}
	// the manifest says what is there without opening a section
	st := f.Manifest.Styles
	if st == nil || st.Recipe == nil || st.Mesh == nil || st.Views == nil || st.Views.Count != 3 || st.Text == nil || !st.Text.Alt || !st.Text.Thumbnail ||
		len(st.Mesh.Levels) != 1 || st.Mesh.Levels[0] != 0 || st.Mesh.Encoding != MeshEncoding {
		t.Errorf("styles %+v", st)
	}
	if _, ok, _ := f.Mesh(2); ok {
		t.Error("a mesh of level 2 was found in a file that holds level 0")
	}
}

func TestMeshOptions(t *testing.T) {
	in := Input{Recipe: recipe(t), MeshLevel: 2, NoNormals: true}
	b, err := Write(in)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := Parse(b)
	if err := f.Check(); err != nil {
		t.Fatal(err)
	}
	m, ok, _ := f.Mesh(2)
	if !ok || m.Normals != nil || m.Info.Normals || m.Info.CreaseDeg != creaseDeg {
		t.Errorf("mesh %+v", m)
	}
	if got, ok, _ := f.Mesh(-1); !ok || got.Info.Level != 2 {
		t.Error("the lowest level")
	}
	in.NoMesh = true
	nb, _ := Write(in)
	nf, _ := Parse(nb)
	if len(nf.Meshes()) != 0 || nf.Manifest.Styles.Mesh != nil || slicesHas(nf.Manifest.Optional, "mesh.baked") || nf.Manifest.Render["mesh"].API != 0 {
		t.Error("NoMesh left a mesh")
	}
	if _, err := Write(Input{Recipe: recipe(t), MeshLevel: 4}); err == nil || !strings.HasPrefix(err.Error(), "m3b:") {
		t.Errorf("level 4: %v", err)
	}
	// a planet carries no mesh
	pb, err := Write(Input{Recipe: []byte(earthLike)})
	if err != nil {
		t.Fatal(err)
	}
	pf, _ := Parse(pb)
	if len(pf.Meshes()) != 0 || pf.Manifest.Styles.Mesh != nil {
		t.Error("a planet has a mesh")
	}
	if _, err := Write(Input{Recipe: []byte(earthLike), OmitRecipe: true}); err == nil {
		t.Error("a planet with no recipe was written")
	}
	if _, err := Write(Input{Recipe: recipe(t), OmitRecipe: true, NoMesh: true}); err == nil {
		t.Error("no recipe and no mesh was written")
	}
}

func slicesHas(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestMeshStaleAndDamaged(t *testing.T) {
	good, _ := sample(t)
	// a mesh baked from another recipe: Parse accepts, Check says so
	stale := reseal(good, func(m *Manifest) {
		for i := range m.Sections {
			if m.Sections[i].Kind == KindMesh {
				m.Sections[i].Mesh.RecipeSHA256 = strings.Repeat("0", 64)
			}
		}
	})
	f, err := Parse(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Check(); err == nil || !strings.HasPrefix(err.Error(), "m3b:") || !strings.Contains(err.Error(), "different recipe") {
		t.Errorf("stale: %v", err)
	}
	// counts that do not match the data, and a vertex outside the lists
	for name, edit := range map[string]func(*MeshInfo){
		"vertices":   func(i *MeshInfo) { i.Vertices++ },
		"triangles":  func(i *MeshInfo) { i.Triangles = 0 },
		"glows":      func(i *MeshInfo) { i.Glows += 5 },
		"index bits": func(i *MeshInfo) { i.IndexBits = 32 },
		"normals":    func(i *MeshInfo) { i.Normals = false },
	} {
		bad := reseal(good, func(m *Manifest) {
			for i := range m.Sections {
				if m.Sections[i].Kind == KindMesh {
					edit(m.Sections[i].Mesh)
				}
			}
		})
		g, err := Parse(bad)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := g.Check(); err == nil || !strings.HasPrefix(err.Error(), "m3b:") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// two meshes of one level
	f2, _ := Parse(good)
	dup := reseal(good, func(m *Manifest) {
		for _, s := range f2.Manifest.Sections {
			if s.Kind == KindMesh {
				c := s
				c.Name = "again"
				m.Sections = append(m.Sections, c)
			}
		}
	})
	d, err := Parse(dup)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Check(); err == nil || !strings.Contains(err.Error(), "two meshes") {
		t.Errorf("two meshes: %v", err)
	}
}

func TestMeshOnly(t *testing.T) {
	b, err := Write(Input{Recipe: recipe(t), OmitRecipe: true, Alt: "a warbird"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Check(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Recipe(); err == nil || !strings.HasPrefix(err.Error(), "m3b:") {
		t.Errorf("a recipe in a file without one: %v", err)
	}
	st := f.Manifest.Styles
	if st.Recipe != nil || st.Mesh == nil || st.Views != nil || !st.Text.Alt || f.Manifest.Render["3d"].API != 0 || slicesHas(f.Manifest.Optional, "recipe.mud3de.v1") {
		t.Errorf("styles %+v render %v optional %v", st, f.Manifest.Render, f.Manifest.Optional)
	}
	if m, ok, err := f.Mesh(0); !ok || err != nil || m.Info.RecipeSHA256 == "" {
		t.Errorf("mesh: %v %v", ok, err)
	}
	// no sections of any kind is still refused
	if _, err := Parse(reseal(b, func(m *Manifest) { m.Sections = nil })); err == nil {
		t.Error("no sections")
	}
	// neither a recipe nor a mesh: refused
	if _, err := Parse(reseal(b, func(m *Manifest) {
		m.Sections = m.Sections[:0:0]
		m.Sections = append(m.Sections, Section{Kind: KindThumbnail, Name: "thumbnail", Type: TypePNG})
	})); err == nil {
		t.Error("a file with no recipe and no mesh")
	}
}

// A mesh of a later encoding sits in the file as an optional section and is skipped; a required one is refused.
func TestMeshEncodingFromTheFuture(t *testing.T) {
	skip := future(t, 0, func(m *Manifest, add func(Section, []byte) int) {
		add(Section{Kind: KindMesh, Name: "level-1", Type: TypeMesh, Version: 1, Optional: true, Mesh: &MeshInfo{Encoding: "quant8-v2", Level: 1, Vertices: 3, Triangles: 1, IndexBits: 16}}, []byte("v2 data"))
	})
	f, err := Parse(skip)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Check(); err != nil {
		t.Fatal(err)
	}
	if len(f.Skipped()) != 1 || len(f.Meshes()) != 1 || f.Meshes()[0].Mesh.Level != 0 {
		t.Errorf("skipped %v meshes %v", f.Skipped(), f.Meshes())
	}
	if _, ok, _ := f.Mesh(1); ok {
		t.Error("the later mesh was used")
	}
	req := future(t, 0, func(m *Manifest, add func(Section, []byte) int) {
		add(Section{Kind: KindMesh, Name: "level-1", Type: TypeMesh, Version: 1, Mesh: &MeshInfo{Encoding: "quant8-v2", Level: 1}}, []byte("v2 data"))
	})
	refused(t, "required mesh of a later encoding", req, `mesh encoding "quant8-v2"`)
	refused(t, "mesh with no description", future(t, 0, func(m *Manifest, add func(Section, []byte) int) {
		add(Section{Kind: KindMesh, Name: "level-1", Type: TypeMesh, Version: 1}, []byte("x"))
	}), "mesh encoding")
}

// 32-bit indexes: the data a writer makes for a mesh of more than 65535 vertices, built by hand here for a small one.
func TestMeshIndexes32(t *testing.T) {
	head, _ := json.Marshal(meshHead{Ramps: map[string]map[string][4][3]uint8{"": {"hull": {}}}, Glows: []MeshGlow{}})
	var b bytes.Buffer
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], uint32(len(head)))
	b.Write(l[:])
	b.Write(head)
	pad4(&b)
	binary.Write(&b, binary.LittleEndian, []int16{-32768, -32768, -32768, 32767, -32768, -32768, -32768, 32767, -32768})
	pad4(&b)
	b.Write([]byte{0, 0, 0})
	pad4(&b)
	b.Write([]byte{0, 0, 0})
	pad4(&b)
	binary.Write(&b, binary.LittleEndian, []uint32{0, 1, 2})
	info := MeshInfo{Encoding: MeshEncoding, Level: 0, Vertices: 3, Triangles: 1, IndexBits: 32, Bounds: [6]float64{0, 0, 0, 65535, 65535, 65535}}
	m, err := decodeMesh(b.Bytes(), info, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if m.Positions[3] != 65535 || m.Positions[7] != 65535 || m.Indices[2] != 2 {
		t.Errorf("%v %v", m.Positions, m.Indices)
	}
	info.IndexBits = 16
	if _, err := decodeMesh(b.Bytes(), info, 1, 1); err == nil {
		t.Error("the wrong index size was read")
	}
	info.IndexBits, info.Vertices = 16, 70000
	if _, err := decodeMesh(b.Bytes(), info, 1, 1); err == nil {
		t.Error("16-bit indexes for 70000 vertices")
	}
}

func FuzzDecodeMesh(f *testing.F) {
	b, _ := Write(Input{Recipe: func() []byte { r, _ := osReadFile("../mud3de/testdata/dderidex.mud3de"); return r }()})
	if fl, err := Parse(b); err == nil {
		for i, s := range fl.Manifest.Sections {
			if s.Kind == KindMesh {
				d, _ := fl.Open(i)
				f.Add(d)
			}
		}
	}
	info := MeshInfo{Encoding: MeshEncoding, Vertices: 40, Triangles: 20, IndexBits: 16, Normals: true, Glows: 0, Bounds: [6]float64{0, 0, 0, 1, 1, 1}}
	f.Fuzz(func(t *testing.T, data []byte) { decodeMesh(data, info, 4, 4) })
}
