package m3b

// The mesh section: the model's tessellation baked into the file, so a client that cannot tessellate a recipe (a Lua or
// JS script, a terminal) can still draw the model from any angle. It is optional, never required (feature
// "mesh.baked"); a reader that does not know it, or its encoding, skips it. The layout is in M3B.md ("The mesh section").

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"slices"

	"github.com/waypointmu/gmcpkg/mud3de"
)

// Names of the mesh section.
const (
	KindMesh     = "mesh"
	TypeMesh     = "application/vnd.waypointmu.mud3de-mesh"
	MeshEncoding = "quant16-v1"                  // the layout of the section's data; a later layout is a new name
	Tessellator  = "gmcpkg mud3de tessellator 1" // what made the polygons; the version of the Go tessellator the writer links
	MaxMeshes    = 4                             // a file may hold a mesh per level of detail
	MaxGlows     = 256                           // lights in one mesh
	creaseDeg    = 46.0                          // the default crease angle of the tessellator
)

// MeshInfo describes a mesh section in the manifest, so a reader can choose before opening it.
type MeshInfo struct {
	Encoding     string     `json:"encoding"`      // MeshEncoding
	RecipeSHA256 string     `json:"recipe_sha256"` // of the recipe the polygons were made from; Check refuses a mesh that is not from this file's recipe
	Tessellator  string     `json:"tessellator"`
	Level        int        `json:"level"` // level of detail, 0 (far) to 3
	Vertices     int        `json:"vertices"`
	Triangles    int        `json:"triangles"`
	IndexBits    int        `json:"index_bits"` // 16, or 32 when there are more than 65535 vertices
	Normals      bool       `json:"normals"`    // smooth normals are stored; when false a client shades with CreaseDeg
	CreaseDeg    float64    `json:"crease_deg"` // the angle above which two faces are a crease, not smooth
	Glows        int        `json:"glows"`
	Bounds       [6]float64 `json:"bounds"` // min x, y, z then max x, y, z: the box the positions are quantised in
}

// meshHead is the JSON at the start of the section's data: the colours and lights that go with the arrays.
type meshHead struct {
	// Ramps[palette][slot] is highlight, mid, shadow and line colour of a slot in a palette ("" is the model's own).
	Ramps map[string]map[string][4][3]uint8 `json:"ramps"`
	// Colours[palette][name] are the palette's named colours the lights use ("@name" in a light's colour).
	Colours map[string]map[string][3]uint8 `json:"colours,omitempty"`
	Glows   []MeshGlow                     `json:"glows"`
}

// MeshGlow is a point of light: Colour is "#rrggbb" or "@name" (a colour of the palette), Zone an index into the
// manifest's zones (-1 for none), so damage can put it out.
type MeshGlow struct {
	At     [3]float32 `json:"at"`
	Radius float32    `json:"r"`
	Colour string     `json:"colour"`
	Dir    [3]float32 `json:"dir"`
	Zone   int        `json:"zone"`
}

// MeshData is a mesh section read: positions put back (each within one quantisation step of the tessellator's), the
// slot and zone of every vertex as indexes of the manifest's slots and zones, and the triangles.
type MeshData struct {
	Info      MeshInfo
	Positions []float32 // x, y, z for each vertex
	Normals   []float32 // x, y, z for each vertex; nil when the file stores none
	Slot      []uint8   // index into the manifest's slots
	Zone      []uint8   // index into the manifest's zones
	Indices   []uint32  // three to a triangle
	Ramps     map[string]map[string][4][3]uint8
	Colours   map[string]map[string][3]uint8
	Glows     []MeshGlow
}

// Step is the size of one quantisation step along each axis: positions are within it of the tessellator's.
func (i MeshInfo) Step() [3]float64 {
	var s [3]float64
	for a := range s {
		s[a] = (i.Bounds[3+a] - i.Bounds[a]) / 65535
	}
	return s
}

func pad4(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

func i8(f float32) int8 { return int8(math.Round(float64(max(-1, min(1, f))) * 127)) }

// bakeMesh makes the mesh section of a tessellated model. zones and slots are the manifest's lists (a name the mesh has
// and the lists lack is appended and returned).
func bakeMesh(m *mud3de.Mesh, recipeSHA string, normals bool, zones, slots []string) (data []byte, info MeshInfo, outZones, outSlots []string, err error) {
	idx := func(list *[]string, name string) int {
		if i := slices.Index(*list, name); i >= 0 {
			return i
		}
		*list = append(*list, name)
		return len(*list) - 1
	}
	outZones, outSlots = slices.Clone(zones), slices.Clone(slots)
	slotOf := make([]int, len(m.Slots))
	for i, s := range m.Slots {
		slotOf[i] = idx(&outSlots, s.Name)
	}
	zoneOf := make([]int, len(m.Parts))
	for i, p := range m.Parts {
		zoneOf[i] = idx(&outZones, p.Zone)
	}
	if len(outSlots) > 255 || len(outZones) > 255 {
		return nil, info, nil, nil, bad("a mesh holds at most 255 slots and 255 zones")
	}
	// the box the positions are quantised in
	lo, hi := [3]float32{math.MaxFloat32, math.MaxFloat32, math.MaxFloat32}, [3]float32{-math.MaxFloat32, -math.MaxFloat32, -math.MaxFloat32}
	for i := range m.X {
		for a, v := range [3]float32{m.X[i], m.Y[i], m.Z[i]} {
			lo[a], hi[a] = min(lo[a], v), max(hi[a], v)
		}
	}
	if len(m.X) == 0 {
		return nil, info, nil, nil, bad("the model has no polygons")
	}
	for a := range lo {
		info.Bounds[a], info.Bounds[3+a] = float64(lo[a]), float64(hi[a])
	}
	q := func(v float32, a int) int16 {
		if hi[a] == lo[a] {
			return 0
		}
		return int16(int(math.Round(float64(v-lo[a])/float64(hi[a]-lo[a])*65535)) - 32768)
	}
	type vkey struct {
		v          int32
		slot, zone uint8
		n          [3]int8
	}
	vid := map[vkey]uint32{}
	var pos []int16
	var slot, zone []uint8
	var nrm []int8
	var tris []uint32
	for _, f := range m.Faces {
		var c [3]uint32 // fan from the first corner
		var first, prev uint32
		for k := int32(0); k < f.Count; k++ {
			ci := f.First + k
			v := m.Corners[ci]
			key := vkey{v: v, slot: uint8(slotOf[f.Slot]), zone: uint8(zoneOf[f.Part])}
			if normals {
				cn := m.CornerN[ci]
				key.n = [3]int8{i8(cn[0]), i8(cn[1]), i8(cn[2])}
			}
			id, ok := vid[key]
			if !ok {
				id = uint32(len(slot))
				vid[key] = id
				pos = append(pos, q(m.X[v], 0), q(m.Y[v], 1), q(m.Z[v], 2))
				slot, zone = append(slot, key.slot), append(zone, key.zone)
				if normals {
					nrm = append(nrm, key.n[0], key.n[1], key.n[2])
				}
			}
			switch {
			case k == 0:
				first = id
			case k >= 2:
				c = [3]uint32{first, prev, id}
				tris = append(tris, c[:]...)
			}
			prev = id
		}
	}
	info.Encoding, info.RecipeSHA256, info.Tessellator, info.Level = MeshEncoding, recipeSHA, Tessellator, m.Level
	info.Vertices, info.Triangles, info.Normals, info.CreaseDeg = len(slot), len(tris)/3, normals, creaseDeg
	info.IndexBits = 16
	if info.Vertices > 65535 {
		info.IndexBits = 32
	}
	// the colours and lights
	head := meshHead{Ramps: map[string]map[string][4][3]uint8{}, Colours: map[string]map[string][3]uint8{}, Glows: []MeshGlow{}}
	pals := append([]string{""}, m.PaletteNamesOf()...)
	for _, p := range pals {
		head.Ramps[p] = map[string][4][3]uint8{}
		for si, s := range m.Slots {
			r := m.RampOf(int32(si), p)
			head.Ramps[p][s.Name] = [4][3]uint8{r[0], r[1], r[2], r[3]}
		}
	}
	for _, g := range m.Glows {
		if len(head.Glows) >= MaxGlows {
			break
		}
		z := -1
		if g.Part >= 0 && int(g.Part) < len(m.Parts) {
			z = zoneOf[g.Part]
		}
		head.Glows = append(head.Glows, MeshGlow{At: g.At, Radius: g.Radius, Colour: g.Colour, Dir: g.Dir, Zone: z})
		if len(g.Colour) > 1 && g.Colour[0] == '@' {
			for _, p := range pals {
				if c, ok := m.ColourOf(g.Colour, p); ok {
					if head.Colours[p] == nil {
						head.Colours[p] = map[string][3]uint8{}
					}
					head.Colours[p][g.Colour[1:]] = c
				}
			}
		}
	}
	info.Glows = len(head.Glows)
	hb, err := json.Marshal(head)
	if err != nil {
		return nil, info, nil, nil, err
	}
	var out bytes.Buffer
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], uint32(len(hb)))
	out.Write(l[:])
	out.Write(hb)
	pad4(&out)
	binary.Write(&out, binary.LittleEndian, pos)
	pad4(&out)
	out.Write(slot)
	pad4(&out)
	out.Write(zone)
	pad4(&out)
	if normals {
		binary.Write(&out, binary.LittleEndian, nrm)
		pad4(&out)
	}
	if info.IndexBits == 16 {
		ix := make([]uint16, len(tris))
		for i, t := range tris {
			ix[i] = uint16(t)
		}
		binary.Write(&out, binary.LittleEndian, ix)
	} else {
		binary.Write(&out, binary.LittleEndian, tris)
	}
	pad4(&out)
	return out.Bytes(), info, outZones, outSlots, nil
}

func pad(n int) int { return (n + 3) &^ 3 }

// decodeMesh reads the data of a mesh section and checks it against what the manifest says of it.
func decodeMesh(data []byte, info MeshInfo, nslots, nzones int) (*MeshData, error) {
	if info.Encoding != MeshEncoding {
		return nil, bad("mesh encoding %q is not known", info.Encoding)
	}
	if info.Vertices <= 0 || info.Triangles <= 0 || info.Vertices > 1<<22 || info.Triangles > 1<<22 || (info.IndexBits != 16 && info.IndexBits != 32) ||
		(info.IndexBits == 16 && info.Vertices > 65535) {
		return nil, bad("the mesh says %d vertices, %d triangles, %d-bit indexes", info.Vertices, info.Triangles, info.IndexBits)
	}
	if len(data) < 4 {
		return nil, bad("the mesh is empty")
	}
	hl := int(binary.LittleEndian.Uint32(data))
	if hl < 2 || hl > len(data)-4 {
		return nil, bad("the mesh's colour table is %d bytes", hl)
	}
	var head meshHead
	if err := json.Unmarshal(data[4:4+hl], &head); err != nil {
		return nil, bad("the mesh's colour table is not JSON: %v", err)
	}
	if len(head.Glows) != info.Glows || len(head.Glows) > MaxGlows {
		return nil, bad("the mesh says %d lights and holds %d", info.Glows, len(head.Glows))
	}
	for _, g := range head.Glows {
		if g.Zone < -1 || g.Zone >= nzones {
			return nil, bad("a light is in zone %d; the file has %d", g.Zone, nzones)
		}
	}
	v, t := info.Vertices, info.Triangles
	off := pad(4 + hl)
	need := off + pad(6*v) + pad(v) + pad(v)
	if info.Normals {
		need += pad(3 * v)
	}
	need += pad(t * 3 * info.IndexBits / 8)
	if len(data) != need {
		return nil, bad("the mesh is %d bytes, not the %d its counts make", len(data), need)
	}
	m := &MeshData{Info: info, Ramps: head.Ramps, Colours: head.Colours, Glows: head.Glows}
	step := info.Step()
	m.Positions = make([]float32, 3*v)
	for i := 0; i < 3*v; i++ {
		q := int16(binary.LittleEndian.Uint16(data[off+2*i:]))
		a := i % 3
		m.Positions[i] = float32(info.Bounds[a] + float64(int(q)+32768)*step[a])
	}
	off += pad(6 * v)
	m.Slot = slices.Clone(data[off : off+v])
	off += pad(v)
	m.Zone = slices.Clone(data[off : off+v])
	off += pad(v)
	for i := 0; i < v; i++ {
		if int(m.Slot[i]) >= nslots || int(m.Zone[i]) >= nzones {
			return nil, bad("vertex %d is in slot %d, zone %d; the file has %d slots and %d zones", i, m.Slot[i], m.Zone[i], nslots, nzones)
		}
	}
	if info.Normals {
		m.Normals = make([]float32, 3*v)
		for i := range m.Normals {
			m.Normals[i] = float32(int8(data[off+i])) / 127
		}
		off += pad(3 * v)
	}
	m.Indices = make([]uint32, 3*t)
	for i := range m.Indices {
		if info.IndexBits == 16 {
			m.Indices[i] = uint32(binary.LittleEndian.Uint16(data[off+2*i:]))
		} else {
			m.Indices[i] = binary.LittleEndian.Uint32(data[off+4*i:])
		}
		if int(m.Indices[i]) >= v {
			return nil, bad("triangle index %d is %d; the mesh has %d vertices", i, m.Indices[i], v)
		}
	}
	return m, nil
}

// Meshes are the mesh sections this reader understands, in the order of the file.
func (f *File) Meshes() []Section {
	var out []Section
	for i, s := range f.Manifest.Sections {
		if _, skip := f.skipped[i]; !skip && s.Kind == KindMesh {
			out = append(out, s)
		}
	}
	return out
}

// Mesh reads the mesh of a level of detail (the lowest the file holds when level is negative). ok is false when the
// file has none, or none of that level.
func (f *File) Mesh(level int) (*MeshData, bool, error) {
	best := -1
	for i, s := range f.Manifest.Sections {
		if _, skip := f.skipped[i]; skip || s.Kind != KindMesh || s.Mesh == nil {
			continue
		}
		if (level < 0 && (best < 0 || s.Mesh.Level < f.Manifest.Sections[best].Mesh.Level)) || s.Mesh.Level == level {
			best = i
			if level >= 0 {
				break
			}
		}
	}
	if best < 0 {
		return nil, false, nil
	}
	d, err := f.Open(best)
	if err != nil {
		return nil, false, err
	}
	m, err := decodeMesh(d, *f.Manifest.Sections[best].Mesh, len(f.Manifest.Slots), len(f.Manifest.Zones))
	return m, err == nil, err
}

// checkMeshes reads every mesh section as a client would and compares what it was made from with the recipe.
func (f *File) checkMeshes() error {
	recipe := ""
	if i := f.find(KindRecipe, ""); i >= 0 {
		recipe = f.Manifest.Sections[i].SHA256
	}
	levels := map[int]bool{}
	for i, s := range f.Manifest.Sections {
		if _, skip := f.skipped[i]; skip || s.Kind != KindMesh {
			continue
		}
		if levels[s.Mesh.Level] {
			return bad("two meshes of level %d", s.Mesh.Level)
		}
		levels[s.Mesh.Level] = true
		if s.Mesh.Level < 0 || s.Mesh.Level >= mud3de.Levels {
			return bad("the mesh is of level %d; the levels are 0 to %d", s.Mesh.Level, mud3de.Levels-1)
		}
		if recipe != "" && s.Mesh.RecipeSHA256 != recipe {
			return bad("the mesh %q was made from a different recipe than the one in the file (it is stale: bake it again)", s.Name)
		}
		d, err := f.Open(i)
		if err != nil {
			return err
		}
		if _, err := decodeMesh(d, *s.Mesh, len(f.Manifest.Slots), len(f.Manifest.Zones)); err != nil {
			return fmt.Errorf("%w (section %d, mesh %q)", err, i, s.Name)
		}
	}
	return nil
}
