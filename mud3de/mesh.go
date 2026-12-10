// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import (
	"fmt"
	"math"
	"slices"
	"sort"
)

func sortStrings(s []string) { sort.Strings(s) }

// Mesh is a tessellated model: welded vertices and convex polygons with smooth corner normals. It carries no draw
// order. A renderer with a depth buffer fills the polygons in any order.
type Mesh struct {
	Name, Title string
	Faction     string
	SizeM       float64
	View        [2]float64
	Level       int

	X, Y, Z []float32 // welded vertices
	Radius  float32   // of the vertices about the origin

	Faces   []Face
	Corners []int32      // vertex of each polygon corner
	CornerN [][3]float32 // smooth normal of each corner, within the part's crease angle

	Parts   []MeshPart
	Slots   []Slot
	Palette map[string]*Palette // every faction palette: the model wears the one it is asked for
	Glows   []Glow
	Zones   []string // sorted
}

// Face is a convex polygon: its corners are Corners[First : First+Count].
type Face struct {
	First, Count int32
	N            [3]float32
	Part, Slot   int32
	Grp          int32 // the part it was made as: a mark painted on a part has a Part of its own and the part's Grp
}

// MeshPart is a named piece of the model and the damage zone it belongs to. Crease is the cosine of the angle
// above which two faces of the piece are a crease and are not shaded smoothly.
type MeshPart struct {
	Name, Zone string
	Crease     float32
}

// Slot is a colour slot of the model as built: its ramp in the model's own faction.
type Slot struct {
	Name string
	Ramp Ramp
}

// Glow is a point of light. Colour is #rrggbb or @name, a colour of the palette.
type Glow struct {
	At     [3]float32
	Radius float32
	Colour string
	Dir    [3]float32
	Part   int32
}

// RampOf is a slot's colours in a faction ("" for the model's own).
func (m *Mesh) RampOf(slot int32, faction string) Ramp {
	s := m.Slots[slot]
	if faction != "" && faction != m.Faction {
		if p := m.Palette[faction]; p != nil {
			if r, ok := p.Ramps[s.Name]; ok {
				return r
			}
		}
	}
	return s.Ramp
}

// ColourOf resolves a glow colour in a faction.
func (m *Mesh) ColourOf(c, faction string) (Colour, bool) {
	if c == "" {
		return Colour{}, false
	}
	if c[0] != '@' {
		v, err := parseColour(c)
		return v, err == nil
	}
	name := c[1:]
	for _, f := range []string{faction, m.Faction} {
		if p := m.Palette[f]; p != nil {
			if v, ok := p.Colours[name]; ok {
				return v, true
			}
		}
	}
	return Colour{}, false
}

// Triangles is the number of triangles the polygons make.
func (m *Mesh) Triangles() int {
	n := 0
	for _, f := range m.Faces {
		n += int(f.Count) - 2
	}
	return n
}

// finalise welds the faces of a built model into a Mesh.
func (b *builder) finalise(d *Doc, level int) *Mesh {
	m := &Mesh{Name: d.Name, Title: d.Title, Faction: d.Faction, SizeM: d.SizeM, View: d.View, Level: level, Palette: factions}
	weld := map[[3]int32]int32{}
	vid := func(p vec) int32 {
		k := key(p)
		if i, ok := weld[k]; ok {
			return i
		}
		i := int32(len(m.X))
		weld[k] = i
		m.X, m.Y, m.Z = append(m.X, float32(p[0])), append(m.Y, float32(p[1])), append(m.Z, float32(p[2]))
		return i
	}
	for _, p := range b.parts {
		cr := float32(math.Cos(46 * math.Pi / 180))
		m.Parts = append(m.Parts, MeshPart{Name: p[0], Zone: p[1], Crease: cr})
	}
	for i := range m.Parts {
		if a, ok := b.crease[i]; ok {
			m.Parts[i].Crease = float32(math.Cos(a * math.Pi / 180))
		}
	}
	slotIdx := map[string]int32{}
	slotOf := func(s string) int32 {
		if i, ok := slotIdx[s]; ok {
			return i
		}
		r, ok := d.Slots[s]
		if !ok {
			if p := factions[d.Faction]; p != nil {
				r, ok = p.Ramps[s]
			}
		}
		if !ok {
			bad(fmt.Sprintf("the colour slot %q has no colours (the model's slots, or its faction %q, must give them)", s, d.Faction))
		}
		slotIdx[s] = int32(len(m.Slots))
		m.Slots = append(m.Slots, Slot{Name: s, Ramp: r})
		return slotIdx[s]
	}
	type fc struct{ f, c int32 }
	byVert := map[[2]int32][]fc{}
	var area []float32
	for _, fs := range b.solids {
		for _, f := range fs {
			fi := int32(len(m.Faces))
			face := Face{First: int32(len(m.Corners)), Count: int32(len(f.P)), N: [3]float32{float32(f.N[0]), float32(f.N[1]), float32(f.N[2])}, Part: int32(f.Part), Grp: int32(f.Grp), Slot: slotOf(f.Slot)}
			for _, p := range f.P {
				v := vid(p)
				k := [2]int32{int32(f.Grp), v}
				byVert[k] = append(byVert[k], fc{fi, int32(len(m.Corners))})
				m.Corners = append(m.Corners, v)
			}
			m.Faces = append(m.Faces, face)
			n := newell(f.P)
			area = append(area, float32(math.Sqrt(n.dot(n))/2))
			b.grpOf = append(b.grpOf, int32(f.Grp))
		}
	}
	if len(m.Faces) > MaxFaces {
		bad(fmt.Sprintf("the model has %d polygons at level %d; the limit is %d", len(m.Faces), level, MaxFaces))
	}
	if len(m.X) > MaxVertices {
		bad(fmt.Sprintf("the model has %d vertices at level %d; the limit is %d", len(m.X), level, MaxVertices))
	}
	m.CornerN = make([][3]float32, len(m.Corners))
	for _, list := range byVert {
		for _, c := range list {
			fn := m.Faces[c.f].N
			cos := m.Parts[b.grpOf[c.f]].Crease
			var sx, sy, sz float32
			for _, o := range list {
				on := m.Faces[o.f].N
				if fn[0]*on[0]+fn[1]*on[1]+fn[2]*on[2] >= cos {
					w := area[o.f]
					sx += on[0] * w
					sy += on[1] * w
					sz += on[2] * w
				}
			}
			l := float32(math.Sqrt(float64(sx*sx + sy*sy + sz*sz)))
			if l < 1e-9 {
				sx, sy, sz, l = fn[0], fn[1], fn[2], 1
			}
			m.CornerN[c.c] = [3]float32{sx / l, sy / l, sz / l}
		}
	}
	var r2 float32
	for i := range m.X {
		r2 = max(r2, m.X[i]*m.X[i]+m.Y[i]*m.Y[i]+m.Z[i]*m.Z[i])
	}
	m.Radius = float32(math.Sqrt(float64(r2)))
	for _, g := range b.glows {
		m.Glows = append(m.Glows, Glow{At: [3]float32{float32(g.at[0]), float32(g.at[1]), float32(g.at[2])}, Radius: float32(g.r), Colour: g.colour,
			Dir: [3]float32{float32(g.dir[0]), float32(g.dir[1]), float32(g.dir[2])}, Part: int32(g.part)})
	}
	seen := map[string]bool{}
	for _, p := range m.Parts {
		if !seen[p.Zone] {
			seen[p.Zone] = true
			m.Zones = append(m.Zones, p.Zone)
		}
	}
	slices.Sort(m.Zones)
	return m
}

func key(p vec) [3]int32 {
	return [3]int32{int32(math.RoundToEven(p[0] * 200)), int32(math.RoundToEven(p[1] * 200)), int32(math.RoundToEven(p[2] * 200))}
}

// PaletteNamesOf lists the factions a model can wear, sorted.
func (m *Mesh) PaletteNamesOf() []string {
	var out []string
	for k := range m.Palette {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
