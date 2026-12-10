// Package mud3d is the 3D model of cairn.mud3d: the .mud3d source (JSON), the compiled .m3b a
// package ships, and the checks both pass before anything uses them. It draws nothing.
// Experimental: neither format is part of the package standard yet. FORMAT.md describes .m3b.
//
// A model file is untrusted. ParseSource and Decode bound and check everything in it (the limits
// and refusals of cairn's reader, testdata/behaviour.json), return errors starting "mud3d:" and
// never panic. A Model either of them returns is consistent: every index is in range and the tree
// accounts for every face.
package mud3d

import "strings"

// File extensions.
const (
	SourceExt = ".mud3d"
	Ext       = ".m3b"
)

// The largest model taken. MaxBytes bounds both forms.
const (
	MaxBytes    = 1 << 20
	MaxVertices = 20000
	MaxNormals  = 12000
	MaxFaces    = 12000
	MaxCorners  = 100000
	MaxSides    = 64
	MaxNodes    = 24000
	MaxZones    = 512
	MaxGlows    = 512
	MaxSlots    = 64
	MaxPalettes = 16
	maxParts    = 512
	maxName     = 64
	maxTitle    = 200
	maxCoord    = 10_000_000
	maxNormal   = 2000
)

// Kinds are the base art types of a version 2 model: what a model mainly is. Solid is the faceted model of
// version 1. The others draw from parameters, not facets (FORMAT.md).
var Kinds = []string{"solid", "globe", "vortex", "field", "sprite"}

// Shading says which zones are shaded smoothly, as a rounded surface: each corner takes the average normal of the
// faces of its zone that meet there within Crease degrees, and the shade runs across the face. Without it every face is
// one flat shade, as in version 1. A version 2 setting only.
type Shading struct {
	All    bool
	Zones  []string // in Model.Zones, sorted, when not All
	Crease float64  // degrees, 1 to 180; default 50
}

// Colour is red, green, blue.
type Colour [3]uint8

// Ramp is a colour slot: highlight, mid, shadow, and the colour of its lines.
type Ramp [4]Colour

// Slot is a named colour of the model.
type Slot struct {
	Name string
	Ramp Ramp
}

// GlowColour is a colour, or the name of one in the palette in use ("@name" in the source).
type GlowColour struct {
	Colour Colour
	Ref    string
}

// Glow is a light: its radius in model units.
type Glow struct {
	Radius float32
	Colour GlowColour
}

// Entry of a palette: a Ramp that replaces a slot's, or a glow colour.
type Entry struct {
	Name   string
	Ramp   *Ramp
	Colour GlowColour // when Ramp is nil
}

// Palette is a faction's colours.
type Palette struct {
	Name    string
	Entries []Entry
}

// Halo makes a model a globe: its radius and the colour of its edge.
type Halo struct {
	Radius float64
	Colour Colour
}

// Face is one polygon, or with K 0 a glow at one corner.
type Face struct {
	K      uint8  // corners
	Slot   uint16 // the colour slot; for a glow the Glow
	Zone   uint16 // in Zones
	Normal uint16
	First  int32 // in Corners and Codes: K of them, one for a glow
}

// Node of the BSP tree, in preorder. Items is the number of faces it holds, or -1-n for a
// dividing plane of normal n; Children is 1 for a front child plus 2 for a back one.
type Node struct {
	Items    int16
	Children uint8
}

// Model is a checked model. Treat it as read-only.
type Model struct {
	Format             int    // 1: a faceted model only; 2: may have a kind and sections (globe, ...)
	Kind               string // solid unless the source says
	Name, Title        string
	Q                  float64 // vertices are integers to be divided by this
	Radius             float64 // 0: from the vertices
	LineWidth          float64 // 0: the default
	SizeM              float64 // the real longest dimension in metres; 0 unknown
	Heading, Elevation float64 // the view the model suggests
	Faction            string  // its own palette, or ""
	Halo               *Halo
	Globe              *Globe   // a ball drawn from a grid; nil for an ordinary model
	Shading            *Shading // smooth shading of rounded zones; nil: flat faces
	Vortex             *Vortex  // a swirling disc drawn from parameters, or nil
	Field              *Field   // many small rocks scattered by a seed, or nil
	Sprite             *Sprite  // a small bitmap facing the viewer, or nil

	Slots    []Slot    // in the source's order
	Zones    []string  // damage zones, sorted
	Palettes []Palette // sorted by name
	Glows    []Glow

	Vertices []int32  // x, y, z
	Normals  []int16  // x, y, z, in thousandths
	Faces    []Face   // in the tree's order
	Corners  []uint16 // vertex numbers
	Codes    []int16  // edge codes
	Tree     []Node
}

// PaletteNames are the palettes' names, sorted.
func (m *Model) PaletteNames() []string {
	out := make([]string, len(m.Palettes))
	for i, p := range m.Palettes {
		out[i] = p.Name
	}
	return out
}

type refusal string

func (r refusal) Error() string { return "mud3d: " + string(r) }

// bad leaves a reader; guard turns it into the error.
func bad(what string) { panic(refusal(what)) }

func guard(m **Model, err *error) {
	switch p := recover().(type) {
	case nil:
	case refusal:
		*m, *err = nil, p
	default: // a fault of ours: a bad file must not take the program down
		*m, *err = nil, refusal("the model cannot be read")
	}
}

// Read reads either form, telling them apart by content.
func Read(b []byte) (*Model, error) {
	if IsBinary(b) {
		return Decode(b)
	}
	return ParseSource(b)
}

// Convert compiles a .mud3d source to .m3b. The same source gives the same bytes.
func Convert(source []byte) ([]byte, error) {
	m, err := ParseSource(source)
	if err != nil {
		return nil, err
	}
	b, err := Encode(m)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// isKey is a slot or palette name: ^[a-z_][a-z0-9_]*$.
func isKey(s string) bool {
	if s == "" || len(s) > maxName || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c == '_' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// IsName reports whether s can name a zone or a palette: ^[A-Za-z0-9_.-]{1,64}$.
func IsName(s string) bool {
	if s == "" || len(s) > maxName {
		return false
	}
	return strings.IndexFunc(s, func(c rune) bool {
		return !(c == '_' || c == '.' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
	}) < 0
}

// checkTree walks the preorder form. No recursion: a deep tree is no harm.
func checkTree(tree []Node, normals, faces int) {
	waiting, face := 0, 0
	for i, n := range tree {
		if i > 0 {
			if waiting == 0 {
				bad("bad bsp")
			}
			waiting--
		}
		items := int(n.Items)
		if items < -normals || items > faces || n.Children > 3 {
			bad("bad bsp node")
		}
		face += max(0, items)
		if face > faces {
			bad("bsp does not match the faces")
		}
		waiting += int(n.Children&1) + int(n.Children>>1)
	}
	if face != faces || waiting > 0 {
		bad("bsp does not match the faces")
	}
}
