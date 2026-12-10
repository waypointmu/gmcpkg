// Package m3b reads and writes .m3b, the shipped form of a 3D model: one file that holds the model's recipe (a .mud3de,
// the live 3D model), views of it baked into compiled vector art (.mudart) for a client that cannot draw 3D, a
// thumbnail, and for a planet or a star the picture maps its recipe names. A client uses the best section it can:
// the recipe when it has a renderer, else the baked view nearest to what it was asked for, else the thumbnail and the
// alt text. The format is described in M3B.md. Every error starts "m3b:".
package m3b

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/waypointmu/gmcpkg/mud3de"
)

// Ext is the file extension. Version is the container's major version, the one in the header: a reader refuses a
// higher one. Minor is the highest minor version this code writes and knows: a reader accepts a higher minor and
// ignores what it does not know (see "Versions" in M3B.md). RenderAPI is the version of the renderer interface the
// file's "render" hints are written for (wp-mudart-render's RENDER_API_VERSION).
const (
	Ext       = ".m3b"
	Version   = 1
	Minor     = 0
	RenderAPI = 1
)

// Limits, so a hostile or broken file costs bounded time and memory.
const (
	MaxBytes    = 16 << 20 // the whole file
	MaxManifest = 256 << 10
	MaxSections = 256
	MaxSection  = 8 << 20 // one section, decoded
	MaxViews    = 64
	MaxMaps     = 64
	MaxNames    = 64 // features a manifest lists, requires and optional each
	MaxName     = 80 // bytes in a feature name
	MaxRender   = 16 // techniques in the render hints
)

// Kinds of section.
const (
	KindRecipe    = "recipe"    // the .mud3de, as JSON
	KindView      = "view"      // a baked view, compiled art (.mudart)
	KindThumbnail = "thumbnail" // a small PNG
	KindMap       = "map"       // a picture the recipe names (a planet's maps)
)

// Media types of the sections.
const (
	TypeRecipe = "application/vnd.waypointmu.mud3de+json"
	TypeArt    = "application/vnd.waypointmu.mudart+json"
	TypePNG    = "image/png"
	TypeWebP   = "image/webp"
	TypeJPEG   = "image/jpeg"
)

// Codecs of a stored section: "" is the bytes as they are.
const CodecZlib = "zlib"

// magic is like PNG's: a byte above 127 and both line endings, so text handling is noticed. The fourth letter says
// this is the container (version 1 of the format here); the earlier compiled-faces file of 3D models had a B.
var magic = []byte("\x89M3E\r\n\x1a\n")

const headerLen = 8 + 2 + 2 + 4 + 4 // magic, version, flags, manifest length, manifest crc32

// IsContainer reports whether b starts as a .m3b does.
func IsContainer(b []byte) bool { return bytes.HasPrefix(b, magic) }

type refusal string

func (r refusal) Error() string { return "m3b: " + string(r) }

func bad(format string, args ...any) error { return refusal(fmt.Sprintf(format, args...)) }

// Section is one part of the file: where it is, how it is stored and what it is.
type Section struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"` // recipe: the file's name; view: its id; map: the path the recipe names; thumbnail: "thumbnail"
	Type   string `json:"type"` // media type
	Codec  string `json:"codec,omitempty"`
	Offset uint32 `json:"offset"` // in the data after the manifest
	Length uint32 `json:"length"` // as stored
	Raw    uint32 `json:"raw"`    // as it is when read
	SHA256 string `json:"sha256"` // of the bytes as they are when read

	Version  int  `json:"version,omitempty"`  // of the kind's own format; 0 is 1
	Optional bool `json:"optional,omitempty"` // a reader that does not understand this section may skip it

	// a view
	Heading   float64 `json:"heading,omitempty"`   // degrees: 0 sees the model from ahead, 90 from starboard
	Elevation float64 `json:"elevation,omitempty"` // 90 from above
	Palette   string  `json:"palette,omitempty"`   // "" is the model's own
	Width     int     `json:"width,omitempty"`     // the drawing's size in its own units
	Height    int     `json:"height,omitempty"`
	Locked    bool    `json:"locked,omitempty"` // drawn by hand: a bake must not replace it

	// a mesh (kind "mesh"): what it is and what it was made from
	Mesh *MeshInfo `json:"mesh,omitempty"`

	// Extra holds the fields this code does not know, kept so that a rewrite loses nothing a newer writer put there.
	Extra map[string]json.RawMessage `json:"-"`
}

// Level is what one level of detail of the recipe makes.
type Level struct {
	Level int `json:"level"`
	Faces int `json:"faces"`
}

// Bake says how the views were made.
type Bake struct {
	Tool         string  `json:"tool"`
	Level        int     `json:"level"` // level of detail of the model the views were traced from
	Size         int     `json:"size"`  // width in pixels of the picture traced
	Simplify     float64 `json:"simplify,omitempty"`
	Shades       int     `json:"shades,omitempty"`
	SourceSHA256 string  `json:"source_sha256"` // of the recipe the views were made from
}

// Manifest is what the file says about itself, before any section is read.
type Manifest struct {
	Format   string          `json:"format"` // "m3b"
	Version  int             `json:"version"`
	Minor    int             `json:"minor"`            // additive revisions of this version; a reader accepts a higher one
	Requires []string        `json:"requires"`         // features a reader must understand to read the file at all, "name" or "name@since"
	Optional []string        `json:"optional"`         // features a reader may ignore
	Render   map[string]Hint `json:"render,omitempty"` // per technique, the renderer interface it was written for
	Styles   *Styles         `json:"styles,omitempty"` // which ways of drawing the file holds, so a reader can choose without opening a section
	Name     string          `json:"name"`
	Title    string          `json:"title,omitempty"`
	Alt      string          `json:"alt,omitempty"` // for a client that shows text only
	Kind     string          `json:"kind"`          // "solid", "planet" or "star"
	Faction  string          `json:"faction,omitempty"`
	SizeM    float64         `json:"size_m,omitempty"`
	View     [2]float64      `json:"view"` // the heading and elevation the model is first shown from
	Zones    []string        `json:"zones"`
	Palettes []string        `json:"palettes"`
	Slots    []string        `json:"slots"`
	Levels   []Level         `json:"levels,omitempty"`
	Bake     *Bake           `json:"bake,omitempty"`
	Sections []Section       `json:"sections"`

	// Extra holds the fields this code does not know, kept so that a rewrite loses nothing a newer writer put there.
	Extra map[string]json.RawMessage `json:"-"`
}

// View is a baked view to put in a file.
type View struct {
	ID        string
	Heading   float64
	Elevation float64
	Palette   string
	Width     int
	Height    int
	Locked    bool
	Art       []byte // the compiled art (.mudart)
}

// Map is a picture the recipe names.
type Map struct {
	Path string // as the recipe names it
	Type string // media type; "" is taken from the name
	Data []byte
}

// Input is what Write puts in a file.
type Input struct {
	Recipe    []byte // a .mud3de
	Alt       string
	Views     []View
	Thumbnail []byte // a PNG
	Maps      []Map
	Bake      *Bake
	Store     bool // keep every section as it is, with no compression

	// The baked mesh (M3B.md, "The mesh section"): a solid carries one, of level 0 unless MeshLevel says otherwise.
	NoMesh     bool // leave the mesh out
	MeshLevel  int  // level of detail of the mesh, 0 to 3
	NoNormals  bool // store no smooth normals: the client shades with the crease angle
	OmitRecipe bool // a file with the mesh and no recipe, for a client that never draws from the recipe (needs a mesh)
}

func typeOf(name string) string {
	switch strings.ToLower(name[strings.LastIndex(name, ".")+1:]) {
	case "webp":
		return TypeWebP
	case "png":
		return TypePNG
	case "jpg", "jpeg":
		return TypeJPEG
	}
	return "application/octet-stream"
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Write makes a .m3b from a recipe, its baked views, a thumbnail and the maps. The recipe is read, so a file that is
// not a good model is refused.
func Write(in Input) ([]byte, error) {
	doc, err := mud3de.Parse(in.Recipe)
	if err != nil {
		return nil, err
	}
	man := Manifest{Format: "m3b", Version: Version, Minor: Minor, Requires: []string{}, Name: doc.Name, Title: doc.Title, Alt: in.Alt, Kind: doc.Kind, Faction: doc.Faction,
		SizeM: doc.SizeM, View: doc.View, Zones: []string{}, Palettes: []string{}, Slots: []string{}, Bake: in.Bake}
	if man.Kind == "" {
		man.Kind = "solid"
	}
	var meshes [mud3de.Levels]*mud3de.Mesh
	if doc.Body == nil {
		for n := range mud3de.Levels {
			mesh, err := doc.Tessellate(n)
			if err != nil {
				return nil, err
			}
			meshes[n] = mesh
			man.Levels = append(man.Levels, Level{Level: n, Faces: len(mesh.Faces)})
			if n == mud3de.Levels-1 {
				man.Zones = append(man.Zones, mesh.Zones...)
				man.Palettes = mesh.PaletteNamesOf()
				for _, s := range mesh.Slots {
					man.Slots = append(man.Slots, s.Name)
				}
			}
		}
	}
	if man.Palettes == nil {
		man.Palettes = []string{}
	}
	if len(in.Views) > MaxViews || len(in.Maps) > MaxMaps {
		return nil, bad("at most %d views and %d maps", MaxViews, MaxMaps)
	}
	var blob bytes.Buffer
	add := func(s Section, data []byte) error {
		if len(data) > MaxSection {
			return bad("%s %q is %d bytes; the limit is %d", s.Kind, s.Name, len(data), MaxSection)
		}
		stored := data
		if !in.Store && s.Kind != KindThumbnail && s.Type != TypeWebP && s.Type != TypeJPEG && s.Type != TypePNG {
			var z bytes.Buffer
			w, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
			w.Write(data)
			w.Close()
			if z.Len() < len(data) {
				stored, s.Codec = z.Bytes(), CodecZlib
			}
		}
		s.Version, s.Optional = 1, s.Kind != KindRecipe
		s.Offset, s.Length, s.Raw, s.SHA256 = uint32(blob.Len()), uint32(len(stored)), uint32(len(data)), sum(data)
		blob.Write(stored)
		man.Sections = append(man.Sections, s)
		return nil
	}
	if in.OmitRecipe && (in.NoMesh || doc.Body != nil) {
		return nil, bad("a file with no recipe needs a mesh, and a planet or a star has none")
	}
	if !in.OmitRecipe {
		if err := add(Section{Kind: KindRecipe, Name: doc.Name + ".mud3de", Type: TypeRecipe}, in.Recipe); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	for _, v := range in.Views {
		if v.ID == "" || seen[v.ID] {
			return nil, bad("a view needs a name of its own (%q)", v.ID)
		}
		seen[v.ID] = true
		if len(v.Art) == 0 {
			return nil, bad("view %q has no drawing", v.ID)
		}
		if err := add(Section{Kind: KindView, Name: v.ID, Type: TypeArt, Heading: v.Heading, Elevation: v.Elevation, Palette: v.Palette,
			Width: v.Width, Height: v.Height, Locked: v.Locked}, v.Art); err != nil {
			return nil, err
		}
	}
	if len(in.Thumbnail) > 0 {
		if err := add(Section{Kind: KindThumbnail, Name: "thumbnail", Type: TypePNG}, in.Thumbnail); err != nil {
			return nil, err
		}
	}
	for _, m := range in.Maps {
		if m.Path == "" || len(m.Data) == 0 {
			return nil, bad("a map needs a path and a picture")
		}
		t := m.Type
		if t == "" {
			t = typeOf(m.Path)
		}
		if err := add(Section{Kind: KindMap, Name: m.Path, Type: t}, m.Data); err != nil {
			return nil, err
		}
	}
	if doc.Body == nil && !in.NoMesh {
		if in.MeshLevel < 0 || in.MeshLevel >= mud3de.Levels {
			return nil, bad("the mesh level is 0 to %d, not %d", mud3de.Levels-1, in.MeshLevel)
		}
		data, info, zones, slots, err := bakeMesh(meshes[in.MeshLevel], sum(in.Recipe), !in.NoNormals, man.Zones, man.Slots)
		if err != nil {
			return nil, err
		}
		man.Zones, man.Slots = zones, slots
		if err := add(Section{Kind: KindMesh, Name: fmt.Sprintf("level-%d", info.Level), Type: TypeMesh, Mesh: &info}, data); err != nil {
			return nil, err
		}
	}
	man.Styles = stylesOf(man)
	man.Optional, man.Render = describe(man)
	return seal(Version, 0, man, blob.Bytes())
}

// seal puts a header, the manifest, the sections' bytes and the hash of it all together.
func seal(version uint16, flags uint16, man Manifest, blob []byte) ([]byte, error) {
	mb, err := json.Marshal(man)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(magic)
	var h [8]byte
	binary.LittleEndian.PutUint16(h[0:], version)
	binary.LittleEndian.PutUint16(h[2:], flags)
	binary.LittleEndian.PutUint32(h[4:], uint32(len(mb)))
	out.Write(h[:])
	var c [4]byte
	binary.LittleEndian.PutUint32(c[:], crc32.ChecksumIEEE(mb))
	out.Write(c[:])
	out.Write(mb)
	out.Write(blob)
	all := sha256.Sum256(out.Bytes())
	out.Write(all[:])
	if out.Len() > MaxBytes {
		return nil, bad("the file is %d bytes; the limit is %d", out.Len(), MaxBytes)
	}
	return out.Bytes(), nil
}

// File is a .m3b that has been read: the manifest, and the sections to be opened one at a time.
type File struct {
	Manifest Manifest
	Size     int    // bytes in the file
	Flags    uint16 // the header's flags (advisory bits this reader does not know are kept)
	data     []byte
	skipped  map[int]string // sections this reader does not understand and may skip, and why
}

// Parse reads a .m3b as this code understands it: the header, the manifest and where every section is. It checks the
// hash of the whole file, so a damaged file is refused here. See "Versions" in M3B.md for what it accepts and refuses.
func Parse(b []byte) (*File, error) { return ParseWith(b, Understands) }

// ParseWith is Parse for a reader that understands the features understands says it does (given a feature's name
// without its "@since"). A reader that only draws baked views understands fewer than one that draws 3D; the container
// rules are the same.
func ParseWith(b []byte, understands func(feature string) bool) (f *File, err error) {
	if len(b) > MaxBytes {
		return nil, bad("the file is %d bytes; the limit is %d", len(b), MaxBytes)
	}
	if len(b) < headerLen+32 || !IsContainer(b) {
		return nil, bad("not a .m3b file")
	}
	version, flags := binary.LittleEndian.Uint16(b[8:]), binary.LittleEndian.Uint16(b[10:])
	if version != Version {
		return nil, bad("container version %d; this reader knows version %d (a different major version changes the layout: use a reader written for it)", version, Version)
	}
	if need := flags & FlagRequiredMask &^ requiredFlagsKnown; need != 0 {
		return nil, bad("needs header flag %s", flagNames(need))
	}
	mlen := int(binary.LittleEndian.Uint32(b[12:]))
	if mlen <= 0 || mlen > MaxManifest || headerLen+mlen+32 > len(b) {
		return nil, bad("the manifest is %d bytes", mlen)
	}
	body, tail := b[:len(b)-32], b[len(b)-32:]
	if got := sha256.Sum256(body); !bytes.Equal(got[:], tail) {
		return nil, bad("the file is damaged (its hash does not match)")
	}
	mb := b[headerLen : headerLen+mlen]
	if binary.LittleEndian.Uint32(b[16:]) != crc32.ChecksumIEEE(mb) {
		return nil, bad("the manifest is damaged")
	}
	var man Manifest
	if err := json.Unmarshal(mb, &man); err != nil {
		return nil, bad("the manifest is not JSON: %v", err)
	}
	if man.Format != "m3b" || man.Version != Version {
		return nil, bad("the manifest says %q version %d", man.Format, man.Version)
	}
	if man.Minor < 0 {
		return nil, bad("minor version %d", man.Minor)
	}
	if err := checkFeatures(man, understands); err != nil {
		return nil, err
	}
	blobLen := len(body) - headerLen - mlen
	if len(man.Sections) == 0 || len(man.Sections) > MaxSections {
		return nil, bad("%d sections", len(man.Sections))
	}
	skipped := map[int]string{}
	recipes, newerRecipes, views, nMaps, nMeshes := 0, 0, 0, 0, 0
	for i, s := range man.Sections {
		if int64(s.Offset)+int64(s.Length) > int64(blobLen) {
			return nil, bad("section %d (%s %q) reaches past the end of the file", i, s.Kind, s.Name)
		}
		if s.Raw > MaxSection {
			return nil, bad("section %d is %d bytes; the limit is %d", i, s.Raw, MaxSection)
		}
		// a section this reader cannot use is skipped when the writer said it may be, and is a refusal when not
		why := ""
		switch {
		case !knownKind(s.Kind):
			why = fmt.Sprintf("kind %q", s.Kind)
		case s.Version > 1:
			why = fmt.Sprintf("%s version %d", s.Kind, s.Version)
		case s.Kind == KindMesh && (s.Mesh == nil || s.Mesh.Encoding != MeshEncoding):
			enc := ""
			if s.Mesh != nil {
				enc = s.Mesh.Encoding
			}
			why = fmt.Sprintf("mesh encoding %q", enc)
		case s.Version < 0:
			return nil, bad("section %d has version %d", i, s.Version)
		case s.Codec != "" && s.Codec != CodecZlib:
			why = fmt.Sprintf("codec %q", s.Codec)
		}
		if why != "" {
			if !s.Optional {
				return nil, bad("needs section %s (section %d, %q)", why, i, s.Name)
			}
			skipped[i] = why
			if s.Kind == KindRecipe {
				newerRecipes++
			}
			continue
		}
		switch s.Kind {
		case KindRecipe:
			recipes++
		case KindView:
			views++
			if math.IsNaN(s.Heading) || math.IsNaN(s.Elevation) {
				return nil, bad("view %q has no angle", s.Name)
			}
		case KindMap:
			nMaps++
		case KindMesh:
			nMeshes++
			if s.Mesh.Level < 0 || s.Mesh.Level >= mud3de.Levels {
				return nil, bad("mesh %q is of level %d", s.Name, s.Mesh.Level)
			}
		}
	}
	if nMeshes > MaxMeshes {
		return nil, bad("%d meshes; the limit is %d", nMeshes, MaxMeshes)
	}
	// a file holds one recipe; it may hold none when it holds a mesh, for a client that never draws from the recipe
	if recipes > 1 || recipes+newerRecipes == 0 && nMeshes == 0 {
		return nil, bad("a file holds one recipe, not %d", recipes)
	}
	if views > MaxViews || nMaps > MaxMaps {
		return nil, bad("%d views and %d maps", views, nMaps)
	}
	return &File{Manifest: man, Size: len(b), Flags: flags, data: b[headerLen+mlen : len(body)], skipped: skipped}, nil
}

func knownKind(k string) bool {
	return k == KindRecipe || k == KindView || k == KindThumbnail || k == KindMap || k == KindMesh
}

// Skipped lists the sections this reader does not understand and passed over, with the reason.
func (f *File) Skipped() map[int]string { return maps.Clone(f.skipped) }

// Open reads section i as it is (decompressed, and checked against its hash).
func (f *File) Open(i int) ([]byte, error) {
	if i < 0 || i >= len(f.Manifest.Sections) {
		return nil, bad("no section %d", i)
	}
	if why, ok := f.skipped[i]; ok {
		return nil, bad("section %d is not understood by this reader (%s)", i, why)
	}
	s := f.Manifest.Sections[i]
	raw := f.data[s.Offset : s.Offset+s.Length]
	out := raw
	if s.Codec == CodecZlib {
		r, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, bad("section %d: %v", i, err)
		}
		defer r.Close()
		out, err = io.ReadAll(io.LimitReader(r, int64(s.Raw)+1))
		if err != nil {
			return nil, bad("section %d: %v", i, err)
		}
	}
	if len(out) != int(s.Raw) {
		return nil, bad("section %d is %d bytes, not the %d it says", i, len(out), s.Raw)
	}
	if sum(out) != s.SHA256 {
		return nil, bad("section %d (%s %q) is damaged", i, s.Kind, s.Name)
	}
	return out, nil
}

func (f *File) find(kind, name string) int {
	for i, s := range f.Manifest.Sections {
		if _, skip := f.skipped[i]; !skip && s.Kind == kind && (name == "" || s.Name == name) {
			return i
		}
	}
	return -1
}

// Recipe is the .mud3de, for a client with a renderer.
func (f *File) Recipe() ([]byte, error) {
	i := f.find(KindRecipe, "")
	if i < 0 {
		return nil, bad("the recipe is in a form this reader does not understand")
	}
	return f.Open(i)
}

// Thumbnail is the PNG, or nil when the file has none.
func (f *File) Thumbnail() ([]byte, error) {
	i := f.find(KindThumbnail, "")
	if i < 0 {
		return nil, nil
	}
	return f.Open(i)
}

// Views are the baked views, in the order of the file.
func (f *File) Views() []Section {
	var out []Section
	for i, s := range f.Manifest.Sections {
		if _, skip := f.skipped[i]; !skip && s.Kind == KindView {
			out = append(out, s)
		}
	}
	return out
}

// View is the art of the view called id.
func (f *File) View(id string) ([]byte, error) {
	i := f.find(KindView, id)
	if i < 0 {
		return nil, bad("no view %q", id)
	}
	return f.Open(i)
}

// Map is the picture the recipe names by path.
func (f *File) Map(path string) ([]byte, error) {
	i := f.find(KindMap, path)
	if i < 0 {
		return nil, bad("no map %q", path)
	}
	return f.Open(i)
}

// Nearest is the baked view that is closest to a heading and elevation, preferring one in the palette asked for (""
// asks for the model's own). It is what a client with no renderer shows. ok is false when the file has no view.
func (f *File) Nearest(heading, elevation float64, palette string) (Section, bool) {
	vs := f.Views()
	if len(vs) == 0 {
		return Section{}, false
	}
	dist := func(s Section) float64 {
		d := math.Abs(math.Mod(s.Heading-heading+540, 360) - 180) // the angular distance, 0 .. 180
		e := math.Abs(s.Elevation - elevation)
		p := 0.0
		if s.Palette != palette {
			p = 1000
		}
		return math.Hypot(d, e) + p
	}
	return slices.MinFunc(vs, func(a, b Section) int {
		switch da, db := dist(a), dist(b); {
		case da < db:
			return -1
		case da > db:
			return 1
		}
		return 0
	}), true
}

// Check reads the file as a client would, every section and the recipe: nothing a client needs is missing or damaged.
func (f *File) Check() error {
	for i := range f.Manifest.Sections {
		if _, skip := f.skipped[i]; skip {
			continue
		}
		if _, err := f.Open(i); err != nil {
			return err
		}
	}
	if err := f.checkMeshes(); err != nil {
		return err
	}
	if f.find(KindRecipe, "") < 0 && len(f.Meshes()) > 0 {
		return nil // a file made of a mesh alone: nothing more to compare it with
	}
	rec, err := f.Recipe()
	if err != nil {
		return err
	}
	doc, err := mud3de.Parse(rec)
	if err != nil {
		return err
	}
	if doc.Body != nil {
		for _, name := range []string{doc.Body.Maps.Albedo, doc.Body.Maps.Clouds, doc.Body.Maps.Lights, doc.Body.Maps.Height} {
			if name != "" && f.find(KindMap, name) < 0 {
				return bad("the recipe names the map %q and the file does not hold it", name)
			}
		}
	}
	if doc.Name != f.Manifest.Name {
		return errors.New("m3b: the manifest names " + f.Manifest.Name + " and the recipe " + doc.Name)
	}
	return nil
}
