package m3b

// The plan: how a client with certain abilities will draw a file, worked out from the header and the manifest alone,
// before any section is opened and without checking any hash. M3B.md ("Choosing how to draw") describes the rules.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"
)

// Styles say which ways of drawing the file holds. They are in the manifest (the fixed header, then the manifest, and
// nothing else, is all a reader needs to choose), each with the version of its format and what a reader must know to
// pick among them: the levels of a mesh, the number of views.
type Styles struct {
	Recipe *Style     `json:"recipe,omitempty"` // the .mud3de: a renderer with the engine draws it live (also a planet's or a star's)
	Mesh   *Style     `json:"mesh,omitempty"`   // baked polygons, for a client with no engine
	Views  *Style     `json:"views,omitempty"`  // baked vector art
	Text   *TextStyle `json:"text,omitempty"`   // alt text and a thumbnail: always the last resort
}

// Style is one way of drawing.
type Style struct {
	Version  int    `json:"version"`            // of its format (recipe: the .mud3de format; mesh: the section version; views: the mudart version)
	Levels   []int  `json:"levels,omitempty"`   // mesh: the levels of detail it holds
	Count    int    `json:"count,omitempty"`    // views: how many
	Maps     int    `json:"maps,omitempty"`     // recipe of a planet or star: how many picture maps it names
	Encoding string `json:"encoding,omitempty"` // mesh: the layout of its data
}

// TextStyle says what a client with no pictures has.
type TextStyle struct {
	Alt       bool `json:"alt"`
	Thumbnail bool `json:"thumbnail"`
}

// stylesOf works the styles out from the section list, for a file that does not state them.
func stylesOf(m Manifest) *Styles {
	st := &Styles{}
	for _, s := range m.Sections {
		v := max(s.Version, 1)
		switch s.Kind {
		case KindRecipe:
			if st.Recipe == nil || v > st.Recipe.Version {
				st.Recipe = &Style{Version: v, Maps: st.maps()}
			}
		case KindMesh:
			if st.Mesh == nil {
				st.Mesh = &Style{Version: v}
			}
			st.Mesh.Version = max(st.Mesh.Version, v)
			if s.Mesh != nil {
				st.Mesh.Levels = append(st.Mesh.Levels, s.Mesh.Level)
				st.Mesh.Encoding = s.Mesh.Encoding
			}
		case KindView:
			if st.Views == nil {
				st.Views = &Style{Version: v}
			}
			st.Views.Version = max(st.Views.Version, v)
			st.Views.Count++
		case KindThumbnail:
			if st.Text == nil {
				st.Text = &TextStyle{}
			}
			st.Text.Thumbnail = true
		case KindMap:
			if st.Recipe == nil {
				st.Recipe = &Style{Version: 1}
			}
			st.Recipe.Maps++
		}
	}
	if st.Mesh != nil {
		slices.Sort(st.Mesh.Levels)
	}
	if m.Alt != "" {
		if st.Text == nil {
			st.Text = &TextStyle{}
		}
		st.Text.Alt = true
	}
	return st
}

func (s *Styles) maps() int {
	if s.Recipe != nil {
		return s.Recipe.Maps
	}
	return 0
}

// Caps is what a client can do. Zero values are "cannot": a client sets what it has.
type Caps struct {
	Recipe3D    bool // it has the engine and draws the recipe
	RecipeLevel int  // the highest level of detail it draws the recipe at, 0 to 3
	Mesh        bool // it draws a baked mesh (Lua or JS, with or without WebGL)
	MeshLevel   int  // the highest level of mesh it can draw: 0 without WebGL, up to 3 with it
	Views       bool // it draws baked vector art (.mudart)
	Text        bool // it can show text (and a thumbnail if it can show pictures)

	// RenderAPI is, per technique ("3d", "mesh", "mudart"), the highest renderer interface version it has. When nil it
	// is taken to have the current one (RenderAPI) of every technique it can do; a technique missing from a map has none.
	RenderAPI map[string]int

	// Understands says which features it knows by name (without "@since"). When nil it is this package's Understands.
	Understands func(feature string) bool
}

// Way is one way the file will be drawn: the style, the version of it that the client will read and the level of
// detail it will draw.
type Way struct {
	Style   string `json:"style"` // "recipe", "mesh", "views" or "text"
	Version int    `json:"version"`
	Level   int    `json:"level"`           // recipe and mesh: the level of detail used; views and text: 0
	Count   int    `json:"count,omitempty"` // views: how many it can choose from
}

// Reason says why a style the client can draw cannot be used for this file: the feature, version, renderer interface
// or level that is missing, and when the format added it. A style the client never draws is not listed.
type Reason struct {
	Style   string `json:"style"`
	Feature string `json:"feature"` // what is missing
	Since   string `json:"since"`   // what added it ("m3b 1.2", "renderer api 2"), or "" when the file does not say
	Why     string `json:"why"`
}

func (r Reason) String() string {
	if r.Since != "" {
		return fmt.Sprintf("%s: %s (added in %s)", r.Style, r.Why, r.Since)
	}
	return r.Style + ": " + r.Why
}

// Plan is how a file will be drawn: the ways in order of preference (recipe, mesh, views, text), and what could not be used.
type Plan struct {
	Kind     string   `json:"kind"`
	Ways     []Way    `json:"ways"`
	Unusable []Reason `json:"unusable"`
}

// Plan works out how a client with caps draws the manifest's file, from the manifest alone. It returns an error when
// nothing can be shown, not even text; the plan says why.
func (m *Manifest) Plan(c Caps) (Plan, error) {
	st := m.Styles
	if st == nil {
		st = stylesOf(*m)
	}
	p := Plan{Kind: m.Kind, Ways: []Way{}, Unusable: []Reason{}}
	know := c.Understands
	if know == nil {
		know = Understands
	}
	api := func(technique string) (have, need int) {
		have = RenderAPI
		if c.RenderAPI != nil {
			have = c.RenderAPI[technique]
		}
		need = RenderAPI
		if h, ok := m.Render[technique]; ok {
			need = h.API
		}
		return
	}
	// a feature the file requires that the client does not know shuts every picture, whatever else it has
	var unknown *Reason
	for _, e := range m.Requires {
		name, since := splitFeature(e)
		if know(name) {
			continue
		}
		if f, ok := lookup(name); ok && f.Since != Planned {
			since = "m3b " + f.Since
		} else if since != "" {
			since = "m3b " + since
		}
		unknown = &Reason{Feature: name, Since: since, Why: fmt.Sprintf("needs the feature %q", name)}
		break
	}
	no := func(style string, r Reason) { r.Style = style; p.Unusable = append(p.Unusable, r) }
	for _, style := range []string{"recipe", "mesh", "views"} {
		var s *Style
		switch style {
		case "recipe":
			s = st.Recipe
		case "mesh":
			s = st.Mesh
		case "views":
			s = st.Views
		}
		if s == nil {
			continue
		}
		can := map[string]bool{"recipe": c.Recipe3D, "mesh": c.Mesh, "views": c.Views}[style]
		tech := map[string]string{"recipe": "3d", "mesh": "mesh", "views": "mudart"}[style]
		switch {
		case !can: // not something this client does: not a reason, only what the file could have given it
			continue
		case unknown != nil:
			no(style, *unknown)
			continue
		case s.Version > 1:
			no(style, Reason{Feature: fmt.Sprintf("%s version %d", style, s.Version), Why: fmt.Sprintf("the %s is in version %d; this reader knows 1", style, s.Version), Since: fmt.Sprintf("m3b 1.%d or later", m.Minor)})
			continue
		case style == "mesh" && s.Encoding != "" && s.Encoding != MeshEncoding:
			no(style, Reason{Feature: "mesh encoding " + s.Encoding, Why: fmt.Sprintf("the mesh is stored as %q", s.Encoding), Since: fmt.Sprintf("m3b 1.%d or later", m.Minor)})
			continue
		}
		if have, need := api(tech); have < need {
			no(style, Reason{Feature: fmt.Sprintf("renderer api %d for %s", need, tech), Since: fmt.Sprintf("renderer api %d", need),
				Why: fmt.Sprintf("the file needs the %s renderer at api %d; the client has %d", tech, need, have)})
			continue
		}
		w := Way{Style: style, Version: max(s.Version, 1)}
		switch style {
		case "recipe":
			w.Level = min(max(c.RecipeLevel, 0), 3)
		case "mesh":
			if m.Kind == "planet" || m.Kind == "star" {
				no(style, Reason{Feature: "mesh of a " + m.Kind, Why: "a " + m.Kind + " has no polygons"})
				continue
			}
			best := -1
			for _, l := range s.Levels {
				if l <= c.MeshLevel && l > best {
					best = l
				}
			}
			if best < 0 {
				no(style, Reason{Feature: fmt.Sprintf("mesh of a level up to %d", c.MeshLevel), Why: fmt.Sprintf("the file holds mesh levels %v; the client draws up to level %d", s.Levels, c.MeshLevel)})
				continue
			}
			w.Level = best
		case "views":
			w.Count = s.Count
		}
		p.Ways = append(p.Ways, w)
	}
	if c.Text && st.Text != nil && (st.Text.Alt || st.Text.Thumbnail) {
		p.Ways = append(p.Ways, Way{Style: "text", Version: 1})
	} else if c.Text {
		no("text", Reason{Feature: "alt text", Why: "the file has no alt text and no thumbnail"})
	}
	if len(p.Ways) == 0 {
		return p, bad("nothing in this file can be shown by this client")
	}
	return p, nil
}

// Plan is the manifest's plan for a file read in full.
func (f *File) Plan(c Caps) (Plan, error) { return f.Manifest.Plan(c) }

// PlanFromHeader reads only the fixed header and the manifest from r (the first headerLen+manifest bytes of the
// file), checks the version, the flags and the manifest's checksum and returns the plan. It opens no section and does
// not read, or check the hash of, the rest of the file, so a client can decide whether to fetch a section at all.
func PlanFromHeader(r io.Reader, c Caps) (Plan, error) {
	var h [headerLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Plan{}, bad("not a .m3b file")
	}
	if !IsContainer(h[:]) {
		return Plan{}, bad("not a .m3b file")
	}
	if v := binary.LittleEndian.Uint16(h[8:]); v != Version {
		return Plan{}, bad("container version %d; this reader knows version %d (a different major version changes the layout: use a reader written for it)", v, Version)
	}
	if need := binary.LittleEndian.Uint16(h[10:]) & FlagRequiredMask &^ requiredFlagsKnown; need != 0 {
		return Plan{}, bad("needs header flag %s", flagNames(need))
	}
	mlen := int(binary.LittleEndian.Uint32(h[12:]))
	if mlen <= 0 || mlen > MaxManifest {
		return Plan{}, bad("the manifest is %d bytes", mlen)
	}
	mb := make([]byte, mlen)
	if _, err := io.ReadFull(r, mb); err != nil {
		return Plan{}, bad("the file ends inside the manifest")
	}
	if binary.LittleEndian.Uint32(h[16:]) != crc32.ChecksumIEEE(mb) {
		return Plan{}, bad("the manifest is damaged")
	}
	var man Manifest
	if err := json.Unmarshal(mb, &man); err != nil {
		return Plan{}, bad("the manifest is not JSON: %v", err)
	}
	if man.Format != "m3b" || man.Version != Version {
		return Plan{}, bad("the manifest says %q version %d", man.Format, man.Version)
	}
	return man.Plan(c)
}

// Describe is the plan on one line each, for a log or a report.
func (p Plan) Describe() string {
	var parts []string
	for _, w := range p.Ways {
		parts = append(parts, fmt.Sprintf("%s v%d level %d", w.Style, w.Version, w.Level))
	}
	return strings.Join(parts, " > ")
}
