package m3b

// Versions and features: how files and readers of different ages stay readable to each other. The rules are in
// M3B.md ("Versions"); this file holds the feature registry, the header flags, the render hints, the capability
// ladder and the rewriter that keeps what it does not understand.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// Header flags. The low byte is REQUIRED: a reader that does not know a bit set there refuses the file. The high byte is
// ADVISORY: a reader ignores a bit it does not know. Nothing sets a flag yet; the bits below are reserved for what they say.
const (
	FlagRequiredMask uint16 = 0x00ff
	FlagAdvisoryMask uint16 = 0xff00

	FlagBodyZstd  uint16 = 0x0001 // required: every section's stored bytes are zstd, whatever its codec says (reserved)
	FlagEncrypted uint16 = 0x0002 // required: the sections are encrypted (reserved)
	FlagSigned    uint16 = 0x0100 // advisory: a signature section follows the others (reserved)
	FlagIndexed   uint16 = 0x0200 // advisory: the manifest carries a lookup index for views (reserved)
)

// requiredFlagsKnown is the required bits this code implements: none yet.
const requiredFlagsKnown uint16 = 0

func flagNames(mask uint16) string {
	var out []string
	rest := mask
	for _, f := range []struct {
		bit  uint16
		name string
	}{{FlagBodyZstd, "body-zstd"}, {FlagEncrypted, "encrypted"}} {
		if rest&f.bit != 0 {
			out = append(out, f.name)
			rest &^= f.bit
		}
	}
	if rest != 0 {
		out = append(out, "not defined")
	}
	return fmt.Sprintf("%#04x (%s)", mask, strings.Join(out, ", "))
}

// Planned is the Since of a feature the registry reserves a name for and no reader implements yet.
const Planned = "planned"

// Feature is a name in the registry. Scope is "container" (it changes how the file is read: it may go in requires) or
// "technique" (it is about one way of showing the model: it goes in optional, and the render hints say which
// renderer can use it).
type Feature struct {
	Name  string
	Scope string
	Since string // the m3b version (major.minor) that adds it, or Planned
	Note  string
}

// Features is the registry. A name is never reused for something else.
var Features = []Feature{
	{"recipe.mud3de.v1", "technique", "1.0", "the recipe section is a .mud3de, format 1"},
	{"views.mudart.v1", "technique", "1.0", "baked views are compiled mudart, document 14"},
	{"section.thumbnail", "container", "1.0", "a PNG thumbnail section"},
	{"maps.webp", "technique", "1.0", "a planet's or star's picture maps, as WebP (png and jpeg are always allowed)"},
	{"planet.recipe", "technique", "1.0", "the recipe is a planet (a body drawn per pixel)"},
	{"star.recipe", "technique", "1.0", "the recipe is a star"},
	{"bake.shades", "technique", "1.0", "views are traced in bands of light"},
	{"mesh.baked", "technique", "1.0", "a baked triangle mesh section (quant16-v1), for a client that cannot tessellate a recipe"},
	{"sdf", "technique", Planned, "a signed-distance form of the model"},
	{"lod-streaming", "technique", Planned, "levels of detail as sections a client can fetch one at a time"},
	{"compressed.zstd", "container", Planned, "zstd as a section codec (with FlagBodyZstd when it covers every section)"},
}

func lookup(name string) (Feature, bool) {
	for _, f := range Features {
		if f.Name == name {
			return f, true
		}
	}
	return Feature{}, false
}

// Understands reports whether this code implements the feature called name (its "@since" removed).
func Understands(name string) bool {
	f, ok := lookup(name)
	return ok && f.Since != Planned
}

func splitFeature(entry string) (name, since string) {
	name, since, _ = strings.Cut(entry, "@")
	return
}

func checkFeatures(man Manifest, understands func(string) bool) error {
	for kind, list := range map[string][]string{"requires": man.Requires, "optional": man.Optional} {
		if len(list) > MaxNames {
			return bad("%d names in %s; the limit is %d", len(list), kind, MaxNames)
		}
		for _, e := range list {
			if n, _ := splitFeature(e); n == "" || len(e) > MaxName {
				return bad("a feature in %s is %q", kind, e)
			}
		}
	}
	for _, e := range man.Requires {
		name, since := splitFeature(e)
		if understands(name) {
			continue
		}
		switch f, ok := lookup(name); {
		case ok && f.Since == Planned:
			return bad("needs feature %q (reserved for a later version of the format; no reader has it yet)", name)
		case ok:
			return bad("needs feature %q (added in m3b %s)", name, f.Since)
		case since != "":
			return bad("needs feature %q (added in m3b %s)", name, since)
		}
		return bad("needs feature %q (from a newer version of the format)", name)
	}
	if len(man.Render) > MaxRender {
		return bad("%d techniques in render; the limit is %d", len(man.Render), MaxRender)
	}
	for k, h := range man.Render {
		if k == "" || len(k) > MaxName || h.API < 0 {
			return bad("the render hint %q is not right", k)
		}
	}
	return nil
}

// Hint says which renderer interface a technique needs: API is the lowest wp-mudart-render RENDER_API_VERSION (or
// engine equivalent) that can show it. A client whose renderer is older does not use that technique and goes down the ladder.
type Hint struct {
	API int `json:"api"`
}

// describe is the optional features and the render hints of a manifest, from what its sections are.
func describe(m Manifest) ([]string, map[string]Hint) {
	set := map[string]bool{}
	render := map[string]Hint{}
	for _, s := range m.Sections {
		switch s.Kind {
		case KindRecipe:
			set["recipe.mud3de.v1"] = true
			render["3d"] = Hint{API: RenderAPI}
		case KindView:
			set["views.mudart.v1"] = true
			render["mudart"] = Hint{API: RenderAPI}
		case KindThumbnail:
			set["section.thumbnail"] = true
		case KindMesh:
			set["mesh.baked"] = true
			render["mesh"] = Hint{API: RenderAPI}
		case KindMap:
			if s.Type == TypeWebP {
				set["maps.webp"] = true
			}
		}
	}
	switch m.Kind {
	case "planet":
		set["planet.recipe"] = true
	case "star":
		set["star.recipe"] = true
	}
	if m.Bake != nil && m.Bake.Shades > 0 {
		set["bake.shades"] = true
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	slices.Sort(out)
	return out, render
}

// Techniques are the ways this file can be shown that this reader can find sections for, with the renderer
// interface each needs: "3d" (the recipe), "mesh" (a baked mesh), "mudart" (a baked view), and any other technique the file declares.
// A file that declares none gets the hints its sections imply.
func (f *File) Techniques() map[string]Hint {
	out := map[string]Hint{}
	if f.find(KindRecipe, "") >= 0 {
		out["3d"] = Hint{API: RenderAPI}
	}
	if len(f.Views()) > 0 {
		out["mudart"] = Hint{API: RenderAPI}
	}
	if len(f.Meshes()) > 0 {
		out["mesh"] = Hint{API: RenderAPI}
	}
	for k, h := range f.Manifest.Render {
		if _, have := out[k]; have || (k != "3d" && k != "mudart" && k != "mesh") {
			out[k] = h
		}
	}
	return out
}

// Usable reports whether a renderer of interface version api can show the file by technique.
func (f *File) Usable(technique string, api int) bool {
	h, ok := f.Techniques()[technique]
	return ok && api >= h.API && api > 0
}

// The rungs of the capability ladder, best first. A client takes the first it supports; the manifest only says what each needs.
var Ladder = []string{"3d-gpu", "3d-go", "mesh", "cells", "mudart", "alt"}

// Rungs are the rungs of the ladder a client can use for this file, best first. host says, for each rung the client
// has, the renderer interface version of it ("3d-gpu", "3d-go", "mesh", "cells", "mudart"); "alt" (the alt text and
// the thumbnail) is always there. "mesh" is a client that draws the baked mesh itself (Lua or JS, with or without
// WebGL); a "cells" renderer draws from the recipe when it can, else from the mesh, else from a baked view.
func (f *File) Rungs(host map[string]int) []string {
	var out []string
	for _, r := range Ladder {
		ok := false
		switch r {
		case "3d-gpu", "3d-go":
			ok = f.Usable("3d", host[r])
		case "mesh":
			ok = f.Usable("mesh", host[r])
		case "cells":
			ok = f.Usable("3d", host[r]) || f.Usable("mesh", host[r]) || f.Usable("mudart", host[r])
		case "mudart":
			ok = f.Usable("mudart", host[r])
		case "alt":
			ok = true
		}
		if ok {
			out = append(out, r)
		}
	}
	return out
}

// Rewrite makes the file again with the manifest changed by edit (nil changes nothing). Every section's stored bytes
// are carried over as they are, the unknown ones too, and so are the header's version and flags and every field of
// the manifest and of the sections that this code does not know, so a reader of an older version never loses what
// a newer writer put there. edit may drop or reorder sections and change what they say, but not their Offset and Length,
// which say where their bytes are in this file; the new offsets are made here.
func (f *File) Rewrite(edit func(*Manifest)) ([]byte, error) {
	man := f.Manifest
	man.Sections = slices.Clone(f.Manifest.Sections)
	if edit != nil {
		edit(&man)
	}
	var blob bytes.Buffer
	for i, s := range man.Sections {
		if int64(s.Offset)+int64(s.Length) > int64(len(f.data)) {
			return nil, bad("section %d does not lie in the file it came from", i)
		}
		stored := f.data[s.Offset : s.Offset+s.Length]
		man.Sections[i].Offset = uint32(blob.Len())
		blob.Write(stored)
	}
	return seal(Version, f.Flags, man, blob.Bytes())
}

// JSON: fields this code does not know survive a read and a write (Extra), and the rest is written in the order of the struct.

var (
	knownMu   sync.Mutex
	knownKeys = map[reflect.Type]map[string]bool{}
)

func keysOf(t reflect.Type) map[string]bool {
	knownMu.Lock()
	defer knownMu.Unlock()
	if k, ok := knownKeys[t]; ok {
		return k
	}
	k := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "-" && name != "" {
			k[name] = true
		}
	}
	knownKeys[t] = k
	return k
}

func extraOf(b []byte, t reflect.Type) (map[string]json.RawMessage, error) {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, err
	}
	known := keysOf(t)
	var extra map[string]json.RawMessage
	for k, v := range all {
		if !known[k] {
			if extra == nil {
				extra = map[string]json.RawMessage{}
			}
			extra[k] = v
		}
	}
	return extra, nil
}

func withExtra(known any, extra map[string]json.RawMessage) ([]byte, error) {
	b, err := json.Marshal(known)
	if err != nil || len(extra) == 0 {
		return b, err
	}
	// the known fields in their own order, then the others in the order of their names
	b = b[:len(b)-1]
	names := make([]string, 0, len(extra))
	for k := range extra {
		names = append(names, k)
	}
	slices.Sort(names)
	var out bytes.Buffer
	out.Write(b)
	for _, k := range names {
		kb, _ := json.Marshal(k)
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		out.Write(kb)
		out.WriteByte(':')
		out.Write(extra[k])
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

func (s *Section) UnmarshalJSON(b []byte) error {
	type plain Section
	if err := json.Unmarshal(b, (*plain)(s)); err != nil {
		return err
	}
	var err error
	s.Extra, err = extraOf(b, reflect.TypeOf(plain{}))
	return err
}

func (s Section) MarshalJSON() ([]byte, error) {
	type plain Section
	return withExtra(plain(s), s.Extra)
}

func (m *Manifest) UnmarshalJSON(b []byte) error {
	type plain Manifest
	if err := json.Unmarshal(b, (*plain)(m)); err != nil {
		return err
	}
	var err error
	m.Extra, err = extraOf(b, reflect.TypeOf(plain{}))
	return err
}

func (m Manifest) MarshalJSON() ([]byte, error) {
	type plain Manifest
	return withExtra(plain(m), m.Extra)
}

var _ = binary.LittleEndian // the header layout is in m3b.go
