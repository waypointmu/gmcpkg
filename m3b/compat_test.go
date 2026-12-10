package m3b

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// future makes a file as a writer of a later version might: edit changes the manifest and adds bytes to the data.
func future(t *testing.T, flags uint16, edit func(m *Manifest, add func(Section, []byte) int)) []byte {
	t.Helper()
	b, _ := sample(t)
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	man, blob := f.Manifest, bytes.Clone(f.data)
	man.Sections = append([]Section(nil), man.Sections...)
	add := func(s Section, data []byte) int {
		s.Offset, s.Length, s.Raw, s.SHA256 = uint32(len(blob)), uint32(len(data)), uint32(len(data)), sum(data)
		blob = append(blob, data...)
		man.Sections = append(man.Sections, s)
		return len(man.Sections) - 1
	}
	edit(&man, add)
	out, err := seal(Version, flags, man, blob)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func refused(t *testing.T, name string, b []byte, want ...string) {
	t.Helper()
	_, err := Parse(b)
	if err == nil || !strings.HasPrefix(err.Error(), "m3b:") {
		t.Errorf("%s: %v", name, err)
		return
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%s: %q does not say %q", name, err, w)
		}
	}
}

func TestWritesTheVersionFields(t *testing.T) {
	b, _ := sample(t)
	f, _ := Parse(b)
	m := f.Manifest
	if m.Minor != Minor || m.Requires == nil || len(m.Requires) != 0 {
		t.Errorf("minor %d, requires %v", m.Minor, m.Requires)
	}
	if got := strings.Join(m.Optional, " "); got != "mesh.baked recipe.mud3de.v1 section.thumbnail views.mudart.v1" {
		t.Errorf("optional %q", got)
	}
	if m.Render["3d"].API != RenderAPI || m.Render["mudart"].API != RenderAPI || m.Render["mesh"].API != RenderAPI {
		t.Errorf("render %v", m.Render)
	}
	for i, s := range m.Sections {
		if s.Version != 1 || s.Optional != (s.Kind != KindRecipe) {
			t.Errorf("section %d: version %d optional %v", i, s.Version, s.Optional)
		}
	}
	for _, name := range append(m.Optional, m.Requires...) {
		if !Understands(name) {
			t.Errorf("the writer lists %q and the registry does not know it", name)
		}
	}
}

func TestFutureFileIsRead(t *testing.T) {
	first := 0
	b := future(t, FlagSigned|FlagIndexed, func(m *Manifest, add func(Section, []byte) int) {
		m.Minor = 7
		m.Optional = append(m.Optional, "splat.cloud", "something.new")
		m.Render["sdf"] = Hint{API: 3}
		m.Render["3d"] = Hint{API: 2}
		m.Extra = map[string]json.RawMessage{"lod": json.RawMessage(`{"steps":[1,2,3]}`)}
		first = add(Section{Kind: "splat", Name: "hull", Type: "application/octet-stream", Optional: true, Version: 1}, []byte("triangles"))
		add(Section{Kind: KindView, Name: "side2", Type: TypeArt, Optional: true, Version: 2, Heading: 90}, []byte("art v2"))
		add(Section{Kind: KindView, Name: "side3", Type: TypeArt, Optional: true, Version: 1, Heading: 90, Codec: "zstd"}, []byte("zstd bytes"))
		add(Section{Kind: KindRecipe, Name: "x.mud3dx", Type: "application/vnd.waypointmu.mud3dx", Optional: true, Version: 2}, []byte("recipe 2"))
	})
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Check(); err != nil {
		t.Fatal(err)
	}
	if f.Manifest.Minor != 7 || f.Flags != FlagSigned|FlagIndexed || string(f.Manifest.Extra["lod"]) != `{"steps":[1,2,3]}` {
		t.Errorf("minor %d, flags %#x, extra %v", f.Manifest.Minor, f.Flags, f.Manifest.Extra)
	}
	if n := len(f.Skipped()); n != 4 {
		t.Errorf("skipped %v", f.Skipped())
	}
	for _, v := range f.Views() {
		if strings.HasPrefix(v.Name, "side2") || v.Name == "side3" {
			t.Errorf("the view %s was not skipped", v.Name)
		}
	}
	if len(f.Views()) != 3 {
		t.Errorf("views %d", len(f.Views()))
	}
	if _, err := f.View("side2"); err == nil {
		t.Error("a skipped view was found")
	}
	if _, err := f.Open(first); err == nil || !strings.HasPrefix(err.Error(), "m3b:") {
		t.Errorf("a skipped section opened: %v", err)
	}
	if _, err := f.Recipe(); err != nil {
		t.Errorf("the known recipe: %v", err)
	}
	// the declared hints win, and a technique this reader has never heard of is still listed
	if h := f.Techniques(); h["3d"].API != 2 || h["sdf"].API != 3 || h["mudart"].API != 1 {
		t.Errorf("techniques %v", h)
	}
	if f.Usable("3d", 1) || !f.Usable("3d", 2) || !f.Usable("mudart", 1) || f.Usable("sdf", 2) || f.Usable("mudart", 0) {
		t.Error("Usable")
	}
}

func TestUnknownIsRefusedWhenRequired(t *testing.T) {
	good, _ := sample(t)
	_ = good
	mk := func(edit func(m *Manifest, add func(Section, []byte) int)) []byte { return future(t, 0, edit) }
	refused(t, "unknown feature", mk(func(m *Manifest, _ func(Section, []byte) int) { m.Requires = []string{"future.thing@1.2"} }), `"future.thing"`, "1.2")
	refused(t, "unknown feature, no version", mk(func(m *Manifest, _ func(Section, []byte) int) { m.Requires = []string{"future.thing"} }), `"future.thing"`, "newer")
	refused(t, "planned feature", mk(func(m *Manifest, _ func(Section, []byte) int) { m.Requires = []string{"compressed.zstd"} }), `"compressed.zstd"`, "reserved")
	refused(t, "unknown section", mk(func(m *Manifest, add func(Section, []byte) int) {
		add(Section{Kind: "splat", Name: "hull", Version: 1}, []byte("x"))
	}), `kind "splat"`)
	refused(t, "later section version", mk(func(m *Manifest, _ func(Section, []byte) int) {
		m.Sections[1].Version, m.Sections[1].Optional = 2, false
	}), "view version 2")
	refused(t, "unknown codec, required", mk(func(m *Manifest, _ func(Section, []byte) int) {
		m.Sections[1].Codec, m.Sections[1].Optional = "zstd", false
	}), `codec "zstd"`)
	refused(t, "negative minor", mk(func(m *Manifest, _ func(Section, []byte) int) { m.Minor = -1 }), "minor")
	refused(t, "too many names", mk(func(m *Manifest, _ func(Section, []byte) int) { m.Optional = make([]string, MaxNames+1) }), "names")
	refused(t, "empty name", mk(func(m *Manifest, _ func(Section, []byte) int) { m.Optional = []string{""} }), "feature")
	refused(t, "later required flag", future(t, 0x0004, func(*Manifest, func(Section, []byte) int) {}), "header flag 0x0004 (not defined)")
	refused(t, "a required flag the registry plans", future(t, FlagBodyZstd, func(*Manifest, func(Section, []byte) int) {}), "header flag 0x0001 (body-zstd)")

	// a later major version changes the layout: refused whatever else is true
	major := future(t, 0, func(*Manifest, func(Section, []byte) int) {})
	binary.LittleEndian.PutUint16(major[8:], 2)
	refused(t, "later major", reseal(major, func(*Manifest) {}), "version 2")
	m1 := bytes.Clone(major)
	binary.LittleEndian.PutUint16(m1[8:], 0)
	refused(t, "major 0", reseal(m1, func(*Manifest) {}), "version 0")
}

func TestRequiresIsWhatTheReaderSays(t *testing.T) {
	b := future(t, 0, func(m *Manifest, _ func(Section, []byte) int) { m.Requires = []string{"recipe.mud3de.v1"} })
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
	// a reader that does not draw 3D can refuse what asks for it, and a reader that knows less can accept what asks for less
	_, err := ParseWith(b, func(n string) bool { return n != "recipe.mud3de.v1" })
	if err == nil || !strings.Contains(err.Error(), `"recipe.mud3de.v1"`) || !strings.Contains(err.Error(), "1.0") {
		t.Errorf("%v", err)
	}
	if _, err := ParseWith(future(t, 0, func(*Manifest, func(Section, []byte) int) {}), func(string) bool { return false }); err != nil {
		t.Errorf("a file that requires nothing is read by a reader that knows nothing: %v", err)
	}
}

func TestRewriteKeepsWhatItDoesNotKnow(t *testing.T) {
	b, _ := sample(t)
	f, _ := Parse(b)
	again, err := f.Rewrite(nil)
	if err != nil || !bytes.Equal(again, b) {
		t.Fatalf("a rewrite with no change differs from the file: %v", err)
	}

	fb := future(t, FlagSigned, func(m *Manifest, add func(Section, []byte) int) {
		m.Minor = 4
		m.Extra = map[string]json.RawMessage{"lod": json.RawMessage(`[1,2]`), "zz": json.RawMessage(`"last"`)}
		i := add(Section{Kind: "splat", Name: "hull", Type: "application/octet-stream", Optional: true, Version: 1}, []byte("triangles"))
		m.Sections[i].Extra = map[string]json.RawMessage{"lodLevel": json.RawMessage(`3`)}
	})
	ff, err := Parse(fb)
	if err != nil {
		t.Fatal(err)
	}
	// an edit that drops a view and sets a title; the unknown section, field and flag survive
	out, err := ff.Rewrite(func(m *Manifest) {
		m.Title = "changed"
		m.Sections = append(m.Sections[:1:1], m.Sections[2:]...)
	})
	if err != nil {
		t.Fatal(err)
	}
	g, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(); err != nil {
		t.Fatal(err)
	}
	if g.Flags != FlagSigned || g.Manifest.Minor != 4 || g.Manifest.Title != "changed" {
		t.Errorf("flags %#x minor %d title %q", g.Flags, g.Manifest.Minor, g.Manifest.Title)
	}
	if string(g.Manifest.Extra["lod"]) != `[1,2]` || string(g.Manifest.Extra["zz"]) != `"last"` {
		t.Errorf("manifest extra %v", g.Manifest.Extra)
	}
	var kept *Section
	for i, s := range g.Manifest.Sections {
		if s.Kind == "splat" {
			kept = &g.Manifest.Sections[i]
		}
	}
	if kept == nil || string(kept.Extra["lodLevel"]) != "3" {
		t.Fatalf("the unknown section: %+v", kept)
	}
	if len(g.Views()) != len(ff.Views())-1 {
		t.Errorf("views %d, was %d", len(g.Views()), len(ff.Views()))
	}
	// its bytes are as they were
	i := -1
	for j, s := range g.Manifest.Sections {
		if s.Kind == "splat" {
			i = j
		}
	}
	if raw := g.data[kept.Offset : kept.Offset+kept.Length]; string(raw) != "triangles" {
		t.Errorf("the unknown section's bytes are %q (section %d)", raw, i)
	}
	// and a section edit that points outside the file is refused
	if _, err := ff.Rewrite(func(m *Manifest) { m.Sections[1].Length = 1 << 30 }); err == nil {
		t.Error("a section outside the file was written")
	}
}

func TestRungs(t *testing.T) {
	b, _ := sample(t)
	f, _ := Parse(b)
	cases := []struct {
		name string
		host map[string]int
		want string
	}{
		{"a client with everything", map[string]int{"3d-gpu": 1, "3d-go": 1, "cells": 1, "mudart": 1}, "3d-gpu 3d-go cells mudart alt"},
		{"no gpu", map[string]int{"3d-go": 1, "cells": 1, "mudart": 1}, "3d-go cells mudart alt"},
		{"vector art only", map[string]int{"mudart": 1}, "mudart alt"},
		{"terminal", map[string]int{"cells": 1}, "cells alt"},
		{"nothing", nil, "alt"},
		{"a renderer older than the file wants", map[string]int{"3d-go": 0, "mudart": 1}, "mudart alt"},
	}
	for _, c := range cases {
		if got := strings.Join(f.Rungs(c.host), " "); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// a file with no views gives a terminal client its recipe, and a vector-art client nothing
	b2, _ := Write(Input{Recipe: recipe(t)})
	g, _ := Parse(b2)
	if got := strings.Join(g.Rungs(map[string]int{"3d-go": 1, "cells": 1, "mudart": 1}), " "); got != "3d-go cells alt" {
		t.Errorf("no views: %q", got)
	}
	// a file whose 3d needs renderer API 2
	h := future(t, 0, func(m *Manifest, _ func(Section, []byte) int) { m.Render["3d"] = Hint{API: 2} })
	hf, _ := Parse(h)
	if got := strings.Join(hf.Rungs(map[string]int{"3d-go": 1, "cells": 1, "mudart": 1}), " "); got != "cells mudart alt" {
		t.Errorf("3d api 2: %q", got)
	}
}

func TestRegistry(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range Features {
		if seen[f.Name] || f.Name == "" || (f.Scope != "container" && f.Scope != "technique") || f.Since == "" {
			t.Errorf("feature %+v", f)
		}
		seen[f.Name] = true
		if (f.Since == Planned) == Understands(f.Name) {
			t.Errorf("%s: planned and understood disagree", f.Name)
		}
	}
	if FlagRequiredMask&FlagAdvisoryMask != 0 || FlagBodyZstd&FlagRequiredMask == 0 || FlagSigned&FlagAdvisoryMask == 0 {
		t.Error("flag masks")
	}
}

// Wrap-around at 360, the palette asked for, and ties (the earlier view of the file wins).
func TestNearestWrapPaletteTies(t *testing.T) {
	v := func(name string, h, e float64, pal string) Section {
		return Section{Kind: KindView, Name: name, Heading: h, Elevation: e, Palette: pal}
	}
	f := &File{Manifest: Manifest{Sections: []Section{v("ten", 10, 0, ""), v("back", 180, 0, ""), v("karath-front", 0, 0, "karath"), v("a", 90, 0, ""), v("b", 270, 0, "")}}}
	for _, c := range []struct {
		h, e    float64
		palette string
		want    string
	}{
		{350, 0, "", "ten"},                   // 20 away from ten across 0/360, 170 from back
		{355, 0, "karath", "karath-front"},    // the palette asked for wins over a nearer view of another
		{355, 0, "none-such", "karath-front"}, // no view in that palette: the nearest of any
		{180, 0, "", "back"},
		{0, 0, "", "ten"}, // palette "" asks for the model's own: the karath view at 0 is in another palette
	} {
		if got, _ := f.Nearest(c.h, c.e, c.palette); got.Name != c.want {
			t.Errorf("Nearest(%v, %v, %q) = %q, want %q", c.h, c.e, c.palette, got.Name, c.want)
		}
	}
	// 180 degrees from both: the first in the file
	g := &File{Manifest: Manifest{Sections: []Section{v("first", 90, 0, ""), v("second", 270, 0, "")}}}
	if got, _ := g.Nearest(0, 0, ""); got.Name != "first" {
		t.Errorf("tie: %q", got.Name)
	}
	// the elevation counts as much as the heading
	h := &File{Manifest: Manifest{Sections: []Section{v("side", 90, 0, ""), v("tq", 60, 30, "")}}}
	if got, _ := h.Nearest(60, 30, ""); got.Name != "tq" {
		t.Errorf("elevation: %q", got.Name)
	}
}

var osReadFile = os.ReadFile
