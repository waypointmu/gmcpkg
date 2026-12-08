package gmcpplus

// The publisher's checks of shared art (section 3.3.15): the aliases against the manifest's
// requirements, each reference, and the names against the packs the checker was given.

import (
	"encoding/json"
	"io/fs"
	"maps"
	"slices"
	"strings"
)

// Packs are the art pack releases a checker resolved: pack id to the pack's files. Whoever
// gives one has chosen a release within the range the package requires.
type Packs map[string]fs.FS

type packCheck struct {
	aliases map[string]string
	packs   Packs
}

// artPacks checks the declarations of gmcp. The manifest, when the folder has one, must
// require each pack as an optional dependency with a version.
func (c *checker) artPacks(g *GMCP, files fs.FS) {
	c.file = "gmcp"
	for _, d := range g.badPacks {
		c.line = d.line
		c.err("duplicate_id", "art pack alias %q is used twice", d.alias)
	}
	type need struct {
		ID, Version string
		Optional    bool
	}
	var man struct{ Requires []need }
	have := false
	if files != nil {
		if b, err := readFile(files, "mudpackage.json"); err == nil && checkDepth(b) == nil {
			have = json.Unmarshal(b, &man) == nil
		}
	}
	for _, alias := range slices.Sorted(maps.Keys(g.ArtPacks)) {
		id := g.ArtPacks[alias]
		c.line = g.packLines[alias]
		if !ValidAlias(alias) {
			c.err("bad_art_pack", "alias %q: a lower-case letter, then up to 31 lower-case letters, digits or -", alias)
		}
		if !rePackID.MatchString(id) {
			c.err("bad_art_pack", "%q is not a package id", id)
			continue
		}
		if have && !slices.ContainsFunc(man.Requires, func(n need) bool { return n.ID == id && n.Version != "" && n.Optional }) {
			c.err("bad_art_pack", "%s must be in the manifest's requires with a version and \"optional\": true", id)
		}
		if c.pack.packs[id] == nil {
			c.warn("art_names_unchecked", "the art pack %s was not to hand, so no name in it was checked", id)
		}
	}
}

// artUse is a drawing something names, with its fallback and the layers that are referred to.
type artUse struct {
	art, fallback *ArtRef
	line          int
	refs          []artRef
}

func (c *checker) drawing(files fs.FS, u artUse, def bool) {
	if u.art == nil {
		if u.fallback != nil {
			c.line = u.line
			c.err("bad_art_ref", "a fallback without a drawing")
		}
		return
	}
	c.line = u.line
	if u.fallback != nil && !u.fallback.Fixed() {
		c.err("bad_art_ref", "%s: a fallback has no placeholder", u.fallback)
	}
	if !u.art.Fixed() && u.fallback == nil {
		c.err("bad_art_ref", "%s: a name chosen by data needs a fallback", u.art)
	} else if u.art.Pack != "" && u.art.Fixed() && u.fallback == nil {
		c.warn("no_art_fallback", "%s has no fallback for when the pack is not there", u.art)
	}
	// The layers are looked for in every fixed one: for a name chosen by data, the fallback.
	for _, r := range []*ArtRef{u.art, u.fallback} {
		if r == nil {
			continue
		}
		c.line = u.line
		c.ref(files, *r, u.refs, def)
	}
}

func (c *checker) ref(files fs.FS, r ArtRef, refs []artRef, def bool) {
	if r.Pack == "" {
		if strings.HasPrefix(r.File, "@") || strings.ContainsAny(r.File, "{}") {
			_, err := ParseArtRef(r.File, def)
			if err == nil {
				c.err("bad_art_ref", "%q is not a drawing's name", r.File)
			} else {
				c.err("bad_art_ref", "%q: %v", r.File, err)
			}
			return
		}
		c.art(files, r.File, c.line, refs)
		return
	}
	id, declared := c.pack.aliases[r.Pack]
	if !declared {
		c.err("unknown_art_pack", "%s: no art-pack declares the alias %q", r, r.Pack)
		return
	}
	// The text as written is read again, so that compiled files are held to the same rules.
	if _, err := ParseArtRef(r.String(), def); err != nil {
		c.err("bad_art_ref", "%s: %v", r, err)
		return
	}
	pack := c.pack.packs[id]
	if pack == nil || !r.Fixed() {
		return
	}
	if !fs.ValidPath(r.File) {
		c.err("bad_art_ref", "%s", r)
		return
	}
	b, err := readFile(pack, r.File)
	if err != nil {
		c.err("missing_art", "%s: %s has no %s", r, id, r.File)
		return
	}
	c.layers(r.String(), b, refs)
}

func (c *checker) layers(name string, b []byte, refs []artRef) {
	ids := artIDs(b)
	for _, r := range refs {
		if r.ref != "" && ids != nil && !ids[r.ref] {
			c.line = r.line
			c.warn("unknown_ref", "%s has no part %q", name, r.ref)
		}
	}
}
