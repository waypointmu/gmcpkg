package gmcpkg

// The publisher's checks of shared art (GMCP+ SPEC.3 3.2.24 and 3.3.15): the drawings of an
// art library and of a skin's replacements, and the packs a package's names are checked against.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/waypointmu/gmcpkg/gmcpplus"
)

// SkinArtFolder is where a skin carries its replacements: art-packs/<pack id>/<path>.
const SkinArtFolder = "art-packs"

// artPacksFor opens the art pack folders of BuildOptions.ArtPacks. One that no requirement of
// the manifest accepts is not used, and said so.
func (t *sourceTree) artPacksFor(m Manifest, dirs []string) (gmcpplus.Packs, func(), error) {
	packs := gmcpplus.Packs{}
	var open []*os.Root
	done := func() {
		for _, r := range open {
			r.Close()
		}
	}
	for _, dir := range dirs {
		b, err := readLocal(filepath.Join(dir, rules.ManifestFile), rules.Limits.Manifest)
		if err != nil {
			done()
			return nil, nil, fmt.Errorf("art pack %s: %w", dir, err)
		}
		var pack Manifest
		o, err := Parse(b)
		if err == nil {
			err = decode(o, &pack)
		}
		if err == nil && !pack.IsArtLibrary() {
			err = fmt.Errorf("%s is not an art library", pack.ID)
		}
		if err != nil {
			done()
			return nil, nil, fmt.Errorf("art pack %s: %w", dir, err)
		}
		i := slices.IndexFunc(m.Requires, func(n Need) bool { return n.ID == pack.ID })
		if i >= 0 && !InRange(pack.Version, m.Requires[i].Version) {
			t.warnings = append(t.warnings, gmcpplus.Issue{File: rules.ManifestFile, Code: "art_version", Warning: true,
				Message: fmt.Sprintf("%s %s is outside the required %s and was not used", pack.ID, pack.Version, m.Requires[i].Version)})
			continue
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			done()
			return nil, nil, err
		}
		open = append(open, root)
		packs[pack.ID] = root.FS()
	}
	return packs, done, nil
}

// artDrawing checks a compiled drawing against the members of its schema (document 14) that
// say what it is, and that the pictures and fonts it refers to are among files.
func artDrawing(b []byte, files map[string][]byte) []string {
	var d struct {
		Format       any `json:"format"`
		Source       any `json:"source"`
		SourceSHA256 any `json:"source_sha256"`
		ViewBox      []float64
		Fonts        []struct{ Family, File string }
		Layers       []struct {
			Box []float64
			PNG string `json:"png"`
		}
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return []string{"not a compiled drawing: " + err.Error()}
	}
	var out []string
	if d.Format != float64(1) {
		out = append(out, "not a compiled drawing of format 1")
	}
	if s, _ := d.Source.(string); s == "" {
		out = append(out, "it names no source")
	}
	if s, _ := d.SourceSHA256.(string); !sha256Re.MatchString(s) {
		out = append(out, "source_sha256 is missing or bad")
	}
	if len(d.ViewBox) != 4 || d.Layers == nil || slices.ContainsFunc(d.Layers, func(l struct {
		Box []float64
		PNG string `json:"png"`
	}) bool {
		return len(l.Box) != 4
	}) {
		out = append(out, "it needs a viewBox and layers, each with a box")
	}
	needs := func(name string) {
		if name != "" && files[name] == nil {
			out = append(out, "it refers to "+name+", which is not in the package")
		}
	}
	for _, f := range d.Fonts {
		needs(f.File)
	}
	for _, l := range d.Layers {
		needs(l.PNG)
	}
	return out
}

// declaresLook reports a compiled gmcp.json that names a look (section 3.2.19).
func declaresLook(b []byte) bool {
	var g gmcpplus.GMCP
	return b != nil && gmcpplus.Decode(b, &g) == nil && g.Look != nil
}

// checkArt checks the drawings of an art library and of a skin's replacements.
func (t *sourceTree) checkArt(m Manifest, packs gmcpplus.Packs) error {
	library := m.IsArtLibrary()
	if !library && m.Kind != "skin" && !(m.Kind == "world" && declaresLook(t.payload[gmcpplus.JSONFile])) {
		return nil
	}
	var bad FieldErrors
	warn := func(file, code, format string, a ...any) {
		t.warnings = append(t.warnings, gmcpplus.Issue{File: file, Code: code, Message: fmt.Sprintf(format, a...), Warning: true})
	}
	unchecked := map[string]bool{}
	for _, name := range sortedKeys(t.payload) {
		stem, compiled := strings.CutSuffix(name, ".mudart")
		rest, replaces := strings.CutPrefix(name, SkinArtFolder+"/")
		if library && strings.HasSuffix(name, ".svg") {
			bad.add(name, "an art library ships compiled drawings: compile it to %s.mudart", strings.TrimSuffix(name, ".svg"))
		}
		if !compiled || !library && !replaces {
			continue
		}
		for _, p := range artDrawing(t.payload[name], t.payload) {
			bad.add(name, "%s", p)
		}
		if library && strings.ToLower(stem) != stem {
			warn(name, "art_name_case", "a name that data is to choose must be lower case")
		}
		if !replaces || library {
			continue
		}
		parts := strings.SplitN(rest, "/", 4)
		if len(parts) < 4 || !idRe.MatchString(strings.Join(parts[:3], "/")) {
			warn(name, "art_replacement", "a replacement is %s/<pack id>/<path>", SkinArtFolder)
			continue
		}
		id := strings.Join(parts[:3], "/")
		switch pack := packs[id]; {
		case pack == nil:
			if !unchecked[id] {
				unchecked[id] = true
				warn(name, "art_names_unchecked", "the art pack %s was not to hand, so no name in it was checked", id)
			}
		case !fs.ValidPath(parts[3]):
			warn(name, "art_replacement", "%s is not a name in %s", parts[3], id)
		default:
			if _, err := fs.Stat(pack, parts[3]); err != nil {
				warn(name, "art_replacement", "%s has no %s", id, parts[3])
			}
		}
	}
	if len(bad) > 0 {
		return bad
	}
	return nil
}
