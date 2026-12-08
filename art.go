package gmcpkg

// Finding the drawings a package names, for the program that draws them (GMCP+ SPEC.3 3.2.24).
// Only the host reads a pack: nothing here is for a package's scripts. A name is looked up in
// the file list of a verified package and nowhere else, so no name can reach another file.
//
// A host calls Manager.Art once for a package, Manager.ArtSkin for the player's look and for
// the place theme, and Art.Draw (or Art.Find) for each drawing. Both are snapshots: take them
// again after packages are installed, updated, removed or switched off.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/waypointmu/gmcpkg/gmcpplus"
)

// ErrArtMissing is a pack, or a name in it, that is not there: gmcpplus.ArtMissing.
var ErrArtMissing = errors.New(gmcpplus.ArtMissing)

// artSource is one verified package's files.
type artSource struct {
	id, version, dir string
	files            []File
}

func (s *artSource) find(name string) (ArtFile, bool) {
	if s == nil || !slices.ContainsFunc(s.files, func(f File) bool { return f.Path == name }) {
		return ArtFile{}, false
	}
	return ArtFile{Package: s.id, Version: s.version, Path: name, src: s}, true
}

// ArtFile is a drawing, picture or font found in a package.
type ArtFile struct {
	Package string // the package it came from
	Version string
	Path    string // inside that package, with forward slashes
	// Replaced says that a skin's file stands in for a name of a pack.
	Replaced bool
	src      *artSource
}

// File is where it is on disk.
func (f ArtFile) File() string {
	if f.src == nil {
		return ""
	}
	return filepath.Join(f.src.dir, filepath.FromSlash(f.Path))
}

// Read reads it, without leaving the package's folder.
func (f ArtFile) Read() ([]byte, error) {
	if f.src == nil {
		return nil, ErrArtMissing
	}
	var out []byte
	err := inRoot(f.src.dir, func(r *os.Root) error {
		h, err := r.Open(filepath.FromSlash(f.Path))
		if err != nil {
			return err
		}
		defer h.Close()
		out, err = io.ReadAll(io.LimitReader(h, int64(rules.Limits.Unpacked)))
		return err
	})
	return out, err
}

// Beside finds a picture or font that a drawing refers to: it is taken from the package the
// drawing came from.
func (f ArtFile) Beside(name string) (ArtFile, error) {
	if out, ok := f.src.find(name); ok {
		return out, nil
	}
	return ArtFile{}, fmt.Errorf("%w: %s has no such file", ErrArtMissing, f.Package)
}

// Art is where one package's drawings are.
type Art struct {
	Package string
	// Aliases are the packs the package declares and requires: alias to pack id.
	Aliases map[string]string
	// Unavailable are the declared packs that no usable installed copy serves; report each as
	// a missing_dependency.
	Unavailable []string
	own         *artSource
	packs       map[string]*artSource // by pack id
}

// ArtSkin is a skin's replacements for entries of packs.
type ArtSkin struct{ src *artSource }

// ID is the skin's package id.
func (s *ArtSkin) ID() string { return s.src.id }

func (m *Manager) artSourceOf(r *Installed) (*artSource, *Package, error) {
	pkg, dir, err := m.stored(r)
	if err != nil {
		return nil, nil, err
	}
	return &artSource{id: r.ID, version: pkg.Manifest.Version, dir: dir, files: pkg.Manifest.Files}, pkg, nil
}

// Art prepares to find the drawings a package names, in a world. The package's files and each
// pack are verified. A pack is the copy recorded when the package was installed, or else the
// newest installed one its requirement accepts, so a pack that arrives later is found.
func (m *Manager) Art(world, id string) (*Art, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	rec, err := d.find(world, id)
	if err != nil {
		return nil, err
	}
	own, pkg, err := m.artSourceOf(rec)
	if err != nil {
		return nil, err
	}
	a := &Art{Package: rec.ID, Aliases: map[string]string{}, own: own, packs: map[string]*artSource{}}
	profile, ok := pkg.Manifest.Profiles[gmcpplus.Profile]
	if !ok {
		return a, nil
	}
	var set gmcpplus.Set
	if err := inRoot(own.dir, func(r *os.Root) error {
		set, _, err = gmcpplus.Read(r.FS(), profile.File)
		return err
	}); err != nil {
		return nil, fmt.Errorf("%s: %w", rec.ID, err)
	}
	for alias, pack := range set.GMCP.ArtPacks {
		i := slices.IndexFunc(pkg.Manifest.Requires, func(n Need) bool { return n.ID == pack })
		if !gmcpplus.ValidAlias(alias) || i < 0 {
			continue // not a declared dependency, so not one to read
		}
		a.Aliases[alias] = pack
		if a.packs[pack] != nil || slices.Contains(a.Unavailable, pack) {
			continue
		}
		if src := m.artPack(d, world, rec, pkg.Manifest.Requires[i]); src != nil {
			a.packs[pack] = src
		} else {
			a.Unavailable = append(a.Unavailable, pack)
		}
	}
	slices.Sort(a.Unavailable)
	return a, nil
}

// artPack picks the installed copy of a required art library that serves a package.
func (m *Manager) artPack(d *disk, world string, rec *Installed, need Need) *artSource {
	var candidates []*Installed
	if i := slices.IndexFunc(rec.Requires, func(l Lock) bool { return l.ID == need.ID }); i >= 0 {
		if c := d.pick(rec.Requires[i]); c != nil && !d.Installed[recordKey(rec.Requires[i].World, need.ID)].Disabled {
			candidates = append(candidates, c)
		}
	}
	wheres := []string{world, ""}
	if world == "" {
		wheres = wheres[1:]
	}
	for _, where := range wheres {
		head := d.Installed[recordKey(where, need.ID)]
		if head == nil || head.Disabled {
			continue
		}
		copies := head.copies()
		slices.SortStableFunc(copies, func(a, b *Installed) int {
			switch {
			case newer(a.Version, b.Version):
				return -1
			case newer(b.Version, a.Version):
				return 1
			}
			return 0
		})
		candidates = append(candidates, copies...)
	}
	for _, c := range candidates {
		// A game's pack serves only that game's packages (part III, section 4.2).
		private := strings.HasPrefix(c.Origin, "game:") || strings.HasPrefix(c.Origin, "unverified:")
		if !InRange(c.Version, need.Version) || private && c.Origin != rec.Origin {
			continue
		}
		if src, pkg, err := m.artSourceOf(c); err == nil && pkg.Manifest.IsArtLibrary() {
			return src
		}
	}
	return nil
}

// ArtSkin opens the replacements of a skin, or of a world package that declares a look. Pass the result to Find and Draw as the player's look
// or as the place theme.
func (m *Manager) ArtSkin(world, id string) (*ArtSkin, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	rec, err := d.find(world, id)
	if err != nil {
		return nil, err
	}
	if rec.Disabled {
		return nil, fmt.Errorf("%s is disabled", id)
	}
	src, pkg, err := m.artSourceOf(rec)
	if err != nil {
		return nil, err
	}
	if rec.Kind != "skin" {
		look := false
		if profile, ok := pkg.Manifest.Profiles[gmcpplus.Profile]; ok && rec.Kind == "world" {
			if err := inRoot(src.dir, func(r *os.Root) error {
				set, _, err := gmcpplus.Read(r.FS(), profile.File)
				look = err == nil && set.GMCP.Look != nil
				return err
			}); err != nil {
				return nil, fmt.Errorf("%s: %w", id, err)
			}
		}
		if !look {
			return nil, fmt.Errorf("%s declares no look", id)
		}
	}
	return &ArtSkin{src}, nil
}

// Find finds a drawing by the name gmcpplus.ArtRef.Path gave: "@alias/path" or a file of the
// package. A name of a pack is taken from the first that has it of: look, the skin of the look
// the player named; place, the skin of the theme suggested for the place; the pack. Either
// skin may be nil. A file of the package is never replaced.
//
// The error is ErrArtMissing, or gmcpplus.ErrArtName for a name no pack may be asked for.
func (a *Art) Find(ref string, look, place *ArtSkin) (ArtFile, error) {
	if !strings.HasPrefix(ref, "@") {
		if f, ok := a.own.find(ref); ok {
			return f, nil
		}
		return ArtFile{}, fmt.Errorf("%w: %s has no such file", ErrArtMissing, a.Package)
	}
	alias, path, ok := gmcpplus.SplitArtPath(ref)
	if !ok {
		return ArtFile{}, gmcpplus.ErrArtName
	}
	pack, ok := a.Aliases[alias]
	if !ok {
		return ArtFile{}, fmt.Errorf("%w: no art pack has the alias %s", ErrArtMissing, alias)
	}
	for _, skin := range []*ArtSkin{look, place} {
		if skin == nil {
			continue
		}
		if f, ok := skin.src.find(SkinArtFolder + "/" + pack + "/" + path); ok {
			f.Replaced = true
			return f, nil
		}
	}
	if f, ok := a.packs[pack].find(path); ok {
		return f, nil
	}
	return ArtFile{}, fmt.Errorf("%w: %s", ErrArtMissing, ref)
}

// ArtReport is something to report, once for each subject in a session (section 3.3.11).
type ArtReport struct {
	Code    string // gmcpplus.ArtMissing or gmcpplus.ArtNameRefused
	Subject string // never holds a data value that was refused
}

// Draw finds the drawing a compiled reference names now, else its fallback (section 3.2.24,
// "When there is no drawing"). art and fallback are Layout.Drawing() and ArtFallback, the same
// of a Def, or a Part's Art and ArtFallback. value gives each placeholder's text after its
// filters. ok is false when there is no drawing; the reports say what went wrong either way.
func (a *Art) Draw(art, fallback *gmcpplus.ArtRef, value func(gmcpplus.Value) (string, bool), look, place *ArtSkin) (file ArtFile, ok bool, reports []ArtReport) {
	for _, r := range []*gmcpplus.ArtRef{art, fallback} {
		if r == nil {
			continue
		}
		v := value
		if r == fallback {
			v = nil // a fallback holds no placeholder
		}
		path, err := r.Path(v)
		if err == nil {
			file, err = a.Find(path, look, place)
		}
		switch {
		case err == nil:
			return file, true, reports
		case errors.Is(err, gmcpplus.ErrArtName):
			reports = append(reports, ArtReport{gmcpplus.ArtNameRefused, r.String()})
		default:
			reports = append(reports, ArtReport{gmcpplus.ArtMissing, path})
		}
	}
	return ArtFile{}, false, reports
}
