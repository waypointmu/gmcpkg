package gmcpkg

// Packages in a format this standard does not define: another client's own format, or what
// Migrate found installed from before the standard. The host reads them under its
// own rules; the manager keeps them like any other record, so listing, activation, order,
// settings, permissions, data, rollback and removal work the same way for them.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The retired formats, kept as the names of records Migrate brings over (see ReplacementID).
// A host may use any other name of lower-case letters and "-" for a format of its own.
const (
	FormatWPK  = "wpk"  // installed from a .wpk
	FormatGNPK = "gnpk" // installed from a .gnpk: its folder holds a package.xml
)

var formatRe = regexp.MustCompile(`^[a-z][a-z-]{0,23}$`)

// HostRules is the trust of a host package: it was accepted under the host's own rules.
const HostRules Path = "host rules"

// Foreign is what a record keeps about a host package.
type Foreign struct {
	Format    string            `json:"format"`
	Name      string            `json:"name"`             // the host's own name for it
	Source    string            `json:"source,omitempty"` // the file, address or repository it came from
	SHA256    string            `json:"sha256,omitempty"` // of what was installed
	Signer    string            `json:"signer,omitempty"` // the key that vouched for it, "" for none
	Scopes    []string          `json:"scopes,omitempty"`
	Settings  []Setting         `json:"settings,omitempty"`
	Subscribe []string          `json:"subscribe,omitempty"`
	Info      map[string]string `json:"info,omitempty"`
	NeedsLua  map[string]string `json:"needs_lua,omitempty"`
	Deps      map[string]string `json:"deps,omitempty"` // package name to version range
}

// HostPackage is a package for AddHost. The host has already read and verified it and, where
// its rules need it, asked the player.
type HostPackage struct {
	World string // "" keeps it in the shared library; else it belongs to that world only
	In    string // with World "": switch it on in this world rather than by default

	Format      string // FormatWPK, FormatGNPK or the host's own
	Name        string
	Version     string
	Kind        string // "world" (default), "extension" or "library"
	Title       string
	Description string

	Dir  string // an unpacked folder, which is copied into the store
	Link string // or a folder or file that runs in place

	Source string
	Origin string // "game:<origin>" for a game's own package, else the host's word for it
	SHA256 string
	Signer string

	Lang        string
	Entry       string
	Scopes      []string
	ClientWide  bool
	Permissions []Permission
	Settings    []Setting
	Subscribe   []string
	Info        map[string]string
	NeedsLua    map[string]string
	Deps        map[string]string

	NoActivate bool
	ResetData  bool // start with no data; a rollback restores it
}

var unsafeName = regexp.MustCompile(`[^a-z0-9._-]+`)

// HostID is the id a host package is kept under. Its namespace starts with "_", which no
// package of the standard can use; the two earlier formats share one.
func HostID(format, name string) string {
	if format == FormatGNPK {
		format = FormatWPK
	}
	ns := "_" + format
	lower := strings.ToLower(name)
	safe := strings.Trim(unsafeName.ReplaceAllString(lower, "-"), "-.")
	if len(safe) > 48 {
		safe = safe[:48]
	}
	if safe == "" || safe != lower {
		safe += "-" + Hash([]byte(lower))[:8]
	}
	return ns + "/" + strings.TrimPrefix(safe, "-")
}

// TreeHash is the hash over a folder's regular files that host packages are checked by: each
// file's slash path and SHA-256, in path order. Links and special files are refused.
func TreeHash(dir string) (string, error) {
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		sum, _, err := hashFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		lines = append(lines, filepath.ToSlash(rel)+"\x00"+sum+"\n")
		return nil
	})
	if err != nil {
		return "", err
	}
	slices.SortFunc(lines, func(a, b string) int {
		x, _, _ := strings.Cut(a, "\x00")
		y, _, _ := strings.Cut(b, "\x00")
		return strings.Compare(x, y)
	})
	h := sha256.New()
	for _, l := range lines {
		_, _ = io.WriteString(h, l)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hostRecord copies a host package into the store and returns its record.
func (m *Manager) hostRecord(p HostPackage) (*Installed, error) {
	switch {
	case !formatRe.MatchString(p.Format):
		return nil, fmt.Errorf("bad format name %q", p.Format)
	case p.Name == "":
		return nil, errors.New("a host package needs a name")
	case (p.Dir == "") == (p.Link == ""):
		return nil, errors.New("give a folder to copy or a path to link")
	}
	if p.Kind == "" {
		p.Kind = "world"
	}
	if _, ok := rules.Kinds[p.Kind]; !ok {
		return nil, fmt.Errorf("unknown kind %q", p.Kind)
	}
	if err := checkSettings(p.Settings); err != nil {
		return nil, err
	}
	id := HostID(p.Format, p.Name)
	title := p.Title
	if title == "" {
		title = p.Name
	}
	origin := p.Origin
	if origin == "" {
		origin = p.Format
	}
	signer := p.Signer
	if signer == "" {
		signer = p.SHA256 // grants for an unsigned package hold for these bytes only
	}
	now := stamp(m.cfg.Now())
	rec := &Installed{World: p.World, ID: id, Version: p.Version, Archive: p.SHA256, Kind: p.Kind, Title: title,
		Description: p.Description, Origin: origin, Path: HostRules, Signer: signer, Permissions: p.Permissions,
		ClientWide: p.World == "" && p.ClientWide, Autorun: true, Explicit: true, RunApproved: true,
		Default: !p.NoActivate && p.In == "", InstalledAt: now, UpdatedAt: now,
		Foreign: &Foreign{Format: p.Format, Name: p.Name, Source: p.Source, SHA256: p.SHA256, Signer: p.Signer, Scopes: p.Scopes,
			Settings: p.Settings, Subscribe: p.Subscribe, Info: p.Info, NeedsLua: p.NeedsLua, Deps: p.Deps}}
	if p.Lang != "" {
		rec.Entry = &Entry{Lang: p.Lang, File: p.Entry, Priority: 1}
	}
	if p.In != "" && p.World == "" {
		on := !p.NoActivate
		rec.Worlds = map[string]Activation{p.In: {Active: &on}}
	}
	if p.Link != "" {
		abs, err := filepath.Abs(p.Link)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(abs); err != nil {
			return nil, err
		}
		rec.Linked, rec.Manifest = abs, "linked:"+Hash([]byte(abs+"\x00"+p.Version))
		return rec, nil
	}
	if err := os.MkdirAll(m.path("tmp"), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(m.path("tmp"), "h-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := copyTree(p.Dir, filepath.Join(tmp, "files")); err != nil {
		return nil, err
	}
	tree, err := TreeHash(filepath.Join(tmp, "files"))
	if err != nil {
		return nil, err
	}
	version := strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(p.Version), "_"), ".")
	if version == "" || len(version) > 40 {
		version = "0"
	}
	dir := filepath.Join("store", idDir(id), version+"-"+tree[:16])
	final := m.path(dir)
	if got, err := TreeHash(filepath.Join(final, "files")); err != nil || got != tree {
		if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
			return nil, err
		}
		if err := os.RemoveAll(final); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, final); err != nil {
			return nil, err
		}
	}
	rec.Dir, rec.Manifest = filepath.ToSlash(dir), tree
	return rec, nil
}

// putHost records a prepared host record, keeping the player's choices and the version it
// replaces. Callers hold the lock.
func (m *Manager) putHost(d *disk, rec *Installed, reset bool) error {
	key := recordKey(rec.World, rec.ID)
	old := d.Installed[key]
	if old != nil {
		worlds := rec.Worlds
		carry(rec, old)
		rec.ClientWide = rec.ClientWide || old.ClientWide && rec.World == ""
		for w, a := range worlds {
			if rec.Worlds == nil {
				rec.Worlds = map[string]Activation{}
			}
			a.Order = rec.Worlds[w].Order
			rec.Worlds[w] = a
		}
		// Grants for an unsigned package are tied to its bytes, but the folders the player
		// gave it stay given across versions, as the engine did.
		if old.Foreign != nil && old.Foreign.Signer == "" && rec.Foreign.Signer == "" && old.Signer != rec.Signer {
			for _, k := range sortedKeys(d.Grants) {
				parts := strings.SplitN(k, "\x00", 3)
				if len(parts) != 3 || parts[1] != rec.ID || parts[2] != old.Signer {
					continue
				}
				for name, allow := range d.Grants[k] {
					if _, _, ok := folder(name); !ok {
						continue
					}
					nk := grantKey(parts[0], rec.ID, rec.Signer)
					if d.Grants[nk] == nil {
						d.Grants[nk] = map[string]bool{}
					}
					d.Grants[nk][name] = allow
				}
			}
		}
		if old.Manifest != rec.Manifest {
			prev := *old
			prev.Previous = nil
			rec.Previous = &prev
			if err := m.snapshotData(d, *old); err != nil {
				return err
			}
			if reset {
				for _, dir := range m.covered(d, *old) {
					if err := os.RemoveAll(dir); err != nil {
						return err
					}
				}
			}
		}
	}
	d.Installed[key] = rec
	d.claim(rec.ID, rec.Space, rec.who())
	return nil
}

// AddHost keeps a host package, or a new version of one. The version it replaces stays for
// Revert. The caller is the host's own interface, never a package.
func (m *Manager) AddHost(p HostPackage) (Installed, error) {
	var out Installed
	err := m.update(func(d *disk) error {
		rec, err := m.hostRecord(p)
		if err != nil {
			return err
		}
		if err := m.putHost(d, rec, p.ResetData); err != nil {
			return err
		}
		out = *rec
		return nil
	})
	if err != nil {
		return Installed{}, err
	}
	return out, m.collect()
}

// foreign reads a host record's files as stored(), checking them.
func (m *Manager) foreign(r *Installed) (*Package, string, error) {
	f := r.Foreign
	man := Manifest{Format: 1, ID: r.ID, Version: r.Version, Kind: r.Kind, Title: r.Title,
		Settings: slices.Clone(f.Settings), Scopes: f.Scopes, Permissions: r.Permissions}
	if err := checkSettings(man.Settings); err != nil {
		return nil, "", err
	}
	pkg := &Package{Manifest: man, SHA: r.Manifest}
	if r.Linked != "" {
		if _, err := os.Stat(r.Linked); err != nil {
			return nil, "", fmt.Errorf("%s is broken: %w", r.ID, err)
		}
		return pkg, r.Linked, nil
	}
	dir := m.path(filepath.FromSlash(r.Dir), "files")
	got, err := TreeHash(dir)
	if err != nil || got != r.Manifest {
		return nil, "", fmt.Errorf("%s is broken: its files changed since it was installed", r.ID)
	}
	return pkg, dir, nil
}
