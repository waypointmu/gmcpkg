package gmcpkg

// Shared layers: packages that an administrator (or the player's installer) put in a folder
// every program of the host family reads in place, instead of each account keeping a copy.
//
// A layer is a folder:
//
//	<layer>/packages.json              the index of what is installed there, with each package's
//	                                   signed manifest and basic metadata
//	<layer>/pkgs/<name>/<version>/     the package's files, and its manifest as mudpackage.json
//
// The index is the record of what is installed and what it is for (its targets). It says nothing
// about what is switched on: that, the permissions granted and the settings are each account's own
// and stay in its state (state.json). A program sees only the entries whose targets name it
// (AdoptShared); the others are not an error, they are simply not its packages.
//
// A layer is trusted like the folder it is in: the host lists only folders it may trust (for a
// system layer, one that root owns and nobody else can write). Every load still verifies the
// signature records against the built-in root and the account's revocations, and re-checks the
// files against the manifest.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// SharedIndexFile is the index's name, in the layer folder.
const SharedIndexFile = "packages.json"

// SharedManifest is the name a package's manifest is written under, in its folder.
const SharedManifest = "mudpackage.json"

// ErrShared refuses changing a package that lives in a shared layer: it belongs to whoever
// installed it there.
var ErrShared = errors.New("it was installed for everyone; ask the administrator, or switch it off for yourself")

// SharedLayer is a folder of shared packages a host reads.
type SharedLayer struct {
	Name string // what a record says it came from, for example "system" or "user"
	Dir  string // the folder holding packages.json and pkgs/
}

// SharedIndex is the content of packages.json.
type SharedIndex struct {
	Format   int           `json:"format"`
	Packages []SharedEntry `json:"packages"`
}

// SharedEntry is one installed release in a layer.
type SharedEntry struct {
	ID          string      `json:"id"`
	Version     string      `json:"version"`
	Dir         string      `json:"dir"` // under the layer, slash separated
	Kind        string      `json:"kind"`
	Title       string      `json:"title,omitempty"`
	Description string      `json:"description,omitempty"`
	Targets     []Target    `json:"targets,omitempty"` // the platforms it is for
	Provides    []Provide   `json:"provides,omitempty"`
	Requires    []Need      `json:"requires,omitempty"`
	ManifestSHA string      `json:"manifest_sha256"`
	ArchiveSHA  string      `json:"archive_sha256"`
	Trust       Path        `json:"trust"`
	Signer      string      `json:"signer,omitempty"`
	Origin      string      `json:"origin,omitempty"`
	Source      *SharedFrom `json:"source,omitempty"`
	InstalledAt string      `json:"installed_at"`
	// Manifest is the signed manifest and Signatures its records, so a program can verify the
	// package without opening anything else.
	Manifest   json.RawMessage            `json:"manifest"`
	Signatures map[string]json.RawMessage `json:"signatures,omitempty"`
	// Files are the files as they were when installed, with their modification times, so a
	// later check can skip hashing what has not changed. Optional.
	Files []SharedFile `json:"files,omitempty"`
}

// SharedFile is one installed file: its size, modification time (Unix nanoseconds) and hash.
type SharedFile struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime"`
	SHA256  string `json:"sha256"`
}

// SharedFrom says where the code came from (the package's origin repository and commit).
type SharedFrom struct {
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
}

// For reports whether the entry's targets name a platform.
func (e SharedEntry) For(platform string) bool {
	if len(e.Targets) == 0 {
		return true
	}
	return slices.ContainsFunc(e.Targets, func(t Target) bool { return t.Platform == platform || t.Platform == "any" })
}

// pkg rebuilds the verified-by-hash package the entry carries.
func (e SharedEntry) pkg() (*Package, error) {
	raw, err := Parse(e.Manifest)
	if err != nil {
		return nil, err
	}
	p := &Package{Raw: raw, Records: map[string]Object{}}
	if p.SHA, err = CanonicalHash(raw); err != nil {
		return nil, err
	}
	if p.SHA != e.ManifestSHA {
		return nil, errors.New("the index and the manifest it holds disagree")
	}
	if err := decode(raw, &p.Manifest); err != nil {
		return nil, err
	}
	for name, b := range e.Signatures {
		if p.Records[name], err = Parse(b); err != nil {
			return nil, err
		}
	}
	return p, p.Manifest.validate()
}

type sharedStamp struct {
	size int64
	mod  int64
}

var sharedCache sync.Map // index path -> {stamp, SharedIndex}

type sharedCached struct {
	stamp sharedStamp
	index SharedIndex
}

// ReadShared reads a layer's index. A folder without one is an empty layer.
func ReadShared(dir string) (SharedIndex, error) {
	path := filepath.Join(dir, SharedIndexFile)
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return SharedIndex{Format: 1}, nil
	}
	if err != nil {
		return SharedIndex{}, err
	}
	st := sharedStamp{fi.Size(), fi.ModTime().UnixNano()}
	if v, ok := sharedCache.Load(path); ok && v.(sharedCached).stamp == st {
		return v.(sharedCached).index, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return SharedIndex{}, err
	}
	var idx SharedIndex
	if err := json.Unmarshal(b, &idx); err != nil {
		return SharedIndex{}, fmt.Errorf("%s: %w", path, err)
	}
	if idx.Format == 0 {
		idx.Format = 1
	}
	// entries from before ids had a kind are not packages any more (see parseState)
	idx.Packages = slices.DeleteFunc(idx.Packages, func(e SharedEntry) bool { return preKindID(e.ID) })
	sharedCache.Store(path, sharedCached{st, idx})
	return idx, nil
}

// Stamp is a short summary of a layer's index that changes when it does, for a host's cache.
func (l SharedLayer) Stamp() string {
	fi, err := os.Stat(filepath.Join(l.Dir, SharedIndexFile))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano())
}

func (m *Manager) sharedLayer(name string) (SharedLayer, bool) {
	for _, l := range m.cfg.Shared {
		if l.Name == name {
			return l, true
		}
	}
	return SharedLayer{}, false
}

// sharedEntry finds the entry a record was adopted from.
func (m *Manager) sharedEntry(layer, id, manifest string) (SharedLayer, SharedEntry, error) {
	l, ok := m.sharedLayer(layer)
	if !ok {
		return l, SharedEntry{}, fmt.Errorf("the shared folder %q is no longer in use", layer)
	}
	idx, err := ReadShared(l.Dir)
	if err != nil {
		return l, SharedEntry{}, err
	}
	for _, e := range idx.Packages {
		if e.ID == id && e.ManifestSHA == manifest {
			return l, e, nil
		}
	}
	return l, SharedEntry{}, fmt.Errorf("%s is no longer in %s", id, filepath.Join(l.Dir, SharedIndexFile))
}

// storedShared reads and verifies a record adopted from a layer, as it is on disk now.
func (m *Manager) storedShared(r *Installed) (*Package, string, error) {
	l, e, err := m.sharedEntry(r.Shared, r.ID, r.Manifest)
	if err != nil {
		return nil, "", fmt.Errorf("%s is broken: %w", r.ID, err)
	}
	pkg, err := e.pkg()
	if err != nil {
		return nil, "", fmt.Errorf("%s is broken: %w", r.ID, err)
	}
	root := filepath.Join(l.Dir, filepath.FromSlash(e.Dir))
	if err := m.intactAt(root, pkg, true); err != nil {
		return nil, "", fmt.Errorf("%s is broken: %w", r.ID, err)
	}
	return pkg, root, nil
}

// PublishShared installs a signed release into a layer, for everyone who reads it. The signature
// must chain to the built-in root (it is the same check a shipped package passes). name is the
// folder under pkgs/ ("tf-lib"); the release goes in pkgs/<name>/<version>/. Files are written
// before the index names them, and the index is replaced as a whole, so a reader sees the old
// state or the new one. The files are readable by everyone.
func (m *Manager) PublishShared(layer, name string, archive []byte) (SharedEntry, error) {
	pkg, err := openAny(archive)
	if err != nil {
		return SharedEntry{}, err
	}
	man := pkg.Manifest
	if !goodName(name) || strings.ContainsAny(name, `\`) {
		return SharedEntry{}, fmt.Errorf("bad folder name %q", name)
	}
	s, err := m.offline()
	if err != nil {
		return SharedEntry{}, err
	}
	path, err := s.c.Verify(pkg, &Source{certified: true})
	if err != nil {
		return SharedEntry{}, err
	}
	if path != Sole {
		return SharedEntry{}, fmt.Errorf("%s is not signed by a signer the built-in root certifies", man.ID)
	}
	if !goodName(man.Version) {
		return SharedEntry{}, fmt.Errorf("bad version %q", man.Version)
	}
	if err := os.MkdirAll(layer, 0o755); err != nil {
		return SharedEntry{}, err
	}
	manBytes, err := Canonical(pkg.Raw)
	if err != nil {
		return SharedEntry{}, err
	}
	entry := m.sharedEntryOf(pkg, archive, name, manBytes)
	entry.Trust = path
	return entry, m.publishEntry(layer, &entry, pkg, manBytes)
}

// sharedEntryOf is the index entry for a package, without its trust (the caller knows it).
func (m *Manager) sharedEntryOf(pkg *Package, archive []byte, name string, manifest []byte) SharedEntry {
	man := pkg.Manifest
	entry := SharedEntry{
		ID: man.ID, Version: man.Version, Dir: "pkgs/" + name + "/" + man.Version, Kind: man.Kind, Title: man.Title,
		Description: man.Description, Targets: man.Targets, Provides: man.Provides, Requires: man.Requires,
		ManifestSHA: pkg.SHA, ArchiveSHA: Hash(archive),
		Origin: originShipped, InstalledAt: stamp(m.cfg.Now()), Manifest: manifest,
		Signatures: map[string]json.RawMessage{},
	}
	if rec, ok := pkg.Records["author"]; ok {
		entry.Signer, _ = rec["key_id"].(string)
	}
	if man.Origin != nil {
		entry.Source = &SharedFrom{Repo: man.Origin.Repo, Commit: man.Origin.Commit}
	}
	for n, rec := range pkg.Records {
		if b, err := Canonical(rec); err == nil {
			entry.Signatures[n] = b
		}
	}
	return entry
}

func (m *Manager) publishEntry(layer string, entry *SharedEntry, pkg *Package, manifest []byte) error {
	lockf, err := os.OpenFile(filepath.Join(layer, ".packages.lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer lockf.Close()
	if err := lockFile(lockf); err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	defer unlockFile(lockf)

	final := filepath.Join(layer, filepath.FromSlash(entry.Dir))
	if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(final), ".new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	write := func(name string, b []byte) error {
		if !goodName(name) || !fs.ValidPath(name) {
			return fmt.Errorf("bad file name %q", name)
		}
		f := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			return err
		}
		return os.WriteFile(f, b, 0o644)
	}
	for name, b := range pkg.Files {
		if err := write(name, b); err != nil {
			return err
		}
	}
	if err := write(SharedManifest, manifest); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := os.RemoveAll(final); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return err
	}

	// what was written, for a later check
	for _, f := range pkg.Manifest.Files {
		if fi, err := os.Stat(filepath.Join(final, filepath.FromSlash(f.Path))); err == nil {
			entry.Files = append(entry.Files, SharedFile{Path: f.Path, Size: f.Size, ModTime: fi.ModTime().UnixNano(), SHA256: f.SHA})
		}
	}
	return updateSharedLocked(layer, func(idx *SharedIndex) error {
		idx.Packages = slices.DeleteFunc(idx.Packages, func(e SharedEntry) bool {
			return e.ID == entry.ID && e.Version == entry.Version
		})
		idx.Packages = append(idx.Packages, *entry)
		return nil
	})
}

// UpdateShared changes a layer's index under its lock: fn gets the index as it is now (entries
// sorted afterwards), and nothing is written if it fails. It is how a host records and retires
// packages in a layer it may write to.
func UpdateShared(layer string, fn func(*SharedIndex) error) error {
	if err := os.MkdirAll(layer, 0o755); err != nil {
		return err
	}
	lockf, err := os.OpenFile(filepath.Join(layer, ".packages.lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer lockf.Close()
	if err := lockFile(lockf); err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	defer unlockFile(lockf)
	return updateSharedLocked(layer, fn)
}

func updateSharedLocked(layer string, fn func(*SharedIndex) error) error {
	idx, err := ReadShared(layer)
	if err != nil {
		return err
	}
	idx.Format = 1
	idx.Packages = slices.Clone(idx.Packages)
	if err := fn(&idx); err != nil {
		return err
	}
	slices.SortFunc(idx.Packages, func(a, b SharedEntry) int {
		if c := strings.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		if newer(a.Version, b.Version) {
			return -1
		}
		if newer(b.Version, a.Version) {
			return 1
		}
		return 0
	})
	b, err := json.MarshalIndent(idx, "", " ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(layer, SharedIndexFile), b, 0o644)
}

// PublishInstalled publishes a release this manager has installed (in its own store) into a layer,
// under the trust it was installed with. A host that downloads a library for one account uses it
// to record the library in that account's own folder.
func (m *Manager) PublishInstalled(layer, name, world, id string) (SharedEntry, error) {
	d, err := m.load()
	if err != nil {
		return SharedEntry{}, err
	}
	rec, err := d.find(world, id)
	if err != nil {
		return SharedEntry{}, err
	}
	if rec.Shared != "" || rec.Linked != "" || rec.Foreign != nil {
		return SharedEntry{}, fmt.Errorf("%s was not installed from an archive", id)
	}
	b, err := readLocal(m.path(filepath.FromSlash(rec.Dir), "package"), rules.Limits.Archive)
	if err != nil {
		return SharedEntry{}, err
	}
	pkg, err := openAny(b)
	if err != nil {
		return SharedEntry{}, err
	}
	if pkg.SHA != rec.Manifest {
		return SharedEntry{}, fmt.Errorf("%s is broken: its manifest changed", id)
	}
	manBytes, err := Canonical(pkg.Raw)
	if err != nil {
		return SharedEntry{}, err
	}
	entry := m.sharedEntryOf(pkg, b, name, manBytes)
	entry.Trust, entry.Signer, entry.Origin = rec.Path, rec.Signer, rec.Origin
	if rec.Origin == "" {
		entry.Origin = originShipped
	}
	return entry, m.publishEntry(layer, &entry, pkg, manBytes)
}

// AdoptShared brings the packages of the shared layers into this account's state: each entry that
// names this host's platform (and that the account has not already, at the same or a newer
// version, from its own store) becomes a record that points at the files in the layer. Nothing is
// copied. The account's choices (switched on or off, grants, settings) stay in its own state and
// carry across versions. Records whose entry is gone are dropped (their data stays, as with any
// removal). An entry for another platform is passed over without a word. It returns what it
// adopted.
func (m *Manager) AdoptShared(ctx context.Context) ([]Installed, error) {
	if len(m.cfg.Shared) == 0 {
		return []Installed{}, nil
	}
	s, err := m.offline()
	if err != nil {
		return nil, err
	}
	// what each layer offers, the newest of each id that fits this host
	best := map[string]*item{}
	r := &resolver{c: s.c, features: m.cfg.Features}
	for _, l := range m.cfg.Shared {
		idx, err := ReadShared(l.Dir)
		if err != nil {
			continue // an unreadable layer offers nothing; it is not a reason to stop
		}
		for _, e := range idx.Packages {
			if len(e.Manifest) == 0 {
				continue // recorded by a program that kept no manifest: not for this manager to adopt
			}
			pkg, err := e.pkg()
			if err != nil || !r.fits(pkg.Manifest.Targets) || m.notAccepted(pkg.Manifest.Kind, pkg.Manifest.Attributes) != "" {
				continue
			}
			if old, ok := best[e.ID]; ok && !newer(e.Version, old.shared.Version) {
				continue
			}
			e := e
			best[e.ID] = &item{
				planned: &planned{Step: Step{Package: pkg, Path: e.Trust}},
				origin:  originShipped, listed: true, explicit: true,
				shared: &e, sharedLayer: l.Name,
			}
		}
	}

	var items []*item
	var drop []string
	for _, k := range sortedKeys(s.d.Installed) {
		rec := s.d.Installed[k]
		if rec.Shared == "" || m.sharedStillThere(rec) {
			continue
		}
		if _, ok := best[rec.ID]; !ok {
			drop = append(drop, k) // the entry is gone and nothing takes its place
		}
	}
	for _, id := range sortedKeys(best) {
		it := best[id]
		rec := s.d.Installed[recordKey("", id)]
		if rec != nil && (rec.Shared == "" || m.sharedStillThere(rec)) {
			switch {
			case rec.Shared == "" && !newer(it.shared.Version, rec.Version):
				continue // the account's own copy is as new: it wins a tie
			case rec.Shared != "" && rec.Manifest == it.shared.ManifestSHA && rec.Shared == it.sharedLayer:
				continue // already adopted
			case rec.Shared != "" && !newer(it.shared.Version, rec.Version):
				continue // as new or newer, from another layer (the first layer listed wins a tie)
			}
		}
		items = append(items, it)
	}
	if len(drop) > 0 {
		if err := m.update(func(d *disk) error {
			for _, k := range drop {
				if r := d.Installed[k]; r != nil && r.Shared != "" {
					delete(d.Installed, k)
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	if len(items) == 0 {
		return []Installed{}, nil
	}
	// the dropped records are gone from the state the plan reads
	if len(drop) > 0 {
		if s, err = m.offline(); err != nil {
			return nil, err
		}
	}
	got, err := m.install(s, items)
	if err == nil {
		return got, nil
	}
	// One of them was refused (it needs something this host does not have, say): the rest are adopted one at a
	// time, again and again while something new gets in, since a package may need another of the batch.
	got = []Installed{}
	for pending := items; len(pending) > 0; {
		var rest []*item
		for _, it := range pending {
			s2, err := m.offline()
			if err != nil {
				return got, err
			}
			one, err := m.install(s2, []*item{it})
			if err != nil {
				rest = append(rest, it)
				continue
			}
			got = append(got, one...)
		}
		if len(rest) == len(pending) {
			break
		}
		pending = rest
	}
	return got, nil
}

func (m *Manager) sharedStillThere(rec *Installed) bool {
	_, _, err := m.sharedEntry(rec.Shared, rec.ID, rec.Manifest)
	return err == nil
}

// SharedFilesDir is the folder holding the files of a record adopted from a shared layer, "" when the
// record is not one or its layer is not in the list.
func SharedFilesDir(layers []SharedLayer, r Installed) string {
	if r.Shared == "" {
		return ""
	}
	for _, l := range layers {
		if l.Name != r.Shared {
			continue
		}
		idx, err := ReadShared(l.Dir)
		if err != nil {
			return ""
		}
		for _, e := range idx.Packages {
			if e.ID == r.ID && e.ManifestSHA == r.Manifest {
				return filepath.Join(l.Dir, filepath.FromSlash(e.Dir))
			}
		}
	}
	return ""
}
