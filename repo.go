package gmcpkg

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// kindFolders is part VI, section 3.
var kindFolders = map[string]string{"world": "worlds", "extension": "extensions", "library": "libraries",
	"doc": "docs", "skin": "skins"}

// Release is one line of releases.json.
type Release struct {
	Version  string `json:"version"`
	Manifest string `json:"manifest_sha256"`
	Archive  struct {
		SHA        string      `json:"sha256"`
		Size       int         `json:"size"`
		Path       string      `json:"path"`
		URL        string      `json:"url,omitempty"` // an https address the .mudcpk is fetched from instead of path
		Alternates []Alternate `json:"alternates,omitempty"`
	} `json:"archive"`
	Targets   []Target `json:"targets,omitempty"`
	Requires  []Need   `json:"requires,omitempty"`
	Published string   `json:"published_at"`
	Yanked    bool     `json:"yanked"`
	Reason    string   `json:"yank_reason,omitempty"`
}

// Alternate is the same release in another container (part I, section 10).
type Alternate struct {
	Container string `json:"container"`
	SHA       string `json:"sha256"`
	Size      int    `json:"size"`
	Path      string `json:"path"`
}

type releaseList struct {
	Item     string    `json:"item"`
	Sequence int       `json:"sequence"`
	Releases []Release `json:"releases"`
}

type indexItem struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Latest   string `json:"latest"`
	Path     string `json:"path"`
	Releases string `json:"releases_sha256"`
	// Header information of the latest release, for browsing only (part VI, section 5).
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	Languages   []string `json:"languages,omitempty"`
	Scope       any      `json:"scope,omitempty"`
	License     string   `json:"license,omitempty"`
	Targets     []Target `json:"targets,omitempty"`

	Attributes map[string]any `json:"attributes,omitempty"`
	Provides   []Provide      `json:"provides,omitempty"` // a library's, so it is found by name
}

func header(m Manifest) indexItem {
	h := indexItem{Title: m.Title, Description: m.Description, License: m.License, Targets: m.Targets, Attributes: m.Attributes,
		Provides: m.Provides}
	for _, e := range m.Entries {
		h.Languages = append(h.Languages, e.Langs()...)
	}
	for _, p := range m.Provides {
		if p.Lang != "" {
			h.Languages = append(h.Languages, p.Lang)
		}
	}
	slices.Sort(h.Languages)
	h.Languages = slices.Compact(h.Languages)
	if len(m.Scopes) > 1 {
		h.Scope = m.Scopes
	} else if m.Scope != "" {
		h.Scope = m.Scope
	}
	return h
}

type pin struct {
	Path     string `json:"path"`
	SHA      string `json:"sha256"`
	Sequence *int   `json:"sequence,omitempty"`
}

type repoManifest struct {
	Format int `json:"format"`
	Repo   struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"repo"`
	Role  string `json:"role"`
	Scope struct {
		Namespaces []string `json:"namespaces"`
		Platforms  []string `json:"platforms"`
	} `json:"scope"`
	Sequence    int    `json:"sequence"`
	Generated   string `json:"generated_at"`
	Expires     string `json:"expires"`
	Index       pin    `json:"index"`
	Revocations pin    `json:"revocations"`
}

// RepoOptions describes a repository to build.
type RepoOptions struct {
	ID, Name, Role string
	Namespaces     []string
	Sequence       int
	Now, Expires   time.Time
	Signer         Key
	Cert           Object   // nil for a self-hosted repository without a certificate
	Parents        []Object // the certificates above Cert, when it was issued by an intermediate
	Roots          []Object // root chain, written to root/<n>.json
	// Withdrawn are manifest hashes of releases taken back. Keys are revoked under trust/ only.
	Withdrawn []string
	// Trust is the trust.tar.zst to publish beside the repository; nil leaves what the folder has.
	Trust []byte
	// Rotation, from Rotate, hands a self-hosted repository over from its previous key to
	// Signer. It is served as rotation.json beside repo.json (document 12, section 7).
	Rotation Object
	// TarZstd also posts a tar+zstd rendition (.wpkz) of each release that stays within the
	// limits in that form.
	TarZstd bool
	// Replace, for a rehearsal repository only, lets a version already in the output folder
	// be written again with a different manifest. Hosts that have seen it will refuse it.
	Replace bool
	// AssetURL, when set, is where this publish's release assets are uploaded: a release without an address of its
	// own gets archive.url AssetURL/<its file in blob/>. Asset is told of each file that belongs there.
	AssetURL string
	Asset    func(file, url string)
}

func writeJSON(dir, name string, v any) (string, error) {
	o, err := object(v)
	if err != nil {
		return "", err
	}
	b, err := Canonical(o)
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	return Hash(b), os.WriteFile(p, b, 0o644)
}

func writeBlob(dir, name string, data []byte) error {
	f := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		return err
	}
	return os.WriteFile(f, data, 0o644)
}

// published reads the releases dir already lists for an item, by version.
func published(dir, id string) (map[string]Release, error) {
	out := map[string]Release{}
	for _, folder := range kindFolders {
		b, err := os.ReadFile(filepath.Join(dir, "items", folder, filepath.FromSlash(id), "releases.json"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var l releaseList
		o, err := Parse(b)
		if err == nil {
			err = decode(o, &l)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: the release list already in the output folder: %w", id, err)
		}
		for _, r := range l.Releases {
			out[r.Version] = r
		}
	}
	return out, nil
}

// BuildRepo writes a static repository holding the given archives into dir. A release already
// listed there keeps its publication time, and its version cannot be given another manifest.
// Nothing is written when an archive is refused.
func BuildRepo(dir string, o RepoOptions, archives [][]byte) error {
	type built struct {
		kind, title string
		releases    []Release
		latest      Manifest
		before      map[string]Release
	}
	for _, sha := range o.Withdrawn {
		if !sha256Hex.MatchString(sha) {
			return fmt.Errorf("withdrawn: %q is not a release's manifest hash (keys are revoked under trust/, not here)", sha)
		}
	}
	items := map[string]*built{}
	blobs := map[string][]byte{}
	for _, b := range archives {
		p, err := Open(b)
		if err != nil {
			return err
		}
		m := p.Manifest
		if !inScope(o.Namespaces, m.ID) {
			return fmt.Errorf("%s is outside the repository's namespaces", m.ID)
		}
		it := items[m.ID]
		if it == nil {
			before, err := published(dir, m.ID)
			if err != nil {
				return err
			}
			it = &built{kind: m.Kind, title: m.Title, before: before}
			items[m.ID] = it
		}
		if it.kind != m.Kind || slices.ContainsFunc(it.releases, func(r Release) bool { return r.Version == m.Version }) {
			return fmt.Errorf("%s %s: duplicate version or changed kind", m.ID, m.Version)
		}
		r := Release{Version: m.Version, Manifest: p.SHA, Targets: m.Targets, Requires: m.Requires, Published: stamp(o.Now)}
		if old, ok := it.before[m.Version]; ok {
			if old.Manifest == p.SHA {
				r.Published = old.Published
			} else if !o.Replace {
				return fmt.Errorf("%s %s is already published with a different manifest: releases are never edited, use a new version", m.ID, m.Version)
			}
		}
		r.Archive.SHA, r.Archive.Size, r.Archive.Path = Hash(b), len(b), "blob/"+Hash(b)+".mudcpk"
		blobs[r.Archive.Path] = b
		// an address once given is kept with its bytes: what was uploaded there stays where it is
		if old, ok := it.before[m.Version]; ok && old.Archive.SHA == r.Archive.SHA && old.Archive.URL != "" {
			r.Archive.URL = old.Archive.URL
		} else if o.AssetURL != "" {
			r.Archive.URL = strings.TrimSuffix(o.AssetURL, "/") + "/" + path.Base(r.Archive.Path)
		}
		if o.AssetURL != "" && o.Asset != nil && r.Archive.URL == strings.TrimSuffix(o.AssetURL, "/")+"/"+path.Base(r.Archive.Path) {
			o.Asset(r.Archive.Path, r.Archive.URL)
		}
		if o.TarZstd {
			if z, err := ToTarZstd(b); err == nil {
				a := Alternate{ContainerTarZstd, Hash(z), len(z), "blob/" + Hash(z) + ".wpkz"}
				r.Archive.Alternates, blobs[a.Path] = []Alternate{a}, z
			}
		}
		it.releases = append(it.releases, r)
		if it.latest.Version == "" || newer(m.Version, it.latest.Version) {
			it.latest = m
		}
	}
	for name, data := range blobs {
		if err := writeBlob(dir, name, data); err != nil {
			return err
		}
	}
	index := []indexItem{}
	for id, it := range items {
		slices.SortFunc(it.releases, func(p, q Release) int {
			if newer(p.Version, q.Version) {
				return 1
			}
			return -1
		})
		folder := path.Join("items", kindFolders[it.kind], id)
		owner := publisherName(id)
		if _, err := writeJSON(dir, folder+"/item.json", Object{"id": id, "kind": it.kind, "title": it.title, "owner": owner}); err != nil {
			return err
		}
		h, err := writeJSON(dir, folder+"/releases.json", releaseList{id, o.Sequence, it.releases})
		if err != nil {
			return err
		}
		entry := header(it.latest)
		entry.ID, entry.Kind, entry.Latest, entry.Path, entry.Releases = id, it.kind, it.releases[len(it.releases)-1].Version, folder, h
		index = append(index, entry)
	}
	slices.SortFunc(index, func(p, q indexItem) int { return strings.Compare(p.ID, q.ID) })
	for _, r := range o.Roots {
		var root Root
		if err := decode(r, &root); err != nil {
			return err
		}
		if _, err := writeJSON(dir, fmt.Sprintf("root/%d.json", root.Version), r); err != nil {
			return err
		}
	}
	ih, err := writeJSON(dir, "index.json", Object{"format": 1, "sequence": o.Sequence, "items": index})
	if err != nil {
		return err
	}
	entries := []any{}
	for _, sha := range o.Withdrawn {
		entries = append(entries, Object{"target": sha, "target_type": "release", "reason": "withdrawn"})
	}
	if o.Trust != nil {
		if err := writeFileAtomic(filepath.Join(dir, TrustFile), o.Trust, 0o644); err != nil {
			return err
		}
	}
	rh, err := writeJSON(dir, "revocations.json", Object{"format": 1, "sequence": o.Sequence, "generated_at": stamp(o.Now), "entries": entries})
	if err != nil {
		return err
	}
	rm := repoManifest{Format: 1, Role: o.Role, Sequence: o.Sequence, Generated: stamp(o.Now), Expires: stamp(o.Expires),
		Index: pin{Path: "index.json", SHA: ih}, Revocations: pin{Path: "revocations.json", SHA: rh, Sequence: &o.Sequence}}
	rm.Repo.ID, rm.Repo.Name = o.ID, o.Name
	rm.Scope.Namespaces, rm.Scope.Platforms = o.Namespaces, []string{}
	mh, err := writeJSON(dir, "repo.json", rm)
	if err != nil {
		return err
	}
	if o.Rotation != nil {
		if _, err := writeJSON(dir, "rotation.json", o.Rotation); err != nil {
			return err
		}
	} else if err := os.Remove(filepath.Join(dir, "rotation.json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	sig := Object{"scheme": "ed25519", "key_id": o.Signer.ID(), "public_key": o.Signer.Public(), "signed_at": stamp(o.Now), "repo_sha256": mh}
	if o.Cert != nil {
		sig["path"] = pathOf(o.Cert, o.Parents)
	}
	if err := o.Signer.signOne("repo", sig); err != nil {
		return err
	}
	_, err = writeJSON(dir, "repo.sig.json", sig)
	return err
}

// readPinned reads a repository file and checks it against its pinned hash.
func readPinned(f fs.FS, name, sha string) (Object, error) {
	if !goodName(name) {
		return nil, fmt.Errorf("bad path %q", name)
	}
	b, err := fs.ReadFile(f, name)
	if err != nil {
		return nil, err
	}
	if sha != "" && Hash(b) != sha {
		return nil, errors.New(name + " does not match its pinned hash")
	}
	return Parse(b)
}
