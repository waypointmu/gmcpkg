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
var kindFolders = map[string]string{"library": "libraries", "extension": "extensions", "package": "packages",
	"mpackage": "mpackages", "skin": "skins", "help": "help", "reference": "reference", "guide": "guides"}

// Release is one line of releases.json.
type Release struct {
	Version  string `json:"version"`
	Manifest string `json:"manifest_sha256"`
	Archive  struct {
		SHA  string `json:"sha256"`
		Size int    `json:"size"`
		Path string `json:"path"`
	} `json:"archive"`
	Targets   []Target `json:"targets,omitempty"`
	Requires  []Need   `json:"requires,omitempty"`
	Published string   `json:"published_at"`
	Yanked    bool     `json:"yanked"`
	Reason    string   `json:"yank_reason,omitempty"`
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
	Roots          []Object // root chain, written to root/<n>.json
	Revocations    []Object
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

// BuildRepo writes a static repository holding the given archives into dir.
func BuildRepo(dir string, o RepoOptions, archives [][]byte) error {
	type built struct {
		kind, title string
		releases    []Release
	}
	items := map[string]*built{}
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
			it = &built{kind: m.Kind, title: m.Title}
			items[m.ID] = it
		}
		if it.kind != m.Kind || slices.ContainsFunc(it.releases, func(r Release) bool { return r.Version == m.Version }) {
			return fmt.Errorf("%s %s: duplicate version or changed kind", m.ID, m.Version)
		}
		r := Release{Version: m.Version, Manifest: p.SHA, Targets: m.Targets, Requires: m.Requires, Published: stamp(o.Now)}
		r.Archive.SHA, r.Archive.Size, r.Archive.Path = Hash(b), len(b), "blob/"+Hash(b)+".mudcpk"
		it.releases = append(it.releases, r)
		f := filepath.Join(dir, filepath.FromSlash(r.Archive.Path))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(f, b, 0o644); err != nil {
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
		owner, _, _ := strings.Cut(id, "/")
		if _, err := writeJSON(dir, folder+"/item.json", Object{"id": id, "kind": it.kind, "title": it.title, "owner": owner}); err != nil {
			return err
		}
		h, err := writeJSON(dir, folder+"/releases.json", releaseList{id, o.Sequence, it.releases})
		if err != nil {
			return err
		}
		index = append(index, indexItem{id, it.kind, it.releases[len(it.releases)-1].Version, folder, h})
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
	for _, e := range o.Revocations {
		entries = append(entries, e)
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
	sig := Object{"scheme": "ed25519", "key_id": o.Signer.ID(), "public_key": o.Signer.Public(), "signed_at": stamp(o.Now), "repo_sha256": mh}
	if o.Cert != nil {
		sig["path"] = []any{o.Cert}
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
