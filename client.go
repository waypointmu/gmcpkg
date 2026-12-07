package gmcpkg

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"
)

// Path says why a release may run code (part V, section 10).
type Path string

const (
	Sole      Path = "sole-signed"
	Trusted   Path = "trusted repository"
	Developer Path = "developer mode"
	DataOnly  Path = "data only"
)

// RunsCode reports whether the path permits code.
func (p Path) RunsCode() bool { return p == Sole || p == Trusted || p == Developer }

// State is what a host must keep between runs.
type State struct {
	Sequences   map[string]int    `json:"sequences"`   // repository key id -> highest sequence seen
	Releases    map[string]string `json:"releases"`    // source|id|version -> manifest hash
	AuthorKeys  map[string]string `json:"author_keys"` // source|id -> key id
	Revocations Revocations       `json:"revocations"` // only ever added to
}

// Client is the host side. The zero value is not usable; call NewClient.
type Client struct {
	Chain     *Chain // nil when no root is built in
	Platform  string
	Version   string
	State     State
	Now       func() time.Time
	Developer bool // developer mode, off unless the player turns it on
	sources   []*Source
}

// NewClient makes a client. chain is the verified root chain built into the host.
func NewClient(chain *Chain, platform, ver string) *Client {
	return &Client{Chain: chain, Platform: platform, Version: ver, Now: time.Now,
		State: State{map[string]int{}, map[string]string{}, map[string]string{}, Revocations{}}}
}

// Source is a verified repository.
type Source struct {
	Name       string
	KeyID      string
	certified  bool // signed by a sole signer under the chain
	trusted    bool // the player trusts it to run code
	unverified bool // developer mode
	scope      []string
	files      fs.FS
	items      map[string]indexItem
	releases   map[string][]Release
}

// AddOptions is the player's choice for a repository.
type AddOptions struct {
	// Fingerprint pins a self-hosted repository's key. Required unless the repository is
	// certified by the root.
	Fingerprint string
	TrustCode   bool // the player allows its code to run
	Unverified  bool // developer mode: skip signature checks
}

// AddRepo verifies a repository and adds it after those already added (lower priority).
func (c *Client) AddRepo(name string, files fs.FS, opt AddOptions) (*Source, error) {
	if opt.Unverified && !c.Developer {
		return nil, errors.New("unverified repositories need developer mode")
	}
	raw, err := fs.ReadFile(files, "repo.json")
	if err != nil {
		return nil, err
	}
	ro, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	var rm repoManifest
	if err := decode(ro, &rm); err != nil {
		return nil, err
	}
	if rm.Format != 1 {
		return nil, errors.New("unknown repository format")
	}
	s := &Source{Name: name, files: files, scope: rm.Scope.Namespaces, trusted: opt.TrustCode, unverified: opt.Unverified,
		items: map[string]indexItem{}, releases: map[string][]Release{}}

	if !opt.Unverified {
		sig, err := readPinned(files, "repo.sig.json", "")
		if err != nil {
			return nil, err
		}
		public, _ := sig["public_key"].(string)
		_, id, err := ParsePublic(public)
		if err != nil {
			return nil, err
		}
		if err := verifyOne("repo", sig, public); err != nil {
			return nil, err
		}
		if h, err := CanonicalHash(ro); err != nil || sig["repo_sha256"] != h || sig["key_id"] != id {
			return nil, errors.New("repository signature does not cover repo.json")
		}
		s.KeyID = id
		if path := paths(sig); path != nil {
			if err := c.readRevocations(files, rm); err != nil {
				return nil, err
			}
			signed, err := parseTime(fmt.Sprint(sig["signed_at"]))
			if err != nil {
				return nil, err
			}
			for _, ns := range rm.Scope.Namespaces {
				probe := strings.Replace(ns, "*", "x", 1)
				if err := verifySole(c.Chain, c.State.Revocations, path, public, probe, signed, c.Now(), false); err != nil {
					return nil, fmt.Errorf("repository %s: %w", name, err)
				}
			}
			s.certified = true
		} else if opt.Fingerprint != id {
			return nil, fmt.Errorf("repository key %s is not the one you accepted", id)
		}
		expires, err := parseTime(rm.Expires)
		if err != nil || c.Now().After(expires) {
			return nil, errors.New("repository manifest has expired")
		}
		if rm.Sequence < c.State.Sequences[id] {
			return nil, errors.New("repository is older than one already seen (rollback)")
		}
	}
	if !s.certified {
		for _, ns := range s.scope {
			probe := strings.Replace(ns, "*", "x", 1)
			if c.Chain.Reserved(probe) {
				return nil, fmt.Errorf("namespace %s is reserved", ns)
			}
		}
	}
	idx, err := readPinned(files, rm.Index.Path, rm.Index.SHA)
	if err != nil {
		return nil, err
	}
	var index struct {
		Items []indexItem `json:"items"`
	}
	if err := decode(idx, &index); err != nil {
		return nil, err
	}
	for _, it := range index.Items {
		if !inScope(s.scope, it.ID) {
			return nil, fmt.Errorf("%s is outside the repository's namespaces", it.ID)
		}
		lo, err := readPinned(files, it.Path+"/releases.json", it.Releases)
		if err != nil {
			return nil, err
		}
		var l releaseList
		if err := decode(lo, &l); err != nil || l.Item != it.ID {
			return nil, fmt.Errorf("bad release list for %s", it.ID)
		}
		s.items[it.ID], s.releases[it.ID] = it, l.Releases
	}
	if s.KeyID != "" {
		c.State.Sequences[s.KeyID] = rm.Sequence
	}
	c.sources = append(c.sources, s)
	return s, nil
}

func (c *Client) readRevocations(files fs.FS, rm repoManifest) error {
	ro, err := readPinned(files, rm.Revocations.Path, rm.Revocations.SHA)
	if err != nil {
		return err
	}
	list, _ := ro["entries"].([]any)
	for _, e := range list {
		o, ok := e.(Object)
		if !ok {
			return errors.New("bad revocation entry")
		}
		// An entry this root cannot verify is ignored, never trusted.
		_ = c.State.Revocations.Add(c.Chain, o)
	}
	return nil
}

func paths(sig Object) []Object {
	list, _ := sig["path"].([]any)
	var out []Object
	for _, e := range list {
		if o, ok := e.(Object); ok {
			out = append(out, o)
		}
	}
	return out
}

// Verify decides which path, if any, lets a package run code. src is nil for a file opened
// directly. A signature that is present and wrong rejects the package.
func (c *Client) Verify(p *Package, src *Source) (Path, error) {
	if src != nil && src.unverified && c.Developer {
		return Developer, nil
	}
	rec, ok := p.Records["author"]
	if !ok {
		return DataOnly, nil
	}
	public, _ := rec["public_key"].(string)
	_, keyID, err := ParsePublic(public)
	if err != nil {
		return "", err
	}
	if err := verifyOne("author", rec, public); err != nil {
		return "", err
	}
	if rec["manifest_sha256"] != p.SHA || rec["key_id"] != keyID {
		return "", errors.New("author signature is for a different manifest or key")
	}
	m := p.Manifest
	if path := paths(rec); path != nil && c.Chain != nil {
		signed, err := parseTime(fmt.Sprint(rec["signed_at"]))
		if err != nil {
			return "", err
		}
		listed := src != nil && src.certified
		if err := verifySole(c.Chain, c.State.Revocations, path, public, m.ID, signed, c.Now(), listed); err != nil {
			return "", err
		}
		return Sole, nil
	}
	if c.Chain.Reserved(m.ID) {
		return "", fmt.Errorf("%s is in a reserved namespace and is not signed for it", m.ID)
	}
	if r, ok := c.State.Revocations[keyID]; ok {
		return "", fmt.Errorf("signer is revoked (%s)", r.Reason)
	}
	if src == nil || !src.trusted {
		return DataOnly, nil
	}
	pinKey := src.KeyID + "|" + m.ID
	if old, ok := c.State.AuthorKeys[pinKey]; ok && old != keyID {
		return "", fmt.Errorf("%s is signed by a new key; the player must accept it again", m.ID)
	}
	c.State.AuthorKeys[pinKey] = keyID
	return Trusted, nil
}

// Step is one release to install, dependencies first.
type Step struct {
	Package *Package
	Archive []byte
	Source  string
	Path    Path
}

func (c *Client) targets(r Release) bool {
	if len(r.Targets) == 0 {
		return true
	}
	return slices.ContainsFunc(r.Targets, func(t Target) bool {
		return t.Platform == "any" || (t.Platform == c.Platform || t.Platform == "gnext") && (t.Platform == "gnext" || InRange(c.Version, t.Versions))
	})
}

func (c *Client) newest(s *Source, id, rng string) (Release, bool) {
	var best Release
	for _, r := range s.releases[id] {
		if !r.Yanked && InRange(r.Version, rng) && c.targets(r) && (best.Version == "" || newer(r.Version, best.Version)) {
			best = r
		}
	}
	return best, best.Version != ""
}

func (c *Client) fetch(s *Source, id string, r Release) (Step, error) {
	if !goodName(r.Archive.Path) {
		return Step{}, fmt.Errorf("bad archive path for %s", id)
	}
	b, err := fs.ReadFile(s.files, r.Archive.Path)
	if err != nil {
		return Step{}, err
	}
	if Hash(b) != r.Archive.SHA {
		return Step{}, fmt.Errorf("%s %s: archive hash mismatch", id, r.Version)
	}
	p, err := Open(b)
	if err != nil {
		return Step{}, fmt.Errorf("%s %s: %w", id, r.Version, err)
	}
	if p.Manifest.ID != id || p.Manifest.Version != r.Version || p.SHA != r.Manifest {
		return Step{}, fmt.Errorf("%s %s: the archive is not the listed release", id, r.Version)
	}
	key := s.KeyID + "|" + id + "|" + r.Version
	if old, ok := c.State.Releases[key]; ok && old != p.SHA {
		return Step{}, fmt.Errorf("%s %s changed after it was first seen", id, r.Version)
	}
	path, err := c.Verify(p, s)
	if err != nil {
		return Step{}, fmt.Errorf("%s %s: %w", id, r.Version, err)
	}
	c.State.Releases[key] = p.SHA
	return Step{p, b, s.Name, path}, nil
}

// provider finds a library for a name such as "cairn": sources certified by the root first,
// then the others in the order added (part III, section 4.2).
func (c *Client) provider(need Need, lang string) (Step, bool, error) {
	for _, certified := range []bool{true, false} {
		for _, s := range c.sources {
			if s.certified != certified {
				continue
			}
			var best Step
			bestVersion := ""
			ids := make([]string, 0, len(s.items))
			for id := range s.items {
				ids = append(ids, id)
			}
			slices.Sort(ids)
			for _, id := range ids {
				if s.items[id].Kind != "library" {
					continue
				}
				r, ok := c.newest(s, id, "")
				if !ok {
					continue
				}
				step, err := c.fetch(s, id, r)
				if err != nil {
					return Step{}, false, err
				}
				for _, p := range step.Package.Manifest.Provides {
					if p.ID == need.ID && p.Lang == lang && InRange(p.Version, need.Version) &&
						(bestVersion == "" || newer(p.Version, bestVersion)) {
						best, bestVersion = step, p.Version
					}
				}
			}
			if bestVersion != "" {
				return best, true, nil
			}
		}
	}
	return Step{}, false, nil
}

// Plan resolves an id and everything it needs. lang is the script language the host will run.
func (c *Client) Plan(id, rng, lang string) ([]Step, error) {
	var out []Step
	chosen := map[string]string{} // id -> version
	var add func(step Step, trail []string) error
	var need func(id, rng string, trail []string) error
	add = func(step Step, trail []string) error {
		m := step.Package.Manifest
		if slices.Contains(trail, m.ID) {
			return fmt.Errorf("dependency cycle at %s", m.ID)
		}
		if _, ok := chosen[m.ID]; ok {
			return nil
		}
		if len(trail) >= rules.Limits.Depth {
			return errors.New("dependencies are too deep")
		}
		trail = append(slices.Clone(trail), m.ID)
		for _, n := range m.Requires {
			if n.ID == "" {
				continue // capabilities are the host's to satisfy
			}
			if err := need(n.ID, n.Version, trail); err != nil {
				if n.Optional && errors.Is(err, errMissing) {
					continue
				}
				return err
			}
		}
		// Exactly one entry runs: the first by priority in the host's language (part IV).
		var entry *Entry
		for i := range m.Entries {
			if e := &m.Entries[i]; e.Lang == lang && (entry == nil || e.Priority < entry.Priority) {
				entry = e
			}
		}
		if entry != nil {
			for _, n := range entry.Libraries {
				lib, ok, err := c.provider(n, lang)
				if err != nil {
					return err
				}
				if !ok {
					if n.Optional {
						continue
					}
					return fmt.Errorf("%w: library %s %s", errMissing, n.ID, n.Version)
				}
				if err := add(lib, trail); err != nil {
					return err
				}
			}
		}
		chosen[m.ID] = m.Version
		out = append(out, step)
		return nil
	}
	need = func(id, rng string, trail []string) error {
		if slices.Contains(trail, id) {
			return fmt.Errorf("dependency cycle at %s", id)
		}
		if v, ok := chosen[id]; ok {
			if InRange(v, rng) {
				return nil
			}
			return fmt.Errorf("version conflict on %s: %s chosen, %s needed by %s", id, v, rng, strings.Join(trail, " > "))
		}
		for _, certified := range []bool{true, false} {
			for _, s := range c.sources {
				if s.certified != certified {
					continue
				}
				if r, ok := c.newest(s, id, rng); ok {
					step, err := c.fetch(s, id, r)
					if err != nil {
						return err
					}
					return add(step, trail)
				}
			}
		}
		return fmt.Errorf("%w: %s %s", errMissing, id, rng)
	}
	if err := need(id, rng, nil); err != nil {
		return nil, err
	}
	return out, nil
}

var errMissing = errors.New("missing dependency")
