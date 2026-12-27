package gmcpkg

// The host-side manager. A host supplies its policy (Config) and its interface; the manager
// keeps everything else under one data folder:
//
//	state.json                    sources, trust choices, pins, revocations, installed records
//	store/<ns>/<name>/<release>/  each installed release: package archive and files/
//	data/<world>/<ns>/<name>/     the package's own storage
//	settings/<ns>/<name>.json     the player's setting values
//	cache/                        downloads, by origin and hash
//
// Every change is made under a file lock and state.json is replaced atomically, so several
// processes may share a folder. Methods that read sources may block on the network.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config is what a host is and allows.
type Config struct {
	// Export offers "export" and "import" in the management API (see export.go). Optional.
	Export bool
	// Core are libraries this host ships and protects (see core.go). Optional.
	Core []CoreLibrary
	// Shipped are the ids of other packages, of any kind, that the host carries and installs with
	// Seed. Unlike a core library one may be removed, and it updates from the certified source
	// like any other. Optional.
	Shipped []string
	// Accepts is what the host takes: "kind", "kind/role" or "*" (document 08, section 3B).
	// nil takes the standard's default for the platform, or read-only content only for a
	// platform it does not name.
	Accepts []string
	// Shared are the folders of shared packages this host reads in place (shared.go): what an
	// administrator or an installer put there for every account. AdoptShared brings the ones that
	// are for this platform into the account's state.
	Shared []SharedLayer
	// SideBySide keeps several versions of read-only content (rules.json
	// side_by_side_kinds) when another is installed. A request may also ask for it.
	SideBySide bool
	// Pins keeps the origin key of each game address (L4): first contact pins it, and a different key later is refused
	// unless a rotation signed by the pinned key says so. Optional: nil keeps no pins.
	Pins         OriginPins
	Dir          string   // the data folder
	Roots        []Object // the root chain built into the host, oldest first; may be empty
	Platform     string   // for example "waypointmu-engine"
	Version      string
	Languages    []string          // the script languages the host runs
	Features     []string          // feature tokens the host has
	Capabilities map[string]string // capability -> version, for example "api:mudlet": "4.17"
	ABI          map[string]int    // host interfaces libraries may bind to
	// BuiltIn are libraries the program itself carries: ID, Lang, Version and Features of each
	// (see builtin.go).
	BuiltIn []Provide
	// Layers are other platforms the host runs through its own compatibility layer: platform
	// id to the version it stands in for, for example "mudlet": "4.19.0". Packages that
	// target one fit this host (part III, section 7.6).
	Layers    map[string]string
	Contained []string // languages the host runs in a sandbox
	// Permissions are the host's own "<platform>/<name>" permissions, with whether each needs
	// client-wide use. A name ending in ":" takes a value.
	Permissions map[string]bool
	HTTP        HTTPOptions
	Limits      Limits // lower than the standard's, for a host that cannot take large packages
	CacheLimit  int64  // bytes; 0 is 256 MiB
	Now         func() time.Time
	// TrustLocation, when set, is the one place the trust list is read from: an https address or an absolute folder
	// holding trust.tar.zst. A list a repository carries is then ignored.
	TrustLocation string
}

// Manager installs and runs the bookkeeping of packages under one data folder.
type Manager struct {
	cfg   Config
	cache *Cache

	mu        sync.Mutex // guards providers and searches
	providers []Provider
	searches  []SearchSource

	trustMu    sync.Mutex // guards the verified trust list
	trusted    *trustCache
	trustReads int // how often it was verified
}

// OpenManager prepares a data folder.
func OpenManager(cfg Config) (*Manager, error) {
	if cfg.Dir == "" || cfg.Platform == "" || cfg.Version == "" {
		return nil, errors.New("a data folder, platform and version are required")
	}
	dir, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return nil, err
	}
	cfg.Dir = dir
	cfg.Version = hostRelease(cfg.Version)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.CacheLimit == 0 {
		cfg.CacheLimit = 256 << 20
	}
	if cfg.Accepts == nil {
		cfg.Accepts = defaultAccepts(cfg.Platform)
	}
	if cfg.Features == nil {
		cfg.Features = []string{}
	}
	if cfg.Capabilities == nil {
		cfg.Capabilities = map[string]string{}
	}
	if cfg.ABI == nil {
		cfg.ABI = map[string]int{}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{cfg: cfg, cache: &Cache{filepath.Join(dir, "cache")}}
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	if _, err := m.chain(d); err != nil {
		return nil, fmt.Errorf("root chain: %w", err)
	}
	if d.upgrading {
		if err := m.finishUpgrade(d.dropped); err != nil {
			return nil, err
		}
	}
	m.sweep()
	return m, nil
}

// SourceConfig is a repository the player (or the host) added. Order is priority.
type SourceConfig struct {
	Name        string   `json:"name"`
	Location    string   `json:"location"` // an https address or an absolute folder
	Fingerprint string   `json:"fingerprint,omitempty"`
	TrustCode   bool     `json:"trust_code,omitempty"`
	Unverified  bool     `json:"unverified,omitempty"` // developer mode
	Disabled    bool     `json:"disabled,omitempty"`
	Only        []string `json:"only,omitempty"` // restrict to these ids or ns/*
}

// SourceInfo is what a host shows about a repository.
type SourceInfo struct {
	SourceConfig
	RepoID     string   `json:"repo_id,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
	KeyID      string   `json:"key_id,omitempty"`
	Certified  bool     `json:"certified"`
	Items      int      `json:"items"`
	Error      string   `json:"error,omitempty"`
}

type disk struct {
	Format    int                        `json:"format"`
	Client    State                      `json:"client"`
	Roots     []Object                   `json:"roots,omitempty"` // later versions accepted from sources
	Sources   []SourceConfig             `json:"sources,omitempty"`
	Games     map[string]bool            `json:"games,omitempty"` // origin -> trusted
	Files     map[string]string          `json:"files,omitempty"` // id -> author key trusted for opened files
	Developer bool                       `json:"developer,omitempty"`
	Installed map[string]*Installed      `json:"installed,omitempty"`
	Grants    map[string]map[string]bool `json:"grants,omitempty"` // where|id|key -> permission -> allowed
	Host      map[string]json.RawMessage `json:"host,omitempty"`
	Migrated  map[string]bool            `json:"migrated,omitempty"` // earlier packages brought over
	// Spaces says who each id's data belongs to: id -> space -> identity (see identity.go).
	Spaces    map[string]map[string]string `json:"spaces,omitempty"`
	Accepted  map[string]string            `json:"accepted_keys,omitempty"` // id|new key -> the key the player replaced
	Certified []string                     `json:"certified_namespaces,omitempty"`
	Lines     map[string]string            `json:"default_lines,omitempty"` // library name -> line the player chose

	// Upgraded is the last one-time upgrade done to this folder (upgradeKinds).
	Upgraded int `json:"upgraded,omitempty"`
	// SavedBy is the version of each program that last wrote this folder: platform -> version.
	SavedBy map[string]string `json:"saved_by,omitempty"`

	upgrading bool     // parseState just upgraded what the file holds: it is not written yet
	dropped   []string // ids that upgrade left out: their files are still there
}

func (d *disk) init() {
	d.Format = 1
	if d.Client.Sequences == nil {
		d.Client.Sequences = map[string]int{}
	}
	if d.Client.Releases == nil {
		d.Client.Releases = map[string]string{}
	}
	if d.Client.AuthorKeys == nil {
		d.Client.AuthorKeys = map[string]string{}
	}
	if d.Games == nil {
		d.Games = map[string]bool{}
	}
	if d.Files == nil {
		d.Files = map[string]string{}
	}
	if d.Installed == nil {
		d.Installed = map[string]*Installed{}
	}
	maps.DeleteFunc(d.Installed, func(_ string, r *Installed) bool { return r == nil })
	if d.Grants == nil {
		d.Grants = map[string]map[string]bool{}
	}
	maps.DeleteFunc(d.Grants, func(_ string, g map[string]bool) bool { return g == nil })
	if d.Host == nil {
		d.Host = map[string]json.RawMessage{}
	}
	if d.Migrated == nil {
		d.Migrated = map[string]bool{}
	}
	if d.Spaces == nil {
		d.Spaces = map[string]map[string]string{}
	}
	if d.Lines == nil {
		d.Lines = map[string]string{}
	}
	if d.Accepted == nil {
		d.Accepted = map[string]string{}
	}
	for _, k := range sortedKeys(d.Installed) {
		if r := d.Installed[k]; d.Spaces[r.ID][r.Space] == "" {
			d.claim(r.ID, r.Space, r.who())
		}
	}
}

func (m *Manager) path(parts ...string) string {
	return filepath.Join(append([]string{m.cfg.Dir}, parts...)...)
}

func (m *Manager) load() (*disk, error) {
	d := &disk{}
	b, err := os.ReadFile(m.path("state.json"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		// Damaged state is never replaced with an empty one: pins and revocations would go.
		if d, err = parseState(b); err != nil {
			return nil, fmt.Errorf("%w; `gmcpkg restore-state` (RestoreState) puts back the copy from before the last change", err)
		}
		return d, nil
	}
	d.Upgraded = upgradeKinds // a new folder has nothing to upgrade
	d.init()
	return d, nil
}

func (m *Manager) locked(fn func() error) error {
	f, err := os.OpenFile(m.path("lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockFile(f); err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	defer unlockFile(f)
	return fn()
}

// update changes the state. If fn fails nothing is written.
func (m *Manager) update(fn func(*disk) error) error {
	return m.locked(func() error {
		d, err := m.load()
		if err != nil {
			return err
		}
		if err := fn(d); err != nil {
			return err
		}
		return m.save(d)
	})
}

func (m *Manager) save(d *disk) error {
	if d.SavedBy == nil {
		d.SavedBy = map[string]string{}
	}
	d.SavedBy[m.cfg.Platform] = m.cfg.Version
	b, err := json.MarshalIndent(d, "", " ")
	if err != nil {
		return err
	}
	was, err := os.ReadFile(m.path("state.json"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		if b, err = keepUnknown(b, was); err != nil {
			return err
		}
		if _, err := parseState(was); err == nil {
			if err := writeFileAtomic(m.path("state.json.bak"), was, 0o600); err != nil {
				return err
			}
		}
	}
	return writeFileAtomic(m.path("state.json"), b, 0o600)
}

func (m *Manager) chain(d *disk) (*Chain, error) {
	if len(m.cfg.Roots) == 0 {
		return nil, nil
	}
	c, err := VerifyChain(m.cfg.Roots[0], m.cfg.Roots[1:]...)
	if err != nil {
		return nil, err
	}
	// Accepted versions the host has not yet built in; those it has are skipped.
	all := slices.Clone(m.cfg.Roots)
	for _, saved := range d.Roots {
		// Read back from state.json the numbers are floats, which the canonical form refuses:
		// without this a renewed root stops verifying on the next run.
		o, err := object(saved)
		if err != nil {
			continue
		}
		var r Root
		if err := decode(o, &r); err != nil {
			continue
		}
		if r.Version == c.latest.Version+1 {
			// One that does not follow (the host now builds in a new root, say after a lost
			// key) is set aside: the built-in root decides.
			if next, err := VerifyChain(all[0], append(slices.Clone(all[1:]), o)...); err == nil {
				c, all = next, append(all, o)
			}
		}
	}
	return c, nil
}

func cloneState(s State) State {
	out := s
	out.Sequences, out.Releases, out.AuthorKeys = maps.Clone(s.Sequences), maps.Clone(s.Releases), maps.Clone(s.AuthorKeys)
	if s.Anchors != nil {
		out.Anchors = map[string]*TrustMemory{}
		for k, m := range s.Anchors {
			out.Anchors[k] = m.clone()
		}
	}
	return out
}

// mergeState folds what an operation learned into the state as it is now.
func mergeState(now *State, before, after State) {
	for k, v := range after.Sequences {
		now.Sequences[k] = max(now.Sequences[k], v)
	}
	for _, m := range []struct{ now, before, after map[string]string }{
		{now.Releases, before.Releases, after.Releases}, {now.AuthorKeys, before.AuthorKeys, after.AuthorKeys}} {
		for k, v := range m.after {
			if v != m.before[k] && m.now[k] == m.before[k] {
				m.now[k] = v
			}
		}
	}
	mergeAnchors(now, before.Anchors, after.Anchors, time.Now())
}

// session is one operation's view: a client with the sources added, working on a copy of the
// state.
type session struct {
	d        *disk
	c        *Client
	before   State
	roots    []Object
	sources  map[string]*Source // by configured name
	warnings []string
	trusted  bool               // the configured trust location has been read
	rotated  map[string]*Source // repositories that handed over to a new key
}

func (m *Manager) files(ctx context.Context, location string) (fs.FS, error) {
	if strings.Contains(location, "://") {
		return HTTPRepo(ctx, location, m.cfg.HTTP)
	}
	if !filepath.IsAbs(location) {
		return nil, errors.New("a source is an https address or an absolute folder")
	}
	return os.DirFS(location), nil
}

func (m *Manager) newClient(d *disk) (*Client, error) {
	chain, err := m.chain(d)
	if err != nil {
		return nil, err
	}
	c := NewClient(chain, m.cfg.Platform, m.cfg.Version)
	c.State, c.Developer, c.Now = cloneState(d.Client), d.Developer, m.cfg.Now
	c.Cache, c.Alternates, c.Limits = m.cache, true, m.cfg.Limits
	c.GMCPPlus, c.Layers = m.cfg.Capabilities[GMCPPlusCapability], m.cfg.Layers
	c.HTTP, c.separateTrust = m.cfg.HTTP, m.cfg.TrustLocation != ""
	if chain != nil {
		m.loadSavedTrust(c)
	}
	return c, nil
}

func (m *Manager) addTo(ctx context.Context, s *session, cfg SourceConfig) (*Source, error) {
	files, err := m.files(ctx, cfg.Location)
	if err != nil {
		return nil, err
	}
	// Newer root versions travel with a repository and are walked one at a time.
	for s.c.Chain != nil {
		b, err := readBounded(files, "root/"+strconv.Itoa(s.c.Chain.latest.Version+1)+".json", rules.Limits.Manifest)
		if err != nil {
			break
		}
		o, err := Parse(b)
		if err != nil {
			break
		}
		next, err := m.chain(&disk{Roots: append(slices.Clone(s.roots), o)})
		if err != nil || next.latest.Version != s.c.Chain.latest.Version+1 {
			break
		}
		s.c.Chain, s.roots = next, append(s.roots, o)
	}
	m.readTrust(ctx, s)
	src, err := s.c.AddRepo(cfg.Name, files, AddOptions{Fingerprint: cfg.Fingerprint, TrustCode: cfg.TrustCode, Unverified: cfg.Unverified})
	if err != nil {
		return nil, err
	}
	if src.RotatedFrom != "" {
		if s.rotated == nil {
			s.rotated = map[string]*Source{}
		}
		s.rotated[cfg.Name] = src
	}
	if len(cfg.Only) > 0 {
		for id := range src.items {
			if !inScope(cfg.Only, id) {
				delete(src.items, id)
				delete(src.releases, id)
			}
		}
	}
	return src, nil
}

// readTrust reads the configured trust location, once for a session. What cannot be read or does not verify is a
// warning, and the list accepted before stays.
func (m *Manager) readTrust(ctx context.Context, s *session) {
	if m.cfg.TrustLocation == "" || s.trusted || s.c.Chain == nil {
		return
	}
	s.trusted = true
	files, err := m.files(ctx, m.cfg.TrustLocation)
	if err == nil {
		var b []byte
		if b, err = readBounded(files, TrustFile, maxTrustBundle); err == nil {
			err = s.c.LoadTrust(b)
		}
	}
	if err != nil {
		s.warnings = append(s.warnings, "trust location: "+err.Error())
	}
}

// session reads the enabled sources. One that fails is a warning and takes no part.
func (m *Manager) session(ctx context.Context) (*session, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	c, err := m.newClient(d)
	if err != nil {
		return nil, err
	}
	s := &session{d: d, c: c, before: cloneState(d.Client), roots: slices.Clone(d.Roots), sources: map[string]*Source{}}
	if c.problem != "" {
		s.warnings = append(s.warnings, c.problem)
	}
	if c.Chain != nil && c.Chain.latest.RevURL != "" {
		if err := m.fetchRevocations(ctx, c); err != nil {
			s.warnings = append(s.warnings, "revocation list: "+err.Error())
		}
	}
	for _, cfg := range d.Sources {
		if cfg.Disabled {
			continue
		}
		src, err := m.addTo(ctx, s, cfg)
		if err != nil {
			s.warnings = append(s.warnings, "source "+cfg.Name+": "+err.Error())
			continue
		}
		s.sources[cfg.Name] = src
		for _, w := range src.skipped {
			s.warnings = append(s.warnings, "source "+cfg.Name+": "+w)
		}
	}
	return s, ctx.Err()
}

func (m *Manager) fetchRevocations(ctx context.Context, c *Client) error {
	b, err := fetchURL(ctx, m.cfg.HTTP, c.Chain.latest.RevURL, maxMetadata)
	if err != nil {
		return err
	}
	o, err := Parse(b)
	if err != nil {
		return err
	}
	list, _ := o["entries"].([]any)
	for _, e := range list {
		// a web key's come by the trust list, which says when they were first seen
		if entry, ok := e.(Object); ok && !ByWebKey(entry) {
			_ = c.Revocations().Add(c.Chain, entry) // unverifiable entries are ignored
		}
	}
	return nil
}

// keep records what a session learned: sequences, pins, revocations and root versions.
func (m *Manager) keep(s *session) error {
	return m.update(func(d *disk) error {
		if t := s.c.Trust; t != nil && len(t.Raw) > 0 && s.c.trustRoot == s.c.Chain.ID() {
			key, mem := memoryOf(&d.Client, s.c.Chain)
			if key == "" {
				key = s.c.Chain.ID()
			}
			// written only when it differs, so the verified copy stays good
			if old, err := readLocal(m.trustFile(key), maxTrustBundle); (mem == nil || t.Sequence >= mem.Sequence) && (err != nil || !bytes.Equal(old, t.Raw)) {
				if err := writeFileAtomic(m.trustFile(key), t.Raw, 0o600); err != nil {
					return err
				}
			}
		}
		mergeState(&d.Client, s.before, s.c.State)
		for name, src := range s.rotated {
			if i := d.source(name); i >= 0 && d.Sources[i].Fingerprint == src.RotatedFrom {
				d.Sources[i].Fingerprint = src.KeyID
				for _, r := range d.Installed {
					for _, rec := range append([]*Installed{r, r.Previous}, pointers(r.Kept)...) {
						if rec != nil && rec.Origin == src.RotatedFrom {
							rec.Origin = src.KeyID
						}
					}
				}
			}
		}
		for _, src := range s.c.sources {
			if src.certified {
				d.Certified = append(d.Certified, src.scope...)
			}
		}
		slices.Sort(d.Certified)
		d.Certified = slices.Compact(d.Certified)
		if len(s.roots) > len(d.Roots) {
			d.Roots = s.roots
		}
		return nil
	})
}

func pointers[T any](list []T) []*T {
	out := make([]*T, len(list))
	for i := range list {
		out[i] = &list[i]
	}
	return out
}

func info(cfg SourceConfig, src *Source) SourceInfo {
	return SourceInfo{SourceConfig: cfg, RepoID: src.repoID, Namespaces: src.scope, KeyID: src.KeyID,
		Certified: src.certified, Items: len(src.items)}
}

// InspectSource reads a repository without adding it, so the host can show its address, id,
// namespaces and key fingerprint and ask (part V, section 4B).
func (m *Manager) InspectSource(ctx context.Context, location string) (SourceInfo, error) {
	cfg := SourceConfig{Name: "inspect", Location: location}
	files, err := m.files(ctx, location)
	if err != nil {
		return SourceInfo{}, err
	}
	sig, err := readPinned(files, "repo.sig.json", "")
	if err != nil {
		return SourceInfo{}, err
	}
	public, _ := sig["public_key"].(string)
	if _, cfg.Fingerprint, err = ParsePublic(public); err != nil {
		return SourceInfo{}, err
	}
	d, err := m.load()
	if err != nil {
		return SourceInfo{}, err
	}
	c, err := m.newClient(d)
	if err != nil {
		return SourceInfo{}, err
	}
	src, err := m.addTo(ctx, &session{d: d, c: c, roots: d.Roots}, cfg)
	if err != nil {
		return SourceInfo{}, err
	}
	out := info(cfg, src)
	out.Name = src.repoID
	return out, nil
}

// AddSource verifies a repository and remembers it, after those already added. Only the
// player may cause this (part V, section 4B, rule 6).
func (m *Manager) AddSource(ctx context.Context, cfg SourceConfig) (SourceInfo, error) {
	if !plainDirRe.MatchString(cfg.Name) {
		return SourceInfo{}, fmt.Errorf("bad source name %q", cfg.Name)
	}
	d, err := m.load()
	if err != nil {
		return SourceInfo{}, err
	}
	c, err := m.newClient(d)
	if err != nil {
		return SourceInfo{}, err
	}
	s := &session{d: d, c: c, before: cloneState(d.Client), roots: slices.Clone(d.Roots)}
	src, err := m.addTo(ctx, s, cfg)
	if err != nil {
		// What was learned on the way (a revocation) is kept even when the source is refused.
		return SourceInfo{}, errors.Join(err, m.keep(s))
	}
	if src.RotatedFrom != "" {
		cfg.Fingerprint = src.KeyID
	}
	if err := m.keep(s); err != nil {
		return SourceInfo{}, err
	}
	err = m.update(func(d *disk) error {
		if slices.ContainsFunc(d.Sources, func(o SourceConfig) bool { return o.Name == cfg.Name }) {
			return fmt.Errorf("there is already a source called %s", cfg.Name)
		}
		d.Sources = append(d.Sources, cfg)
		return nil
	})
	return info(cfg, src), err
}

func (d *disk) source(name string) int {
	return slices.IndexFunc(d.Sources, func(s SourceConfig) bool { return s.Name == name })
}

// RemoveSource forgets a repository. Code that ran because the player trusted it stops;
// pins and sequences are kept.
func (m *Manager) RemoveSource(name string) error {
	return m.update(func(d *disk) error {
		i := d.source(name)
		if i < 0 {
			return fmt.Errorf("no source %s", name)
		}
		d.Sources = slices.Delete(d.Sources, i, i+1)
		return nil
	})
}

// SourceChange alters an added repository; nil members stay as they are.
type SourceChange struct {
	TrustCode *bool     `json:"trust_code,omitempty"`
	Disabled  *bool     `json:"disabled,omitempty"`
	Only      *[]string `json:"only,omitempty"`
	Priority  *int      `json:"priority,omitempty"` // 0 is searched first
}

// SetSource changes the player's choices for a repository.
func (m *Manager) SetSource(name string, ch SourceChange) error {
	return m.update(func(d *disk) error {
		i := d.source(name)
		if i < 0 {
			return fmt.Errorf("no source %s", name)
		}
		s := d.Sources[i]
		if ch.TrustCode != nil {
			s.TrustCode = *ch.TrustCode
		}
		if ch.Disabled != nil {
			s.Disabled = *ch.Disabled
		}
		if ch.Only != nil {
			s.Only = *ch.Only
		}
		d.Sources[i] = s
		if ch.Priority != nil {
			d.Sources = slices.Delete(d.Sources, i, i+1)
			d.Sources = slices.Insert(d.Sources, min(max(*ch.Priority, 0), len(d.Sources)), s)
		}
		return nil
	})
}

// Sources lists the added repositories without reading them.
func (m *Manager) Sources() ([]SourceConfig, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	return d.Sources, nil
}

// What stands behind a listing.
const (
	TrustCertified  = "certified"  // a repository the host's root certifies
	TrustRepository = "repository" // signed by a repository the player added
)

// Listing is one item a source offers.
type Listing struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Latest      string   `json:"latest"`
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	Languages   []string `json:"languages,omitempty"`
	Scope       any      `json:"scope,omitempty"`
	License     string   `json:"license,omitempty"`
	Targets     []Target `json:"targets,omitempty"`
	Source      string   `json:"source"`
	Role        string   `json:"role,omitempty"` // see RoleOf
	// Attributes are the package's own description of what it is for.
	Attributes map[string]any `json:"attributes,omitempty"`
	Certified  bool           `json:"certified"`
	// Trust says what stands behind it: TrustCertified, TrustRepository or TrustUnsigned, or a
	// signed search source's own words.
	Trust    string `json:"trust,omitempty"`
	Provider string `json:"provider,omitempty"` // found by a search source
	Fits     bool   `json:"fits"`               // false only when asked for everything
	Why      string `json:"why,omitempty"`      // why it does not fit
}

// RoleOf is how a package says it is used. A document pack whose role is missing or unknown
// has its kind's default (rules.json document_roles).
func RoleOf(kind string, attributes map[string]any) string {
	role, _ := attributes["role"].(string)
	if d, ok := rules.DocumentRoles[kind]; ok && !slices.Contains(d.Others, role) {
		return d.Default
	}
	return role
}

// Filter narrows a search; an empty member matches everything.
type Filter struct {
	Query    string `json:"query,omitempty"` // in the id, title or description
	Kind     string `json:"kind,omitempty"`
	Role     string `json:"role,omitempty"`     // attributes.role
	Audience string `json:"audience,omitempty"` // one of attributes.audience
	Category string `json:"category,omitempty"` // one of attributes.categories
	// All also lists what does not fit this installation, with why. Developer mode only.
	All bool `json:"all,omitempty"`
}

func (f Filter) matches(id string, it indexItem) bool {
	in := func(name, want string) bool {
		list, _ := it.Attributes[name].([]any)
		return want == "" || slices.Contains(list, any(want))
	}
	return strings.Contains(strings.ToLower(id+"\n"+it.Title+"\n"+it.Description), strings.ToLower(f.Query)) &&
		(f.Kind == "" || f.Kind == it.Kind) && (f.Role == "" || RoleOf(it.Kind, it.Attributes) == f.Role) &&
		in("audience", f.Audience) && in("categories", f.Category)
}

// Search lists what the sources offer; query matches id, title or description.
func (m *Manager) Search(ctx context.Context, query string) ([]Listing, []string, error) {
	return m.Find(ctx, Filter{Query: query})
}

// Browse lists everything the sources offer, for any client: an authoring tool choosing
// something to open as a project. Those that would not install here have Fits false.
func (m *Manager) Browse(ctx context.Context, f Filter) ([]Listing, []string, error) {
	f.All = true
	return m.find(ctx, f)
}

// Find is Search with the other filters. Only what fits this installation is listed.
func (m *Manager) Find(ctx context.Context, f Filter) ([]Listing, []string, error) {
	if f.All {
		d, err := m.load()
		if err != nil {
			return nil, nil, err
		}
		if !d.Developer {
			return nil, nil, errors.New("listing what does not fit needs developer mode")
		}
	}
	return m.find(ctx, f)
}

func (m *Manager) find(ctx context.Context, f Filter) ([]Listing, []string, error) {
	s, err := m.session(ctx)
	if err != nil {
		return nil, nil, err
	}
	r := m.resolverFor(s, "")
	out := []Listing{}
	for _, cfg := range s.d.Sources {
		src := s.sources[cfg.Name]
		if src == nil {
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(src.items)) {
			it := src.items[id]
			if !f.matches(id, it) {
				continue
			}
			version, why := m.listingFit(r, src, it)
			if why != "" && !f.All {
				continue
			}
			if version != "" {
				it.Latest = version // what installing would give
			}
			trust := TrustRepository
			if src.certified {
				trust = TrustCertified
			} else if src.unverified {
				trust = TrustUnsigned
			}
			out = append(out, Listing{Trust: trust, ID: id, Kind: it.Kind, Latest: it.Latest, Title: it.Title, Description: it.Description,
				Languages: it.Languages, Scope: it.Scope, License: it.License, Targets: it.Targets, Source: cfg.Name,
				Certified: src.certified, Attributes: it.Attributes, Role: RoleOf(it.Kind, it.Attributes), Why: why, Fits: why == ""})
		}
	}
	return out, s.warnings, m.keep(s)
}

// DevelopmentRelease is the release number of a host build that has none ("dev", a commit).
const DevelopmentRelease = "0.1.0"

// hostRelease is a host's version as targets are matched against it: its release number,
// without a pre-release or build tag (part II, section 2.1). A development build with no
// number counts as the first release, so that it is not "not for this platform" to everything.
func hostRelease(v string) string {
	if r, ok := strings.CutPrefix(v, "v"); ok {
		if _, valid := parseVersion(core(r)); valid {
			v = r
		}
	}
	if _, ok := parseVersion(core(v)); !ok {
		return DevelopmentRelease
	}
	return core(v)
}

// SetDeveloper turns developer mode on or off. Only the player may, after a warning.
func (m *Manager) SetDeveloper(on bool) error {
	return m.update(func(d *disk) error { d.Developer = on; return nil })
}

// GameOrigin is the form trust in a game is kept under: host and port.
func GameOrigin(host string, port int) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" || strings.ContainsAny(h, "/\\|@ \t\r\n") || port < 1 || port > 65535 {
		return "", fmt.Errorf("bad game address %q port %d", host, port)
	}
	if strings.Contains(h, ":") {
		h = "[" + strings.Trim(h, "[]") + "]"
	}
	return h + ":" + strconv.Itoa(port), nil
}

// TrustGame records the player's answer for one origin (see GameOrigin). The default is no.
func (m *Manager) TrustGame(origin string, trusted bool) error {
	return m.update(func(d *disk) error { d.Games[origin] = trusted; return nil })
}

// AcceptKey is the player agreeing to a changed author key (see KeyChangedError).
func (m *Manager) AcceptKey(origin, id, keyID string) error {
	return m.update(func(d *disk) error {
		// Accepting the new key also lets it have what the old one's releases kept.
		if old := d.Client.AuthorKeys[origin+"|"+id]; old != "" && old != keyID {
			d.Accepted[id+"|"+keyID] = old
		}
		d.Client.AuthorKeys[origin+"|"+id] = keyID
		return nil
	})
}

// ForgetFileTrust withdraws trust in files from an author for an id.
func (m *Manager) ForgetFileTrust(id string) error {
	return m.update(func(d *disk) error { delete(d.Files, id); return nil })
}

// Overview is the player's trust choices, for a settings view.
type Overview struct {
	Platform  string            `json:"platform"`
	Version   string            `json:"version"`
	Developer bool              `json:"developer"`
	Sources   []SourceConfig    `json:"sources"`
	Games     map[string]bool   `json:"games"`
	Files     map[string]string `json:"trusted_files"`
}

// Overview returns the trust choices.
func (m *Manager) Overview() (Overview, error) {
	d, err := m.load()
	if err != nil {
		return Overview{}, err
	}
	return Overview{m.cfg.Platform, m.cfg.Version, d.Developer, append([]SourceConfig{}, d.Sources...), d.Games, d.Files}, nil
}

// SetHostData keeps a host's own value (auto-add rules, declined offers) with the state.
func (m *Manager) SetHostData(key string, value json.RawMessage) error {
	return m.update(func(d *disk) error {
		if value == nil {
			delete(d.Host, key)
		} else {
			d.Host[key] = value
		}
		return nil
	})
}

// HostData returns a value kept by SetHostData, or nil.
func (m *Manager) HostData(key string) (json.RawMessage, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	return d.Host[key], nil
}
