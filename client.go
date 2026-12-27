package gmcpkg

import (
	"context"
	"encoding/json"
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
	// File is a file the player opened and chose to trust, for that author and id.
	FileAuthor Path = "trusted file author"
	Sole       Path = "sole-signed"
	Trusted    Path = "trusted repository"
	Developer  Path = "developer mode"
	DataOnly   Path = "data only"
	Game       Path = "trusted game"
	// Approved is a game, author or delegate certificate: no trust question, but running is always asked.
	Approved Path = "approved"
	// Scanned and Audited are a passing scan or audit on the trust list. An audit removes the question of running
	// sandboxed code; a scan does not.
	Scanned Path = "scanned"
	Audited Path = "audited"
)

// RunsCode reports whether the path permits code.
func (p Path) RunsCode() bool {
	return p == Sole || p == Trusted || p == Developer || p == Game || p == FileAuthor || p == HostRules ||
		p == Approved || p == Scanned || p == Audited
}

// Asks reports whether code on this path runs only with the player's yes, sandboxed or not: nobody has answered for
// what it does. A certificate says who signed it, and a scan is read by a key on a server. Standing.Ask adds what
// can call for a question on any other path.
//
// This is the one place that decides whether a scan answers for the player. A passing scan does so only for a
// package of the game connected to, for that one world, that needs no permission beyond what such a package has
// without declaring it. A converted package is never answered for.
func (p Path) Asks(m Manifest, a Arrival) bool {
	switch p {
	case Approved:
		return true
	case Scanned:
		beyond := func(x Permission) bool { return !slices.Contains(rules.GameImplied, x.Name) }
		return !a.FromGame || a.World == "" || m.Kind != "world" || nameKind(m.ID) == KindConverted ||
			slices.ContainsFunc(m.Permissions, beyond) ||
			slices.ContainsFunc(a.Found, func(name string) bool { return !slices.Contains(rules.GameImplied, name) })
	}
	return false
}

// Arrival is how a release reached the host, as far as asking the player goes.
type Arrival struct {
	World string // the one world it is installed into; "" for the whole client
	// FromGame: the game connected now sent it itself, at the host:port actually connected to (not through a
	// relay, and not a repository or a file).
	FromGame bool
	Found    []string // the permissions the scans found the code uses
}

// State is what a host must keep between runs.
type State struct {
	Sequences  map[string]int    `json:"sequences"`   // pin|repository id -> highest sequence seen
	Releases   map[string]string `json:"releases"`    // source|id|version -> manifest hash
	AuthorKeys map[string]string `json:"author_keys"` // source|id -> key id
	// Anchors is what was accepted of each root's trust list, by Chain.ID.
	Anchors map[string]*TrustMemory `json:"anchors,omitempty"`
}

// Client is the host side. The zero value is not usable; call NewClient.
type Client struct {
	Chain     *Chain // nil when no root is built in
	Platform  string
	Version   string
	State     State
	Now       func() time.Time
	Developer bool // developer mode, off unless the player turns it on
	// Cache, when set, keeps downloads by hash and reuses them.
	Cache *Cache
	// Alternates lets the client fetch a tar+zstd rendition when a release lists one.
	Alternates bool
	// Limits are the host's own, tighter than the standard's.
	Limits Limits
	// HTTP is used for a release that names an https address of its own.
	HTTP HTTPOptions
	// separateTrust: the trust list comes from one configured place, not from repositories
	separateTrust bool
	// GMCPPlus is the GMCP+ edition the host speaks, "" for none: "gnext" targets fit only
	// then.
	GMCPPlus string
	// Layers are other platforms the host also runs, through a compatibility layer of its
	// own: platform id to the version it stands in for (part III, section 7.6).
	Layers map[string]string
	// Trust is the accepted trust list, set by LoadTrust.
	Trust     *TrustSet
	trustRoot string // the root Trust was accepted for
	problem   string // why the saved list could not be gone by
	sources   []*Source
	standing  map[string]Standing // by manifest
	// installed says Verify is looking at what was accepted here before.
	installed bool
	// present says Verify is looking at a release that is installed now (PathCheck.Present).
	present bool
}

// NewClient makes a client. chain is the verified root chain built into the host.
func NewClient(chain *Chain, platform, ver string) *Client {
	return &Client{Chain: chain, Platform: platform, Version: ver, Now: time.Now,
		State: State{Sequences: map[string]int{}, Releases: map[string]string{}, AuthorKeys: map[string]string{}}}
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
	pin        string // what pins and the cache are kept under
	repoID     string
	items      map[string]indexItem
	releases   map[string][]Release
	skipped    []string // items that could not be read
	read       int      // metadata bytes taken
	// RotatedFrom is the key id the player had accepted, when the repository's own
	// rotation record handed over from it to KeyID.
	RotatedFrom string
}

// AddOptions is the player's choice for a repository.
type AddOptions struct {
	// Fingerprint pins a self-hosted repository's key. Required unless the repository is
	// certified by the root.
	Fingerprint string
	TrustCode   bool // the player allows its code to run
	Unverified  bool // developer mode: skip signature checks
}

// What one repository may take to read: it is somebody else's server.
var (
	maxRepoItems = 5000
	maxRepoBytes = 64 << 20
	maxRepoTime  = 2 * time.Minute
)

// AddRepo verifies a repository and adds it after those already added (lower priority).
func (c *Client) AddRepo(name string, files fs.FS, opt AddOptions) (*Source, error) {
	if opt.Unverified && !c.Developer {
		return nil, errors.New("unverified repositories need developer mode")
	}
	deadline := time.Now().Add(maxRepoTime)
	if h, ok := files.(*httpRepo); ok {
		h.deadline = deadline
		defer func() { h.deadline = time.Time{} }()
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
		repoID: rm.Repo.ID, items: map[string]indexItem{}, releases: map[string][]Release{}}
	sequence := ""
	if !opt.Unverified && c.Chain != nil && !c.separateTrust {
		// The trust list travels with a repository. One that is absent or refused leaves what was accepted before.
		if b, err := readBounded(files, TrustFile, maxTrustBundle); err == nil {
			if err := c.LoadTrust(b); err != nil {
				s.skipped = append(s.skipped, TrustFile+": "+err.Error())
			}
		}
	}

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
		if _, certificated := sig["path"]; certificated {
			// A certificate path is always verified when present.
			path := paths(sig)
			if c.Chain == nil {
				return nil, coded("uncertified", "repository %s: no root is built in, so its certificate cannot be checked", name)
			}
			if len(rm.Scope.Namespaces) == 0 {
				return nil, fmt.Errorf("repository %s: a certificate with no namespaces certifies nothing", name)
			}
			signed, err := parseTime(fmt.Sprint(sig["signed_at"]))
			if err != nil {
				return nil, err
			}
			res, err := VerifyPath(c.Chain, path, PathCheck{Roles: []string{RoleRepository, RoleDelegate}, Public: public,
				SignedAt: signed, Now: c.Now(), Revocations: c.Revocations(), Trust: c.trustView()})
			if err != nil {
				return nil, fmt.Errorf("repository %s: %w", name, err)
			}
			leaf := res.Certificates[0]
			if !slices.Contains(leaf.Scope.Rights, RightSignRepo) {
				return nil, fmt.Errorf("repository %s: %w", name, certErr(CertScope, "the delegate may not sign repositories"))
			}
			// every name of each pattern, not one of them
			for _, ns := range rm.Scope.Namespaces {
				if !patternCovered(ns, leaf.Scope.Namespaces) {
					return nil, fmt.Errorf("repository %s: %w", name, certErr(CertNamespace, "the certificate does not cover %s", ns))
				}
			}
			s.certified = true
		} else if opt.Fingerprint != id {
			if err := c.repoRotated(files, rm, opt.Fingerprint, id); err != nil {
				if opt.Fingerprint == "" {
					return nil, coded("uncertified", "%w", err)
				}
				return nil, coded("key_mismatch", "%w", err)
			}
			s.RotatedFrom = opt.Fingerprint
		}
		expires, err := parseTime(rm.Expires)
		if err != nil || c.Now().After(expires) {
			return nil, coded("expired", "repository manifest has expired")
		}
		// A certified repository keeps its identity when its key is renewed; any other is
		// its key. One key may sign several repositories.
		s.pin = id
		// only a name inside the certified namespaces is the repository's own to keep
		if s.certified && inScope(rm.Scope.Namespaces, rm.Repo.ID) {
			s.pin = "repo:" + rm.Repo.ID
		}
		sequence = c.sequenceKey(s, rm.Repo.ID)
		if s.RotatedFrom != "" {
			c.repin(s.RotatedFrom, s.pin)
		}
		// Earlier state was kept by key alone, not saying for which repository: it stays
		// the floor for each repository of that key not yet recorded by itself.
		floor, known := c.State.Sequences[sequence]
		if !known {
			floor = c.State.Sequences[id]
		}
		if rm.Sequence < floor {
			return nil, errors.New("repository is older than one already seen (rollback)")
		}
	}
	if !s.certified {
		for _, ns := range s.scope {
			if c.Chain != nil && slices.ContainsFunc(c.Chain.latest.Reserved, func(r string) bool { return overlaps(ns, r) }) {
				return nil, fmt.Errorf("namespace %s is reserved", ns)
			}
		}
	}
	if s.unverified {
		s.pin = "unverified:" + name
	}
	idx, err := c.pinned(s, rm.Index.Path, rm.Index.SHA)
	if err != nil {
		return nil, err
	}
	var index struct {
		Items []indexItem `json:"items"`
	}
	if err := decode(idx, &index); err != nil {
		return nil, err
	}
	if len(index.Items) > maxRepoItems {
		return nil, fmt.Errorf("repository %s lists more than %d items", name, maxRepoItems)
	}
	for _, it := range index.Items {
		if s.read > maxRepoBytes {
			return nil, fmt.Errorf("repository %s is over %d bytes of lists", name, maxRepoBytes)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("repository %s took longer than %s to read", name, maxRepoTime)
		}
		if !inScope(s.scope, it.ID) {
			return nil, fmt.Errorf("%s is outside the repository's namespaces", it.ID)
		}
		lo, err := c.pinned(s, it.Path+"/releases.json", it.Releases)
		if err != nil {
			// A half published item hides itself, not the whole repository.
			s.skipped = append(s.skipped, it.ID+": "+err.Error())
			continue
		}
		var l releaseList
		if err := decode(lo, &l); err != nil || l.Item != it.ID {
			return nil, fmt.Errorf("bad release list for %s", it.ID)
		}
		s.items[it.ID], s.releases[it.ID] = it, l.Releases
	}
	withdrawn, err := c.pinned(s, rm.Revocations.Path, rm.Revocations.SHA)
	if err != nil {
		return nil, err
	}
	s.withdrawals(withdrawn)
	// Anti-rollback records are kept only for repositories that verified and publish something.
	if sequence != "" && len(s.scope) > 0 {
		c.State.Sequences[sequence] = rm.Sequence
	}
	c.sources = append(c.sources, s)
	return s, nil
}

// repoRotated accepts a changed repository key only when the one the player accepted signed
// the change (document 12, section 7).
func (c *Client) repoRotated(files fs.FS, rm repoManifest, accepted, now string) error {
	refused := fmt.Errorf("repository key %s is not the one you accepted", now)
	if accepted == "" {
		return refused
	}
	b, err := readBounded(files, "rotation.json", rules.Limits.Manifest)
	if err != nil {
		return refused
	}
	rec, err := Parse(b)
	if err != nil {
		return fmt.Errorf("rotation record: %w", err)
	}
	// A compromised old key cannot hand over (see the revocations of the trust list).
	handed, err := handOver(rec, c.Revocations(), accepted, now, c.Now())
	if err != nil {
		return err
	}
	if !handed {
		return refused
	}
	return nil
}

// repin moves what was remembered about a repository from its old key to its new one.
// sequenceKey is where a repository's sequence floor is kept. A certified one is known by its id, which another
// root's repository may share, so its floor is kept under the root.
func (c *Client) sequenceKey(s *Source, repoID string) string {
	key := s.pin + "|" + repoID
	if s.certified {
		if root, _ := memoryOf(&c.State, c.Chain); root != "" {
			return root + "|" + key
		}
		return c.Chain.ID() + "|" + key
	}
	return key
}

func (c *Client) repin(from, to string) {
	if v, ok := c.State.Sequences[from]; ok { // earlier state, kept by key alone
		c.State.Sequences[to] = max(v, c.State.Sequences[to])
	}
	for k, v := range c.State.Sequences {
		if rest, ok := strings.CutPrefix(k, from+"|"); ok {
			c.State.Sequences[to+"|"+rest] = max(v, c.State.Sequences[to+"|"+rest])
		}
	}
	for _, m := range []map[string]string{c.State.Releases, c.State.AuthorKeys} {
		for k, v := range m {
			if rest, ok := strings.CutPrefix(k, from+"|"); ok {
				m[to+"|"+rest] = v
			}
		}
	}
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
// directly. A signature that is present and wrong rejects the package. What else was found
// is in Standing.
func (c *Client) Verify(p *Package, src *Source) (Path, error) {
	var found Standing
	path, err := c.verify(p, src, &found)
	if err == nil {
		c.judge(p, src, path, &found)
	} else if why := c.listProblem(); why != "" && (ReasonOf(err) == CertUnlisted || ReasonOf(err) == CertScope) {
		err = fmt.Errorf("%s: %w", why, err)
	}
	if c.standing == nil {
		c.standing = map[string]Standing{}
	}
	c.standing[p.SHA] = found
	return path, err
}

func (c *Client) verify(p *Package, src *Source, found *Standing) (Path, error) {
	// A blocked original stops whatever else holds, developer mode too.
	if b, blocked := c.blockedPackage(p); blocked {
		why := b.Reason
		if why != "" {
			why = ": " + why
		}
		return "", certErr(CertRevoked, "%s was converted from a blocked package%s", p.Manifest.ID, why)
	}
	// developer mode never stands in for a converter's signature
	if src != nil && src.unverified && c.Developer && nameKind(p.Manifest.ID) != KindConverted {
		return Developer, nil
	}
	trust := c.trustView()
	if err := originRevoked(p, c.Revocations(), trust, c.present); err != nil {
		return "", err
	}
	m := p.Manifest
	taken := func(keyID string) error {
		if trust == nil {
			return nil
		}
		if owner, yes := trust.takenFrom(m.ID, keyID); yes {
			return certErr(CertNameTaken, "%s belongs to the key %s", m.ID, owner)
		}
		return nil
	}
	// A converted package counts only with a converter's certificate, and always asks before it runs.
	if nameKind(m.ID) == KindConverted {
		return c.converted(p, src, found)
	}
	rec, ok := p.Records["author"]
	if !ok {
		if c.Chain.Reserved(m.ID) {
			return "", fmt.Errorf("%s is in a reserved namespace and is not signed for it", m.ID)
		}
		if err := taken(""); err != nil {
			return "", err
		}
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
	// who the release is published as: the key itself, or the one it is a delegate of
	as := signerOf(p)
	certificate, approved := false, false // certified for the name; approved and current
	if _, has := rec["path"]; has && c.Chain == nil && as != keyID {
		return "", certErr(CertNoRoot, "a delegation cannot be checked with no root built in")
	}
	if _, has := rec["path"]; has && c.Chain != nil {
		res, err := c.certified(p, src, rec, public, keyID)
		if err != nil {
			return "", err
		}
		certificate = true
		leaf := res.Certificates[0]
		sole := leaf.Role == RoleSole
		if res.Lapsed {
			found.Ask = true
			found.Warnings = append(found.Warnings, "the signer's certificate has expired and no notary saw this release while it was good")
		}
		if sole && !res.Lapsed {
			return Sole, nil
		}
		approved = !res.Lapsed
		found.Certified = !res.Lapsed
	}
	// a game's certificate, checked against the address connected to
	gameApproved, lapsed, err := c.gameApproval(p, src)
	if err != nil {
		return "", err
	}
	if lapsed {
		found.Ask = true
		found.Warnings = append(found.Warnings, "the game's certificate has expired")
	}
	found.GameApproved = gameApproved
	approved = approved || gameApproved
	if !certificate && !gameApproved && c.Chain.Reserved(m.ID) {
		return "", fmt.Errorf("%s is in a reserved namespace and is not signed for it", m.ID)
	}
	if !certificate && !gameApproved {
		if err := taken(as); err != nil {
			return "", err
		}
	}
	if r, ok := c.Revocations()[keyID]; ok && !certificate && (!c.present || r.stopsInstalled()) {
		return "", coded("blocked", "signer is revoked (%s)", r.Reason)
	}
	if src != nil && src.trusted {
		pinKey := src.pinID() + "|" + m.ID
		if old, ok := c.State.AuthorKeys[pinKey]; ok && old != as {
			handed, err := rotated(p, c.Revocations(), old, as, c.Now())
			if err != nil {
				return "", err
			}
			if !handed {
				return "", &KeyChangedError{Origin: src.pinID(), ID: m.ID, Old: old, New: as}
			}
		}
		c.State.AuthorKeys[pinKey] = as
		return Trusted, nil
	}
	if trust != nil {
		switch trust.reviewed(p.SHA) {
		case AttestAudited:
			return Audited, nil
		case AttestScanned:
			return Scanned, nil
		}
	}
	if approved {
		return Approved, nil
	}
	return DataOnly, nil
}

// converted judges a cv/ package. Whatever else is known about it, running it is asked: it is a translation a
// program made, and neither a scan nor a repository the player trusts changes that.
func (c *Client) converted(p *Package, src *Source, found *Standing) (Path, error) {
	if c.Chain == nil {
		return "", certErr(CertNoRoot, "a converted package cannot be checked with no root built in")
	}
	rec, ok := p.Records["author"]
	if !ok {
		return "", certErr(CertNamespace, "%s: only a converter publishes under %s/", p.Manifest.ID, KindConverted)
	}
	public, keyID, err := VerifyAuthor(p)
	if err != nil {
		return "", err
	}
	if _, has := rec["path"]; !has {
		return "", certErr(CertNamespace, "%s: only a converter publishes under %s/", p.Manifest.ID, KindConverted)
	}
	res, err := c.certified(p, src, rec, public, keyID)
	if err != nil {
		return "", err
	}
	if res.Certificates[0].Role != RoleConverter {
		return "", certErr(CertWrongRole, "%s: only a converter publishes under %s/", p.Manifest.ID, KindConverted)
	}
	// The records that may travel with it are checked: a wrong one refuses the package.
	if o, has := p.Records[recordConversion]; has {
		r, err := VerifyConversion(c.Chain, c.Revocations(), o, c.Now())
		if err == nil {
			err = r.Matches(p)
		}
		if err != nil {
			return "", err
		}
	}
	if o, has := p.Records[recordScan]; has {
		r, err := VerifyReview(c.Chain, c.Revocations(), AttestScanned, o, c.Now())
		if err != nil {
			return "", err
		}
		if r.Manifest != p.SHA {
			return "", errors.New("the scan with the package is of another package")
		}
	}
	found.Ask = true
	found.Warnings = append(found.Warnings, p.Manifest.ID+" was converted from another client's package and is not vouched for; it asks before it runs")
	return Approved, nil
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
	return slices.ContainsFunc(r.Targets, c.isTarget)
}

// isTarget reports whether one target names this host.
func (c *Client) isTarget(t Target) bool {
	switch {
	case t.Platform == "any":
		return true
	case t.Platform == "gnext":
		return c.Platform == "gnext" || c.GMCPPlus != "" && InRange(core(c.GMCPPlus), t.Versions)
	}
	if v, ok := c.Layers[t.Platform]; ok && InRange(core(v), t.Versions) {
		return true
	}
	return t.Platform == c.Platform && InRange(core(c.Version), t.Versions)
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

// pinned reads a hash-pinned repository file, from the cache when it holds that hash.
func (c *Client) pinned(s *Source, name, sha string) (Object, error) {
	if b, ok := c.Cache.get(s.pin, sha); ok && Hash(b) == sha {
		s.read += len(b)
		return Parse(b)
	}
	if !goodName(name) {
		return nil, fmt.Errorf("bad path %q", name)
	}
	b, err := readBounded(s.files, name, maxMetadata)
	if err != nil {
		return nil, err
	}
	if Hash(b) != sha {
		return nil, errors.New(name + " does not match its pinned hash")
	}
	c.Cache.put(s.pin, sha, b)
	s.read += len(b)
	return Parse(b)
}

func (s *Source) pinID() string {
	if s.pin != "" {
		return s.pin
	}
	return s.KeyID
}

// download returns a release's archive: the cached copy, an alternate, or the .mudcpk.
func (c *Client) download(s *Source, id string, r Release) ([]byte, *Package, error) {
	if b, ok := c.Cache.get(s.pin, r.Manifest); ok {
		if p, err := openAny(b); err == nil && p.SHA == r.Manifest {
			return b, p, nil
		}
		c.Cache.drop(s.pin, r.Manifest)
	}
	get := func(path, sha string) ([]byte, error) {
		if !goodName(path) {
			return nil, fmt.Errorf("bad archive path for %s", id)
		}
		b, err := readBounded(s.files, path, c.Limits.archive())
		if err != nil {
			return nil, err
		}
		if Hash(b) != sha {
			return nil, fmt.Errorf("%s %s: archive hash mismatch", id, r.Version)
		}
		return b, nil
	}
	if c.Alternates {
		for _, a := range r.Archive.Alternates {
			if a.Container != ContainerTarZstd {
				continue
			}
			// An alternate that fails in any way falls back to the .mudcpk.
			if b, err := get(a.Path, a.SHA); err == nil {
				if p, err := OpenTarZstd(b); err == nil && p.SHA == r.Manifest {
					c.Cache.put(s.pin, r.Manifest, b)
					return b, p, nil
				}
			}
		}
	}
	var b []byte
	var err error
	if r.Archive.URL == "" {
		b, err = get(r.Archive.Path, r.Archive.SHA)
	} else {
		var o HTTPOptions
		if o, err = archiveAddress(s.files, r.Archive.URL, c.HTTP); err == nil {
			b, err = fetchURL(context.Background(), o, r.Archive.URL, c.Limits.archive())
		}
		if err == nil && Hash(b) != r.Archive.SHA {
			err = fmt.Errorf("%s %s: archive hash mismatch", id, r.Version)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	p, err := Open(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", id, r.Version, err)
	}
	if p.SHA == r.Manifest {
		c.Cache.put(s.pin, r.Manifest, b)
	}
	return b, p, nil
}

// agrees reports whether a listing repeats the manifest's targets and requirements
// (part VI, section 6, rule 2).
func agrees(r Release, m Manifest) bool {
	same := func(a, b any) bool {
		x, err1 := json.Marshal(a)
		y, err2 := json.Marshal(b)
		return err1 == nil && err2 == nil && string(x) == string(y)
	}
	return (len(r.Targets) == 0 && len(m.Targets) == 0 || same(r.Targets, m.Targets)) &&
		(len(r.Requires) == 0 && len(m.Requires) == 0 || same(r.Requires, m.Requires))
}

func (c *Client) fetch(s *Source, id string, r Release) (Step, error) {
	b, p, err := c.download(s, id, r)
	if err != nil {
		return Step{}, err
	}
	if p.Manifest.ID != id || p.Manifest.Version != r.Version || p.SHA != r.Manifest || p.Manifest.Kind != s.items[id].Kind {
		return Step{}, fmt.Errorf("%s %s: the archive is not the listed release", id, r.Version)
	}
	if err := c.Limits.check(len(b), p.Manifest); err != nil {
		return Step{}, fmt.Errorf("%s %s: %w", id, r.Version, err)
	}
	if !agrees(r, p.Manifest) {
		return Step{}, fmt.Errorf("%s %s: the listing's targets or requirements differ from the manifest", id, r.Version)
	}
	// A release in a source marked unverified is being worked on, so it is not pinned.
	key := s.pin + "|" + id + "|" + r.Version
	if old, ok := c.State.Releases[key]; ok && old != p.SHA && !s.unverified {
		return Step{}, fmt.Errorf("%s %s changed after it was first seen", id, r.Version)
	}
	path, err := c.Verify(p, s)
	if err != nil {
		return Step{}, fmt.Errorf("%s %s: %w", id, r.Version, err)
	}
	path = c.offerPath(p, path)
	if !s.unverified {
		c.State.Releases[key] = p.SHA
	}
	return Step{p, b, s.Name, path}, nil
}

// Plan resolves an id and everything it needs. lang is the script language the host will run.
func (c *Client) Plan(id, rng, lang string) ([]Step, error) {
	r := c.resolver([]string{lang})
	if _, err := r.need(Need{ID: id, Version: rng}, nil); err != nil {
		return nil, err
	}
	out := make([]Step, 0, len(r.out))
	for _, p := range r.out {
		out = append(out, p.Step)
	}
	return out, nil
}

var errMissing = errors.New("missing dependency")
