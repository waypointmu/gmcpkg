package gmcpkg

// The host interface: what a game or any non-GUI MU* platform needs from this library, in one place and with
// stable error codes. `gmcpkg host ...` (cmd/gmcpkg/host.go) is a thin wrapper over these functions.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// HostContract is the version of the `gmcpkg host` JSON contract.
const HostContract = 1

// Codes of the host interface. A host switches on these, never on message text.
const (
	CodeBadRequest    = "bad_request"
	CodeBadReposFile  = "bad_repos_file"
	CodeBadFlags      = "bad_flags"
	CodeBadArchive    = "bad_archive"
	CodeTooLarge      = "too_large"
	CodeUncertified   = "uncertified"
	CodeKeyMismatch   = "key_mismatch"
	CodeKeyChanged    = "key_changed"
	CodeNotListed     = "not_listed"
	CodeUnknownName   = "unknown_name"
	CodeUnreachable   = "unreachable"
	CodeBlocked       = "blocked"
	CodeExpired       = "expired"
	CodeTimeout       = "timeout"
	CodeFailed        = "failed"
	CodeMissingDepend = "missing_dependency"
)

// ErrorCode gives the stable code of an error from this file or the client.
func ErrorCode(err error) string {
	var ce *codeError
	var kc *KeyChangedError
	var ne net.Error
	var ue *url.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &ce):
		return ce.code
	case errors.As(err, &kc):
		return CodeKeyChanged
	case errors.Is(err, context.DeadlineExceeded):
		return CodeTimeout
	case errors.As(err, &ne), errors.As(err, &ue), errors.Is(err, fs.ErrNotExist):
		return CodeUnreachable
	case errors.Is(err, errMissing):
		return CodeMissingDepend
	}
	return CodeFailed
}

// ---- pinned keys -----------------------------------------------------------------------------------------

// TrustKey is one pinned author key: a line of a game's trust file.
type TrustKey struct {
	Public string // "ed25519:<base64>"
	KeyID  string
	Label  string
}

// ParseTrustKeys reads the trust file format: one `ed25519:<base64>` per line, then an optional label; blank lines
// and `#` comments are skipped. A bad line is an error: a typo never quietly trusts less or more.
func ParseTrustKeys(text string) ([]TrustKey, error) {
	var out []TrustKey
	for i, line := range strings.Split(strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, label, _ := strings.Cut(line, " ")
		if j := strings.IndexAny(line, " \t"); j >= 0 {
			key, label = line[:j], strings.TrimSpace(line[j+1:])
		}
		_, id, err := ParsePublic(key)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		out = append(out, TrustKey{Public: key, KeyID: id, Label: label})
	}
	return out, nil
}

// VerifyAuthor checks the author signature of an opened package without any chain: the record is complete, its key id
// is its key's, it covers this manifest, and the signature verifies. A host with pinned keys compares the key id.
func VerifyAuthor(p *Package) (public, keyID string, err error) {
	rec, ok := p.Records["author"]
	if !ok {
		return "", "", errors.New("no author signature")
	}
	public, _ = rec["public_key"].(string)
	_, keyID, err = ParsePublic(public)
	if err != nil {
		return "", "", err
	}
	if err := verifyOne("author", rec, public); err != nil {
		return "", "", err
	}
	if rec["manifest_sha256"] != p.SHA || rec["key_id"] != keyID {
		return "", "", errors.New("author signature is for a different manifest or key")
	}
	return public, keyID, nil
}

// HostVerifyOptions say what a host expects of a file. Empty or negative fields are not checked.
type HostVerifyOptions struct {
	Trust          []TrustKey
	Chain          *Chain      // optional: also reports whether the author chains to the software root
	Revocations    Revocations // optional: a revoked certificate in the path is then not "sole"
	ExpectID       string
	ExpectVersion  string
	ExpectManifest string
	ExpectSHA256   string
	ExpectSize     int64 // negative: not checked
	MaxBytes       int   // 0: the standard's own limit
}

// VerifiedPackage is what the archive says about itself.
type VerifiedPackage struct {
	ID       string `json:"id"`
	Version  string `json:"version"`
	Kind     string `json:"kind"`
	Manifest string `json:"manifest_sha256"`
	Files    int    `json:"files"`
	Unpacked int    `json:"unpacked"`
	// Profiles and Targets are the manifest's own, so a host can require the marker of its kind of package
	// (a GMCP+ package has profiles["gmcp-plus"] and a target of platform "gnext").
	Profiles map[string]Profile `json:"profiles,omitempty"`
	Targets  []Target           `json:"targets,omitempty"`
}

// HostVerifyResult is the answer of `host verify`. A `bad` verdict is an answer, not an error.
type HostVerifyResult struct {
	Verdict string           `json:"verdict"` // verified, unsigned, foreign, bad
	Signer  *string          `json:"signer"`
	Label   string           `json:"label"`
	Note    string           `json:"note"`
	Path    string           `json:"path"` // pinned, sole, none
	Package *VerifiedPackage `json:"package"`
	SHA256  string           `json:"sha256"`
	Size    int              `json:"size"`
}

// HostVerify checks one archive offline. The order follows the game's own check: the file as announced, the archive
// rules, the manifest and its expected identity, then the author record.
func HostVerify(b []byte, o HostVerifyOptions) (HostVerifyResult, error) {
	res := HostVerifyResult{Verdict: "bad", Path: "none", SHA256: Hash(b), Size: len(b)}
	if o.MaxBytes > 0 && len(b) > o.MaxBytes {
		return res, coded(CodeTooLarge, "the file is %d bytes, over the limit of %d", len(b), o.MaxBytes)
	}
	bad := func(format string, a ...any) (HostVerifyResult, error) {
		res.Note = fmt.Sprintf(format, a...)
		return res, nil
	}
	if o.ExpectSize >= 0 && o.ExpectSize != int64(len(b)) && o.ExpectSize != 0 {
		return bad("The file is %d bytes, not the %d that was announced.", len(b), o.ExpectSize)
	}
	if o.ExpectSHA256 != "" && !strings.EqualFold(o.ExpectSHA256, res.SHA256) {
		return bad("The file is not the one that was announced (its hash differs).")
	}
	p, err := Open(b)
	if err != nil {
		return bad("%s", capital(err.Error()))
	}
	unpacked := 0
	for _, f := range p.Files {
		unpacked += len(f)
	}
	res.Package = &VerifiedPackage{ID: p.Manifest.ID, Version: p.Manifest.Version, Kind: p.Manifest.Kind, Manifest: p.SHA, Files: len(p.Files), Unpacked: unpacked,
		Profiles: p.Manifest.Profiles, Targets: p.Manifest.Targets}
	if o.ExpectManifest != "" && !strings.EqualFold(o.ExpectManifest, p.SHA) {
		return bad("The manifest is not the one announced.")
	}
	if o.ExpectID != "" && o.ExpectID != p.Manifest.ID {
		return bad("The package is %s, not the announced %s.", p.Manifest.ID, o.ExpectID)
	}
	if o.ExpectVersion != "" && o.ExpectVersion != p.Manifest.Version {
		return bad("The package is version %s, not the announced %s.", p.Manifest.Version, o.ExpectVersion)
	}
	if _, ok := p.Records["author"]; !ok {
		res.Verdict = "unsigned"
		res.Note = "The package carries no author signature."
		return res, nil
	}
	_, keyID, err := VerifyAuthor(p)
	if err != nil {
		return bad("The author signature is not good: %s.", err)
	}
	res.Signer = &keyID
	i := slices.IndexFunc(o.Trust, func(k TrustKey) bool { return k.KeyID == keyID })
	if i >= 0 {
		res.Verdict, res.Label, res.Path = "verified", o.Trust[i].Label, "pinned"
		res.Note = "Signed by " + keyID[:16] + "."
		if res.Label != "" {
			res.Note = "Signed by " + res.Label + " (" + keyID[:16] + ")."
		}
	} else {
		res.Verdict = "foreign"
		res.Note = "Signed by " + keyID[:16] + ", a key this game has not been told to trust."
	}
	if o.Chain != nil {
		if _, certified := p.Records["author"]["path"]; certified {
			hc := NewClient(o.Chain, "any", "0.0.0")
			for k, r := range o.Revocations {
				hc.Revocations()[k] = r
			}
			if path, err := hc.Verify(p, nil); err == nil && path == Sole {
				res.Path += ""
				if res.Verdict == "verified" || res.Verdict == "foreign" {
					res.Path = "sole"
				}
			}
		}
	}
	return res, nil
}

func capital(s string) string {
	if s == "" {
		return s
	}
	s = strings.ToUpper(s[:1]) + s[1:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// ---- repositories file -----------------------------------------------------------------------------------

// RepoLine is one repository of a host's repositories file.
type RepoLine struct {
	Line     int
	Name     string
	Location string
	Key      string // "ed25519:...", "" for a repository certified by the software root
	KeyID    string
	Label    string
}

// RepoLineError is a line that could not be read. The other lines still work.
type RepoLineError struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

const maxReposLines = 100

var repoNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// ParseReposFile reads `NAME LOCATION [ed25519:KEY] [label]` lines. A bad line is reported and ignored, so a typo never
// widens trust.
func ParseReposFile(text string) ([]RepoLine, []RepoLineError) {
	var out []RepoLine
	var errs []RepoLineError
	seen := map[string]bool{}
	for i, raw := range strings.Split(strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fail := func(format string, a ...any) { errs = append(errs, RepoLineError{i + 1, fmt.Sprintf(format, a...)}) }
		if len(out) >= maxReposLines {
			fail("more than %d repositories", maxReposLines)
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			fail("expected NAME LOCATION")
			continue
		}
		r := RepoLine{Line: i + 1, Name: f[0], Location: f[1]}
		if !repoNameRe.MatchString(r.Name) {
			fail("%q is not a repository name", r.Name)
			continue
		}
		if seen[r.Name] {
			fail("the name %s is used twice", r.Name)
			continue
		}
		if strings.HasPrefix(r.Location, "https://") {
			if u, err := url.Parse(r.Location); err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
				fail("Not a location: %s", r.Location)
				continue
			}
		} else if strings.Contains(r.Location, "://") || !filepath.IsAbs(r.Location) {
			fail("Not a location: %s (use an https address or an absolute folder)", r.Location)
			continue
		}
		rest := f[2:]
		if len(rest) > 0 && strings.HasPrefix(rest[0], "ed25519:") {
			_, id, err := ParsePublic(rest[0])
			if err != nil {
				fail("bad key: %v", err)
				continue
			}
			r.Key, r.KeyID, rest = rest[0], id, rest[1:]
		}
		r.Label = strings.Join(rest, " ")
		seen[r.Name] = true
		out = append(out, r)
	}
	return out, errs
}

// OpenRepoFS opens a repository location: an https address or an absolute folder.
func OpenRepoFS(ctx context.Context, location string) (fs.FS, error) {
	if strings.HasPrefix(location, "https://") {
		return HTTPRepo(ctx, location, HTTPOptions{})
	}
	st, err := os.Stat(location)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("not a folder")
	}
	return os.DirFS(location), nil
}

// AddRepoLine opens and verifies one repository of the file.
func (c *Client) AddRepoLine(ctx context.Context, r RepoLine) (*Source, error) {
	files, err := OpenRepoFS(ctx, r.Location)
	if err != nil {
		return nil, err
	}
	opt := AddOptions{}
	if r.KeyID != "" {
		opt = AddOptions{Fingerprint: r.KeyID, TrustCode: true}
	}
	return c.AddRepo(r.Name, files, opt)
}

// ---- Source accessors ------------------------------------------------------------------------------------

func (s *Source) RepoID() string               { return s.repoID }
func (s *Source) Scope() []string              { return slices.Clone(s.scope) }
func (s *Source) Certified() bool              { return s.certified }
func (s *Source) Trusted() bool                { return s.trusted }
func (s *Source) ItemCount() int               { return len(s.items) }
func (s *Source) Releases(id string) []Release { return slices.Clone(s.releases[id]) }

// Covers says whether the repository's declared namespaces include the id.
func (s *Source) Covers(id string) bool { return inScope(s.scope, id) }

// Sequence is the highest sequence number this client has seen for the repository (0 when none).
func (c *Client) Sequence(s *Source) int {
	if v, ok := c.State.Sequences[c.sequenceKey(s, s.repoID)]; ok {
		return v
	}
	return c.State.Sequences[s.KeyID]
}

// Clone copies a client's state so repositories can be read in parallel; MergeState brings the results back.
func (c *Client) Clone() *Client {
	n := *c
	n.sources, n.standing = nil, nil
	n.State = cloneState(c.State)
	n.State.Sequences, n.State.Releases, n.State.AuthorKeys = map[string]int{}, map[string]string{}, map[string]string{}
	for k, v := range c.State.Sequences {
		n.State.Sequences[k] = v
	}
	for k, v := range c.State.Releases {
		n.State.Releases[k] = v
	}
	for k, v := range c.State.AuthorKeys {
		n.State.AuthorKeys[k] = v
	}
	return &n
}

// MergeState folds what another client learned into this one: sequences only go up, and releases, author keys and
// revocations are only added.
func (c *Client) MergeState(o *Client) {
	for k, v := range o.State.Sequences {
		c.State.Sequences[k] = max(c.State.Sequences[k], v)
	}
	for k, v := range o.State.Releases {
		if _, ok := c.State.Releases[k]; !ok {
			c.State.Releases[k] = v
		}
	}
	for k, v := range o.State.AuthorKeys {
		c.State.AuthorKeys[k] = v
	}
	mergeAnchors(&c.State, nil, o.State.Anchors, c.Now())
	if c.Trust != nil && c.Trust.dropped(c.Revocations()) {
		c.Trust, c.trustRoot = nil, ""
	}
	if o.Trust != nil && o.trustRoot == c.Chain.ID() && (c.Trust == nil || c.trustRoot != o.trustRoot || o.Trust.Sequence > c.Trust.Sequence) {
		c.Trust, c.trustRoot, c.problem = o.Trust, o.trustRoot, ""
	}
	for k, v := range o.standing {
		if c.standing == nil {
			c.standing = map[string]Standing{}
		}
		c.standing[k] = v
	}
}

// ---- host repos ------------------------------------------------------------------------------------------

// HostRepo is one repository in the answer of `host repos`.
type HostRepo struct {
	Name       string   `json:"name"`
	Location   string   `json:"location"`
	Mode       string   `json:"mode"` // certified or pinned
	Key        *string  `json:"key"`
	KeyID      string   `json:"key_id,omitempty"`
	State      string   `json:"state"` // ok, a code, or "unprobed"
	RepoID     string   `json:"repo_id,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
	Sequence   int      `json:"sequence,omitempty"`
	Items      int      `json:"items,omitempty"`
	Message    string   `json:"message"`
	Label      string   `json:"label,omitempty"`
}

// HostRepos lists the repositories and, with probe, opens each (at most four at once, each with its own time limit).
func (c *Client) HostRepos(ctx context.Context, lines []RepoLine, probe bool, each time.Duration) []HostRepo {
	out := make([]HostRepo, len(lines))
	clones := make([]*Client, len(lines))
	var wg sync.WaitGroup
	gate := make(chan struct{}, 4)
	for i, r := range lines {
		h := HostRepo{Name: r.Name, Location: r.Location, Mode: "certified", State: "unprobed", Label: r.Label}
		if r.Key != "" {
			k := r.Key
			h.Mode, h.Key, h.KeyID = "pinned", &k, r.KeyID
		}
		out[i] = h
		if !probe {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			cc := c.Clone()
			rctx, cancel := context.WithTimeout(ctx, each)
			defer cancel()
			s, err := cc.AddRepoLine(rctx, r)
			h := out[i]
			if err != nil {
				h.State, h.Message = ErrorCode(err), err.Error()
				if h.State == CodeFailed {
					h.State = "bad_repository"
				}
			} else {
				h.State, h.RepoID, h.Namespaces, h.Items, h.Sequence = "ok", s.RepoID(), s.Scope(), s.ItemCount(), cc.Sequence(s)
			}
			out[i] = h
			clones[i] = cc
		}()
	}
	wg.Wait()
	for _, cc := range clones {
		if cc != nil {
			c.MergeState(cc)
		}
	}
	return out
}

// ---- host fetch ------------------------------------------------------------------------------------------

// HostFetched is the answer of `host fetch`, apart from where the file was written.
type HostFetched struct {
	Package  string   `json:"package"`
	Version  string   `json:"version"`
	Repo     string   `json:"repo"`
	Trust    string   `json:"trust"` // sole or trusted
	Signer   string   `json:"signer"`
	SHA256   string   `json:"sha256"`
	Size     int      `json:"size"`
	Manifest string   `json:"manifest_sha256"`
	Kind     string   `json:"kind"`
	Title    string   `json:"title"`
	Yanked   bool     `json:"yanked"`
	Requires []string `json:"requires"`
	Newer    string   `json:"newer"`
	// Profiles and Targets are the manifest's own (see VerifiedPackage).
	Profiles map[string]Profile `json:"profiles,omitempty"`
	Targets  []Target           `json:"targets,omitempty"`
}

// FetchOne downloads and verifies exactly one release: the first listed repository whose namespaces cover the id, no
// merging, and no dependencies. Only a release that may run code (sole-signed, or signed by a key of a pinned
// repository) is returned. maxBytes 0 means no limit beyond the standard's own.
func (c *Client) FetchOne(sources []*Source, id, rng string, maxBytes int) (HostFetched, []byte, error) {
	var src *Source
	for _, s := range sources {
		if s.Covers(id) && len(s.releases[id]) > 0 {
			src = s
			break
		}
	}
	if src == nil {
		return HostFetched{}, nil, coded(CodeUnknownName, "no repository lists %s", id)
	}
	rel, ok := c.newest(src, id, rng)
	if !ok {
		return HostFetched{}, nil, coded(CodeNotListed, "%s has no release in %q that this host can use", id, rng)
	}
	if maxBytes > 0 && rel.Archive.Size > maxBytes {
		return HostFetched{}, nil, coded(CodeTooLarge, "%s %s is %d bytes, over the limit of %d", id, rel.Version, rel.Archive.Size, maxBytes)
	}
	step, err := c.fetch(src, id, rel)
	if err != nil {
		var ce *codeError
		if !errors.As(err, &ce) && ErrorCode(err) == CodeFailed && strings.Contains(err.Error(), "archive") {
			err = coded(CodeBadArchive, "%w", err)
		}
		return HostFetched{}, nil, err
	}
	// nothing runs unattended that would have to be asked about
	if st := c.Standing(step.Package); st.Ask {
		return HostFetched{}, nil, coded(CodeBlocked, "%s %s cannot run without asking: %s", id, rel.Version, strings.Join(st.Warnings, "; "))
	}
	var trust string
	if step.Path.Asks(step.Package.Manifest, Arrival{}) {
		return HostFetched{}, nil, coded(CodeBlocked, "%s %s is asked about before it runs (%s)", id, rel.Version, step.Path)
	}
	switch step.Path {
	case Sole:
		trust = "sole"
	case Trusted:
		trust = "trusted"
	case Scanned:
		trust = "scanned"
	case Audited:
		trust = "audited"
	default:
		return HostFetched{}, nil, coded(CodeBlocked, "%s %s could not be shown to run code from this repository (%s)", id, rel.Version, step.Path)
	}
	_, keyID, _ := VerifyAuthor(step.Package)
	it := src.items[id]
	res := HostFetched{Package: id, Version: rel.Version, Repo: src.Name, Trust: trust, Signer: keyID,
		SHA256: Hash(step.Archive), Size: len(step.Archive), Manifest: step.Package.SHA, Kind: step.Package.Manifest.Kind,
		Profiles: step.Package.Manifest.Profiles, Targets: step.Package.Manifest.Targets,
		Title: it.Title, Yanked: rel.Yanked, Requires: []string{}}
	for _, n := range rel.Requires {
		res.Requires = append(res.Requires, strings.TrimSpace(n.ID+" "+n.Version))
	}
	for _, r := range src.releases[id] {
		if !r.Yanked && newer(r.Version, rel.Version) && !c.targets(r) {
			res.Newer = r.Version
		}
	}
	return res, step.Archive, nil
}

// Sources are the repositories added so far, in the order they were added.
func (c *Client) Sources() []*Source { return slices.Clone(c.sources) }

// ---- host updates ----------------------------------------------------------------------------------------

// HostInstalled is a package the host has, as it tells us.
type HostInstalled struct {
	ID       string `json:"id"`
	Version  string `json:"version"`
	Manifest string `json:"manifest_sha256"`
	Repo     string `json:"repo"`
}

// HostUpdate is a newer release.
type HostUpdate struct {
	ID     string `json:"id"`
	From   string `json:"from"`
	To     string `json:"to"`
	Repo   string `json:"repo"`
	Yanked bool   `json:"yanked"`
	Gone   bool   `json:"gone"`
	Newer  string `json:"newer"`
}

// HostWithdrawn is an installed release its repository has yanked.
type HostWithdrawn struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Repo    string `json:"repo"`
	Reason  string `json:"reason"`
}

// HostUpdates lists what is newer, without installing anything. A repository that could not be read is not an error
// here; the caller lists it separately.
func (c *Client) HostUpdates(installed []HostInstalled) ([]HostUpdate, []HostWithdrawn) {
	updates, withdrawn := []HostUpdate{}, []HostWithdrawn{}
	for _, in := range installed {
		var src *Source
		for _, s := range c.sources {
			if (in.Repo == "" || in.Repo == s.Name) && len(s.releases[in.ID]) > 0 {
				src = s
				break
			}
		}
		if src == nil {
			continue
		}
		u := HostUpdate{ID: in.ID, From: in.Version, Repo: src.Name}
		listed := false
		for _, r := range src.releases[in.ID] {
			if r.Manifest == in.Manifest {
				listed = true
				if r.Yanked {
					u.Yanked = true
					why := r.Reason
					if why == "" {
						why = "withdrawn"
					}
					withdrawn = append(withdrawn, HostWithdrawn{ID: in.ID, Version: in.Version, Repo: src.Name, Reason: "yanked: " + why})
				}
			}
		}
		u.Gone = !listed
		if best, ok := c.newest(src, in.ID, ""); ok && newer(best.Version, in.Version) {
			u.To = best.Version
		}
		for _, r := range src.releases[in.ID] {
			if !r.Yanked && newer(r.Version, max2(u.To, in.Version)) {
				u.Newer = r.Version
			}
		}
		if u.To != "" || u.Yanked || u.Gone || u.Newer != "" {
			updates = append(updates, u)
		}
	}
	return updates, withdrawn
}

func max2(a, b string) string {
	if newer(a, b) {
		return a
	}
	return b
}

// ---- host state ------------------------------------------------------------------------------------------

// HostStateFile is the file under a host's state folder that holds what a client must keep between runs.
func HostStateFile(dir string) string { return filepath.Join(dir, "state.json") }

// OpenHostState locks the state folder (one process at a time) and loads what an earlier run kept into the client. The
// returned function saves nothing; it only releases the lock. Call SaveHostState to keep what this run learned.
func OpenHostState(dir string, c *Client) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "state.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(lock); err != nil {
		lock.Close()
		return nil, err
	}
	release = func() { _ = unlockFile(lock); lock.Close() }
	b, err := os.ReadFile(HostStateFile(dir))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		release()
		return nil, err
	default:
		var st State
		if err := json.Unmarshal(b, &st); err != nil {
			release()
			return nil, fmt.Errorf("the state file %s is damaged: %w", HostStateFile(dir), err)
		}
		c.MergeState(&Client{State: st})
	}
	return release, nil
}

// SaveHostState writes the client's state atomically.
func SaveHostState(dir string, c *Client) error {
	b, err := json.MarshalIndent(c.State, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(HostStateFile(dir), b, 0o600)
}
