package gmcpkg

// Installing and updating: a Prepare call fetches and verifies everything and returns what
// the player must be shown; Commit, given the player's answers, puts it in place. The
// library never asks anything itself.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Actions of a Change.
const (
	ActionNew       = "new"
	ActionUpdate    = "update"
	ActionReinstall = "reinstall"
	ActionOlder     = "older"
	ActionRefused   = "refused"
)

// PermissionAsk is a permission a package declares, with whether it is already granted.
type PermissionAsk struct {
	Name    string `json:"name"`
	Reason  string `json:"reason"`
	Granted bool   `json:"granted,omitempty"`
}

// Change is one package a plan would put in place, with everything consent needs.
type Change struct {
	World       string `json:"world,omitempty"`
	ID          string `json:"id,omitempty"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Version     string `json:"version,omitempty"`
	From        string `json:"from,omitempty"` // the installed version
	Action      string `json:"action"`
	Error       string `json:"error,omitempty"`    // why it cannot be installed
	Code        string `json:"code,omitempty"`     // "not_for_this_client"
	Provider    string `json:"provider,omitempty"` // a format provider's change
	// UsesCodeOf are the linked packages whose code this one would use.
	UsesCodeOf []string `json:"uses_code_of,omitempty"`
	// ReadsDataOf are the packages of another publisher it would only read, read-only: their
	// published data and widget definitions, not their code. The question says so.
	ReadsDataOf []string `json:"reads_data_of,omitempty"`

	// GameSigned: the release is signed, and the certificate of the game connected to (at that very host:port, not
	// through a relay) approves it, with nothing that calls for a question. Only for a release the game offered.
	GameSigned bool `json:"game_signed,omitempty"`
	// KeyChanged: another key signed it than the installed one, and no certificate or handover covers the change.
	KeyChanged bool `json:"key_changed,omitempty"`

	// Vouch is what the player is shown for a game-bound release: "vouched by game:host:port".
	Vouch string `json:"vouch,omitempty"`

	Source     string `json:"source,omitempty"`
	File       string `json:"file,omitempty"`
	Dependency bool   `json:"dependency,omitempty"`
	// ListProblem: why the trust list cannot be gone by, when that is what keeps an offered release from counting
	// as approved. A host says this rather than blame the release's certificate.
	ListProblem string `json:"list_problem,omitempty"`
	Alongside   bool   `json:"alongside,omitempty"` // the installed version stays
	Replaces    string `json:"replaces,omitempty"`  // a retired-format record it takes over from
	// Takeover is set when the installed package came from someone else (or is replaced):
	// what Approval.TakeOver would hand to this one.
	Takeover *Takeover `json:"takeover,omitempty"`
	// ClientWide says it will run for the whole client; CanClientWide that it now could, and
	// does only with Approval.ClientWide.
	ClientWide    bool `json:"client_wide,omitempty"`
	CanClientWide bool `json:"can_client_wide,omitempty"`

	Trust Path `json:"trust,omitempty"` // why its code may run, or "data only"
	// Scan is what to show the player of the scan: ScanPassed, ScanFailed or ScanNone.
	Scan string `json:"scan,omitempty"`
	// ScanAnswers: a passing scan answers for this change (Path.Asks), so a host need not ask before installing it.
	ScanAnswers bool `json:"scan_answers,omitempty"`
	// Converted is set for a package converted from another client's, which is always asked about.
	Converted *ConvertedInfo `json:"converted,omitempty"`
	// InputFlow is what the scans found the package does with what the player types; nil when none says.
	InputFlow *InputFlow `json:"input_flow,omitempty"`
	Signer    string     `json:"signer,omitempty"`
	OldSigner string     `json:"old_signer,omitempty"`
	Publisher string     `json:"publisher,omitempty"`
	License   string     `json:"license,omitempty"`

	Autorun    bool   `json:"autorun"`            // starts by itself unless the player says otherwise
	Language   string `json:"language,omitempty"` // of the code that would run
	HasCode    bool   `json:"has_code,omitempty"`
	Contained  bool   `json:"contained,omitempty"`
	FullAccess bool   `json:"full_access,omitempty"`
	NeedsRun   bool   `json:"needs_run_approval,omitempty"`

	CanTrustFile bool   `json:"can_trust_file,omitempty"` // the player may choose to run it
	CanTrustGame string `json:"can_trust_game,omitempty"` // the origin the player may trust

	Permissions []PermissionAsk `json:"permissions,omitempty"`
	Settings    []Setting       `json:"settings,omitempty"`
	Attributes  map[string]any  `json:"attributes,omitempty"`
	Files       []File          `json:"files,omitempty"`
	Download    int             `json:"download_bytes,omitempty"`
}

// Plan is what a Prepare call found.
type Plan struct {
	Changes  []Change `json:"changes"`
	Warnings []string `json:"warnings,omitempty"`
}

// Installable reports whether committing would change anything.
func (p Plan) Installable() bool {
	return slices.ContainsFunc(p.Changes, func(c Change) bool { return c.Action != ActionRefused })
}

// Approval is the player's answers to a plan. Everything defaults to no.
type Approval struct {
	Run       []string            `json:"run,omitempty"`        // ids allowed to run code
	Grant     map[string][]string `json:"grant,omitempty"`      // id -> permissions allowed
	TrustFile []string            `json:"trust_file,omitempty"` // ids whose opened file the player trusts
	// TakeOver are ids that get the data, settings and permissions of the installed package
	// of that id although it came from someone else (see Change.Takeover).
	TakeOver   []string `json:"take_over,omitempty"`
	ClientWide []string `json:"client_wide,omitempty"` // ids newly allowed client-wide use
	// TrustSource are the sources an import adds whose code may run.
	TrustSource []string `json:"trust_source,omitempty"`
}

// ErrNotApproved means the plan needs an approval that was not given; nothing was changed.
var ErrNotApproved = errors.New("the player has not approved this")

// ErrStale means the installed packages changed after the plan was made.
var ErrStale = errors.New("installed packages changed; plan again")

type item struct {
	fromGame bool // the connected game sent it itself (Arrival.FromGame)
	*planned
	change   Change
	explicit bool
	origin   string
	listed   bool
	newKey   string // an opened file's trusted key moves to this one by rotation
	linked   string // a developer folder run in place
	local    bool   // the player's own file or folder on this machine
	filePin  string // pinned when committed, not when only looked at

	shared      *SharedEntry // read in place from a shared layer: nothing is extracted
	sharedLayer string
}

// Pending is a prepared plan.
type Pending struct {
	Plan Plan
	// Progress, when set, is called by Commit before each package is put in place (done+1 of
	// total, the package's id). It runs on Commit's goroutine and must not block.
	Progress   func(n, total int, id string)
	asked      string // the id the player named
	updating   bool   // planned by PrepareUpdate
	m          *Manager
	items      []*item
	before     map[string]string // record key -> manifest hash seen when planning
	noActivate bool
	pin        bool
	side       bool
	provided   []providedPlan // what providers would do
	replaces   string         // a retired-format record this plan takes over from,
	with       string         // and the package that takes over
}

// Request says what to install from the sources.
type Request struct {
	ID         string `json:"id"`
	Version    string `json:"version,omitempty"` // a range
	Source     string `json:"source,omitempty"`  // only this source; moves an installed package to it
	World      string `json:"world,omitempty"`   // "" installs into the shared library
	NoActivate bool   `json:"no_activate,omitempty"`
	Pin        bool   `json:"pin,omitempty"`
	SideBySide bool   `json:"side_by_side,omitempty"` // keep the installed version too
}

func recordKey(world, id string) string { return world + "\x00" + id }

// visible is what a package installed into world may use: that world's, then the shared ones.
func visible(d *disk, world string) []have {
	var out []have
	scopes := []string{world, ""}
	if world == "" {
		scopes = scopes[1:]
	}
	for _, w := range scopes {
		for _, key := range sortedKeys(d.Installed) {
			if r := d.Installed[key]; r.World == w {
				copies := []*Installed{r}
				if r.Kind == "library" {
					copies = r.copies()
				}
				for _, c := range copies {
					if c != r {
						c.World, c.Disabled = r.World, r.Disabled
					}
					out = append(out, have{w, c, Manifest{ID: c.ID, Provides: c.Provides, ABI: c.ABI}, c.Origin})
				}
			}
		}
	}
	return out
}

func (m *Manager) resolverFor(s *session, world string) *resolver {
	r := s.c.resolver(m.cfg.Languages)
	r.features, r.caps, r.abi, r.world = m.cfg.Features, m.cfg.Capabilities, m.cfg.ABI, world
	r.builtIn = m.cfg.BuiltIn
	r.installed = visible(s.d, world)
	r.refresh, r.skip, r.only = map[string]bool{}, map[string]bool{}, map[string]*Source{}
	r.broken = func(rec *Installed) bool {
		_, _, err := m.stored(rec)
		return err != nil
	}
	return r
}

// stateOf is what of a record a plan was made against.
func stateOf(r *Installed) string { return fmt.Sprintf("%s|%s|%v", r.Manifest, r.Path, r.Pinned) }

func (m *Manager) pending(s *session) *Pending {
	p := &Pending{m: m, before: map[string]string{}, Plan: Plan{Changes: []Change{}, Warnings: s.warnings}}
	for key, r := range s.d.Installed {
		p.before[key] = stateOf(r)
	}
	return p
}

// PrepareInstall plans installing an id and what it needs from the sources.
func (m *Manager) PrepareInstall(ctx context.Context, req Request) (*Pending, error) {
	return m.prepareInstall(ctx, req, false)
}

// prepareInstall is PrepareInstall; an update never goes back to a release that was rolled
// back.
func (m *Manager) prepareInstall(ctx context.Context, req Request, update bool) (*Pending, error) {
	if s, local, ok := m.searchSource(req.ID); ok {
		return m.prepareFound(ctx, s, local, req.World)
	}
	if p, local, ok := m.provided(req.ID); ok {
		return m.prepareProvided(ctx, p, ProviderRequest{Ref: local, World: req.World})
	}
	s, err := m.session(ctx)
	if err != nil {
		return nil, err
	}
	r := m.resolverFor(s, req.World)
	r.refresh[req.ID] = true
	rec := s.d.Installed[recordKey(req.World, req.ID)]
	// A shipped core library has no source yet: only a certified one takes over.
	shipped := ""
	if rec != nil && rec.Source == "" && rec.Origin == originShipped {
		shipped = certifiedSource(s, req.ID)
		if shipped == "" && update {
			return nil, errors.Join(fmt.Errorf("%w: no certified source has %s", errMissing, req.ID), asError(s.warnings))
		}
	}
	switch {
	case req.Source != "":
		src := s.sources[req.Source]
		if src == nil {
			return nil, errors.Join(fmt.Errorf("source %s is not available", req.Source), asError(s.warnings))
		}
		r.only[req.ID] = src
	case rec != nil && rec.Source != "":
		// An installed package stays with its repository unless the player moves it.
		src := s.sources[rec.Source]
		if src == nil {
			return nil, errors.Join(fmt.Errorf("%s came from source %s, which is not available", req.ID, rec.Source), asError(s.warnings))
		}
		r.only[req.ID] = src
	case shipped != "":
		r.only[req.ID] = s.sources[shipped]
	}
	if rec != nil && (req.Version == "" || update) {
		for _, h := range rec.Failed {
			r.skip[h] = true
		}
	}
	_, err = r.need(Need{ID: req.ID, Version: req.Version}, nil)
	if kerr := m.keep(s); kerr != nil {
		return nil, kerr
	}
	if err != nil {
		return nil, m.explain(s, req.ID, err)
	}
	p := m.pending(s)
	p.noActivate, p.pin, p.side, p.updating = req.NoActivate, req.Pin, req.SideBySide, update
	p.Plan.Warnings = append(p.Plan.Warnings, r.unmet...)
	for _, pl := range r.out {
		it := &item{planned: pl, origin: pl.src.pin, listed: pl.src.certified, explicit: pl.Package.Manifest.ID == req.ID}
		// Only what was asked for is judged; a dependency follows what needs it.
		if man := pl.Package.Manifest; it.explicit {
			if why := m.notAccepted(man.Kind, man.Attributes); why != "" {
				return nil, fmt.Errorf("%w: %s: %s", ErrNotForThisClient, man.ID, why)
			}
		}
		if err := m.describe(s.d, p, r, it); err != nil {
			return nil, err
		}
	}
	if err := m.checkSet(s.d, p, req.ID); err != nil {
		return p, err
	}
	return p, m.warnLinks(s.d, p)
}

func asError(warnings []string) error {
	if len(warnings) == 0 {
		return nil
	}
	return errors.New(strings.Join(warnings, "; "))
}

// PrepareUpdate plans moving an installed package to the newest release of its source.
func (m *Manager) PrepareUpdate(ctx context.Context, world, id string) (*Pending, error) {
	if p, local, ok := m.provided(id); ok {
		return m.prepareProvided(ctx, p, ProviderRequest{Ref: local, World: world, Update: true})
	}
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	rec := d.Installed[recordKey(world, id)]
	switch {
	case rec == nil:
		return nil, fmt.Errorf("%s is not installed", id)
	case rec.Pinned:
		return nil, fmt.Errorf("%s is pinned at %s", id, rec.Version)
	case rec.Shared != "":
		return nil, fmt.Errorf("%s: %w", id, ErrShared)
	case retired(rec):
		return m.prepareReplacement(ctx, rec)
	case rec.Source == "" && rec.Origin != originShipped && !m.isCore(id):
		// What came with the host (Seed) has no source yet: a certified one takes over, as in Updates.
		return nil, fmt.Errorf("%s did not come from a source", id)
	}
	rng := ">=" + core(rec.Version)
	if rec.Kind == "library" {
		rng = lineRange(rec.Version) // another line comes only when needed or asked for
	}
	if len(d.users(recordKey(world, id))) > 0 || len(rec.Kept) > 0 {
		// Take the newest release everything that needs it can use.
		s, err := m.session(ctx)
		if err != nil {
			return nil, err
		}
		// A library's other lines are updated too, one at a call.
		for _, copy := range rec.copies() {
			if to, _, _ := m.newestFor(s, copy); to != "" {
				rng = to
				break
			}
		}
	}
	p, err := m.prepareInstall(ctx, Request{ID: id, World: world, Version: rng}, true)
	if err != nil {
		return nil, err
	}
	// An update keeps what the player chose, including whether it was asked for by name.
	for _, it := range p.items {
		if it.change.ID == id {
			it.explicit = rec.Explicit
		}
	}
	return p, nil
}

// core is a version without pre-release or build, for use in a range.
func core(v string) string {
	v, _, _ = strings.Cut(v, "+")
	v, _, _ = strings.Cut(v, "-")
	return v
}

// Update is a newer or withdrawn release of something installed, or what can take the place of
// a record in a retired format.
type Update struct {
	World  string `json:"world,omitempty"`
	ID     string `json:"id"`
	From   string `json:"from"`
	To     string `json:"to,omitempty"`
	Source string `json:"source"`
	Pinned bool   `json:"pinned,omitempty"`
	Yanked string `json:"yanked,omitempty"` // the installed release was withdrawn
	Gone   bool   `json:"gone,omitempty"`   // the source no longer lists the installed release
	// Newer is a later release that is not offered as the update: the packages in
	// NeededBy cannot use it, or it starts a library's new compatibility line.
	Newer    string   `json:"newer,omitempty"`
	NeededBy []string `json:"needed_by,omitempty"`
	// For a record in a retired format: the package that takes its place, To being its
	// version; without a To, Status says why it cannot.
	Replacement string `json:"replacement,omitempty"`
	Status      string `json:"status,omitempty"`
}

// Updates asks each installed package's source. Yanked releases are also marked on the record.
func (m *Manager) Updates(ctx context.Context) ([]Update, []string, error) {
	s, err := m.session(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := []Update{}
	yanked := map[string]string{}
	for _, key := range sortedKeys(s.d.Installed) {
		rec := s.d.Installed[key]
		if retired(rec) {
			out = append(out, m.replacement(s, rec))
			continue
		}
		if rec.Source == "" && rec.Origin == originShipped {
			from := *rec
			from.Source = certifiedSource(s, rec.ID)
			rec = &from
		}
		src := s.sources[rec.Source]
		if src == nil {
			continue
		}
		u := Update{World: rec.World, ID: rec.ID, From: rec.Version, Source: rec.Source, Pinned: rec.Pinned}
		for _, rel := range src.releases[rec.ID] {
			if rel.Manifest == rec.Manifest && rel.Yanked {
				u.Yanked = rel.Reason
				if u.Yanked == "" {
					u.Yanked = "withdrawn"
				}
			}
		}
		u.Gone = s.d.Installed[key].Source != "" && !slices.ContainsFunc(src.releases[rec.ID], func(r Release) bool { return r.Manifest == rec.Manifest }) &&
			!slices.ContainsFunc(src.skipped, func(w string) bool { return strings.HasPrefix(w, rec.ID+": ") })
		// Only an update this client would take is offered.
		if it := src.items[rec.ID]; (!rec.Explicit || m.accepts(rec.Kind, rec.Attributes)) && m.cannotRun(it.Languages) == "" {
			u.To, u.Newer, u.NeededBy = m.newestFor(s, rec)
		}
		yanked[key] = u.Yanked
		if u.To != "" || u.Yanked != "" || u.Gone || u.Newer != "" {
			out = append(out, u)
		}
	}
	if err := m.keep(s); err != nil {
		return nil, nil, err
	}
	for _, p := range m.allProviders() {
		list, err := p.Updates(ctx)
		if err != nil {
			s.warnings = append(s.warnings, p.Name()+": "+err.Error())
		}
		for _, u := range list {
			u.ID = p.Name() + ":" + u.ID
			out = append(out, u)
		}
	}
	return out, s.warnings, m.update(func(d *disk) error {
		for key, why := range yanked {
			if r := d.Installed[key]; r != nil {
				r.Yanked = why
			}
		}
		return nil
	})
}

// newestFor is the newest release of an installed package's source that everything needing
// it can use, and a later one they cannot, with who they are.
func (m *Manager) newestFor(s *session, rec *Installed) (to, beyond string, holders []string) {
	src := s.sources[rec.Source]
	if src == nil {
		return "", "", nil
	}
	r := m.resolverFor(s, rec.World)
	for _, h := range rec.Failed {
		r.skip[h] = true
	}
	users := s.d.users(recordKey(rec.World, rec.ID))
	library := rec.Kind == "library"
	for _, rel := range r.releases(src, rec.ID, "") {
		if !newer(rel.Version, rec.Version) || m.unobtainable(r, rel.Requires) != "" {
			continue
		}
		if library && Line(rel.Version) != Line(rec.Version) {
			if beyond == "" && !slices.ContainsFunc(s.d.Installed[recordKey(rec.World, rec.ID)].copies(), func(c *Installed) bool {
				return Line(c.Version) == Line(rel.Version)
			}) {
				beyond = rel.Version // a new line: reported, not taken
			}
			continue
		}
		var cannot []string
		for _, user := range users {
			for _, l := range user.Requires {
				if l.ID != rec.ID || l.World != rec.World || library && Line(l.Version) != Line(rec.Version) {
					continue
				}
				man := Manifest{Version: rel.Version}
				if l.Library != "" {
					step, err := r.c.fetch(src, rec.ID, rel)
					if err != nil {
						continue
					}
					man = step.Package.Manifest
				}
				if !satisfies(l, man) {
					cannot = append(cannot, user.ID)
				}
			}
		}
		if len(cannot) == 0 {
			return rel.Version, beyond, holders
		}
		if beyond == "" {
			beyond, holders = rel.Version, slices.Compact(cannot)
		}
	}
	return "", beyond, holders
}

// certifiedSource is the name of a certified source that has an id.
func certifiedSource(s *session, id string) string {
	for _, cfg := range s.d.Sources {
		if src := s.sources[cfg.Name]; src != nil && src.certified && len(src.releases[id]) > 0 {
			return cfg.Name
		}
	}
	return ""
}

// FileRequest opens package files the player dropped or chose (document 07, section 3A).
type FileRequest struct {
	Paths []string `json:"paths"`
	World string   `json:"world,omitempty"`
	// Unverified runs them with no signature check. Developer mode must be on.
	Unverified bool `json:"unverified,omitempty"`
	NoActivate bool `json:"no_activate,omitempty"`
}

// PrepareFiles plans installing package files, listed and confirmed together. A file that
// cannot be installed appears as refused, with the reason. Nothing is run or installed.
func (m *Manager) PrepareFiles(ctx context.Context, req FileRequest) (*Pending, error) {
	s, err := m.session(ctx)
	if err != nil {
		return nil, err
	}
	if req.Unverified && !s.d.Developer {
		return nil, errors.New("unverified files need developer mode")
	}
	var items []*item
	var refused []Change
	var claimed []providedPlan // paths a provider takes; their plans are made below
	providers := m.allProviders()
	for _, path := range req.Paths {
		if by := claimant(providers, path); by != nil {
			claimed = append(claimed, providedPlan{by, ProviderPlan{State: path}})
			continue
		}
		it, err := m.openFile(ctx, s, path, req)
		if err != nil {
			refused = append(refused, Change{File: path, Action: ActionRefused, Error: err.Error()})
			continue
		}
		items = append(items, it)
	}
	p, err := m.planGiven(s, req.World, "", items, refused, req.NoActivate)
	if err != nil {
		return nil, err
	}
	for _, c := range claimed {
		path := c.plan.State.(string)
		if err := p.addProvided(ctx, c.p, ProviderRequest{Ref: path, World: req.World}); err != nil {
			p.Plan.Changes = append(p.Plan.Changes, Change{File: path, Provider: c.p.Name(), Action: ActionRefused, Error: err.Error()})
		}
	}
	return p, nil
}

// openFile reads one file the player named, or fetches it from an https address.
func (m *Manager) openFile(ctx context.Context, s *session, path string, req FileRequest) (*item, error) {
	var b []byte
	var err error
	if strings.Contains(path, "://") {
		if b, err = fetchURL(ctx, m.cfg.HTTP, path, m.cfg.Limits.archive()); err != nil {
			return nil, err
		}
	} else if b, err = readLocal(path, m.cfg.Limits.archive()); err != nil {
		return nil, err
	}
	pkg, err := openAny(b)
	if err != nil {
		return nil, err
	}
	it := &item{planned: &planned{Step: Step{Package: pkg, Archive: b}}, origin: "file", explicit: true}
	it.change.File = path
	it.local = !strings.Contains(path, "://")
	id := pkg.Manifest.ID
	if req.Unverified && nameKind(id) != KindConverted {
		it.Path, it.origin = Developer, "unverified:file"
		return it, nil
	}
	if it.Path, err = s.c.Verify(pkg, nil); err != nil {
		return nil, err
	}
	it.Path = s.c.offerPath(pkg, it.Path)
	key := "file|" + id + "|" + pkg.Manifest.Version
	if old, ok := s.c.State.Releases[key]; ok && old != pkg.SHA {
		return nil, fmt.Errorf("%s %s changed after it was first seen", id, pkg.Manifest.Version)
	}
	it.filePin = key
	// Path D2: signed by a key nobody else vouches for; the player may trust it for this id.
	if signer := signerOf(pkg); it.Path == DataOnly && signer != "" {
		switch old := s.d.Files[id]; {
		case old == signer:
			it.Path = FileAuthor
		case old != "":
			handed, err := rotated(pkg, s.c.Revocations(), old, signer, s.c.Now())
			if err != nil {
				return nil, err
			}
			if handed {
				it.Path, it.newKey = FileAuthor, signer
			} else {
				it.change.CanTrustFile, it.change.OldSigner = true, old
			}
		default:
			it.change.CanTrustFile = true
		}
	}
	return it, nil
}

// signerOf is the author key id of an already verified package, or "".
// For a delegate it is the key it acts for, proven by that key's signature on the delegation.
func signerOf(p *Package) string {
	rec := p.Records["author"]
	public, _ := rec["public_key"].(string)
	_, id, err := ParsePublic(public)
	if err != nil {
		return ""
	}
	if path := paths(rec); len(path) > 1 && path[0]["role"] == RoleDelegate && path[0]["public_key"] == public {
		issuer, _ := path[1]["public_key"].(string)
		if _, as, err := ParsePublic(issuer); err == nil && selfSigned(SigCertificate, path[0], issuer) == nil {
			return as
		}
	}
	return id
}

// PrepareFolder plans installing a developer's source folder, with no signature or hashes to
// write first (part V, section 4C). With link, Load reads the folder itself every time, so a
// reload picks up edits; without it the files are copied.
func (m *Manager) PrepareFolder(ctx context.Context, dir, world string, link bool) (*Pending, error) {
	s, err := m.session(ctx)
	if err != nil {
		return nil, err
	}
	if !s.d.Developer {
		return nil, errors.New("installing a folder needs developer mode")
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return nil, err
	}
	b, pkg, err := buildFolder(dir)
	if err != nil {
		return nil, err
	}
	if nameKind(pkg.Manifest.ID) == KindConverted {
		return nil, fmt.Errorf("%s: a converted package is only installed as its converter signed it", pkg.Manifest.ID)
	}
	it := &item{planned: &planned{Step: Step{Package: pkg, Archive: b, Path: Developer}}, origin: "unverified:folder", explicit: true}
	it.change.File = dir
	it.local = true
	if link {
		it.linked = dir
	}
	return m.planGiven(s, world, "", []*item{it}, nil, false)
}

// Offer is what a source states about a package it offers (document 07, section 1).
type Offer struct {
	ID       string `json:"id"`
	Version  string `json:"version"`
	Manifest string `json:"manifest_sha256"`
	Size     int    `json:"size"`
	SHA256   string `json:"sha256,omitempty"` // of the archive's bytes: a transport check
	URL      string `json:"url,omitempty"`
	Data     []byte `json:"data,omitempty"` // when the protocol delivered the bytes itself
}

// PrepareOffers plans the packages a connected game offers (part V, section 4B, "A game's
// own packages"). origin comes from GameOrigin for the address actually connected to, never
// from anything the game says.
func (m *Manager) PrepareOffers(ctx context.Context, world, origin string, offers []Offer) (*Pending, error) {
	return m.PrepareOffersVia(ctx, world, origin, false, offers)
}

// PrepareOffersVia is PrepareOffers for a connection that may be a relay's (relayed): a game-bound release is then
// refused, because the relay's address is not the game's.
func (m *Manager) PrepareOffersVia(ctx context.Context, world, origin string, relayed bool, offers []Offer) (*Pending, error) {
	s, err := m.session(ctx)
	if err != nil {
		return nil, err
	}
	if origin == "" {
		return nil, errors.New("no game origin")
	}
	if world == "" {
		world = origin
	}
	var items []*item
	var refused []Change
	for _, o := range offers {
		it, err := m.openOffer(ctx, s, origin, relayed, o)
		if err != nil {
			var changed *KeyChangedError
			if errors.As(err, &changed) {
				if kerr := m.keep(s); kerr != nil {
					return nil, kerr
				}
				return nil, err
			}
			refused = append(refused, Change{World: world, ID: o.ID, Version: o.Version, Action: ActionRefused, Error: err.Error()})
			continue
		}
		items = append(items, it)
	}
	return m.planGiven(s, world, "game:"+origin, items, refused, false)
}

func (m *Manager) openOffer(ctx context.Context, s *session, origin string, relayed bool, o Offer) (*item, error) {
	from := "game:" + origin
	b, cached := m.cache.get(from, o.Manifest)
	var pkg *Package
	var err error
	if cached {
		if pkg, err = openAny(b); err != nil || pkg.SHA != o.Manifest {
			m.cache.drop(from, o.Manifest)
			cached = false
		}
	}
	if !cached {
		switch {
		case o.Size > m.cfg.Limits.archive():
			return nil, errors.New("archive too large")
		case o.Data != nil:
			b = o.Data
		case o.URL != "":
			u, err := checkHTTPS(o.URL)
			if err != nil {
				return nil, err
			}
			host := origin[:strings.LastIndex(origin, ":")]
			same := func(h string) bool { return strings.EqualFold(h, u.Hostname()) }
			if !same(strings.Trim(host, "[]")) && !slices.ContainsFunc(m.cfg.HTTP.AllowHosts, same) {
				return nil, fmt.Errorf("%s is not the game's own host", u.Hostname())
			}
			if b, err = fetchURL(ctx, m.cfg.HTTP, o.URL, m.cfg.Limits.archive()); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("the offer has neither an address nor the bytes")
		}
		if o.Size != 0 && len(b) != o.Size {
			return nil, errors.New("the size differs from the offer")
		}
		if o.SHA256 != "" && !strings.EqualFold(o.SHA256, Hash(b)) {
			return nil, errors.New("the bytes differ from the offer")
		}
		if pkg, err = openAny(b); err != nil {
			return nil, err
		}
	}
	man := pkg.Manifest
	if man.ID != o.ID || man.Version != o.Version || pkg.SHA != o.Manifest {
		return nil, errors.New("the archive is not the offered release")
	}
	if rules.Kinds[man.Kind].Scope == "global" || !man.Allows("world") {
		return nil, errors.New("a game's package is world scope and never an extension")
	}
	// a game-bound release (L4) is refused unless it is vouched for the address actually connected to
	vouch, err := checkGameVouch(pkg, origin, time.Now(), m.cfg.Pins, relayed, s.c.Revocations())
	if err != nil {
		return nil, err
	}
	key := from + "|" + man.ID + "|" + man.Version
	if old, ok := s.c.State.Releases[key]; ok && old != pkg.SHA {
		return nil, fmt.Errorf("%s %s changed after it was first seen", man.ID, man.Version)
	}
	trusted := s.d.Games[origin]
	path, err := s.c.Verify(pkg, &Source{pin: from, trusted: trusted})
	if err != nil {
		return nil, err
	}
	path = s.c.offerPath(pkg, path)
	s.c.State.Releases[key] = pkg.SHA
	m.cache.put(from, o.Manifest, b)
	st := s.c.Standing(pkg)
	// Through a relay the game's certificate is still checked here, against the address the relay recorded it
	// connected to (the caller's origin): a release it approves counts as the game's own, as on a direct
	// connection. With no recorded address nothing is approved.
	_, port, splitErr := net.SplitHostPort(origin)
	approved := st.GameApproved && !st.Ask && splitErr == nil && port != ""
	it := &item{planned: &planned{Step: Step{Package: pkg, Archive: b, Path: path}}, origin: from, explicit: true, fromGame: !relayed || approved}
	it.change.Vouch = vouch
	it.change.GameSigned = approved
	if st.ListExpired {
		it.change.ListProblem = s.c.listProblem()
	}
	if path == Trusted {
		it.Path = Game
	}
	if path == DataOnly && !trusted && signerOf(pkg) != "" {
		it.change.CanTrustGame = origin
	}
	return it, nil
}

// planGiven resolves packages already in hand (files, a folder, a game's offers).
func (m *Manager) planGiven(s *session, world, game string, items []*item, refused []Change, noActivate bool) (*Pending, error) {
	r := m.resolverFor(s, world)
	r.game = game
	r.own = s.d.Developer && !slices.ContainsFunc(items, func(it *item) bool { return !it.local })
	byPackage := map[*planned]*item{}
	for _, it := range items {
		r.offered = append(r.offered, it.planned)
		r.refresh[it.Package.Manifest.ID] = true
		byPackage[it.planned] = it
	}
	refuse := func(it *item, err error) {
		c := it.change
		c.World, c.ID, c.Version, c.Title = world, it.Package.Manifest.ID, it.Package.Manifest.Version, it.Package.Manifest.Title
		c.Action, c.Error, c.CanTrustFile, c.CanTrustGame = ActionRefused, err.Error(), false, ""
		if errors.Is(err, ErrNotForThisClient) {
			c.Code = ErrNotForThisClient.Error()
		}
		refused = append(refused, c)
	}
	for _, it := range items {
		man := it.Package.Manifest
		if why := m.notAccepted(man.Kind, man.Attributes); why != "" {
			refuse(it, fmt.Errorf("%w: %s", ErrNotForThisClient, why))
			continue
		}
		if !r.fits(man.Targets) {
			refuse(it, fmt.Errorf("%w: it is not for this platform, version or features", ErrNotForThisClient))
			continue
		}
		outs := len(r.out)
		if err := r.add(it.planned, nil); err != nil {
			for _, q := range r.out[outs:] {
				delete(r.chosen, q.Package.Manifest.ID)
			}
			r.out = r.out[:outs]
			refuse(it, err)
		} else if r.chosen[man.ID] != it.planned {
			refuse(it, fmt.Errorf("another version of %s is in the same plan", man.ID))
		}
	}
	if err := m.keep(s); err != nil {
		return nil, err
	}
	p := m.pending(s)
	p.noActivate = noActivate
	p.Plan.Warnings = append(p.Plan.Warnings, r.unmet...)
	for _, pl := range r.out {
		it := byPackage[pl]
		if it == nil { // a dependency from a source
			it = &item{planned: pl, origin: pl.src.pin, listed: pl.src.certified}
		}
		if err := m.describe(s.d, p, r, it); err != nil {
			refuse(it, err)
		}
	}
	p.Plan.Changes = append(p.Plan.Changes, refused...)
	if err := m.checkSet(s.d, p, ""); err != nil {
		return nil, err
	}
	return p, m.warnLinks(s.d, p)
}

// contained reports whether the host runs this package's code in a sandbox.
//
// What the package says of the host's own platform decides. A target that names the host only
// through a compatibility layer (Mudlet, in a client that also takes Mudlet packages) describes
// how the code runs on that other client: it counts when the package says nothing of this one.
func (m *Manager) contained(man Manifest, lang string, trust Path) bool {
	if !slices.Contains(m.cfg.Contained, lang) {
		return false
	}
	if lang == LangMpackage {
		return false // another client's own installer runs it
	}
	host := m.self()
	var own, layer []string // what the targets that name this host say of its sandbox
	for _, t := range man.Targets {
		switch {
		case !host.isTarget(t):
		case t.Platform == m.cfg.Platform || t.Platform == EnginePlatform:
			own = append(own, t.Sandbox)
		default:
			layer = append(layer, t.Sandbox)
		}
	}
	says := own
	if !slices.Contains(own, "none") && !slices.Contains(own, "enforced") {
		says = append(own, layer...)
	}
	if slices.Contains(says, "none") {
		return false
	}
	// A sole-signed release runs unasked only when written for a sandbox (part V, 4A).
	switch trust {
	case Sole, Scanned, Audited:
		return slices.Contains(says, "enforced")
	}
	return true
}

// wasContained reports whether the installed release ran in a sandbox.
func (m *Manager) wasContained(r *Installed) bool {
	lang := ""
	switch {
	case r.Entry != nil:
		lang = r.Entry.Lang
	case len(r.Provides) > 0:
		lang = r.Provides[0].Lang
	}
	if r.Entry != nil {
		for _, s := range r.Entry.Also {
			if !m.contained(Manifest{Targets: r.Targets}, s.Lang, r.Path) {
				return false
			}
		}
	}
	return m.contained(Manifest{Targets: r.Targets}, lang, r.Path)
}

// permissionInfo says whether a permission means anything on this host and whether it needs
// client-wide use. An undefined name of the host's own platform is an error (part II, 3.1).
func (m *Manager) permissionInfo(name string) (globalOnly, mine bool, err error) {
	platform, ok := platformOf(name)
	if !ok {
		rule, ok := permission(name)
		if !ok {
			return false, false, fmt.Errorf("unknown permission %q", name)
		}
		return rule.GlobalOnly, true, nil
	}
	for def, global := range m.cfg.Permissions {
		if def == name || strings.HasSuffix(def, ":") && len(name) > len(def) && strings.HasPrefix(name, def) {
			return global, true, nil
		}
	}
	own := platform == m.cfg.Platform
	for def := range m.cfg.Permissions {
		p, _ := platformOf(def)
		own = own || p == platform
	}
	if own {
		return false, false, fmt.Errorf("this host does not define the permission %q", name)
	}
	return false, false, nil
}

// archiveSHA is the hash of the archive the item was made from.
func (it *item) archiveSHA() string {
	if it.shared != nil {
		return it.shared.ArchiveSHA
	}
	return Hash(it.Archive)
}

// describe fills a Change and adds the item to the plan, unless nothing would change.
func (m *Manager) describe(d *disk, p *Pending, r *resolver, it *item) error {
	man := it.Package.Manifest
	world := r.world
	if it.shared != nil {
		// nothing is downloaded or stored: the files are read where the administrator put them
	} else if err := m.cfg.Limits.check(len(it.Archive), man); err != nil {
		return fmt.Errorf("%s: this host cannot take it: %w", man.ID, err)
	}
	if world != "" && !man.Allows("world") {
		return fmt.Errorf("%s is a client-wide package and cannot be installed into one world", man.ID)
	}
	c := it.change
	c.World, c.ID, c.Title, c.Description, c.Kind, c.Version = world, man.ID, man.Title, man.Description, man.Kind, man.Version
	c.Source, c.Trust, c.License, c.Download = it.Source, it.Path, man.License, len(it.Archive)
	c.Signer, c.Dependency = signerOf(it.Package), !it.explicit
	if it.Path == Developer {
		c.Signer = "" // nothing was verified: a key it claims means nothing
	}
	// A developer's linked folder, marked unverified, is the one exception.
	if it.Path != Sole && it.linked == "" && m.certifiedID(d, r.c, man.ID) {
		return fmt.Errorf("%s is a certified id and this is not signed for it", man.ID)
	}
	c.Settings, c.Files, c.Attributes = man.Settings, man.Files, man.Attributes
	c.Autorun = man.Autorun == nil || *man.Autorun
	if man.Publisher != nil {
		c.Publisher = man.Publisher.Name
	}

	rec := d.Installed[recordKey(world, man.ID)]
	c.Action = ActionNew
	if rec != nil {
		c.From = rec.Version
		switch {
		case rec.Manifest == it.Package.SHA:
			c.Action = ActionReinstall
			if rec.Path == it.Path && it.archiveSHA() == rec.Archive && rec.Linked == it.linked && rec.Shared == it.sharedLayer && (rec.Local || !it.local) {
				if it.explicit && !rec.Explicit {
					break // it becomes something the player asked for
				}
				if slices.ContainsFunc(it.deps, func(l Lock) bool { return l.Library != "" && !locked(rec.Requires, l.Library, l.Lang) }) {
					break // another program sharing the folder runs it differently
				}
				if _, _, err := m.stored(rec); err == nil {
					return nil
				}
			}
		case newer(man.Version, rec.Version):
			c.Action = ActionUpdate
		case newer(rec.Version, man.Version):
			c.Action = ActionOlder
		default:
			c.Action = ActionReinstall
		}
		otherLine := man.Kind == "library" && rec.Kind == "library" && Line(man.Version) != Line(rec.Version)
		if otherLine || (m.cfg.SideBySide || p.side) && slices.Contains(rules.SideBySide, man.Kind) && rec.Version != man.Version {
			c.Alongside = true
			if slices.ContainsFunc(rec.Kept, func(k Installed) bool { return k.Manifest == it.Package.SHA }) {
				return nil
			}
		}
		if rec.Source != "" && rec.Source != it.Source {
			p.Plan.Warnings = append(p.Plan.Warnings, fmt.Sprintf("%s moves away from source %s", man.ID, rec.Source))
		}
	}
	if rec != nil && rec.Signer != "" && rec.Signer != c.Signer && d.Accepted[man.ID+"|"+c.Signer] != rec.Signer && !r.c.Standing(it.Package).Certified {
		handed, err := rotated(it.Package, r.c.Revocations(), rec.Signer, c.Signer, r.c.Now())
		c.KeyChanged = err != nil || !handed
	}
	// Code is a chosen entry or a library's modules.
	c.HasCode = it.entry != nil || len(man.Provides) > 0
	switch {
	case it.entry != nil:
		c.Language = it.entry.Lang
	case len(man.Provides) > 0:
		c.Language = man.Provides[0].Lang
	}
	if len(man.Entries) > 0 && it.entry == nil {
		p.Plan.Warnings = append(p.Plan.Warnings, man.ID+": not_implemented: no entry this host can run")
	}
	runs := c.HasCode && (it.Path.RunsCode() || c.CanTrustFile)
	if runs {
		c.Contained = m.contained(man, c.Language, it.Path)
		if it.entry != nil { // every script of the entry, not its own language alone
			for _, s := range it.entry.Also {
				c.Contained = c.Contained && m.contained(man, s.Lang, it.Path)
			}
		}
		c.FullAccess = !c.Contained
		// An earlier yes counts only if it was a yes to full access.
		approved := rec != nil && rec.RunApproved && rec.Signer == c.Signer && rec.Origin == it.origin && (c.Contained || !m.wasContained(rec))
		// an approval removes only the trust question; what the trust list says can require asking again
		st := r.c.Standing(it.Package)
		// a converted package made again is asked about again: what it can do may have changed
		if (st.Ask || nameKind(man.ID) == KindConverted) && rec != nil && rec.Manifest != it.Package.SHA {
			approved = false
		}
		c.NeedsRun = it.Path.RunsCode() && (!c.Contained || it.Path.Asks(man, arrival(r.c, it, world)) || st.Ask) && !approved
	}
	c.Scan = scanWord(r.c, it.Package)
	c.InputFlow = inputFlow(reviewsOf(r.c, it.Package))
	if nameKind(man.ID) == KindConverted {
		c.Converted = convertedInfo(r.c, it.Package)
	}
	if c.HasCode {
		// said also when it is why the code will not run
		p.Plan.Warnings = append(p.Plan.Warnings, r.c.Standing(it.Package).Warnings...)
	}
	n := newcomer{man.ID, it.origin, c.Signer, it.Path, it.Package}
	if prior := installedSeen(d, world, man.ID); prior != nil && !n.sameAs(d, prior, r.c) {
		c.Takeover = m.handover(d, prior)
	}
	// the host may go ahead without a question: nothing about this release calls for one
	c.ScanAnswers = it.Path == Scanned && !it.Path.Asks(man, arrival(r.c, it, world)) &&
		(!c.HasCode || c.Contained) && !r.c.Standing(it.Package).Ask && c.Takeover == nil
	if world == "" && man.Allows("global") {
		// An update never switches client-wide use on, or back on, unasked.
		if rec == nil || rec.ClientWide && c.Takeover == nil {
			c.ClientWide = true
		} else {
			c.CanClientWide = true
		}
	}
	space := n.spaceFor(d, world, false, r.c)
	for _, perm := range man.Permissions {
		globalOnly, mine, err := m.permissionInfo(perm.Name)
		if err != nil {
			return fmt.Errorf("%s: %w", man.ID, err)
		}
		if !mine || globalOnly && !c.ClientWide && !c.CanClientWide || impliedByGame(it.origin, man.ID, man.Kind, perm.Name) {
			continue
		}
		c.Permissions = append(c.Permissions, PermissionAsk{perm.Name, perm.Reason, d.Grants[grantKey(grantWhere(world), man.ID, c.Signer+space)][perm.Name]})
	}
	// A pending plan holds the archive only; the files are unpacked again at Commit.
	header := *it.Package
	header.Files = nil
	it.Package = &header
	it.change = c
	p.items = append(p.items, it)
	p.Plan.Changes = append(p.Plan.Changes, c)
	return nil
}

// checkSet refuses a plan that would leave installed packages broken: a version a dependent
// cannot use, a pinned package moved, or a conflict. asked is the id the player named.
func (m *Manager) checkSet(d *disk, p *Pending, asked string) error {
	p.asked = asked
	replacing := map[string]*item{}
	for _, it := range p.items {
		replacing[recordKey(it.change.World, it.change.ID)] = it
	}
	for _, it := range slices.Clone(p.items) {
		man := it.Package.Manifest
		key := recordKey(it.change.World, man.ID)
		dropped := false
		if it.change.Alongside && man.Kind != "library" {
			continue // nothing already installed moves away
		}
		if rec := d.Installed[key]; rec != nil && rec.Pinned && rec.Manifest != it.Package.SHA && man.ID != asked && !it.change.Alongside {
			return fmt.Errorf("%s is pinned at %s", man.ID, rec.Version)
		}
		for _, k := range sortedKeys(d.Installed) {
			other := d.Installed[k]
			if dropped {
				break
			}
			if replacing[k] != nil {
				continue
			}
			for _, l := range other.Requires {
				if recordKey(l.World, l.ID) == key && !survives(d.Installed[key], man, l) {
					// An update, unlike an install, is held back for optional users as well.
					if l.Optional && !p.updating {
						// Left unmet, not refused (rule 8). What was fetched only to meet
						// optional requirements gives way to what is installed.
						if !it.explicit && p.onlyOptional(key) {
							p.leave(key, fmt.Sprintf("%s: optional dependency %s %s is not met: %s needs %s", man.ID, man.ID, man.Version, other.ID, l.Range))
							dropped = true
						} else {
							p.warn(fmt.Sprintf("%s: %s %s is outside the %s it can use, so it does without", other.ID, man.ID, man.Version, l.Range))
						}
						continue
					}
					return coded("conflict", "%s %s would break %s, which needs %s %s", man.ID, man.Version, other.ID, l.name(), l.Range)
				}
			}
			together := other.World == it.change.World || other.World == "" || it.change.World == ""
			if together && (slices.Contains(man.Conflicts, other.ID) || slices.Contains(other.Conflicts, man.ID)) {
				return coded("conflict", "%s conflicts with installed %s", man.ID, other.ID)
			}
		}
		for _, o := range p.items {
			if slices.Contains(man.Conflicts, o.change.ID) {
				return coded("conflict", "%s conflicts with %s", man.ID, o.change.ID)
			}
		}
	}
	return nil
}

// onlyOptional reports whether everything in the plan that wants key can do without it.
func (p *Pending) onlyOptional(key string) bool {
	wanted := false
	for _, it := range p.items {
		for _, l := range it.deps {
			if recordKey(l.World, l.ID) == key {
				if !l.Optional {
					return false
				}
				wanted = true
			}
		}
	}
	return wanted
}

// leave takes a package out of the plan, with the optional requirements that wanted it.
func (p *Pending) leave(key, why string) {
	p.items = slices.DeleteFunc(p.items, func(it *item) bool { return recordKey(it.change.World, it.change.ID) == key })
	p.Plan.Changes = slices.DeleteFunc(p.Plan.Changes, func(c Change) bool { return c.Action != ActionRefused && recordKey(c.World, c.ID) == key })
	for _, it := range p.items {
		it.deps = slices.DeleteFunc(it.deps, func(l Lock) bool { return recordKey(l.World, l.ID) == key })
	}
	p.warn(why)
}

func (p *Pending) warn(w string) {
	if !slices.Contains(p.Plan.Warnings, w) {
		p.Plan.Warnings = append(p.Plan.Warnings, w)
	}
}

func locked(locks []Lock, library, lang string) bool {
	return slices.ContainsFunc(locks, func(l Lock) bool { return l.Library == library && l.Lang == lang })
}

func (l Lock) name() string {
	if l.Library != "" {
		return "library " + l.Library
	}
	return l.ID
}

// satisfies reports whether a manifest still meets a recorded requirement.
func satisfies(l Lock, man Manifest) bool {
	if l.Library == "" {
		return InRange(man.Version, l.Range)
	}
	return slices.ContainsFunc(man.Provides, func(p Provide) bool {
		return p.ID == l.Library && p.Lang == l.Lang && InRange(p.Version, l.Range)
	})
}

// releaseDir is where one installed archive lives.
func releaseDir(man Manifest, archive []byte) string {
	return filepath.Join("store", idDir(man.ID), man.Version+"-"+Hash(archive)[:16])
}

// extract puts a release in the store, complete or not at all: the archive, its manifest and
// signature records apart (so loading need not unpack again), and the files.
func (m *Manager) extract(dir string, archive []byte) error {
	pkg, err := openAny(archive)
	if err != nil {
		return err
	}
	final := m.path(dir)
	if h, err := m.header(dir); err == nil && h.SHA == pkg.SHA && m.intact(dir, h) == nil {
		return nil
	}
	if err := os.MkdirAll(m.path("tmp"), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.path("tmp"), "x-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	write := func(name string, b []byte) error {
		// Names passed goodName, which excludes "..", "." and absolute paths.
		if !goodName(name) || !fs.ValidPath(name) {
			return fmt.Errorf("bad file name %q", name)
		}
		f := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			return err
		}
		return os.WriteFile(f, b, 0o600)
	}
	man, err := Canonical(pkg.Raw)
	if err != nil {
		return err
	}
	if err := write("package", archive); err != nil {
		return err
	}
	if err := write("meta/manifest.json", man); err != nil {
		return err
	}
	for name, rec := range pkg.Records {
		b, err := Canonical(rec)
		if err != nil {
			return err
		}
		if err := write("meta/signatures/"+name+".json", b); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(tmp, "files"), 0o700); err != nil {
		return err
	}
	for name, b := range pkg.Files {
		if err := write("files/"+name, b); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return err
	}
	if err := os.RemoveAll(final); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}

// header reads an installed release's manifest and records, without its files.
func (m *Manager) header(dir string) (*Package, error) {
	mb, err := readLocal(m.path(dir, "meta", "manifest.json"), rules.Limits.Manifest)
	if err != nil {
		return nil, err
	}
	p := &Package{Records: map[string]Object{}}
	if p.Raw, err = Parse(mb); err != nil {
		return nil, err
	}
	if p.SHA, err = CanonicalHash(p.Raw); err != nil {
		return nil, err
	}
	if err := decode(p.Raw, &p.Manifest); err != nil {
		return nil, err
	}
	records, err := filepath.Glob(m.path(dir, "meta", "signatures", "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range records {
		b, err := readLocal(f, rules.Limits.Manifest)
		if err != nil {
			return nil, err
		}
		if p.Records[strings.TrimSuffix(filepath.Base(f), ".json")], err = Parse(b); err != nil {
			return nil, err
		}
	}
	return p, p.Manifest.validate()
}

// intact checks an installed release's files against its manifest: none missing, changed or
// added. Files are hashed as they are read.
func (m *Manager) intact(dir string, pkg *Package) error {
	return m.intactAt(m.path(dir, "files"), pkg, false)
}

// intactAt is intact for the files in root. extra lets the folder hold files the manifest does not
// list (a shared layer's folder also holds the manifest itself); every listed file is still checked.
func (m *Manager) intactAt(root string, pkg *Package, extra bool) error {
	// Hashing every file of a release (and of everything it needs) on each load made a game's
	// packages take seconds to present. A release whose files are exactly as they were when
	// last hashed (same names, sizes and times) is not hashed again; any change is.
	key, sig := root+"\x00"+pkg.SHA, treeStamp(root)
	if extra {
		key += "\x00extra"
	}
	if sig != "" {
		if v, ok := verified.Load(key); ok && v == sig {
			return nil
		}
	}
	if err := m.hashIntact(root, pkg, extra); err != nil {
		verified.Delete(key)
		return err
	}
	if sig != "" {
		verified.Store(key, sig)
	}
	return nil
}

// verified holds, per installed release, the stamp of its files when they last matched the manifest.
var verified sync.Map // root+"\x00"+manifest sha -> stamp

// treeStamp summarises the names, sizes and modification times of the files under root, "" when
// they cannot be read. It is taken before the files are hashed, so a file changed meanwhile
// fails the next check.
func treeStamp(root string) string {
	h := sha256.New()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s\x00%d\x00%d\x00%o\n", path, fi.Size(), fi.ModTime().UnixNano(), fi.Mode())
		return nil
	})
	if err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (m *Manager) hashIntact(root string, pkg *Package, extra bool) error {
	want := map[string]File{}
	for _, f := range pkg.Manifest.Files {
		want[f.Path] = f
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		f, ok := want[rel]
		if !ok && extra && d.Type().IsRegular() {
			return nil // not the package's: the layer's own file (its manifest), or one the administrator added
		}
		if !ok || !d.Type().IsRegular() {
			return fmt.Errorf("installed folder holds an unlisted file: %s", rel)
		}
		sum, size, err := hashFile(path)
		if err != nil || sum != f.SHA || size != f.Size {
			return fmt.Errorf("installed file %s changed", rel)
		}
		delete(want, rel)
		return nil
	})
	if err == nil && len(want) > 0 {
		err = fmt.Errorf("%d installed files are missing", len(want))
	}
	return err
}

func withoutVersion(list []Installed, version string) []Installed {
	return slices.DeleteFunc(slices.Clone(list), func(k Installed) bool { return k.Version == version })
}

// carry moves the player's choices, which outlive a version, onto its replacement.
func carry(rec, old *Installed) {
	rec.Disabled, rec.DisabledBy, rec.Default, rec.Order, rec.Worlds = old.Disabled, old.DisabledBy, old.Default, old.Order, old.Worlds
	rec.Pinned, rec.Options, rec.Failed, rec.InstalledAt = old.Pinned, old.Options, old.Failed, old.InstalledAt
	rec.Explicit, rec.AutoStart = old.Explicit, old.AutoStart
	rec.Previous = old.Previous
}

// client is the trust rules as they are now.
func (p *Pending) client() (*Client, error) {
	d, err := p.m.load()
	if err != nil {
		return nil, err
	}
	return p.m.newClient(d)
}

// Commit puts the plan in place as the player approved it: all of it, or nothing. Run the
// "install" or "upgrade" event afterwards, and call Revert if it fails.
func (p *Pending) Commit(a Approval) ([]Installed, error) {
	if err := p.checkProvided(a); err != nil {
		return nil, err
	}
	if p.replaces != "" && !slices.Contains(a.TakeOver, p.with) {
		return nil, fmt.Errorf("%w: handing the data of %s to %s", ErrNotApproved, p.replaces, p.with)
	}
	if len(p.items) == 0 && p.replaces != "" {
		r, err := p.replace()
		if err != nil {
			return nil, err
		}
		return []Installed{r}, nil
	}
	if len(p.items) == 0 && len(p.provided) == 0 {
		if p.Plan.Installable() || len(p.Plan.Changes) == 0 {
			return []Installed{}, nil
		}
		return nil, errors.New("nothing in this plan can be installed")
	}
	for _, it := range p.items {
		if it.change.NeedsRun && !slices.Contains(a.Run, it.change.ID) {
			return nil, fmt.Errorf("%w: running %s with full access", ErrNotApproved, it.change.ID)
		}
		for _, name := range a.Grant[it.change.ID] {
			if !slices.ContainsFunc(it.change.Permissions, func(q PermissionAsk) bool { return q.Name == name }) {
				return nil, fmt.Errorf("%s does not ask for %s", it.change.ID, name)
			}
		}
	}
	m := p.m
	if len(p.items) == 0 {
		out, err := p.commitProvided(context.Background(), a)
		if out == nil {
			out = []Installed{}
		}
		return out, err
	}
	now := stamp(m.cfg.Now())
	var out []Installed
	client, err := p.client()
	if err != nil {
		return nil, err
	}
	err = m.updateThen(func(d *disk) error {
		for _, it := range p.items {
			if it.filePin != "" {
				if old, ok := d.Client.Releases[it.filePin]; ok && old != it.Package.SHA {
					return ErrStale
				}
				d.Client.Releases[it.filePin] = it.Package.SHA
			}
			key := recordKey(it.change.World, it.change.ID)
			got := ""
			if r := d.Installed[key]; r != nil {
				got = stateOf(r)
			}
			if got != p.before[key] {
				return ErrStale
			}
			for _, l := range it.deps {
				dep := recordKey(l.World, l.ID)
				if !slices.ContainsFunc(p.items, func(o *item) bool { return recordKey(o.change.World, o.change.ID) == dep }) &&
					(d.Installed[dep] == nil || d.Installed[dep].Manifest != l.Manifest) {
					return ErrStale
				}
			}
		}
		// Others may have installed or pinned since: check the whole set again.
		if err := m.checkSet(d, p, p.asked); err != nil {
			return fmt.Errorf("%w: %w", ErrStale, err)
		}
		for n, it := range p.items {
			man, c := it.Package.Manifest, it.change
			if p.Progress != nil {
				p.Progress(n+1, len(p.items), c.ID)
			}
			dir := releaseDir(man, it.Archive)
			if it.shared != nil {
				dir = "" // read in place from the layer: nothing of its own to store
			} else if err := m.extract(dir, it.Archive); err != nil {
				return err
			}
			trust := it.Path
			if c.CanTrustFile && slices.Contains(a.TrustFile, c.ID) {
				trust, d.Files[c.ID] = FileAuthor, c.Signer
			}
			if it.newKey != "" {
				d.Files[c.ID] = it.newKey
			}
			key := recordKey(c.World, c.ID)
			old := d.Installed[key]
			rec := &Installed{World: c.World, ID: c.ID, Version: man.Version, Manifest: it.Package.SHA, Archive: it.archiveSHA(),
				Dir: filepath.ToSlash(dir), Shared: it.sharedLayer, Kind: man.Kind, Title: man.Title, Description: man.Description, Attributes: man.Attributes, Targets: man.Targets,
				Source: it.Source, Origin: it.origin, Path: trust, Signer: c.Signer, Listed: it.listed,
				Entry: it.entry, Requires: it.deps, Provides: man.Provides, ABI: man.ABI, Conflicts: man.Conflicts,
				Permissions: man.Permissions, ClientWide: c.ClientWide || c.CanClientWide && slices.Contains(a.ClientWide, c.ID),
				Explicit: it.explicit, Default: !p.noActivate, Pinned: p.pin && it.explicit,
				Autorun:     man.Autorun == nil || *man.Autorun,
				RunApproved: (c.FullAccess || c.NeedsRun) && (slices.Contains(a.Run, c.ID) || c.CanTrustFile && slices.Contains(a.TrustFile, c.ID)),
				InstalledAt: now, UpdatedAt: now}
			rec.Linked, rec.Local, rec.UsesCodeOf = it.linked, it.local, c.UsesCodeOf
			if old != nil && old.Manifest == rec.Manifest && rec.Entry != nil {
				// Keep the libraries of languages another program sharing the folder runs.
				for _, l := range old.Requires {
					if l.Library != "" && l.Lang != rec.Entry.Lang && !locked(rec.Requires, l.Library, l.Lang) {
						rec.Requires = append(rec.Requires, l)
					}
				}
			}
			// Whose data it uses.
			n := newcomer{c.ID, it.origin, c.Signer, trust, it.Package}
			takeOver := c.Takeover != nil && slices.Contains(a.TakeOver, c.ID)
			prior := installedSeen(d, c.World, c.ID)
			same := prior == nil || n.sameAs(d, prior, client)
			rec.Space = n.spaceFor(d, c.World, takeOver, client)
			if takeOver && prior != nil {
				rec.ClientWide = rec.ClientWide || c.CanClientWide && prior.ClientWide
				// The permissions come with it, those it still asks for.
				for _, k := range sortedKeys(d.Grants) {
					parts := strings.SplitN(k, "\x00", 3)
					if len(parts) != 3 || parts[1] != c.ID || parts[2] != prior.Signer+prior.Space || parts[2] == c.Signer+rec.Space {
						continue
					}
					for name, allow := range d.Grants[k] {
						if slices.ContainsFunc(man.Permissions, func(q Permission) bool { return covers(q.Name, name, false) }) {
							nk := grantKey(parts[0], c.ID, c.Signer+rec.Space)
							if d.Grants[nk] == nil {
								d.Grants[nk] = map[string]bool{}
							}
							d.Grants[nk][name] = allow
						}
					}
				}
			}
			// A space another identity still uses stays recorded as its own.
			if takeOver || same || d.Spaces[c.ID][rec.Space] == "" {
				d.claim(c.ID, rec.Space, rec.who())
			}
			if old != nil && c.Alongside {
				// A library keeps one copy per line: the one replaced stays for going back.
				others := withoutVersion(old.Kept, man.Version)
				if man.Kind == "library" {
					for _, k := range others {
						if Line(k.Version) == Line(man.Version) {
							before := k
							before.Previous, before.Kept = nil, nil
							rec.Previous = &before
						}
					}
					others = slices.DeleteFunc(others, func(k Installed) bool { return Line(k.Version) == Line(man.Version) })
				}
				if !newer(man.Version, old.Version) {
					// The newer one stays current; this joins it.
					old.Kept = append(others, *rec)
					old.Explicit = old.Explicit || it.explicit
					continue
				}
				prior := *old
				prior.Kept = nil
				if man.Kind != "library" {
					prior.Previous = nil
				}
				rec.Previous = nil
				rec.Kept = append(others, prior)
				rec.Default, rec.Order, rec.Worlds, rec.Pinned, rec.Options = old.Default, old.Order, old.Worlds, old.Pinned, old.Options
				rec.Explicit, rec.InstalledAt = old.Explicit || it.explicit, old.InstalledAt
			} else if old != nil {
				run := rec.RunApproved || old.RunApproved && old.Signer == rec.Signer && old.Origin == rec.Origin
				explicit, pinned := old.Explicit || it.explicit, old.Pinned || rec.Pinned
				carry(rec, old)
				rec.Kept = withoutVersion(old.Kept, man.Version)
				rec.Explicit, rec.Pinned, rec.RunApproved = explicit, pinned, run
				rec.Previous = old.Previous
				if !same && !takeOver {
					rec.Options, rec.Failed = nil, nil // the host's own values were the other's
				}
				if old.Manifest != rec.Manifest {
					// A new release lifts a block on the old one.
					if blocks(rec.DisabledBy) {
						rec.Disabled, rec.DisabledBy = false, ""
					}
					for w, act := range rec.Worlds {
						if blocks(act.Reason) {
							act.Reason, act.Active = "", nil
							rec.Worlds[w] = act
						}
					}
					prev := *old
					prev.Previous, prev.Kept = nil, nil
					rec.Previous = &prev
					if rec.Space == old.Space {
						if err := m.snapshotData(d, *old); err != nil {
							return err
						}
					}
				}
			}
			if c.World == "" && m.isCore(c.ID) {
				rec.Explicit, rec.Default, rec.Disabled, rec.DisabledBy = true, true, false, ""
			}
			d.Installed[key] = rec
			// Grants are kept per package and signing key.
			if len(c.Permissions) > 0 {
				k := grantKey(grantWhere(c.World), c.ID, c.Signer+rec.Space)
				if d.Grants[k] == nil {
					d.Grants[k] = map[string]bool{}
				}
				for _, ask := range c.Permissions {
					if slices.Contains(a.Grant[c.ID], ask.Name) {
						d.Grants[k][ask.Name] = true
					}
				}
			}
		}
		// Whatever used a replaced release now uses the new one.
		d.relock()
		d.dropOrphans()
		for _, it := range p.items {
			if r := d.Installed[recordKey(it.change.World, it.change.ID)]; r != nil {
				out = append(out, *r)
			}
		}
		return nil
	}, func(*disk) error {
		// Only now that the update is recorded do older snapshots go.
		for _, r := range out {
			if r.Previous != nil {
				m.pruneSnapshots(r.World, leaf(r), r.Previous.Manifest)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := m.collect(); err != nil {
		return out, err
	}
	if p.replaces != "" {
		r, err := p.replace()
		if err != nil {
			return out, err
		}
		for i := range out {
			if out[i].World == "" && out[i].ID == r.ID {
				out[i] = r
			}
		}
	}
	// The standard's own packages are in place; providers follow, each on its own.
	theirs, err := p.commitProvided(context.Background(), a)
	if err != nil {
		return append(out, theirs...), err
	}
	return append(out, theirs...), m.cache.Prune(m.cfg.CacheLimit)
}

// arrival is what Path.Asks needs to know of how an item came and what was found in it.
func arrival(c *Client, it *item, world string) Arrival {
	a := Arrival{World: world, FromGame: it.fromGame}
	if t := c.trustView(); t != nil {
		for _, r := range t.Reviews[it.Package.SHA] {
			a.Found = append(a.Found, r.Permissions...)
		}
	}
	return a
}
