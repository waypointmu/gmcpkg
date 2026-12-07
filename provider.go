package gmcpkg

// Providers: how a host extends the manager. The manager raises events and the host's own
// extensions answer them. What a provider has installed is listed alongside the standard's own
// packages, labelled; what a search source offers is kept apart, one source at a time.
//
//	claim             Provider.Claims        a file or address was dropped, opened or fetched
//	list              Provider.List          what is installed
//	describe          Provider.Describe      what installing or updating would do, for consent
//	install           Provider.Install       do it, as approved
//	remove            Provider.Remove
//	enable, disable   Provider.Enable
//	updates           Provider.Updates
//	search, browse    SearchSource.Search    one source at a time (Manager.SearchIn)
//	details           SearchSource.Details
//	download          SearchSource.Fetch     hands the file to the provider that claims it
//	game offer        Provider.Describe      with Origin set (Manager.PrepareProvidedOffer)
//	script request    Provider.Describe      with RequestedBy set (Manager.PrepareScriptRequest)
//
// Only the host registers a provider, from its own code (or an extension compiled into or
// shipped inside it). There is no method of the management API, no permission and no manifest
// member that registers one: a downloaded package can never become a provider.
//
// A provider's ids are shown as "<provider>:<id>", which no package of the standard can be.
// It keeps its items itself, or with AddHost using its own name as the format; records kept
// that way are then listed only through the provider (see HostRecords).

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ProviderRequest is what a provider is asked to plan.
type ProviderRequest struct {
	Ref    string `json:"ref"`   // a file, an address, or one of its ids
	World  string `json:"world"` // "" for the whole client
	Update bool   `json:"update,omitempty"`
	Source string `json:"source,omitempty"` // the search source it was found by
	// Origin is set when a game offered it: "host:port", from the address connected to.
	Origin string `json:"origin,omitempty"`
	// RequestedBy is set when a script asked: the id of the package it belongs to.
	RequestedBy string `json:"requested_by,omitempty"`
}

// SearchSource only finds things: a catalogue such as another client's repository. What it
// finds is installed by the provider that claims what Fetch returns.
type SearchSource interface {
	Name() string  // lower-case letters and "-"; its id
	Title() string // what the window calls its tab
	Signed() bool  // whether what it offers is signed
	Search(ctx context.Context, f Filter) ([]Listing, error)
	Details(ctx context.Context, id string) (Listing, error)
	// Fetch obtains one item and returns a file path or https address for a Provider.
	Fetch(ctx context.Context, id string) (string, error)
}

// TrustUnsigned labels something nothing has signed.
const TrustUnsigned = "unsigned"

// ProviderPlan is what a provider would do, with everything consent needs. Each change's ID is
// the provider's own. A change with NeedsRun is not installed unless the player allows its id
// to run.
type ProviderPlan struct {
	Changes  []Change
	Warnings []string
	State    any // the provider's, handed back to Install
}

// Provider is one format. Calls may come from any goroutine. The records it returns need ID,
// Title, Version and Kind; World, Disabled, Default and the rest say what they say elsewhere.
type Provider interface {
	Name() string // lower-case letters and "-"
	// Claims reports a file or address this provider handles. Files of the standard are never
	// offered to it.
	Claims(ref string) bool
	List(ctx context.Context) ([]Installed, error)
	Describe(ctx context.Context, req ProviderRequest) (ProviderPlan, error)
	// Install does what Describe planned, as the player approved it.
	Install(ctx context.Context, plan ProviderPlan, approval Approval) ([]Installed, error)
	Remove(ctx context.Context, world, id string, keepData bool) ([]Installed, error)
	Enable(ctx context.Context, world, id string, on bool) error
	Updates(ctx context.Context) ([]Update, error)
}

// RegisterProvider adds a format. Call it from the host's own code when it starts.
func (m *Manager) RegisterProvider(p Provider) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.freeName(p.Name()); err != nil {
		return err
	}
	m.providers = append(m.providers, p)
	return nil
}

// RegisterSearch adds a search source. Call it from the host's own code when it starts.
func (m *Manager) RegisterSearch(s SearchSource) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.freeName(s.Name()); err != nil {
		return err
	}
	m.searches = append(m.searches, s)
	return nil
}

func (m *Manager) freeName(name string) error {
	if !formatRe.MatchString(name) || name == FormatWPK || name == FormatGNPK {
		return fmt.Errorf("bad provider name %q", name)
	}
	if slices.ContainsFunc(m.providers, func(o Provider) bool { return o.Name() == name }) ||
		slices.ContainsFunc(m.searches, func(o SearchSource) bool { return o.Name() == name }) {
		return fmt.Errorf("%s is already registered", name)
	}
	return nil
}

func (m *Manager) allSearches() []SearchSource {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.searches)
}

func (m *Manager) searchSource(id string) (SearchSource, string, bool) {
	name, local, ok := strings.Cut(id, ":")
	if !ok {
		return nil, "", false
	}
	for _, s := range m.allSearches() {
		if s.Name() == name {
			return s, local, true
		}
	}
	return nil, "", false
}

// SearchInfo describes a registered search source, which a window presents on its own,
// apart from the standard's repositories.
type SearchInfo struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Signed bool   `json:"signed"`
}

// SearchSources lists the registered search sources.
func (m *Manager) SearchSources() []SearchInfo {
	out := []SearchInfo{}
	for _, s := range m.allSearches() {
		out = append(out, SearchInfo{s.Name(), s.Title(), s.Signed()})
	}
	return out
}

// labelled marks a search source's result with where it came from. It can never claim the
// standard's own certification, and what an unsigned source offers is marked unsigned.
func labelled(s SearchSource, l Listing) Listing {
	l.Provider, l.Source, l.ID = s.Name(), s.Name(), s.Name()+":"+l.ID
	l.Certified, l.Fits = false, l.Why == ""
	switch {
	case !s.Signed():
		l.Trust = TrustUnsigned
	case l.Trust == "" || l.Trust == TrustCertified:
		l.Trust = "signed by " + s.Title()
	}
	return l
}

// SearchIn asks one search source. Its results are never mixed with the repositories'.
func (m *Manager) SearchIn(ctx context.Context, source string, f Filter) ([]Listing, error) {
	for _, s := range m.allSearches() {
		if s.Name() != source {
			continue
		}
		list, err := s.Search(ctx, f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
		out := []Listing{}
		for _, l := range list {
			if l.Why == "" || f.All {
				out = append(out, labelled(s, l))
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("no search source %s", source)
}

// Details describes one thing a search found.
func (m *Manager) Details(ctx context.Context, id string) (Listing, error) {
	if s, local, ok := m.searchSource(id); ok {
		l, err := s.Details(ctx, local)
		if err != nil {
			return Listing{}, err
		}
		return labelled(s, l), nil
	}
	all, warnings, err := m.find(ctx, Filter{})
	if err != nil {
		return Listing{}, err
	}
	for _, l := range all {
		if l.ID == id {
			return l, nil
		}
	}
	return Listing{}, errors.Join(fmt.Errorf("%w: %s", errMissing, id), asError(warnings))
}

// prepareFound downloads what a search source found and has its format plan it.
func (m *Manager) prepareFound(ctx context.Context, s SearchSource, id, world string) (*Pending, error) {
	ref, err := s.Fetch(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.Name(), err)
	}
	by := claimant(m.allProviders(), ref)
	if by == nil {
		return nil, fmt.Errorf("%w: nothing here installs what %s gave", ErrNotForThisClient, s.Name())
	}
	return m.prepareProvided(ctx, by, ProviderRequest{Ref: ref, World: world, Source: s.Name()})
}

// PrepareProvidedOffer plans something in a provider's format that a connected game offered.
// origin comes from GameOrigin. Every change needs the run approval; a host whose own setting
// is to accept a game's offers gives it itself.
func (m *Manager) PrepareProvidedOffer(ctx context.Context, world, origin, ref string) (*Pending, error) {
	if origin == "" {
		return nil, errors.New("no game origin")
	}
	return m.prepareUnasked(ctx, ProviderRequest{Ref: ref, World: world, Origin: origin})
}

// PrepareScriptRequest plans an install a running script asked for (such as another client's
// own install function). Only a provider's formats can be asked for this way: no script may
// install a package of the standard. Nothing happens without the player's approval.
func (m *Manager) PrepareScriptRequest(ctx context.Context, world, requestedBy, ref string) (*Pending, error) {
	if requestedBy == "" {
		return nil, errors.New("who asked?")
	}
	return m.prepareUnasked(ctx, ProviderRequest{Ref: ref, World: world, RequestedBy: requestedBy})
}

// prepareUnasked is for requests the player did not make: each change needs their yes.
func (m *Manager) prepareUnasked(ctx context.Context, req ProviderRequest) (*Pending, error) {
	by := claimant(m.allProviders(), req.Ref)
	if by == nil {
		return nil, fmt.Errorf("%w: nothing here installs %s on request", ErrNotForThisClient, req.Ref)
	}
	p, err := m.prepareProvided(ctx, by, req)
	if err != nil {
		return nil, err
	}
	for i := range p.Plan.Changes {
		p.Plan.Changes[i].NeedsRun = p.Plan.Changes[i].Action != ActionRefused
	}
	return p, nil
}

func (m *Manager) allProviders() []Provider {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.providers)
}

// provided finds the provider of a "<provider>:<id>" id.
func (m *Manager) provided(id string) (Provider, string, bool) {
	name, local, ok := strings.Cut(id, ":")
	if !ok {
		return nil, "", false
	}
	for _, p := range m.allProviders() {
		if p.Name() == name {
			return p, local, true
		}
	}
	return nil, "", false
}

func claimant(providers []Provider, ref string) Provider {
	lower := strings.ToLower(ref)
	if strings.HasSuffix(lower, ".mudcpk") || strings.HasSuffix(lower, ".wpkz") {
		return nil
	}
	for _, p := range providers {
		if p.Claims(ref) {
			return p
		}
	}
	return nil
}

// listedByProvider reports a host record its provider shows instead.
func (m *Manager) listedByProvider(r Installed) bool {
	return r.Foreign != nil && slices.ContainsFunc(m.allProviders(), func(p Provider) bool { return p.Name() == r.Foreign.Format })
}

// shown marks a provider's records as the host's interface sees them.
func shown(p Provider, records []Installed) []Installed {
	for i := range records {
		records[i].Provider = p.Name()
		records[i].ID = p.Name() + ":" + records[i].ID
	}
	return records
}

// HostRecords returns the records kept under a format by AddHost, without asking providers.
func (m *Manager) HostRecords(format string) ([]Installed, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	out := []Installed{}
	for _, k := range sortedKeys(d.Installed) {
		if r := d.Installed[k]; r.Foreign != nil && r.Foreign.Format == format {
			out = append(out, *r)
		}
	}
	return out, nil
}

// providerItems are the records of every provider. One that fails appears as a single entry
// saying so, and does not hide anything else.
func (m *Manager) providerItems(ctx context.Context) []Installed {
	var out []Installed
	for _, p := range m.allProviders() {
		list, err := p.List(ctx)
		if err != nil {
			list = []Installed{{Title: p.Name(), Unfit: "unavailable: " + err.Error()}}
		}
		out = append(out, shown(p, list)...)
	}
	return out
}

type providedPlan struct {
	p    Provider
	plan ProviderPlan
}

// addProvided asks a provider for a plan and puts its changes with the others.
func (p *Pending) addProvided(ctx context.Context, by Provider, req ProviderRequest) error {
	plan, err := by.Describe(ctx, req)
	if err != nil {
		return err
	}
	p.provided = append(p.provided, providedPlan{by, plan})
	for _, c := range plan.Changes {
		c.Provider, c.ID = by.Name(), by.Name()+":"+c.ID
		p.Plan.Changes = append(p.Plan.Changes, c)
	}
	p.Plan.Warnings = append(p.Plan.Warnings, plan.Warnings...)
	return nil
}

func (m *Manager) prepareProvided(ctx context.Context, by Provider, req ProviderRequest) (*Pending, error) {
	p := &Pending{m: m, before: map[string]string{}, Plan: Plan{Changes: []Change{}}}
	return p, p.addProvided(ctx, by, req)
}

// checkProvided applies the run-approval rule to a provider's changes before anything is done.
func (p *Pending) checkProvided(a Approval) error {
	for _, c := range p.Plan.Changes {
		if c.Provider != "" && c.NeedsRun && !slices.Contains(a.Run, c.ID) {
			return fmt.Errorf("%w: running %s with full access", ErrNotApproved, c.ID)
		}
	}
	return nil
}

// commitProvided hands each provider its plan and the answers about its own ids.
func (p *Pending) commitProvided(ctx context.Context, a Approval) ([]Installed, error) {
	var out []Installed
	var failed []error
	for _, pp := range p.provided {
		if !slices.ContainsFunc(pp.plan.Changes, func(c Change) bool { return c.Action != ActionRefused }) {
			continue
		}
		prefix := pp.p.Name() + ":"
		own := Approval{Grant: map[string][]string{}}
		strip := func(list []string) (out []string) {
			for _, id := range list {
				if local, ok := strings.CutPrefix(id, prefix); ok {
					out = append(out, local)
				}
			}
			return out
		}
		own.Run, own.TrustFile = strip(a.Run), strip(a.TrustFile)
		for id, names := range a.Grant {
			if local, ok := strings.CutPrefix(id, prefix); ok {
				own.Grant[local] = names
			}
		}
		records, err := pp.p.Install(ctx, pp.plan, own)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", pp.p.Name(), err))
		}
		out = append(out, shown(pp.p, records)...)
	}
	return out, errors.Join(failed...)
}
