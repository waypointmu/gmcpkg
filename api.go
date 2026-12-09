package gmcpkg

// The management API: JSON requests and results over a Manager, for a host's own package
// window (WaypointMU's built-in one) and for the command line. See docs/client-api.md.
//
// It is for the client's own interface only. No downloaded package may ever be given it:
// there is deliberately no permission name that grants it.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Runner starts and stops packages; the host implements it, the manager runs no code.
type Runner interface {
	Run(world, id string) error
	Stop(world, id string) error
	Running(world string) []string
}

// API is the facade. Call is what the window may reach; Approve is for the host's own
// consent dialog and must never be exposed to any script.
type API struct {
	m      *Manager
	Runner Runner // optional
	// PlanLife is how long a plan and its approval stay usable.
	PlanLife time.Duration

	mu     sync.Mutex
	plans  map[string]*apiPlan
	tokens map[string]approvalFor
}

type apiPlan struct {
	view    PlanView
	expires time.Time
	pending *Pending
	do      func() (any, error)
	with    func(Approval) (any, error) // instead of do, when the answers matter
}

type approvalFor struct {
	plan     string
	approval Approval
}

// PlanView is a change waiting for the player's yes.
type PlanView struct {
	Plan     string   `json:"plan"` // the id to approve and apply
	Kind     string   `json:"kind"` // install, source, trust-source, trust-game, developer, key, grant, client-wide, rollback, purge, import
	Question string   `json:"question"`
	Changes  []Change `json:"changes,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	Details  any      `json:"details,omitempty"`
}

// APIError is a failed call.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// Response is the shape of every result.
type Response struct {
	OK     bool      `json:"ok"`
	Result any       `json:"result,omitempty"`
	Error  *APIError `json:"error,omitempty"`
}

// NewAPI makes the facade for a manager.
func NewAPI(m *Manager) *API {
	return &API{m: m, PlanLife: 15 * time.Minute, plans: map[string]*apiPlan{}, tokens: map[string]approvalFor{}}
}

func randomID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *API) hold(p *apiPlan) (PlanView, error) {
	id, err := randomID()
	if err != nil {
		return PlanView{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.m.cfg.Now()
	for k, old := range a.plans {
		if now.After(old.expires) {
			delete(a.plans, k)
		}
	}
	for token, t := range a.tokens {
		if a.plans[t.plan] == nil {
			delete(a.tokens, token)
		}
	}
	p.view.Plan, p.expires = id, now.Add(a.PlanLife)
	a.plans[id] = p
	return p.view, nil
}

// Register puts a plan the host prepared itself (a game's offers, a dropped file) where the
// window can show and apply it.
func (a *API) Register(p *Pending, question string) (PlanView, error) {
	return a.hold(&apiPlan{pending: p, view: PlanView{Kind: "install", Question: question,
		Changes: p.Plan.Changes, Warnings: p.Plan.Warnings}})
}

// Pending returns what a plan id stands for, for the host's consent dialog, so that it shows
// what will really happen and not what a script says will happen.
func (a *API) Pending(plan string) (PlanView, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.plans[plan]
	if !ok || a.m.cfg.Now().After(p.expires) {
		return PlanView{}, false
	}
	return p.view, true
}

// Approve records the player's yes to one plan, with the answers given, and returns the
// single-use token "apply" needs. Only the host's own interface calls this.
func (a *API) Approve(plan string, ap Approval) (string, error) {
	if _, ok := a.Pending(plan); !ok {
		return "", errors.New("no such plan, or it expired")
	}
	token, err := randomID()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tokens[token] = approvalFor{plan, ap}
	return token, nil
}

func (a *API) apply(plan, token string) (any, error) {
	a.mu.Lock()
	t, ok := a.tokens[token]
	p := a.plans[plan]
	valid := ok && t.plan == plan && p != nil && !a.m.cfg.Now().After(p.expires)
	if valid {
		delete(a.tokens, token)
		delete(a.plans, plan)
	}
	a.mu.Unlock()
	if !valid {
		return nil, fmt.Errorf("%w: no approval for this plan", ErrNotApproved)
	}
	if p.pending != nil {
		return p.pending.Commit(t.approval)
	}
	if p.with != nil {
		return p.with(t.approval)
	}
	return p.do()
}

type apiParams struct {
	World    string          `json:"world"`
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Location string          `json:"location"`
	Query    string          `json:"query"`
	Kind     string          `json:"kind"`
	Role     string          `json:"role"`
	Audience string          `json:"audience"`
	Category string          `json:"category"`
	Version  string          `json:"version"`
	Source   *SourceConfig   `json:"config"`
	From     string          `json:"source"`
	Change   *SourceChange   `json:"change"`
	Paths    []string        `json:"paths"`
	Dir      string          `json:"dir"`
	In       string          `json:"in"`
	Key      string          `json:"key"`
	Value    json.RawMessage `json:"value"`
	Origin   string          `json:"origin"`
	Where    string          `json:"where"`
	By       string          `json:"by"`
	Plan     string          `json:"plan"`
	Approval string          `json:"approval"`

	Allow      *bool `json:"allow"`
	Active     *bool `json:"active"`
	AutoStart  *bool `json:"auto_start"`
	On         bool  `json:"on"`
	Order      int   `json:"order"`
	KeepData   bool  `json:"keep_data"`
	Link       bool  `json:"link"`
	Unverified bool  `json:"unverified"`
	NoActivate bool  `json:"no_activate"`
	Pin        bool  `json:"pin"`
	SideBySide bool  `json:"side_by_side"`
	All        bool  `json:"all"`
	Data       bool  `json:"data"`
}

// Call runs one method and always returns a Response in JSON.
func (a *API) Call(ctx context.Context, method string, params []byte) []byte {
	var p apiParams
	res := Response{OK: true}
	var err error
	if len(bytes.TrimSpace(params)) > 0 {
		d := json.NewDecoder(bytes.NewReader(params))
		d.DisallowUnknownFields()
		err = d.Decode(&p)
	}
	if err == nil {
		var before map[string]Installed
		if a.Runner != nil && slices.Contains(takesRights, method) {
			before = a.runnable()
		}
		res.Result, err = a.dispatch(ctx, method, p)
		if before != nil {
			a.stopLost(before, p.World, p.In)
		}
	}
	if err != nil {
		res = Response{Error: apiError(err)}
	}
	b, err := json.Marshal(res)
	if err != nil {
		b, _ = json.Marshal(Response{Error: &APIError{Code: "internal", Message: err.Error()}})
	}
	return b
}

// takesRights are the calls after which something may no longer be allowed to run: a choice
// withdrawn, a revocation learned, a package or a dependency gone.
var takesRights = []string{"disable", "remove", "rollback", "apply", "sources.add", "sources.remove", "sources.set", "sources.inspect",
	"trust.game", "trust.developer", "trust.forget_file", "updates", "search", "plan.install", "plan.update", "plan.files"}

// runnable are the records whose code may run now, by record key.
func (a *API) runnable() map[string]Installed {
	out := map[string]Installed{}
	d, err := a.m.load()
	if err != nil {
		return out
	}
	for k, r := range d.Installed {
		if l, err := a.m.Load(r.World, r.ID); err == nil && l.RunsCode {
			out[k] = *r
		}
	}
	return out
}

// stopLost stops what could run before and cannot now. world "" for a shared package means
// everywhere.
func (a *API) stopLost(before map[string]Installed, worlds ...string) {
	now := a.runnable()
	for k, r := range before {
		if _, still := now[k]; !still {
			_ = a.Runner.Stop(r.World, r.ID)
		}
	}
	a.Enforce(worlds...)
}

// Enforce stops whatever runs in these worlds, and in every world the manager knows of, and
// may no longer. A host calls it after changing trust through the Manager itself, or after
// Updates or Search may have learned of a revocation, naming its open worlds. Calls through
// the API do this themselves.
func (a *API) Enforce(worlds ...string) {
	if a.Runner == nil {
		return
	}
	d, err := a.m.load()
	if err != nil {
		return
	}
	known := map[string]bool{"": true}
	for _, w := range worlds {
		known[w] = true
	}
	for _, r := range d.Installed {
		known[r.World] = true
		for w := range r.Worlds {
			known[w] = true
		}
	}
	for g := range d.Games {
		known[g] = true
	}
	for _, w := range sortedKeys(known) {
		for _, id := range a.Runner.Running(w) {
			if _, _, provided := a.m.provided(id); provided {
				continue
			}
			if l, err := a.m.Load(w, id); err != nil || !l.RunsCode {
				_ = a.Runner.Stop(w, id)
			}
		}
	}
}

func apiError(err error) *APIError {
	e := &APIError{Code: "failed", Message: err.Error()}
	var key *KeyChangedError
	var used *InUseError
	var specific *codeError
	switch {
	case errors.As(err, &specific):
		e.Code = specific.code
	case errors.As(err, &key):
		e.Code, e.Details = "key_changed", map[string]string{"origin": key.Origin, "id": key.ID, "old": key.Old, "new": key.New}
	case errors.As(err, &used):
		e.Code, e.Details = "in_use", map[string]any{"id": used.ID, "by": used.By}
	case errors.Is(err, ErrNotApproved):
		e.Code = "not_approved"
	case errors.Is(err, ErrStale):
		e.Code = "stale"
	case errors.Is(err, ErrBlocked):
		e.Code = "blocked"
	case errors.Is(err, ErrCore):
		e.Code = "core"
	case errors.Is(err, ErrNotForThisClient):
		e.Code = "not_for_this_client"
	case errors.Is(err, errMissing):
		e.Code = "missing_dependency"
	}
	return e
}

// StateView is the "state" result.
type StateView struct {
	Overview
	Installed []Installed `json:"installed"`
	Grants    []Grant     `json:"grants"`
	Running   []string    `json:"running,omitempty"`
}

// installed is what the window lists: only what fits, unless developer mode is on, when the
// rest appears marked with why.
func (a *API) installed(developer bool) ([]Installed, error) {
	all, err := a.m.List()
	if err != nil || developer {
		return all, err
	}
	return slices.DeleteFunc(all, func(r Installed) bool { return r.Unfit != "" && r.Provider == "" }), nil
}

// Found pairs a result with warnings about sources that could not be read.
type Found struct {
	Items    any      `json:"items"`
	Warnings []string `json:"warnings,omitempty"`
}

func (a *API) dispatch(ctx context.Context, method string, p apiParams) (any, error) {
	m := a.m
	done := func(err error) (any, error) { return nil, err }
	ask := func(kind, question string, details any, do func() (any, error)) (any, error) {
		return a.hold(&apiPlan{do: do, view: PlanView{Kind: kind, Question: question, Details: details}})
	}
	planned := func(pending *Pending, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		var names []string
		notes := ""
		for _, c := range pending.Plan.Changes {
			if c.Action == ActionRefused {
				continue
			}
			names = append(names, c.ID+" "+c.Version)
			if c.Replaces != "" {
				notes += fmt.Sprintf(" It takes the place of %s and gets its data, settings and permissions.", c.Replaces)
			} else if t := c.Takeover; t != nil {
				notes += fmt.Sprintf(" The installed %s %s came from %s: its data, settings and permissions are kept apart unless you hand them over.", c.ID, t.Version, t.From)
			}
			if len(c.ReadsDataOf) > 0 {
				base := strings.Join(c.ReadsDataOf, " and ")
				notes += fmt.Sprintf(" %s only reads the published data and widgets of %s, which is from another publisher; it cannot call its code.", c.ID, base)
			}
			if len(c.UsesCodeOf) > 0 {
				base := strings.Join(c.UsesCodeOf, " and ")
				notes += fmt.Sprintf(" %s uses the code of %s, which runs with the rights of %s.", c.ID, base, base)
			}
			if c.CanClientWide {
				notes += fmt.Sprintf(" %s can run for the whole client; it will not unless you allow it.", c.ID)
			}
		}
		return a.Register(pending, "Install "+strings.Join(names, ", ")+"?"+notes)
	}
	switch method {
	case "state":
		var out StateView
		var err error
		if out.Overview, err = m.Overview(); err != nil {
			return nil, err
		}
		if out.Installed, err = a.installed(out.Developer); err != nil {
			return nil, err
		}
		if a.Runner != nil {
			out.Running = a.Runner.Running(p.World)
		}
		out.Grants, err = m.Grants()
		return out, err
	case "list":
		if p.World == "" {
			o, err := m.Overview()
			if err != nil {
				return nil, err
			}
			return a.installed(o.Developer)
		}
		active, err := m.Active(p.World)
		if err != nil {
			return nil, err
		}
		active = slices.DeleteFunc(active, m.listedByProvider)
		for _, r := range m.providerItems(ctx) {
			if r.ActiveIn(p.World) {
				active = append(active, r)
			}
		}
		return active, nil
	case "info":
		if p.Version != "" {
			return m.LoadVersion(p.World, p.ID, p.Version)
		}
		return m.Load(p.World, p.ID)
	case "search.sources":
		return m.SearchSources(), nil
	case "search.source":
		items, err := m.SearchIn(ctx, p.Name, Filter{p.Query, p.Kind, p.Role, p.Audience, p.Category, p.All})
		return Found{Items: items}, err
	case "details":
		return m.Details(ctx, p.ID)
	case "versions":
		return m.Versions(p.World, p.ID)
	case "search":
		items, warnings, err := m.Find(ctx, Filter{p.Query, p.Kind, p.Role, p.Audience, p.Category, p.All})
		return Found{items, warnings}, err
	case "updates":
		items, warnings, err := m.Updates(ctx)
		return Found{items, warnings}, err

	case "sources.list":
		return m.Sources()
	case "sources.inspect":
		return m.InspectSource(ctx, p.Location)
	case "sources.add":
		if p.Source == nil {
			return nil, errors.New("config is required")
		}
		cfg := *p.Source
		look, err := m.InspectSource(ctx, cfg.Location)
		if err != nil && !cfg.Unverified {
			return nil, err
		}
		question := fmt.Sprintf("Add the repository %s at %s, key %s?", look.RepoID, cfg.Location, look.KeyID)
		if !look.Certified {
			question += " The project has not checked it."
			// The player is shown this fingerprint, so it is the one that gets pinned.
			if cfg.Fingerprint == "" {
				cfg.Fingerprint = look.KeyID
			}
		}
		if cfg.TrustCode {
			question += " Its code will be allowed to run."
		}
		if cfg.Unverified {
			question += " NOTHING in it is signature-checked: its code runs unsigned, whatever is put there."
		}
		look.SourceConfig = cfg
		return ask("source", question, look, func() (any, error) { return m.AddSource(ctx, cfg) })
	case "sources.remove":
		return done(m.RemoveSource(p.Name))
	case "sources.set":
		if p.Change == nil {
			return nil, errors.New("change is required")
		}
		ch := *p.Change
		if ch.TrustCode != nil && *ch.TrustCode {
			return ask("trust-source", "Trust the repository "+p.Name+" to run code?", nil, func() (any, error) {
				return done(m.SetSource(p.Name, ch))
			})
		}
		return done(m.SetSource(p.Name, ch))

	case "plan.install":
		return planned(m.PrepareInstall(ctx, Request{ID: p.ID, Version: p.Version, Source: p.From, World: p.World,
			NoActivate: p.NoActivate, Pin: p.Pin, SideBySide: p.SideBySide}))
	case "plan.update":
		return planned(m.PrepareUpdate(ctx, p.World, p.ID))
	case "plan.files":
		return planned(m.PrepareFiles(ctx, FileRequest{Paths: p.Paths, World: p.World, Unverified: p.Unverified, NoActivate: p.NoActivate}))
	case "plan.folder":
		return planned(m.PrepareFolder(ctx, p.Dir, p.World, p.Link))
	case "apply":
		return a.apply(p.Plan, p.Approval)

	case "remove":
		if p.Version != "" {
			return done(m.RemoveVersion(p.World, p.ID, p.Version, RemoveOptions{KeepData: p.KeepData}))
		}
		if a.Runner != nil {
			_ = a.Runner.Stop(p.World, p.ID)
		}
		return m.Uninstall(p.World, p.ID, RemoveOptions{KeepData: p.KeepData})
	case "enable":
		return done(m.Enable(p.World, p.ID))
	case "disable":
		by := p.By
		if by == "" {
			by = "user"
		}
		return done(m.Disable(p.World, p.ID, by))
	case "activate":
		err := m.Activate(p.World, p.ID, p.In, Activation{Active: p.Active, AutoStart: p.AutoStart, Order: p.Order})
		if err == nil && a.Runner != nil && p.Active != nil && !*p.Active {
			_ = a.Runner.Stop(p.In, p.ID)
		}
		return done(err)
	case "default":
		return done(m.SetDefault(p.ID, p.On, p.Order))
	case "autostart":
		return done(m.SetAutoStart(p.World, p.ID, p.AutoStart))
	case "run", "stop":
		if a.Runner == nil {
			return nil, errors.New("this program cannot run packages")
		}
		if method == "stop" {
			return done(a.Runner.Stop(p.World, p.ID))
		}
		l, err := m.Load(p.World, p.ID)
		if err != nil {
			return nil, err
		}
		if !l.RunsCode {
			return nil, fmt.Errorf("%s may not run: %s", p.ID, l.Why)
		}
		return done(a.Runner.Run(p.World, p.ID))
	case "pin":
		return done(m.Pin(p.World, p.ID, p.On))
	case "rollback":
		if !p.KeepData {
			lost, err := m.RollbackLoss(p.World, p.ID)
			if err != nil {
				return nil, err
			}
			if len(lost) > 0 {
				where := slices.Clone(lost)
				for i, w := range where {
					if w == "" {
						where[i] = "client-wide use"
					}
				}
				question := fmt.Sprintf("Roll back %s? What it stored since the update in %s is replaced with what was there before (the newer data is set aside).", p.ID, strings.Join(where, ", "))
				return ask("rollback", question, lost, func() (any, error) { return m.Revert(p.World, p.ID, false) })
			}
		}
		return m.Revert(p.World, p.ID, p.KeepData)
	case "repair":
		return done(m.Repair(p.World, p.ID))
	case "client_wide":
		if !p.On {
			return done(m.SetClientWide(p.ID, false))
		}
		return ask("client-wide", "Run "+p.ID+" for the whole client, in every world?", nil, func() (any, error) {
			return done(m.SetClientWide(p.ID, true))
		})

	case "settings.list":
		return m.Settings(p.World, p.ID)
	case "settings.set":
		var v any
		if len(p.Value) > 0 {
			if err := json.Unmarshal(p.Value, &v); err != nil {
				return nil, err
			}
		}
		return done(m.SetSetting(p.World, p.ID, p.Key, v))
	case "libraries":
		return m.LibraryLines(p.World)
	case "libraries.default":
		return done(m.SetDefaultLine(p.Name, p.Version))
	case "export", "import":
		if !m.cfg.Export {
			return nil, fmt.Errorf("unknown method %q", method)
		}
		if method == "export" {
			return m.Export(p.Location, ExportOptions{Data: p.Data})
		}
		in, err := m.PrepareImport(ctx, p.Location)
		if err != nil {
			return nil, err
		}
		question := fmt.Sprintf("Add %d repositories and install %d packages from this file? Nothing it had been trusted or allowed to do comes with it.", len(in.Plan.Sources), len(in.Plan.Packages))
		return a.hold(&apiPlan{with: func(ap Approval) (any, error) { return in.Commit(ctx, ap) },
			view: PlanView{Kind: "import", Question: question, Details: in.Plan}})
	case "data.reset":
		return done(m.ResetData(p.World, p.ID))
	case "data.leftovers":
		return m.Leftovers()
	case "data.purge":
		question := "Delete the stored data, settings and permissions left behind by " + p.ID + "?"
		if p.ID == "" {
			question = "Delete all the data that was set aside by rollbacks and renames?"
		}
		return ask("purge", question, nil, func() (any, error) { return done(m.Purge(p.ID)) })

	case "grants.list":
		return m.Grants()
	case "grants.set":
		// Forgetting an answer can uncover a wider one, so only a refusal needs no approval.
		if p.Allow == nil || *p.Allow {
			question := fmt.Sprintf("Allow %s to use %s?", p.ID, p.Name)
			if p.Allow == nil {
				question = fmt.Sprintf("Forget the answer about %s using %s?", p.ID, p.Name)
			}
			return ask("grant", question, nil, func() (any, error) {
				return done(m.SetGrant(p.World, p.ID, p.Where, p.Name, p.Allow))
			})
		}
		return done(m.SetGrant(p.World, p.ID, p.Where, p.Name, p.Allow))

	case "trust.game":
		if !p.On {
			return done(m.TrustGame(p.Origin, false))
		}
		return ask("trust-game", "Trust packages from "+p.Origin+" to run code?", nil, func() (any, error) {
			return done(m.TrustGame(p.Origin, true))
		})
	case "trust.developer":
		if !p.On {
			return done(m.SetDeveloper(false))
		}
		return ask("developer", "Turn developer mode on? Code you mark unverified will run unchecked.", nil, func() (any, error) {
			return done(m.SetDeveloper(true))
		})
	case "trust.accept_key":
		return ask("key", fmt.Sprintf("%s from %s is now signed by key %s. Accept it? Its releases will get the data, settings and secrets the earlier ones kept.", p.ID, p.Origin, p.Key), nil, func() (any, error) {
			return done(m.AcceptKey(p.Origin, p.ID, p.Key))
		})
	case "trust.forget_file":
		return done(m.ForgetFileTrust(p.ID))
	}
	return nil, fmt.Errorf("unknown method %q", method)
}
