package gmcpkg

// What is installed: listing, loading with every check made again, activation, removal,
// rollback, permission grants, settings and storage.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Installed is the record of one package in one place: the shared library (World "") or a
// world.
type Installed struct {
	World    string `json:"world,omitempty"`
	ID       string `json:"id"`
	Version  string `json:"version"`
	Manifest string `json:"manifest_sha256"`
	Archive  string `json:"archive_sha256"`
	Dir      string `json:"dir"` // under the data folder
	// Space keeps this record's data apart from another owner's of the same id ("" or "~x").
	Space  string `json:"space,omitempty"`
	Linked string `json:"linked,omitempty"`
	// Shared names the shared layer (Config.Shared) the files are read from, in place. The record
	// has no Dir of its own and is not the account's to repair, update or remove.
	Shared string `json:"shared,omitempty"`
	// Local says the player opened it from a file or folder on this machine.
	Local bool `json:"local,omitempty"`
	// UsesCodeOf are the linked packages whose code it was said to use when installed; a
	// host shows it, with their rights, where it lists the package.
	UsesCodeOf  []string `json:"uses_code_of,omitempty"`
	Kind        string   `json:"kind"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`

	Attributes map[string]any `json:"attributes,omitempty"`
	Targets    []Target       `json:"targets,omitempty"`
	// Unfit says why this client has no use for the record. It is worked out when listing.
	Unfit string `json:"unfit,omitempty"`
	// Core marks a core library of this host. It is worked out when listing.
	Core bool `json:"core,omitempty"`

	Source string `json:"source,omitempty"`
	Origin string `json:"origin"`
	Path   Path   `json:"trust"` // why its code may run
	Signer string `json:"signer,omitempty"`
	Listed bool   `json:"listed_by_certified,omitempty"`

	Entry       *Entry       `json:"entry,omitempty"`
	Requires    []Lock       `json:"requires,omitempty"`
	Provides    []Provide    `json:"provides,omitempty"`
	ABI         *ABI         `json:"abi,omitempty"`
	Conflicts   []string     `json:"conflicts,omitempty"`
	Permissions []Permission `json:"permissions,omitempty"`
	ClientWide  bool         `json:"client_wide,omitempty"`
	RunApproved bool         `json:"run_approved,omitempty"`
	Autorun     bool         `json:"autorun"` // what the manifest says

	// The player's choices, kept across versions.
	Explicit bool `json:"explicit"` // asked for, not only a dependency
	Disabled bool `json:"disabled,omitempty"`
	// Off are the platforms the account switched it off on: it can be on in the desktop client and
	// off in the terminal client, though both read the same state.
	Off        []string                   `json:"off_platforms,omitempty"`
	DisabledBy string                     `json:"disabled_by,omitempty"`
	Default    bool                       `json:"active_by_default"` // in worlds with no choice of their own
	Order      int                        `json:"order,omitempty"`
	Worlds     map[string]Activation      `json:"worlds,omitempty"`
	Pinned     bool                       `json:"pinned,omitempty"`
	AutoStart  *bool                      `json:"auto_start,omitempty"` // the player's choice; wins
	Options    map[string]json.RawMessage `json:"options,omitempty"`    // the host's own

	// Provider names the format provider a listed item belongs to (see RegisterProvider).
	Provider string `json:"provider,omitempty"`
	// Foreign is set for a package in a format the standard does not define (see AddHost).
	Foreign *Foreign `json:"foreign,omitempty"`

	Yanked   string     `json:"yanked,omitempty"`
	Failed   []string   `json:"failed,omitempty"` // releases that were rolled back
	Previous *Installed `json:"previous,omitempty"`
	// Kept are other versions installed side by side (read-only content only).
	Kept        []Installed `json:"kept,omitempty"`
	InstalledAt string      `json:"installed_at"`
	UpdatedAt   string      `json:"updated_at"`
}

// Activation is the player's choice for one world.
type Activation struct {
	Active    *bool  `json:"active,omitempty"`     // nil follows the record's default
	AutoStart *bool  `json:"auto_start,omitempty"` // nil follows the record
	Reason    string `json:"reason,omitempty"`     // why it was switched off, for example "breached"
	Order     int    `json:"order,omitempty"`
}

// ActiveIn reports whether the package is switched on in a world. A world's own record is
// active only there.
func (r Installed) ActiveIn(world string) bool {
	if r.Disabled || r.World != "" && r.World != world {
		return false
	}
	if a, ok := r.Worlds[world]; ok && a.Active != nil {
		return *a.Active
	}
	return r.Default
}

// StartsIn reports whether the package starts by itself in a world (part IV, section 1.2).
// An active package that does not is run only when the player asks.
func (r Installed) StartsIn(world string) bool {
	if !r.ActiveIn(world) {
		return false
	}
	if a, ok := r.Worlds[world]; ok && a.AutoStart != nil {
		return *a.AutoStart
	}
	if r.AutoStart != nil {
		return *r.AutoStart
	}
	return r.Autorun
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// InUseError says other installed packages need this one.
type InUseError struct {
	ID string
	By []string
}

func (e *InUseError) Error() string {
	return fmt.Sprintf("%s is needed by %s", e.ID, strings.Join(e.By, ", "))
}

// dependents are the records that cannot do without key.
func (d *disk) dependents(key string) []*Installed {
	var out []*Installed
	for _, k := range sortedKeys(d.Installed) {
		r := d.Installed[k]
		if k != key && slices.ContainsFunc(r.Requires, func(l Lock) bool { return !l.Optional && recordKey(l.World, l.ID) == key }) {
			out = append(out, r)
		}
	}
	return out
}

// users are the records that use key, whether or not they can do without it.
func (d *disk) users(key string) []*Installed {
	var out []*Installed
	for _, k := range sortedKeys(d.Installed) {
		r := d.Installed[k]
		if k != key && slices.ContainsFunc(r.Requires, func(l Lock) bool { return recordKey(l.World, l.ID) == key }) {
			out = append(out, r)
		}
	}
	return out
}

// dropOrphans removes dependencies nothing refers to any more, counting what a rollback
// would need. It returns their ids.
func (d *disk) dropOrphans() []Installed {
	var gone []Installed
	for {
		used := map[string]bool{}
		d.everyLock(func(l Lock) { used[recordKey(l.World, l.ID)] = true })
		n := len(gone)
		for _, k := range sortedKeys(d.Installed) {
			if r := d.Installed[k]; !r.Explicit && !used[k] {
				gone = append(gone, *r)
				delete(d.Installed, k)
			}
		}
		if len(gone) == n {
			d.dropLines()
			return gone
		}
	}
}

// relock points every requirement at the copy it now uses.
func (d *disk) relock() {
	for _, r := range d.Installed {
		for i, l := range r.Requires {
			if dep := d.pick(l); dep != nil && satisfies(l, Manifest{Version: dep.Version, Provides: dep.Provides}) {
				r.Requires[i].Version, r.Requires[i].Manifest = dep.Version, dep.Manifest
			}
		}
	}
}

// collect deletes stored releases that no record, current or previous, refers to.
func (m *Manager) collect() error {
	return m.locked(func() error {
		d, err := m.load()
		if err != nil {
			return err
		}
		used := map[string]bool{}
		for _, head := range d.Installed {
			for _, r := range head.copies() {
				used[r.Dir] = true
				if r.Previous != nil {
					used[r.Previous.Dir] = true
				}
			}
		}
		dirs, err := filepath.Glob(m.path("store", "*", "*", "*"))
		if err != nil {
			return err
		}
		for _, dir := range dirs {
			rel, err := filepath.Rel(m.cfg.Dir, dir)
			if err != nil {
				return err
			}
			if !used[filepath.ToSlash(rel)] {
				if err := os.RemoveAll(dir); err != nil {
					return err
				}
				_ = os.Remove(filepath.Dir(dir)) // only when empty
				_ = os.Remove(filepath.Dir(filepath.Dir(dir)))
			}
		}
		m.sweep()
		return os.RemoveAll(m.path("tmp"))
	})
}

// List returns every installed record, by world then id, followed by the format providers'
// items. Records this client has no use for carry Unfit.
func (m *Manager) List() ([]Installed, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	m.markUnfit(d)
	out := []Installed{}
	for _, k := range sortedKeys(d.Installed) {
		if r := d.Installed[k]; !m.listedByProvider(*r) {
			r.Core = r.World == "" && m.isCore(r.ID)
			out = append(out, *r)
		}
	}
	return append(out, m.providerItems(context.Background())...), nil
}

// find is the record a world sees for an id: its own, else the shared one.
func (d *disk) find(world, id string) (*Installed, error) {
	if r := d.Installed[recordKey(world, id)]; r != nil {
		return r, nil
	}
	if r := d.Installed[recordKey("", id)]; r != nil {
		return r, nil
	}
	return nil, fmt.Errorf("%s is not installed", id)
}

// Get returns the record a world sees for an id.
func (m *Manager) Get(world, id string) (Installed, error) {
	d, err := m.load()
	if err != nil {
		return Installed{}, err
	}
	r, err := d.find(world, id)
	if err != nil {
		return Installed{}, err
	}
	return *r, nil
}

// Active returns the packages switched on in a world, dependencies first and otherwise in the
// player's order. A world's own record hides a shared one with the same id.
func (m *Manager) Active(world string) ([]Installed, error) {
	return m.active(world, func(r *Installed) bool { return r.ActiveIn(world) })
}

func (m *Manager) active(world string, want func(*Installed) bool) ([]Installed, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	m.markUnfit(d)
	var on []*Installed
	for _, k := range sortedKeys(d.Installed) {
		r := d.Installed[k]
		if r.World == "" && world != "" && d.Installed[recordKey(world, r.ID)] != nil {
			continue
		}
		if want(r) && r.Explicit && r.Unfit == "" {
			on = append(on, r)
		}
	}
	order := func(r *Installed) int {
		if a, ok := r.Worlds[world]; ok && a.Order != 0 {
			return a.Order
		}
		return r.Order
	}
	slices.SortStableFunc(on, func(a, b *Installed) int { return order(a) - order(b) })
	out, seen := []Installed{}, map[string]bool{}
	var add func(r *Installed)
	add = func(r *Installed) {
		key := recordKey(r.World, r.ID)
		if seen[key] {
			return
		}
		seen[key] = true
		for _, l := range r.Requires {
			if dep := d.Installed[recordKey(l.World, l.ID)]; dep != nil {
				add(dep)
			}
		}
		out = append(out, *r)
	}
	for _, r := range on {
		add(r)
	}
	return out, nil
}

// Library is a module a loaded package may require by name.
type Library struct {
	Name    string `json:"name"`
	Lang    string `json:"lang"`
	ID      string `json:"id"`
	Version string `json:"version"`
	Dir     string `json:"dir"`
	Module  string `json:"module"` // relative to Dir
}

// Loaded is an installed package with every check made again, ready for a runtime.
type Loaded struct {
	Record    Installed `json:"record"`
	Manifest  Manifest  `json:"manifest"`
	Dir       string    `json:"dir"` // its files
	RunsCode  bool      `json:"runs_code"`
	Why       string    `json:"why_not,omitempty"` // why code does not run
	FromGame  bool      `json:"from_game"`
	Libraries []Library `json:"libraries,omitempty"`
	// Links are what it requires by id, and whether each is linked now (see Manager.Links).
	Links []Link `json:"links,omitempty"`
}

// stored reads and verifies a record's release as it is on disk.
func (m *Manager) stored(r *Installed) (*Package, string, error) {
	if r.Foreign != nil {
		return m.foreign(r)
	}
	if r.Shared != "" {
		return m.storedShared(r)
	}
	if r.Linked != "" {
		_, pkg, err := buildFolder(r.Linked)
		if err != nil {
			return nil, "", err
		}
		if pkg.Manifest.ID != r.ID {
			return nil, "", fmt.Errorf("the linked folder now holds %s, not %s", pkg.Manifest.ID, r.ID)
		}
		return pkg, r.Linked, nil
	}
	pkg, err := m.header(filepath.FromSlash(r.Dir))
	if err != nil {
		return nil, "", fmt.Errorf("%s is broken: %w", r.ID, err)
	}
	if pkg.SHA != r.Manifest {
		return nil, "", fmt.Errorf("%s is broken: its manifest changed", r.ID)
	}
	if err := m.intact(filepath.FromSlash(r.Dir), pkg); err != nil {
		return nil, "", fmt.Errorf("%s is broken: %w", r.ID, err)
	}
	return pkg, m.path(filepath.FromSlash(r.Dir), "files"), nil
}

// rights re-checks the path a record runs under, against today's revocations and choices.
// present is false for a copy about to be put back (rollback), which is judged as a new install.
func (m *Manager) rights(d *disk, r *Installed, pkg *Package, present bool) error {
	if !r.Path.RunsCode() {
		return errors.New("nothing vouches for its code")
	}
	if nameKind(r.ID) == KindConverted && (r.Path == HostRules || r.Path == Developer) {
		return errors.New("a converted package never runs unchecked")
	}
	if r.Path == HostRules {
		return nil // accepted under the host's rules; stored() checks the files are unchanged
	}
	c, err := m.newClient(d)
	if err != nil {
		return err
	}
	c.State.AuthorKeys = map[string]string{} // the key was judged when it was installed
	// an expired certificate does not stop what the player had said yes to
	c.installed = r.RunApproved
	c.present = present
	var src *Source
	if strings.HasPrefix(r.Origin, "game:") {
		src = &Source{pin: r.Origin}
	}
	switch r.Path {
	case Developer:
		if !d.Developer {
			return errors.New("developer mode is off")
		}
		return nil
	case Sole:
		src = &Source{certified: r.Listed}
	case Trusted:
		i := d.source(r.Source)
		if i < 0 || !d.Sources[i].TrustCode || d.Sources[i].Disabled {
			return fmt.Errorf("source %s is no longer trusted to run code", r.Source)
		}
		if key := d.Sources[i].Fingerprint; key != "" && !strings.HasPrefix(r.Origin, "repo:") && r.Origin != key {
			return fmt.Errorf("source %s is now another repository", r.Source)
		}
		src = &Source{pin: r.Origin, trusted: true}
	case Game:
		if !d.Games[strings.TrimPrefix(r.Origin, "game:")] {
			return errors.New("the game is no longer trusted")
		}
		src = &Source{pin: r.Origin, trusted: true}
	case FileAuthor:
		// A later key replaces the pin for later files; an installed one stops only when
		// the player withdraws the trust.
		if d.Files[r.ID] == "" {
			return errors.New("the file's author is no longer trusted")
		}
	}
	path, err := c.Verify(pkg, src)
	if err != nil {
		return err
	}
	want := r.Path
	held := false
	switch r.Path {
	case Game:
		want = Trusted
	case FileAuthor:
		// the signature holds; the trust is the player's, checked above
		want, held = DataOnly, path == Approved || path == Scanned || path == Audited
	case Approved:
		// something stronger may have come since
		held = path == Sole || path == Scanned || path == Audited
	case Scanned, Audited:
		held = path == Scanned || path == Audited || path == Sole
	}
	if path != want && !held {
		return fmt.Errorf("no longer %s", r.Path)
	}
	return nil
}

// Load verifies a package and everything it needs again, and says whether its code may run.
// An error means the files cannot be used at all.
func (m *Manager) Load(world, id string) (Loaded, error) {
	d, err := m.load()
	if err != nil {
		return Loaded{}, err
	}
	rec, err := d.find(world, id)
	if err != nil {
		return Loaded{}, err
	}
	out := Loaded{Record: *rec, RunsCode: true, FromGame: strings.HasPrefix(rec.Origin, "game:")}
	deny := func(err error) {
		if out.RunsCode {
			out.RunsCode, out.Why = false, err.Error()
		}
	}
	if rec.Disabled {
		deny(errors.New("disabled"))
	}
	seen := map[string]bool{}
	var under []Library // what the libraries themselves require
	var walk func(r *Installed) (*Package, string, error)
	walk = func(r *Installed) (*Package, string, error) {
		pkg, dir, err := m.stored(r)
		if err != nil {
			return nil, "", err
		}
		// The set is only as trusted as its least trusted code (part III, section 7.2).
		if r.Entry != nil || len(r.Provides) > 0 || r == rec {
			if err := m.rights(d, r, pkg, true); err != nil {
				if r != rec {
					err = fmt.Errorf("dependency %s: %w", r.ID, err)
				}
				deny(err)
			}
		}
		for _, l := range r.Requires {
			dep := d.pick(l)
			if dep == nil {
				if l.Optional {
					continue
				}
				return nil, "", fmt.Errorf("missing dependency %s", l.ID)
			}
			if l.Optional {
				// It is left unmet rather than stopping what can do without it.
				if d.Installed[recordKey(l.World, l.ID)].Disabled || !satisfies(l, Manifest{Version: dep.Version, Provides: dep.Provides}) && dep.Manifest != l.Manifest {
					continue
				}
				if _, _, err := m.stored(dep); err != nil {
					continue
				}
			}
			if d.Installed[recordKey(l.World, l.ID)].Disabled {
				deny(fmt.Errorf("dependency %s is disabled", dep.ID))
			}
			key := recordKey(l.World, l.ID) + "\x00" + dep.Manifest
			var depPkg *Package
			var depDir string
			if !seen[key] {
				seen[key] = true
				if depPkg, depDir, err = walk(dep); err != nil {
					return nil, "", err
				}
			} else if depPkg, depDir, err = m.stored(dep); err != nil {
				return nil, "", err
			}
			if l.Library == "" {
				if !InRange(dep.Version, l.Range) && dep.Manifest != l.Manifest {
					deny(fmt.Errorf("%s needs %s %s, and %s is installed", r.ID, l.ID, l.Range, dep.Version))
				}
				// A library runs in the package's sandbox, so what it requires is reached there by name.
				if r.Kind == "library" {
					for _, p := range depPkg.Manifest.Provides {
						if p.ID != "" {
							under = append(under, Library{p.ID, p.Lang, dep.ID, p.Version, depDir, p.Module})
						}
					}
				}
				continue
			}
			met := false
			for _, p := range depPkg.Manifest.Provides {
				if p.ID == l.Library && p.Lang == l.Lang && InRange(p.Version, l.Range) {
					out.Libraries = append(out.Libraries, Library{p.ID, p.Lang, dep.ID, p.Version, depDir, p.Module})
					met = true
					break
				}
			}
			if !met {
				deny(fmt.Errorf("%s needs library %s %s, which %s %s does not give", r.ID, l.Library, l.Range, dep.ID, dep.Version))
			}
		}
		return pkg, dir, nil
	}
	pkg, dir, err := walk(rec)
	if err != nil {
		return Loaded{}, err
	}
	for _, l := range under {
		if !slices.ContainsFunc(out.Libraries, func(have Library) bool { return have.Name == l.Name && have.Lang == l.Lang }) {
			out.Libraries = append(out.Libraries, l)
		}
	}
	out.Manifest, out.Dir = pkg.Manifest, dir
	if out.Links, err = m.links(d, world, rec, pkg); err != nil {
		return Loaded{}, err
	}
	m.chooseEntry(&out, deny)
	out.Record.Core = out.Record.World == "" && m.isCore(out.Record.ID)
	m.coreModules(world, &out)
	return out, nil
}

// chooseEntry picks the entry this program runs. Several programs may share a data folder,
// so the one recorded at install is only the installer's choice.
func (m *Manager) chooseEntry(out *Loaded, deny func(error)) {
	if out.Record.Foreign != nil || len(out.Manifest.Entries) == 0 || out.Record.Entry == nil {
		return
	}
	r := &resolver{c: m.self(), langs: m.cfg.Languages, features: m.cfg.Features}
	short := errors.New("nothing is installed for this program to run; install it again")
	for _, e := range r.entries(out.Manifest) {
		if i := slices.IndexFunc(e.Libraries, func(n Need) bool {
			return !n.Optional && !locked(out.Record.Requires, n.ID, e.Lang) && !builtInMeets(m.cfg.BuiltIn, n, e.Lang)
		}); i >= 0 {
			n := e.Libraries[i]
			if v := builtInVersion(m.cfg.BuiltIn, n.ID, e.Lang); v != "" {
				short = fmt.Errorf("it needs library %s %s, and this client has %s built in; install it again to get a newer one", n.ID, n.Version, v)
			}
			continue
		}
		out.Record.Entry = e
		out.Libraries = slices.DeleteFunc(out.Libraries, func(l Library) bool { return l.Lang != e.Lang })
		return
	}
	deny(short)
}

// Versions returns every installed version of an id a world sees, newest first.
func (m *Manager) Versions(world, id string) ([]Installed, error) {
	r, err := m.Get(world, id)
	if err != nil {
		return nil, err
	}
	all := append(slices.Clone(r.Kept), r)
	all[len(all)-1].Kept = nil
	slices.SortStableFunc(all, func(a, b Installed) int {
		if newer(a.Version, b.Version) {
			return -1
		}
		if newer(b.Version, a.Version) {
			return 1
		}
		return 0
	})
	return all, nil
}

// LoadVersion is Load for one particular installed version.
func (m *Manager) LoadVersion(world, id, version string) (Loaded, error) {
	cur, err := m.Get(world, id)
	if err != nil {
		return Loaded{}, err
	}
	if cur.Version == version {
		return m.Load(world, id)
	}
	for _, r := range cur.Kept {
		if r.Version != version {
			continue
		}
		// Kept versions are content: their files are checked, and nothing of theirs runs.
		pkg, dir, err := m.stored(&r)
		if err != nil {
			return Loaded{}, err
		}
		return Loaded{Record: r, Manifest: pkg.Manifest, Dir: dir, Why: "content only"}, nil
	}
	return Loaded{}, fmt.Errorf("%s %s is not installed", id, version)
}

// RemoveVersion removes one version. Removing the only one removes the package.
func (m *Manager) RemoveVersion(world, id, version string, o RemoveOptions) error {
	d, err := m.load()
	if err != nil {
		return err
	}
	r := d.Installed[recordKey(world, id)]
	switch {
	case r == nil:
		return fmt.Errorf("%s is not installed there", id)
	case r.Version == version && len(r.Kept) == 0:
		_, err := m.Uninstall(world, id, o)
		return err
	}
	err = m.update(func(d *disk) error {
		key := recordKey(world, id)
		r := d.Installed[key]
		if r == nil || r.Version == version && len(r.Kept) == 0 {
			return ErrStale
		}
		if world == "" && m.isCore(id) && Line(version) == m.builtAgainst(id) {
			return fmt.Errorf("%s %s is the line this client was built against: %w", id, version, ErrCore)
		}
		if r.Version != version {
			n := len(r.Kept)
			left := withoutVersion(r.Kept, version)
			if len(left) == n {
				return fmt.Errorf("%s %s is not installed", id, version)
			}
			if r.Kind == "library" {
				for _, user := range d.dependents(key) {
					for _, l := range user.Requires {
						if recordKey(l.World, l.ID) != key || l.Version != version {
							continue
						}
						if !slices.ContainsFunc(append(slices.Clone(left), *r), func(k Installed) bool {
							return satisfies(l, Manifest{Version: k.Version, Provides: k.Provides})
						}) {
							return &InUseError{id, []string{user.ID}}
						}
					}
				}
			}
			r.Kept = left
			d.relock()
			return nil
		}
		best := 0
		for i := range r.Kept {
			if newer(r.Kept[i].Version, r.Kept[best].Version) {
				best = i
			}
		}
		next := r.Kept[best]
		for _, user := range d.dependents(key) {
			for _, l := range user.Requires {
				if recordKey(l.World, l.ID) == key && !slices.ContainsFunc(r.Kept, func(k Installed) bool {
					return satisfies(l, Manifest{Version: k.Version, Provides: k.Provides})
				}) {
					return &InUseError{id, []string{user.ID}}
				}
			}
		}
		next.Kept = withoutVersion(r.Kept, next.Version)
		next.Explicit, next.Default, next.Disabled, next.Pinned = r.Explicit, r.Default, r.Disabled, r.Pinned
		next.Order, next.Worlds, next.Options, next.World = r.Order, r.Worlds, r.Options, r.World
		d.Installed[key] = &next
		d.relock()
		return nil
	})
	if err != nil {
		return err
	}
	return m.collect()
}

// change applies fn to the record a world sees.
func (m *Manager) change(world, id string, fn func(*disk, *Installed) error) error {
	return m.update(func(d *disk) error {
		r, err := d.find(world, id)
		if err != nil {
			return err
		}
		return fn(d, r)
	})
}

// Disable switches a package off everywhere it is installed from this record. by says who
// ("user", "registry", "revoked", "breached"). It refuses while enabled packages need it.
func (m *Manager) Disable(world, id, by string) error {
	if p, local, ok := m.provided(id); ok {
		return p.Enable(context.Background(), world, local, false)
	}
	return m.change(world, id, func(d *disk, r *Installed) error {
		if r.World == "" && m.isCore(r.ID) && !blocks(by) {
			return fmt.Errorf("%s cannot be disabled: %w", r.ID, ErrCore)
		}
		var users []string
		for _, o := range d.dependents(recordKey(r.World, r.ID)) {
			if !o.Disabled {
				users = append(users, o.ID)
			}
		}
		if len(users) > 0 {
			return &InUseError{r.ID, users}
		}
		if !(r.Disabled && blocks(r.DisabledBy)) {
			r.DisabledBy = by
		}
		r.Disabled = true
		return nil
	})
}

// Enable switches a package, and what it needs, back on.
func (m *Manager) Enable(world, id string) error {
	if p, local, ok := m.provided(id); ok {
		return p.Enable(context.Background(), world, local, true)
	}
	return m.change(world, id, func(d *disk, r *Installed) error {
		var on func(r *Installed) error
		on = func(r *Installed) error {
			if r.Disabled && blocks(r.DisabledBy) {
				return fmt.Errorf("%w: %s is %s; install a newer release or remove it", ErrBlocked, r.ID, r.DisabledBy)
			}
			r.Disabled, r.DisabledBy = false, ""
			for _, l := range r.Requires {
				if dep := d.Installed[recordKey(l.World, l.ID)]; dep != nil {
					if err := on(dep); err != nil {
						return err
					}
				}
			}
			return nil
		}
		return on(r)
	})
}

// Activate sets the player's choices for one world: on, off, and the load order there.
func (m *Manager) Activate(world, id, in string, a Activation) error {
	if p, local, ok := m.provided(id); ok {
		return p.Enable(context.Background(), in, local, a.Active == nil || *a.Active)
	}
	return m.change(world, id, func(_ *disk, r *Installed) error {
		if r.World != "" && r.World != in {
			return fmt.Errorf("%s is installed for world %s only", id, r.World)
		}
		if r.World == "" && m.isCore(r.ID) && a.Active != nil && !*a.Active {
			return fmt.Errorf("%s cannot be switched off: %w", r.ID, ErrCore)
		}
		if was := r.Worlds[in]; blocks(was.Reason) {
			if a.Active != nil && *a.Active {
				return fmt.Errorf("%w: %s is %s in %s; install a newer release or remove it", ErrBlocked, id, was.Reason, in)
			}
			a.Reason = was.Reason
		}
		if r.Worlds == nil {
			r.Worlds = map[string]Activation{}
		}
		r.Worlds[in] = a
		return nil
	})
}

// SetDefault chooses whether a shared package is active in worlds that made no choice, and
// its default load order.
func (m *Manager) SetDefault(id string, active bool, order int) error {
	return m.change("", id, func(_ *disk, r *Installed) error {
		r.Default, r.Order = active, order
		return nil
	})
}

// SetClientWide moves a shared package between client-wide use and per-world use. Turning it
// on needs the player's consent; the package then asks for its client-wide permissions.
func (m *Manager) SetClientWide(id string, on bool) error {
	return m.change("", id, func(d *disk, r *Installed) error {
		if r.World != "" {
			return fmt.Errorf("%s belongs to one world", id)
		}
		if on {
			pkg, _, err := m.stored(r)
			if err != nil {
				return err
			}
			if !pkg.Manifest.Allows("global") {
				return fmt.Errorf("%s is not written for client-wide use", id)
			}
		}
		r.ClientWide = on
		return nil
	})
}

// SetAutoStart records whether the player wants a package to start by itself; nil goes back
// to the manifest's choice. Running and stopping are the host's.
func (m *Manager) SetAutoStart(world, id string, on *bool) error {
	return m.change(world, id, func(_ *disk, r *Installed) error { r.AutoStart = on; return nil })
}

// Autostart returns what to run when a world opens: the active packages that start by
// themselves, after what they need.
func (m *Manager) Autostart(world string) ([]Installed, error) {
	all, err := m.active(world, func(r *Installed) bool { return r.StartsIn(world) })
	return all, err
}

// Pin keeps a package at its version; updates skip it.
func (m *Manager) Pin(world, id string, pinned bool) error {
	return m.change(world, id, func(_ *disk, r *Installed) error { r.Pinned = pinned; return nil })
}

// SetOption keeps a host's own per-package value with the record.
func (m *Manager) SetOption(world, id, key string, value json.RawMessage) error {
	return m.change(world, id, func(_ *disk, r *Installed) error {
		if value == nil {
			delete(r.Options, key)
			return nil
		}
		if r.Options == nil {
			r.Options = map[string]json.RawMessage{}
		}
		r.Options[key] = value
		return nil
	})
}

// RemoveOptions says what to keep when removing.
type RemoveOptions struct {
	KeepData bool `json:"keep_data,omitempty"` // storage and setting values
}

// Uninstall removes a record and the dependencies only it used, and returns what went. Run
// the "remove" event first. world and id name the record exactly.
func (m *Manager) Uninstall(world, id string, o RemoveOptions) ([]Installed, error) {
	if p, local, ok := m.provided(id); ok {
		gone, err := p.Remove(context.Background(), world, local, o.KeepData)
		return shown(p, gone), err
	}
	var gone []Installed
	err := m.updateThen(func(d *disk) error {
		key := recordKey(world, id)
		r := d.Installed[key]
		if r == nil {
			return fmt.Errorf("%s is not installed there", id)
		}
		if world == "" && m.isCore(id) {
			return fmt.Errorf("%s cannot be removed: %w", id, ErrCore)
		}
		if r.Shared != "" {
			return fmt.Errorf("%s: %w", id, ErrShared)
		}
		if users := d.dependents(key); len(users) > 0 {
			var ids []string
			for _, u := range users {
				ids = append(ids, u.ID)
			}
			return &InUseError{id, ids}
		}
		delete(d.Installed, key)
		for _, other := range d.Installed {
			other.Requires = slices.DeleteFunc(other.Requires, func(l Lock) bool { return recordKey(l.World, l.ID) == key })
		}
		gone = append([]Installed{*r}, d.dropOrphans()...)
		if !o.KeepData {
			d.forget(gone)
		}
		return nil
	}, func(d *disk) error {
		if o.KeepData {
			return nil
		}
		for _, g := range gone {
			if err := m.removeData(d, g); err != nil {
				return fmt.Errorf("%s is removed, but not all its data: %w", g.ID, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gone, m.collect()
}

// Revert puts the previous version back after a new one failed, with the storage and data
// files the package had before the update unless keepStorage. The failed release is not offered again.
func (m *Manager) Revert(world, id string, keepStorage bool) (Installed, error) {
	var out Installed
	var moved undo
	var used []string // snapshots to drop once the rollback is recorded
	err := m.updateThen(func(d *disk) error {
		var reverted []Installed
		r, err := d.find(world, id)
		if err != nil {
			return err
		}
		back := map[string]*Installed{}
		var plan func(r *Installed) error
		plan = func(r *Installed) error {
			key := recordKey(r.World, r.ID)
			if back[key] != nil {
				return nil
			}
			if r.Previous == nil {
				return fmt.Errorf("%s has no previous version", r.ID)
			}
			pkg, _, err := m.stored(r.Previous)
			if err != nil {
				return err
			}
			if r.Previous.Path.RunsCode() {
				if err := m.rights(d, r.Previous, pkg, false); err != nil {
					return fmt.Errorf("%s %s may no longer run: %w", r.ID, r.Previous.Version, err)
				}
			}
			back[key] = r.Previous
			for _, l := range r.Previous.Requires {
				dep := d.pick(l)
				switch {
				case dep == nil && l.Optional:
				case dep == nil:
					return fmt.Errorf("%s needs %s, which is gone", r.ID, l.ID)
				case l.Optional && d.Installed[recordKey(l.World, l.ID)].Previous == nil:
				case !satisfies(l, Manifest{Version: dep.Version, Provides: dep.Provides}):
					// The update moved a dependency; it goes back too.
					if err := plan(d.Installed[recordKey(l.World, l.ID)]); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if err := plan(r); err != nil {
			return err
		}
		for key, prev := range back {
			for _, user := range d.dependents(key) {
				if back[recordKey(user.World, user.ID)] != nil {
					continue
				}
				for _, l := range user.Requires {
					if recordKey(l.World, l.ID) == key && !survives(d.Installed[key], Manifest{Version: prev.Version, Provides: prev.Provides}, l) {
						return fmt.Errorf("going back would break %s, which needs %s %s", user.ID, l.name(), l.Range)
					}
				}
			}
		}
		restore := map[string]bool{}
		for key, prev := range back {
			cur := d.Installed[key]
			rec := *prev
			// A snapshot is of the same owner's data; another owner's was never touched.
			restore[key] = cur.Space == prev.Space
			d.claim(rec.ID, rec.Space, rec.who())
			rec.Disabled, rec.DisabledBy, rec.Default, rec.Order, rec.Worlds = cur.Disabled, cur.DisabledBy, cur.Default, cur.Order, cur.Worlds
			rec.Pinned, rec.Options, rec.Explicit, rec.UpdatedAt = cur.Pinned, cur.Options, cur.Explicit, stamp(m.cfg.Now())
			rec.AutoStart = cur.AutoStart
			rec.ClientWide = cur.ClientWide && prev.ClientWide
			rec.Failed = append(slices.Clone(cur.Failed), cur.Manifest)
			rec.Previous = nil
			rec.Kept = slices.DeleteFunc(slices.Clone(cur.Kept), func(k Installed) bool { return k.Version == rec.Version })
			d.Installed[key] = &rec
			reverted = append(reverted, rec)
		}
		d.relock()
		// A line only the failed release needed goes with it, and is not offered again.
		before := map[string]string{}
		for key, head := range d.Installed {
			before[key] = head.Manifest
		}
		d.dropOrphans()
		for key, head := range d.Installed {
			if was := before[key]; was != head.Manifest && !slices.Contains(head.Failed, was) {
				head.Failed = append(head.Failed, was)
			}
		}
		out = *d.Installed[recordKey(r.World, r.ID)]
		if keepStorage {
			return nil
		}
		for _, rec := range reverted {
			at := m.snapshotOf(rec.World, leaf(rec), rec.Manifest)
			if at == "" || !restore[recordKey(rec.World, rec.ID)] {
				continue
			}
			if err := m.restoreData(d, rec, at, &moved); err != nil {
				return fmt.Errorf("nothing was rolled back: %w", err)
			}
			used = append(used, at)
		}
		return nil
	}, func(*disk) error {
		moved = nil
		for _, at := range used {
			if err := os.RemoveAll(at); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		moved.run()
		return Installed{}, err
	}
	return out, m.collect()
}

// Repair unpacks a record's files again from its stored, verified package.
func (m *Manager) Repair(world, id string) error {
	return m.change(world, id, func(_ *disk, r *Installed) error {
		if r.Foreign != nil {
			return fmt.Errorf("%s has no stored archive to repair from; install it again", r.ID)
		}
		if r.Shared != "" {
			return fmt.Errorf("%s: %w", r.ID, ErrShared)
		}
		b, err := readLocal(m.path(filepath.FromSlash(r.Dir), "package"), rules.Limits.Archive)
		if err != nil || Hash(b) != r.Archive {
			// The stored copy is gone or damaged; the download cache may still have it.
			var ok bool
			if b, ok = m.cache.get(r.Origin, r.Manifest); !ok || Hash(b) != r.Archive {
				return fmt.Errorf("the stored package is missing or damaged; install %s again", r.ID)
			}
		}
		return m.extract(filepath.FromSlash(r.Dir), b)
	})
}

// RenameWorld moves everything kept under a world's name, all of it or none. It refuses when
// the new name already has packages, data or setting values of its own.
func (m *Manager) RenameWorld(from, to string) error {
	if from == "" || to == "" || from == to {
		return errors.New("bad world names")
	}
	var moved undo
	err := m.update(func(d *disk) error {
		for _, k := range sortedKeys(d.Installed) {
			if d.Installed[k].World == to {
				return fmt.Errorf("world %s already has packages", to)
			}
		}
		// Look before touching anything.
		oldData, newData := m.path("data", worldDir(from)), m.path("data", worldDir(to))
		leaves, _ := filepath.Glob(filepath.Join(oldData, "*", "*"))
		for _, dir := range leaves {
			rel, err := filepath.Rel(oldData, dir)
			if err != nil {
				return err
			}
			if holdsFiles(dir) && holdsFiles(filepath.Join(newData, rel)) {
				return fmt.Errorf("world %s already has data for %s; remove or purge it first", to, filepath.ToSlash(rel))
			}
		}
		settings := map[string]values{}
		files, _ := filepath.Glob(m.path("settings", "*", "*.json"))
		for _, f := range files {
			v, err := readValues(f)
			if err != nil {
				return err
			}
			if w, ok := v.Worlds[from]; ok {
				if len(v.Worlds[to]) > 0 && len(w) > 0 {
					return fmt.Errorf("world %s already has setting values; remove or purge them first", to)
				}
				delete(v.Worlds, from)
				v.Worlds[to] = w
				settings[f] = v
			}
		}

		for _, k := range sortedKeys(d.Installed) {
			r := d.Installed[k]
			for _, rec := range []*Installed{r, r.Previous} {
				if rec == nil {
					continue
				}
				for i := range rec.Requires {
					if rec.Requires[i].World == from {
						rec.Requires[i].World = to
					}
				}
				if rec.World == from {
					rec.World = to
				}
			}
			delete(r.Worlds, to)
			if a, ok := r.Worlds[from]; ok {
				delete(r.Worlds, from)
				r.Worlds[to] = a
			}
			if o, ok := r.Options["world:"+from]; ok {
				delete(r.Options, "world:"+from)
				r.Options["world:"+to] = o
			}
			if r.World == to {
				delete(d.Installed, k)
				d.Installed[recordKey(to, r.ID)] = r
			}
		}
		for _, k := range sortedKeys(d.Grants) {
			if strings.HasPrefix(k, to+"\x00") {
				delete(d.Grants, k) // answers for an earlier world of that name
			}
		}
		for _, k := range sortedKeys(d.Grants) {
			if rest, ok := strings.CutPrefix(k, from+"\x00"); ok {
				d.Grants[to+"\x00"+rest] = d.Grants[k]
				delete(d.Grants, k)
			}
		}

		var old string
		move := func(src, dst string) error {
			if _, err := os.Lstat(dst); err == nil {
				if old == "" {
					var err error
					if old, err = m.aside(); err != nil {
						return err
					}
				}
				rel, err := filepath.Rel(m.cfg.Dir, dst)
				if err != nil {
					return err
				}
				if err := moved.rename(dst, filepath.Join(old, rel)); err != nil {
					return err
				}
			}
			return moved.rename(src, dst)
		}
		for _, dir := range leaves {
			rel, err := filepath.Rel(oldData, dir)
			if err != nil {
				return err
			}
			if err := move(dir, filepath.Join(newData, rel)); err != nil {
				return err
			}
		}
		// Snapshots name the data's world inside, and the record's world outside.
		inner, _ := filepath.Glob(m.path("previous", "*", "*", "*", worldDir(from)))
		for _, dir := range inner {
			if err := move(dir, filepath.Join(filepath.Dir(dir), worldDir(to))); err != nil {
				return err
			}
		}
		outer, _ := filepath.Glob(m.path("previous", "*", "*", worldDir(from)+"*"))
		for _, dir := range outer {
			suffix := strings.TrimPrefix(filepath.Base(dir), worldDir(from))
			if suffix == "" || strings.HasPrefix(suffix, "@") {
				if err := move(dir, filepath.Join(filepath.Dir(dir), worldDir(to)+suffix)); err != nil {
					return err
				}
			}
		}
		for _, f := range sortedKeys(settings) {
			was, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			if err := writeValues(f, settings[f]); err != nil {
				return err
			}
			moved = append(moved, func() { _ = writeFileAtomic(f, was, 0o600) })
		}
		return nil
	})
	if err != nil {
		moved.run()
		return err
	}
	_ = os.RemoveAll(m.path("data", worldDir(from))) // only empty folders are left
	return nil
}

// Permissions.

// everyWorld is where a grant made for the shared library applies.
const everyWorld = "*"

func grantWhere(world string) string {
	if world == "" {
		return everyWorld
	}
	return world
}

func grantKey(where, id, signer string) string { return where + "\x00" + id + "\x00" + signer }

// impliedByGame reports whether a package a game delivered for itself needs no such
// permission: the game already has the text and decides what a command does (part II,
// section 3; rules.json game_package_implied_permissions). A converted package has no such
// shortcut: everything it does is asked for.
func impliedByGame(origin, id, kind, name string) bool {
	return strings.HasPrefix(origin, "game:") && kind == "world" && nameKind(id) != KindConverted && !strings.HasPrefix(id, "converted/") && slices.Contains(rules.GameImplied, name)
}

// Allowed reports whether a package may use a permission in a world: declared, in scope and
// granted, where a grant or declaration also covers what is inside it. A choice for the world
// wins over one for every world. A host package (Installed.Foreign) is judged by the grants
// alone, as it was before the standard: it need not have declared anything.
func (m *Manager) Allowed(world, id, name string) (bool, error) {
	d, err := m.load()
	if err != nil {
		return false, err
	}
	r, err := d.find(world, id)
	if err != nil {
		return false, err
	}
	given := func() (bool, bool) {
		for _, where := range []string{world, everyWorld} {
			if a, ok := answer(d.Grants[grantsOf(where, r)], name, r.Foreign != nil); ok {
				return a, true
			}
		}
		return false, false
	}
	if r.World == world && impliedByGame(r.Origin, r.ID, r.Kind, name) {
		if a, ok := given(); ok {
			return a, nil // the player's own refusal still counts
		}
		return true, nil
	}
	if r.Foreign == nil && !m.declared(r, name) {
		return false, nil
	}
	if r.Foreign != nil && !r.ClientWide {
		// A package in a world never reaches the whole client or starts processes.
		if globalOnly, _, err := m.permissionInfo(name); err == nil && globalOnly || name == "process" {
			return false, nil
		}
	}
	allow, _ := given()
	return allow, nil
}

// declared reports whether a record's manifest asks for name, or for something covering it,
// in a way this host and this use of the package take.
func (m *Manager) declared(r *Installed, name string) bool {
	return slices.ContainsFunc(r.Permissions, func(p Permission) bool {
		if !covers(p.Name, name, false) {
			return false
		}
		globalOnly, mine, err := m.permissionInfo(p.Name)
		return err == nil && mine && (!globalOnly || r.ClientWide)
	})
}

// Grant is one remembered answer.
type Grant struct {
	Where      string `json:"where"` // a world, or "*" for every world
	ID         string `json:"id"`
	Signer     string `json:"signer,omitempty"`
	Permission string `json:"permission"`
	Allowed    bool   `json:"allowed"`
}

// Grants lists the remembered answers.
func (m *Manager) Grants() ([]Grant, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	out := []Grant{}
	for _, k := range sortedKeys(d.Grants) {
		parts := strings.SplitN(k, "\x00", 3)
		if len(parts) != 3 {
			continue
		}
		for _, name := range sortedKeys(d.Grants[k]) {
			signer, _, _ := strings.Cut(parts[2], "~")
			out = append(out, Grant{parts[0], parts[1], signer, name, d.Grants[k][name]})
		}
	}
	return out, nil
}

// SetGrant records the player's answer for a declared permission, or for something inside
// one, in a world or everywhere ("*"). allow nil forgets the answer. A host package may be
// given any permission, as the host asks at first use.
func (m *Manager) SetGrant(world, id, where, name string, allow *bool) error {
	return m.change(world, id, func(d *disk, r *Installed) error {
		if r.Foreign == nil && allow != nil && !slices.ContainsFunc(r.Permissions, func(p Permission) bool { return covers(p.Name, name, false) }) {
			return fmt.Errorf("%s does not ask for %s", id, name)
		}
		if where == "" {
			where = everyWorld
		}
		k := grantsOf(where, r)
		if allow == nil {
			delete(d.Grants[k], name)
			if len(d.Grants[k]) == 0 {
				delete(d.Grants, k)
			}
			return nil
		}
		if d.Grants[k] == nil {
			d.Grants[k] = map[string]bool{}
		}
		d.Grants[k][name] = *allow
		return nil
	})
}

// Setting values (part II, section 3A). They are kept apart from the installed files.

type values struct {
	Global map[string]any            `json:"global,omitempty"`
	Worlds map[string]map[string]any `json:"worlds,omitempty"`
}

func (m *Manager) valuesPath(leaf string) string { return m.path("settings", leaf+".json") }

func readValues(path string) (values, error) {
	v := values{}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return v, err
	}
	if err == nil {
		if err := json.Unmarshal(b, &v); err != nil {
			return v, fmt.Errorf("%s is damaged: %w", path, err)
		}
	}
	if v.Global == nil {
		v.Global = map[string]any{}
	}
	if v.Worlds == nil {
		v.Worlds = map[string]map[string]any{}
	}
	return v, nil
}

func writeValues(path string, v values) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b, 0o600)
}

// SettingValue is a declared setting and its value in one place. A secret's value is never
// included; Set says whether one was given.
type SettingValue struct {
	Setting
	Value any  `json:"value,omitempty"`
	Set   bool `json:"set"`
}

// slot is where a setting's value lives: one for the client, or one per world.
func slot(v values, r *Installed, s Setting, world string, create bool) (map[string]any, error) {
	if r.ClientWide && !s.PerWorld {
		return v.Global, nil
	}
	if world == "" {
		if create {
			return nil, fmt.Errorf("setting %s is kept per world; name one", s.Key)
		}
		return nil, nil
	}
	if v.Worlds[world] == nil && create {
		v.Worlds[world] = map[string]any{}
	}
	return v.Worlds[world], nil
}

func (m *Manager) schema(world, id string) (*Installed, []Setting, values, error) {
	d, err := m.load()
	if err != nil {
		return nil, nil, values{}, err
	}
	r, err := d.find(world, id)
	if err != nil {
		return nil, nil, values{}, err
	}
	pkg, _, err := m.stored(r)
	if err != nil {
		return nil, nil, values{}, err
	}
	v, err := readValues(m.valuesPath(leaf(*r)))
	return r, pkg.Manifest.Settings, v, err
}

// value is what the package reads: the stored value if this version accepts it, else the
// default.
func value(v values, r *Installed, s Setting, world string) (any, bool) {
	where, _ := slot(v, r, s, world, false)
	if stored, ok := where[s.Key]; ok {
		if x, err := s.Coerce(stored); err == nil {
			return x, true
		}
	}
	return s.Default, false
}

// Settings lists a package's settings as the player sees them in a world.
func (m *Manager) Settings(world, id string) ([]SettingValue, error) {
	r, specs, v, err := m.schema(world, id)
	if err != nil {
		return nil, err
	}
	out := []SettingValue{}
	for _, s := range specs {
		x, set := value(v, r, s, world)
		if s.Secret {
			x, s.Default = nil, nil
		}
		out = append(out, SettingValue{s, x, set})
	}
	return out, nil
}

// SettingFor is the value the package itself reads, secrets included.
func (m *Manager) SettingFor(world, id, key string) (any, error) {
	r, specs, v, err := m.schema(world, id)
	if err != nil {
		return nil, err
	}
	for _, s := range specs {
		if s.Key == key {
			x, _ := value(v, r, s, world)
			return x, nil
		}
	}
	return nil, fmt.Errorf("%s has no setting %s", id, key)
}

// SetSetting stores a value; nil returns the setting to its default.
func (m *Manager) SetSetting(world, id, key string, x any) error {
	r, specs, _, err := m.schema(world, id)
	if err != nil {
		return err
	}
	for _, s := range specs {
		if s.Key != key {
			continue
		}
		if x != nil {
			if x, err = s.Coerce(x); err != nil {
				return err
			}
		}
		return m.locked(func() error {
			v, err := readValues(m.valuesPath(leaf(*r)))
			if err != nil {
				return err
			}
			where, err := slot(v, r, s, world, true)
			if err != nil {
				return err
			}
			if x == nil {
				delete(where, key)
			} else {
				where[key] = x
			}
			return writeValues(m.valuesPath(leaf(*r)), v)
		})
	}
	return fmt.Errorf("%s has no setting %s", id, key)
}

// Storage.

// worldDir is a world's folder name. "_global" is client-wide use, so a world of that name
// gets a hashed one.
func worldDir(world string) string {
	switch world {
	case "":
		return "_global"
	case "_global":
		return "_" + Hash([]byte(world))[:32]
	}
	return dirName(world)
}

// Storage is a package's own key-value store in one world (part IV, section 2.1), with a
// folder for anything else it keeps.
type Storage struct {
	m     *Manager
	Dir   string
	world string
	id    string
}

// Storage opens the store of an installed package as it runs in a world. A client-wide
// package has one for the client.
func (m *Manager) Storage(world, id string) (*Storage, error) {
	r, err := m.Get(world, id)
	if err != nil {
		return nil, err
	}
	at := world
	if r.ClientWide {
		at = ""
	}
	dir := m.path("data", worldDir(at), leaf(r))
	return &Storage{m, dir, world, r.ID}, os.MkdirAll(dir, 0o700)
}

func (s *Storage) file() string { return filepath.Join(s.Dir, "storage.json") }

func (s *Storage) read() (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	b, err := os.ReadFile(s.file())
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	return out, json.Unmarshal(b, &out)
}

// Get returns a stored value, or nil.
func (s *Storage) Get(key string) (json.RawMessage, error) {
	all, err := s.read()
	if err != nil {
		return nil, err
	}
	return all[key], nil
}

// Set stores a value; nil deletes it.
func (s *Storage) Set(key string, value json.RawMessage) error {
	return s.m.locked(func() error {
		// A package still running after its removal must not bring its data back.
		d, err := s.m.load()
		if err != nil {
			return err
		}
		if r, err := d.find(s.world, s.id); err != nil || !strings.HasSuffix(s.Dir, string(filepath.Separator)+leaf(*r)) {
			return fmt.Errorf("%s is no longer installed", s.id)
		}
		all, err := s.read()
		if err != nil {
			return err
		}
		if value == nil {
			delete(all, key)
		} else {
			all[key] = value
		}
		b, err := json.Marshal(all)
		if err != nil {
			return err
		}
		if len(b) > rules.Limits.Storage {
			return errors.New("the package's storage is full")
		}
		return writeFileAtomic(s.file(), b, 0o600)
	})
}

// dataDirs are the folders holding one leaf's data, one for each world that has some.
func (m *Manager) dataDirs(leaf string) []string {
	out, _ := filepath.Glob(m.path("data", "*", leaf))
	return out
}

// covered are the data folders a record's package writes: its world's, or for a shared
// record every world's that has no record of its own.
func (m *Manager) covered(d *disk, r Installed) []string {
	if r.World != "" {
		return []string{m.path("data", worldDir(r.World), leaf(r))}
	}
	own := m.ownWorlds(d, r)
	return slices.DeleteFunc(m.dataDirs(leaf(r)), func(dir string) bool { return own[worldOf(dir)] })
}

// worldOf is the world folder of a data folder "data/<world>/<ns>/<name>".
func worldOf(dir string) string { return filepath.Base(filepath.Dir(filepath.Dir(dir))) }

// ResetData empties a package's storage in one world.
func (m *Manager) ResetData(world, id string) error {
	s, err := m.Storage(world, id)
	if err != nil {
		return err
	}
	return m.locked(func() error { return os.RemoveAll(s.Dir) })
}

// Warm checks every installed release now, so that the first load of a package does not hash its
// files while the player waits (see intact). It changes nothing; run it off the main loop.
func (m *Manager) Warm() {
	d, err := m.load()
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, r := range d.Installed {
		if r.Linked != "" || r.Foreign != nil || r.Shared == "" && seen[r.Dir] {
			continue
		}
		seen[r.Dir] = true
		_, _, _ = m.stored(r)
	}
}

// ForThisHost reports whether an installed release names this host among its targets (a release that
// names none is for every host). Installing checks it; a data folder that two clients share (the
// terminal's and the desktop's) holds releases that were installed for only one of them.
func (m *Manager) ForThisHost(r Installed) bool {
	if slices.Contains(r.Off, m.cfg.Platform) {
		return false // the account switched it off on this platform
	}
	if len(r.Targets) == 0 {
		return true
	}
	d, err := m.load()
	if err != nil {
		return true
	}
	c, err := m.newClient(d)
	if err != nil {
		return true
	}
	return c.targets(Release{Targets: r.Targets})
}

// SetPlatformOff switches a package off (or on again) for one platform, for this account only. A
// package that two programs share through one state can be on in one and off in the other
// (the desktop client's object editor means nothing to the terminal client). ForThisHost
// then says no on that platform, and the host does not start it.
func (m *Manager) SetPlatformOff(world, id, platform string, off bool) error {
	return m.change(world, id, func(_ *disk, r *Installed) error {
		r.Off = slices.DeleteFunc(r.Off, func(p string) bool { return p == platform })
		if off {
			r.Off = append(r.Off, platform)
			slices.Sort(r.Off)
		}
		return nil
	})
}
