package gmcpkg

// Bringing an existing WaypointMU data folder over: library.json, each world's index.json
// (both schemas), activations.json, settings, package data, remembered grants, pins and
// declined game offers. The earlier files are only read, never changed or removed; running it
// again adds only what has not been brought over before; a dry run writes nothing.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// MigrateOptions says where the earlier data is.
type MigrateOptions struct {
	From string // the earlier data folder, such as ~/.wpmu
	// Worlds are the client's names for its worlds. The earlier folders are named by a
	// reduced form of them; a folder that matches none keeps its folder name.
	Worlds []string
	DryRun bool
}

// Migration actions.
const (
	MigrateAdd     = "add"     // brought over (or would be, in a dry run)
	MigrateAlready = "already" // brought over before, or already installed
	MigrateSkip    = "skip"    // left where it is, with the reason
)

// MigratedPackage is what happened to one version of one earlier package in one place.
type MigratedPackage struct {
	Name    string `json:"name"`
	ID      string `json:"id,omitempty"`
	World   string `json:"world,omitempty"` // "" is the shared library
	Version string `json:"version,omitempty"`
	Format  string `json:"format,omitempty"`
	Action  string `json:"action"`
	Why     string `json:"why,omitempty"`
}

// MigrationReport is what Migrate did, or would do.
type MigrationReport struct {
	DryRun   bool              `json:"dry_run"`
	Packages []MigratedPackage `json:"packages"`
	Settings int               `json:"settings"` // files of setting values
	Data     int               `json:"data"`     // package data folders
	Grants   int               `json:"grants"`   // remembered permissions
	Notes    []string          `json:"notes,omitempty"`
}

// The earlier files, as the engine wrote them.

type oldVersion struct {
	Key       string            `json:"key"`
	Version   string            `json:"version"`
	SHA256    string            `json:"sha256"`
	Tree      string            `json:"tree"`
	Path      string            `json:"path"`
	Linked    bool              `json:"linked"`
	Source    string            `json:"source"`
	Origin    string            `json:"origin"`
	Signer    string            `json:"signer"`
	Lang      string            `json:"lang"`
	Entry     string            `json:"entry"`
	Info      map[string]string `json:"info"`
	Installed time.Time         `json:"installed"`
	Settings  []Setting         `json:"settings"`
	NeedsLua  map[string]string `json:"needs_lua"`
	Deps      map[string]string `json:"deps"`
	Subscribe []string          `json:"subscribe"`
}

type oldEntry struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	Scope          string          `json:"scope"`
	Scopes         []string        `json:"scopes"`
	Trust          string          `json:"trust"`
	Versions       []*oldVersion   `json:"versions"`
	Needs          json.RawMessage `json:"needs"`
	Suspended      bool            `json:"suspended"`
	SuspendedBy    string          `json:"suspended_by"`
	Pinned         string          `json:"pinned"`
	GlobalApproved time.Time       `json:"global_approved"`
	AutoAdd        json.RawMessage `json:"auto_add"`
}

// oldUse is one world's activation (schema 2) or install (schema 1).
type oldUse struct {
	ID      string `json:"id"`
	Name    string `json:"name"` // schema 1
	Kind    string `json:"kind"`
	Version string `json:"version"` // schema 2: the library key; schema 1: the version
	State   string `json:"state"`
	Enabled bool   `json:"enabled"` // schema 1
	Trust   string `json:"trust"`
	Origin  string `json:"origin"`
	Source  string `json:"source"`
	Data    string `json:"data"` // schema 2: a folder not yet moved into the world's view

	Path   string `json:"path"` // schema 1 from here
	Linked bool   `json:"linked"`
	SHA256 string `json:"sha256"`
	Signer string `json:"signer"`
	Lang   string `json:"lang"`
	Entry  string `json:"entry"`
	Info   map[string]string

	ModuleSync  bool            `json:"module_sync"`
	Grants      []string        `json:"grants"`
	Priority    int             `json:"priority"`
	Installed   time.Time       `json:"installed"`
	AdoptedFrom []string        `json:"adopted_from"`
	Needs       json.RawMessage `json:"needs"`
	Breached    bool            `json:"breached"`

	world  string
	order  int
	active bool
}

type oldIndex struct {
	Schema      int       `json:"schema"`
	Activations []*oldUse `json:"activations"`
	Packages    []*oldUse `json:"packages"`
	Declined    []string  `json:"declined"`
	PushNoticed bool      `json:"push_noticed"`
}

type oldShared struct {
	ID       string   `json:"id"`
	Version  string   `json:"version"`
	State    string   `json:"state"`
	Excluded []string `json:"excluded"`
	Included []string `json:"included"`
}

type oldGrant struct {
	World, Subject, Key, Perm string
}

// oldWorldKey is the folder name the engine gave a world.
func oldWorldKey(world string) string {
	part := func(s string) string {
		safe := strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
				return r
			case r >= 'A' && r <= 'Z':
				return r + ('a' - 'A')
			}
			return '_'
		}, s)
		if strings.Trim(safe, ".") == "" {
			return "_"
		}
		return safe
	}
	// A world seen through a relay: "host:port @relay".
	if addr, relay, ok := strings.Cut(world, " @"); ok && relay != "" {
		if i := strings.LastIndexByte(addr, ':'); i > 0 {
			if port, err := strconv.Atoi(addr[i+1:]); err == nil {
				return "@" + part(relay) + "+" + part(addr[:i]) + "+" + strconv.Itoa(port)
			}
		}
	}
	return part(world)
}

// readOld decodes an earlier JSON file; a missing one is no error.
func readOld(path string, v any) (bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

// oldGrants reads the graphical client's client-grants.json and wpmu's grants.tf.
func oldGrants(from string) (out []oldGrant, notes []string) {
	var f struct {
		Grants []struct{ World, Subject, Key, Perm string }
	}
	if _, err := readOld(filepath.Join(from, "client-grants.json"), &f); err != nil {
		notes = append(notes, err.Error())
	}
	for _, g := range f.Grants {
		out = append(out, oldGrant{g.World, g.Subject, g.Key, g.Perm})
	}
	b, err := os.ReadFile(filepath.Join(from, "grants.tf"))
	if err != nil {
		return out, notes
	}
	for lines := bufio.NewScanner(bytes.NewReader(b)); lines.Scan(); {
		w := strings.Fields(lines.Text())
		if len(w) == 0 || w[0] != "/grant" {
			continue
		}
		var g oldGrant
		w = w[1:]
		for len(w) >= 2 && strings.HasPrefix(w[0], "-") {
			if w[0] == "-w" {
				g.World = w[1]
			}
			w = w[2:]
		}
		if len(w) == 3 {
			g.Subject, g.Key, g.Perm = w[0], w[1], w[2]
			out = append(out, g)
		}
	}
	return out, notes
}

// clientReach are capabilities the engine never honoured for a package in a world.
var clientReach = []string{"worlds:all", "worlds:read", "worlds:connect", "ui:client", "ui:window", "keys:global",
	"settings:client", "ui:all", "tf:eval"}

type migrationRecord struct {
	host   HostPackage
	row    int // in the report
	adjust func(*Installed)
	prev   *HostPackage
	seed   map[string]string // world -> a folder to turn into that world's data over the files
}

type migrationUnit struct {
	name     string
	id       string
	records  []*migrationRecord
	data     map[string]string   // world ("" client-wide) -> earlier data folder
	settings map[string]string   // world ("" client-wide) -> earlier values file
	folders  map[string][]string // world -> folder permissions its activation held
}

type migration struct {
	o      MigrateOptions
	report *MigrationReport
	worlds map[string]string // folder name -> world name
}

func (g *migration) note(format string, args ...any) {
	g.report.Notes = append(g.report.Notes, fmt.Sprintf(format, args...))
}

func (g *migration) world(key string) string {
	if w, ok := g.worlds[key]; ok {
		return w
	}
	g.worlds[key] = key
	g.note("the folder %q matches no world given; its name is used as the world's", key)
	return key
}

func (g *migration) row(p MigratedPackage) int {
	g.report.Packages = append(g.report.Packages, p)
	return len(g.report.Packages) - 1
}

// files finds a version's folder and checks it is as the engine installed it.
func (g *migration) files(name string, v *oldVersion) (string, error) {
	dir := v.Path
	if _, err := os.Stat(dir); err != nil && !v.Linked {
		dir = filepath.Join(g.o.From, "packages", "library", name, v.Key) // the folder moved
	}
	st, err := os.Stat(dir)
	if err != nil || !v.Linked && !st.IsDir() {
		return "", fmt.Errorf("its files at %s are missing", v.Path)
	}
	if !v.Linked && v.Tree != "" {
		got, err := TreeHash(dir)
		if err != nil || got != v.Tree {
			return "", fmt.Errorf("its files in %s changed since it was installed", dir)
		}
	}
	return dir, nil
}

// host describes one earlier version as a host package.
func (g *migration) host(e *oldEntry, v *oldVersion) (HostPackage, error) {
	dir, err := g.files(e.ID, v)
	if err != nil {
		return HostPackage{}, err
	}
	h := HostPackage{Name: e.ID, Version: v.Version, Format: e.Kind, Source: v.Source, Origin: v.Origin, SHA256: v.SHA256,
		Signer: v.Signer, Lang: v.Lang, Entry: v.Entry, Settings: v.Settings, Subscribe: v.Subscribe, Info: v.Info,
		NeedsLua: v.NeedsLua, Deps: v.Deps, Title: v.Info["title"], Description: clip(v.Info["description"], rules.Limits.Description),
		Scopes: e.Scopes, NoActivate: true}
	if len(h.Scopes) == 0 && e.Kind == "mudlet" {
		h.Scopes = []string{"world", "global"} // the player could run these client-wide
	} else if len(h.Scopes) == 0 && e.Scope != "" {
		h.Scopes = []string{e.Scope}
	}
	if v.Linked {
		h.Link = dir
	} else {
		h.Dir = dir
	}
	switch e.Kind {
	case "wpk":
		if _, err := os.Stat(filepath.Join(dir, "package.xml")); err == nil {
			h.Format = FormatGNPK
		}
	case "extension":
		h.Kind = "extension"
		var man struct {
			Title    string
			Settings []Setting
		}
		for _, d := range []string{dir, filepath.Dir(dir)} {
			if ok, err := readOld(filepath.Join(d, "extension.json"), &man); ok && err == nil {
				break
			}
		}
		if h.Title == "" {
			h.Title = man.Title
		}
		if len(h.Settings) == 0 {
			h.Settings = man.Settings
		}
	}
	if !formatRe.MatchString(h.Format) {
		return h, fmt.Errorf("unknown kind %q", e.Kind)
	}
	if err := checkSettings(h.Settings); err != nil {
		g.note("%s: its settings declaration no longer passes (%v); values are kept, the package declares none", e.ID, err)
		h.Settings = nil
	}
	return h, nil
}

// unit plans one earlier package: the shared record for the version most worlds run, a world
// record for each world that runs another version or got it from its game, and the version
// before it for rollback.
func (g *migration) unit(e *oldEntry, uses []*oldUse, global, every *oldShared) *migrationUnit {
	u := &migrationUnit{name: e.ID, data: map[string]string{}, settings: map[string]string{}}
	versions := map[string]*oldVersion{}
	for _, v := range e.Versions {
		versions[v.Key] = v
	}
	count := map[string]int{}
	newest := func(a, b *oldVersion) bool { return b == nil || a.Installed.After(b.Installed) }
	for _, use := range uses {
		if use.Trust != "game" && versions[use.Version] != nil {
			count[use.Version]++
		}
	}
	var main *oldVersion
	if v := versions[e.Pinned]; v != nil {
		main = v
	} else {
		for _, v := range e.Versions {
			if main == nil || count[v.Key] > count[main.Key] || count[v.Key] == count[main.Key] && newest(v, main) {
				main = v
			}
		}
	}
	if main == nil {
		g.row(MigratedPackage{Name: e.ID, Action: MigrateSkip, Why: "the library lists no version of it"})
		return u
	}

	options := map[string]json.RawMessage{}
	if len(e.Needs) > 0 {
		options["needs"] = e.Needs
	}
	if len(e.AutoAdd) > 0 {
		options["auto_add"] = e.AutoAdd
	}
	activation := func(use *oldUse) Activation {
		on := use.active && !use.Breached
		a := Activation{Active: &on, Order: use.order}
		if use.Breached {
			a.Reason = "breached"
		}
		return a
	}
	perWorld := func(r *Installed, use *oldUse) {
		extra := map[string]any{}
		if use.Priority != 0 {
			extra["priority"] = use.Priority
		}
		if use.ModuleSync {
			extra["module_sync"] = true
		}
		if len(use.AdoptedFrom) > 0 {
			extra["adopted_from"] = use.AdoptedFrom
		}
		if len(use.Needs) > 0 {
			extra["needs"] = use.Needs
		}
		if len(extra) > 0 {
			b, _ := json.Marshal(extra)
			if r.Options == nil {
				r.Options = map[string]json.RawMessage{}
			}
			r.Options["world:"+use.world] = b
		}
	}
	common := func(r *Installed, v *oldVersion) {
		if r.Worlds == nil {
			r.Worlds = map[string]Activation{}
		}
		for k, x := range options {
			if r.Options == nil {
				r.Options = map[string]json.RawMessage{}
			}
			r.Options[k] = x
		}
		r.Pinned = e.Pinned != ""
		if e.Suspended {
			r.Disabled, r.DisabledBy = true, e.SuspendedBy
			if r.DisabledBy == "" {
				r.DisabledBy = "user"
			}
		}
		if !v.Installed.IsZero() {
			r.InstalledAt = stamp(v.Installed)
		}
	}
	add := func(world string, v *oldVersion, h HostPackage, adjust func(*Installed)) *migrationRecord {
		h.World = world
		id := HostID(h.Format, h.Name)
		u.id = id
		r := &migrationRecord{host: h, adjust: adjust, seed: map[string]string{}}
		r.row = g.row(MigratedPackage{Name: e.ID, ID: id, World: world, Version: v.Version, Format: h.Format, Action: MigrateAdd})
		u.records = append(u.records, r)
		return r
	}
	describe := func(world string, v *oldVersion) (HostPackage, bool) {
		h, err := g.host(e, v)
		if err != nil {
			g.row(MigratedPackage{Name: e.ID, World: world, Version: v.Version, Action: MigrateSkip, Why: err.Error()})
		}
		return h, err == nil
	}

	var shared []*oldUse
	own := 0
	for _, use := range uses {
		v := versions[use.Version]
		if v == nil {
			g.row(MigratedPackage{Name: e.ID, World: use.world, Action: MigrateSkip,
				Why: "its version " + use.Version + " is not in the library"})
			continue
		}
		if use.Trust != "game" && v == main {
			shared = append(shared, use)
			continue
		}
		h, ok := describe(use.world, v)
		if !ok {
			continue
		}
		if use.Trust == "game" {
			h.Origin = "game:" + use.world
		}
		own++
		r := add(use.world, v, h, func(r *Installed) {
			common(r, v)
			r.Worlds[use.world] = activation(use)
			perWorld(r, use)
		})
		if use.Data != "" {
			r.seed[use.world] = use.Data
		}
	}

	// The shared library record, unless every use is a game's own or another version.
	if len(shared) == 0 && (own > 0 && global == nil && every == nil) {
		return u
	}
	h, ok := describe("", main)
	if !ok {
		return u
	}
	h.ClientWide = e.Scope == "global" && e.Trust != "game"
	if e.Trust == "game" && len(shared) == 0 {
		h.Origin = "game:"
	}
	r := add("", main, h, func(r *Installed) {
		common(r, main)
		for _, use := range shared {
			r.Worlds[use.world] = activation(use)
			perWorld(r, use)
		}
		apply := func(a *oldShared, approved bool) {
			if a == nil || !approved {
				return
			}
			r.Default = a.State == "active"
			for list, on := range map[*[]string]bool{&a.Excluded: false, &a.Included: true} {
				for _, key := range *list {
					w := g.world(key)
					was := r.Worlds[w]
					was.Active = &on
					r.Worlds[w] = was
				}
			}
		}
		apply(every, true)
		// A package runs client-wide only if the player approved that.
		apply(global, h.ClientWide && (e.Kind == "extension" || !e.GlobalApproved.IsZero()))
	})
	for _, use := range shared {
		if use.Data != "" {
			r.seed[use.world] = use.Data
		}
	}
	// One earlier version nothing runs is kept for going back.
	var prev *oldVersion
	for _, v := range e.Versions {
		if v != main && !v.Linked && v.Installed.Before(main.Installed) && newest(v, prev) {
			prev = v
		}
	}
	if prev != nil {
		if p, err := g.host(e, prev); err == nil {
			p.ClientWide = h.ClientWide
			r.prev = &p
		}
	}
	return u
}

// collect reads the earlier folder and plans every unit.
func (g *migration) collect() ([]*migrationUnit, map[string]json.RawMessage, error) {
	root := filepath.Join(g.o.From, "packages")
	var library struct {
		Packages []*oldEntry `json:"packages"`
	}
	if _, err := readOld(filepath.Join(root, "library.json"), &library); err != nil {
		return nil, nil, err
	}
	entries := map[string]*oldEntry{}
	var order []string
	for _, e := range library.Packages {
		k := strings.ToLower(e.ID)
		entries[k], order = e, append(order, k)
	}
	var acts struct {
		Global []*oldShared            `json:"global"`
		Worlds map[string][]*oldShared `json:"worlds"`
	}
	if _, err := readOld(filepath.Join(root, "activations.json"), &acts); err != nil {
		return nil, nil, err
	}

	host := map[string]json.RawMessage{}
	uses := map[string][]*oldUse{}
	folders, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	var keys []string
	for _, f := range folders {
		if !f.IsDir() || f.Name() == "library" || f.Name() == "global" {
			continue
		}
		keys = append(keys, f.Name())
		var ix oldIndex
		ok, err := readOld(filepath.Join(root, f.Name(), "index.json"), &ix)
		if err != nil {
			g.note("%v: that world's package list is not brought over", err)
			continue
		}
		if !ok {
			continue
		}
		world := g.world(f.Name())
		list := ix.Activations
		if ix.Schema < 2 {
			list = ix.Packages
		}
		for i, use := range list {
			use.world, use.order, use.active = world, i+1, use.State == "active"
			if ix.Schema < 2 {
				use.ID, use.active = use.Name, use.Enabled
				if use.Trust == "" && use.Origin == "game" {
					use.Trust = "game"
				}
				// Before the library each world had its own copy: it becomes a version.
				k := strings.ToLower(use.ID)
				e := entries[k]
				if e == nil {
					e = &oldEntry{ID: use.ID, Kind: use.Kind, Scope: "world", Trust: use.Trust}
					entries[k], order = e, append(order, k)
				}
				key := ""
				for _, v := range e.Versions {
					if use.SHA256 != "" && strings.EqualFold(v.SHA256, use.SHA256) {
						key = v.Key
					}
				}
				if key == "" {
					key = "world:" + f.Name()
					e.Versions = append(e.Versions, &oldVersion{Key: key, Version: use.Version, SHA256: use.SHA256, Path: use.Path,
						Linked: use.Linked, Source: use.Source, Origin: use.Origin, Signer: use.Signer, Lang: use.Lang, Entry: use.Entry,
						Info: use.Info, Installed: use.Installed})
				}
				use.Version, use.Data = key, ""
			}
			k := strings.ToLower(use.ID)
			uses[k] = append(uses[k], use)
			if entries[k] == nil {
				entries[k], order = &oldEntry{ID: use.ID, Kind: use.Kind}, append(order, k)
			}
		}
		if len(ix.Declined) > 0 || ix.PushNoticed {
			b, _ := json.Marshal(map[string]any{"declined": ix.Declined, "push_noticed": ix.PushNoticed})
			host["waypointmu/offers/"+world] = b
		}
	}

	shared := func(list []*oldShared, k string) *oldShared {
		for _, a := range list {
			if strings.ToLower(a.ID) == k {
				return a
			}
		}
		return nil
	}
	// Activations of things the library does not list (the engine's own libraries) are
	// kept for the engine.
	var others []any
	for scope, list := range map[string][]*oldShared{"": acts.Global, "*": acts.Worlds["*"]} {
		for _, a := range list {
			if entries[strings.ToLower(a.ID)] == nil {
				others = append(others, map[string]any{"scope": scope, "activation": a})
				g.note("%s is switched on but is not in the package library (it is one of the engine's libraries): its switch is kept as host data", a.ID)
			}
		}
	}
	if len(others) > 0 {
		b, _ := json.Marshal(others)
		host["waypointmu/activations"] = b
	}

	var units []*migrationUnit
	for _, k := range order {
		e := entries[k]
		if e.Kind == "lib" {
			continue
		}
		u := g.unit(e, uses[k], shared(acts.Global, k), shared(acts.Worlds["*"], k))
		if len(u.records) == 0 {
			continue
		}
		add := func(into map[string]string, key, path string) {
			if _, err := os.Stat(path); err == nil {
				world := ""
				if key != "" {
					world = g.world(key)
				}
				into[world] = path
			}
		}
		for _, key := range keys {
			add(u.data, key, filepath.Join(root, key, "data", e.ID))
			add(u.settings, key, filepath.Join(root, key, "data", e.ID+".settings.json"))
		}
		add(u.data, "", filepath.Join(root, "global", e.ID))
		add(u.settings, "", filepath.Join(root, "global", e.ID+".settings.json"))
		u.folders = map[string][]string{}
		for _, use := range uses[k] {
			if len(use.Grants) > 0 {
				u.folders[use.world] = use.Grants
			}
		}
		units = append(units, u)
	}
	return units, host, nil
}

// seedView turns a world's own full copy of a package, from before copy-on-write, into that
// world's data over the shared files: what differs is written, what is gone is hidden.
func seedView(o *Overlay, from string) error {
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil || strings.HasPrefix(d.Name(), whiteout) {
			return err
		}
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if old, err := os.ReadFile(filepath.Join(o.Lower, filepath.FromSlash(rel))); err == nil && bytes.Equal(old, b) {
			return nil
		}
		return o.WriteFile(rel, b)
	})
	if err != nil {
		return err
	}
	return filepath.WalkDir(o.Lower, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(o.Lower, p)
		if err != nil || rel == "." {
			return err
		}
		if _, err := os.Lstat(filepath.Join(from, rel)); errors.Is(err, fs.ErrNotExist) {
			if err := o.RemoveAll(filepath.ToSlash(rel)); err != nil {
				return err
			}
			if d.IsDir() {
				return fs.SkipDir
			}
		}
		return nil
	})
}

// copyData copies a folder into place, complete or not at all, unless something is there.
func (m *Manager) copyData(from, to string) error {
	if _, err := os.Stat(to); err == nil {
		return nil
	}
	if err := os.MkdirAll(m.path("tmp"), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.path("tmp"), "d-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := copyTree(from, filepath.Join(tmp, "d")); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	return os.Rename(filepath.Join(tmp, "d"), to)
}

// Migrate brings an earlier data folder into this one.
func (m *Manager) Migrate(o MigrateOptions) (MigrationReport, error) {
	report := MigrationReport{DryRun: o.DryRun, Packages: []MigratedPackage{}}
	from, err := filepath.Abs(o.From)
	if err != nil || o.From == "" {
		return report, errors.New("say where the earlier data folder is")
	}
	o.From = from
	if rel, err := filepath.Rel(filepath.Join(from, "packages"), m.cfg.Dir); from == m.cfg.Dir || err == nil && filepath.IsLocal(rel) {
		return report, errors.New("this data folder must not be the earlier one or inside its packages folder")
	}
	g := &migration{o: o, report: &report, worlds: map[string]string{}}
	for _, w := range o.Worlds {
		g.worlds[oldWorldKey(w)] = w
	}
	units, host, err := g.collect()
	if err != nil {
		return report, err
	}
	grants, notes := oldGrants(from)
	report.Notes = append(report.Notes, notes...)

	run := func(d *disk) error {
		for _, u := range units {
			done := d.Migrated[strings.ToLower(u.name)]
			why := "brought over before"
			if !done && slices.ContainsFunc(u.records, func(r *migrationRecord) bool { return d.Installed[recordKey(r.host.World, u.id)] != nil }) {
				done, why = true, "already installed here"
			}
			if done {
				for _, r := range u.records {
					report.Packages[r.row].Action, report.Packages[r.row].Why = MigrateAlready, why
				}
				continue
			}
			var added []*Installed
			for _, r := range u.records {
				var rec *Installed
				if o.DryRun {
					h := r.host
					signer := h.Signer
					if signer == "" {
						signer = h.SHA256
					}
					rec = &Installed{World: h.World, ID: u.id, Signer: signer, Foreign: &Foreign{SHA256: h.SHA256}}
				} else {
					var err error
					if rec, err = m.hostRecord(r.host); err != nil {
						report.Packages[r.row].Action, report.Packages[r.row].Why = MigrateSkip, err.Error()
						continue
					}
					rec.Default = false
					r.adjust(rec)
					if r.prev != nil {
						r.prev.World = r.host.World
						prev, err := m.hostRecord(*r.prev)
						if err != nil {
							return err
						}
						prev.Default, prev.Worlds = rec.Default, rec.Worlds
						rec.Previous = prev
					}
					d.Installed[recordKey(rec.World, rec.ID)] = rec
				}
				added = append(added, rec)
			}
			if len(added) == 0 {
				continue
			}

			// Package data and setting values. Existing ones here are never replaced.
			clientWide := u.records[len(u.records)-1].host.ClientWide
			for _, world := range sortedKeys(u.data) {
				report.Data++
				if !o.DryRun {
					if err := m.copyData(u.data[world], m.path("data", worldDir(world), idDir(u.id), "files")); err != nil {
						return err
					}
				}
			}
			for _, r := range u.records {
				for _, world := range sortedKeys(r.seed) {
					report.Data++
					rec := d.Installed[recordKey(r.host.World, u.id)]
					if o.DryRun || rec == nil || rec.Linked != "" || rec.Shared != "" {
						continue
					}
					to := world
					if clientWide {
						to = ""
					}
					view := &Overlay{Lower: m.path(filepath.FromSlash(rec.Dir), "files"), Upper: m.path("data", worldDir(to), idDir(u.id), "files")}
					if err := os.MkdirAll(view.Upper, 0o700); err != nil {
						return err
					}
					if err := seedView(view, r.seed[world]); err != nil {
						g.note("%s in %s: its earlier folder %s could not be carried over: %v", u.name, world, r.seed[world], err)
					}
				}
			}
			if len(u.settings) > 0 {
				v, err := readValues(m.valuesPath(idDir(u.id)))
				if err != nil {
					return err
				}
				for _, world := range sortedKeys(u.settings) {
					var f struct{ Values map[string]any }
					if _, err := readOld(u.settings[world], &f); err != nil {
						g.note("%v", err)
						continue
					}
					report.Settings++
					into := v.Global
					if world != "" {
						if v.Worlds[world] == nil {
							v.Worlds[world] = map[string]any{}
						}
						into = v.Worlds[world]
					}
					for k, x := range f.Values {
						if _, set := into[k]; !set {
							into[k] = x
						}
					}
				}
				if !o.DryRun {
					if err := writeValues(m.valuesPath(idDir(u.id)), v); err != nil {
						return err
					}
				}
			}

			give := func(rec *Installed, where, capability string) {
				if strings.HasPrefix(capability, "session:connect:") || strings.HasPrefix(capability, "packages:") ||
					where != everyWorld && slices.Contains(clientReach, capability) {
					return // asked every time, or never honoured
				}
				report.Grants++
				k := grantKey(where, rec.ID, rec.Signer)
				if o.DryRun {
					return
				}
				if d.Grants[k] == nil {
					d.Grants[k] = map[string]bool{}
				}
				name := EnginePermission(capability)
				if _, set := d.Grants[k][name]; !set {
					d.Grants[k][name] = true
				}
			}
			for _, gr := range grants {
				if !strings.EqualFold(gr.Subject, u.name) {
					continue
				}
				where := gr.World
				if where == "" {
					where = everyWorld
				}
				rec := added[len(added)-1]
				for _, a := range added {
					if a.World == where {
						rec = a
					}
				}
				// A grant tied to particular bytes holds only if those are what came over.
				key := strings.ToLower(strings.TrimPrefix(gr.Key, "sha256:"))
				if sha256Re.MatchString(key) && !strings.EqualFold(key, rec.Foreign.SHA256) {
					continue
				}
				give(rec, where, gr.Perm)
			}
			// Folder grants kept with a world's activation.
			for _, world := range sortedKeys(u.folders) {
				rec := added[len(added)-1]
				for _, a := range added {
					if a.World == world {
						rec = a
					}
				}
				for _, capability := range u.folders[world] {
					give(rec, world, capability)
				}
			}
			if !o.DryRun {
				d.Migrated[strings.ToLower(u.name)] = true
			}
		}
		if !o.DryRun {
			for k, v := range host {
				if d.Host[k] == nil {
					d.Host[k] = v
				}
			}
		}
		return nil
	}
	if o.DryRun {
		d, err := m.load()
		if err != nil {
			return report, err
		}
		return report, run(d)
	}
	if err := m.update(run); err != nil {
		return report, err
	}
	return report, m.collect()
}

// Replace moves the player's choices, settings, data and matching grants from one installed
// package to another and removes the first: for a package from before the standard that has
// been published again as .mudcpk. Both are in the shared library. Data the new one already
// has is not overwritten, and the old data is then kept (see Leftovers).
func (m *Manager) Replace(oldID, newID string) error {
	if oldID == newID {
		return errors.New("two different packages are needed")
	}
	keepOld := false
	err := m.update(func(d *disk) error {
		from, to := d.Installed[recordKey("", oldID)], d.Installed[recordKey("", newID)]
		if from == nil || to == nil {
			return errors.New("both must be installed in the shared library")
		}
		if from.Foreign == nil {
			return fmt.Errorf("%s is a package of the standard; update it instead", oldID)
		}
		if len(d.dependents(recordKey("", oldID))) > 0 {
			return &InUseError{oldID, []string{"other packages"}}
		}
		to.Default, to.Order, to.Worlds, to.Options = from.Default, from.Order, from.Worlds, from.Options
		to.Disabled, to.DisabledBy, to.AutoStart = from.Disabled, from.DisabledBy, from.AutoStart
		for _, dir := range m.dataDirs(leaf(*from)) {
			target := m.path("data", worldOf(dir), leaf(*to))
			switch {
			case !holdsFiles(dir):
			case holdsFiles(target):
				keepOld = true // both have data: neither is thrown away
			default:
				if err := os.RemoveAll(target); err != nil { // empty folders only
					return err
				}
				if err := m.copyData(dir, target); err != nil {
					return err
				}
			}
		}
		v, err := readValues(m.valuesPath(leaf(*from)))
		if err != nil {
			return err
		}
		into, err := readValues(m.valuesPath(leaf(*to)))
		if err != nil {
			return err
		}
		merge := func(into, from map[string]any) {
			for k, x := range from {
				if _, set := into[k]; set {
					keepOld = keepOld || !reflect.DeepEqual(into[k], x)
				} else {
					into[k] = x
				}
			}
		}
		merge(into.Global, v.Global)
		for w, values := range v.Worlds {
			if into.Worlds[w] == nil {
				into.Worlds[w] = map[string]any{}
			}
			merge(into.Worlds[w], values)
		}
		if err := writeValues(m.valuesPath(leaf(*to)), into); err != nil {
			return err
		}
		for _, k := range sortedKeys(d.Grants) {
			parts := strings.SplitN(k, "\x00", 3)
			if len(parts) != 3 || parts[1] != oldID || parts[2] != from.Signer+from.Space {
				continue
			}
			for name, allow := range d.Grants[k] {
				if !slices.ContainsFunc(to.Permissions, func(p Permission) bool { return covers(p.Name, name, false) }) {
					continue
				}
				nk := grantsOf(parts[0], to)
				if d.Grants[nk] == nil {
					d.Grants[nk] = map[string]bool{}
				}
				d.Grants[nk][name] = allow
			}
			delete(d.Grants, k)
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, err = m.Uninstall("", oldID, RemoveOptions{KeepData: keepOld})
	return err
}
