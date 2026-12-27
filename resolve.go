package gmcpkg

// Dependency resolution (part III, sections 4.2 and 7.2; part IV, section 1.1): installed
// first, then what was offered with the request, then the sources, with no backtracking.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Lock records what a requirement resolved to (part III, section 7.2, rule 6).
type Lock struct {
	World    string `json:"world,omitempty"` // where the dependency is installed
	ID       string `json:"id"`
	Version  string `json:"version"`
	Manifest string `json:"manifest_sha256"`
	Range    string `json:"range,omitempty"`
	Library  string `json:"library,omitempty"` // the provided name, when required by name
	Lang     string `json:"lang,omitempty"`
	Optional bool   `json:"optional,omitempty"`
}

type planned struct {
	Step
	src   *Source // nil for a file or an offer
	entry *Entry
	deps  []Lock
}

// have is an installed package a new one may use.
type have struct {
	world  string
	rec    *Installed
	man    Manifest
	origin string
}

type resolver struct {
	c        *Client
	langs    []string
	features []string
	// The rest is used by the Manager and empty for Client.Plan.
	world     string
	installed []have
	offered   []*planned
	caps      map[string]string // nil: capabilities are not checked
	abi       map[string]int
	builtIn   []Provide
	game      string          // the requiring game's origin
	own       bool            // developer mode, and only the player's own files and folders
	refresh   map[string]bool // ids to take from the sources even if installed
	skip      map[string]bool // manifest hashes not to choose (they failed before)
	only      map[string]*Source
	broken    func(*Installed) bool // an installed package whose files cannot be used
	abiMiss   string                // why a library of the right name did not serve
	unmet     []string              // optional requirements left unmet, to report
	chosen    map[string]*planned
	out       []*planned
}

func (c *Client) resolver(langs []string) *resolver {
	return &resolver{c: c, langs: langs, chosen: map[string]*planned{}}
}

func (r *resolver) lockOf(p *planned, n Need, lib, lang string) Lock {
	return Lock{World: r.world, ID: p.Package.Manifest.ID, Version: p.Package.Manifest.Version, Manifest: p.Package.SHA,
		Range: n.Version, Library: lib, Lang: lang, Optional: n.Optional}
}

// usable says whether an installed package may serve this requirer: a game's library serves
// only that game's packages (part III, section 4.2). The player's own unverified work serves
// more of the same, so that a folder can require a folder.
func (r *resolver) usable(h have) bool {
	if r.own && h.rec.Local && strings.HasPrefix(h.origin, "unverified:") {
		return true
	}
	return !strings.HasPrefix(h.origin, "game:") && !strings.HasPrefix(h.origin, "unverified:") || h.origin == r.game
}

// listed reports whether a source has any release of an id.
func (r *resolver) listed(id string) bool {
	return slices.ContainsFunc(r.c.sources, func(s *Source) bool { return len(s.releases[id]) > 0 })
}

// good reports whether an installed package can still be used, or nothing can replace it.
func (r *resolver) good(h have) bool {
	return r.broken == nil || !r.listed(h.rec.ID) || !r.broken(h.rec)
}

// sourced returns the sources in the order they are searched.
func (r *resolver) sourced(id string) []*Source {
	if s, ok := r.only[id]; ok {
		return []*Source{s}
	}
	var out []*Source
	for _, certified := range []bool{true, false} {
		for _, s := range r.c.sources {
			if s.certified == certified {
				out = append(out, s)
			}
		}
	}
	return out
}

// fits reports whether a target is this host and, for a host that states its features, needs
// no feature it lacks.
func (r *resolver) fits(targets []Target) bool {
	if r.features != nil && len(targets) > 0 {
		targets = slices.DeleteFunc(slices.Clone(targets), func(t Target) bool {
			return slices.ContainsFunc(t.Features, func(f string) bool { return !slices.Contains(r.features, f) })
		})
		if len(targets) == 0 {
			return false
		}
	}
	return r.c.targets(Release{Targets: targets})
}

// releases returns the releases a source offers for an id, newest first.
func (r *resolver) releases(s *Source, id, rng string) []Release {
	var out []Release
	for _, rel := range s.releases[id] {
		if !rel.Yanked && !r.skip[rel.Manifest] && InRange(rel.Version, rng) && r.fits(rel.Targets) {
			out = append(out, rel)
		}
	}
	slices.SortStableFunc(out, func(p, q Release) int {
		if newer(p.Version, q.Version) {
			return -1
		}
		if newer(q.Version, p.Version) {
			return 1
		}
		return 0
	})
	return out
}

func (r *resolver) need(n Need, trail []string) (Lock, error) {
	id := n.ID
	if slices.Contains(trail, id) {
		return Lock{}, fmt.Errorf("dependency cycle at %s", id)
	}
	if p, ok := r.chosen[id]; ok {
		if v := p.Package.Manifest.Version; !InRange(v, n.Version) {
			return Lock{}, coded("conflict", "version conflict on %s: %s chosen, %s needed by %s", id, v, n.Version, strings.Join(trail, " > "))
		}
		return r.lockOf(p, n, "", ""), nil
	}
	if !r.refresh[id] {
		// The newest installed version that serves; the world's own before the shared.
		var best *have
		for i, h := range r.installed {
			if h.rec.ID == id && r.usable(h) && InRange(h.rec.Version, n.Version) && r.good(h) &&
				(best == nil || h.world == best.world && newer(h.rec.Version, best.rec.Version)) {
				best = &r.installed[i]
			}
		}
		if best != nil {
			return Lock{World: best.world, ID: id, Version: best.rec.Version, Manifest: best.rec.Manifest, Range: n.Version, Optional: n.Optional}, nil
		}
	}
	for _, p := range r.offered {
		if p.Package.Manifest.ID == id && InRange(p.Package.Manifest.Version, n.Version) {
			if err := r.add(p, trail); err != nil {
				return Lock{}, err
			}
			return r.lockOf(p, n, "", ""), nil
		}
	}
	for _, s := range r.sourced(id) {
		if list := r.releases(s, id, n.Version); len(list) > 0 {
			step, err := r.c.fetch(s, id, list[0])
			if err != nil {
				return Lock{}, err
			}
			p := &planned{Step: step, src: s}
			if err := r.add(p, trail); err != nil {
				return Lock{}, err
			}
			return r.lockOf(p, n, "", ""), nil
		}
	}
	for _, s := range r.sourced(id) {
		if len(s.releases[id]) > 0 {
			err := fmt.Errorf("%w: %s %s: source %s has it, but no release fits this host, that range and what has not failed before",
				errMissing, id, n.Version, s.Name)
			// Only a feature stands in the way when it fits the platform and version.
			if slices.ContainsFunc(s.releases[id], func(rel Release) bool { return r.c.targets(rel) && !r.fits(rel.Targets) }) {
				return Lock{}, &codeError{"missing_feature", err}
			}
			return Lock{}, err
		}
	}
	return Lock{}, fmt.Errorf("%w: %s %s", errMissing, id, n.Version)
}

// provides reports whether a manifest supplies a library requirement, and in which version.
func (r *resolver) provides(m Manifest, n Need, lang string) (version string, named bool) {
	if m.ABI != nil && r.abi != nil && r.abi[m.ABI.Name] != m.ABI.Version {
		if slices.ContainsFunc(m.Provides, func(p Provide) bool { return p.ID == n.ID && p.Lang == lang }) {
			r.abiMiss = fmt.Sprintf("%s is built for %s %d, which this host does not have (it provides %s); a host that has it declares it: -abi %s=%d on the command line, -platform waypointmu-client or waypointmu-engine for their own, Config.ABI in a program",
				m.ID, m.ABI.Name, m.ABI.Version, describeABI(r.abi), m.ABI.Name, m.ABI.Version)
		}
		return "", false
	}
	for _, p := range m.Provides {
		if p.ID != n.ID || p.Lang != lang {
			continue
		}
		named = true
		missing := slices.ContainsFunc(n.Features, func(f Feature) bool {
			return !f.Optional && !slices.ContainsFunc(p.Features, func(g Feature) bool { return g.Name == f.Name && g.Version >= f.Version })
		})
		if !missing && InRange(p.Version, n.Version) && (version == "" || newer(p.Version, version)) {
			version = p.Version
		}
	}
	return version, named
}

// certified reports whether an installed package came through the root chain.
func (h have) certified() bool { return h.rec.Path == Sole || h.rec.Listed }

func (p *planned) certified() bool { return p.Path == Sole || p.src != nil && p.src.certified }

// provided reports whether certified sources, or certified packages already here, give a
// library name.
func (r *resolver) certifiedProvide(n Need, lang string) bool {
	named := func(list []Provide) bool {
		return slices.ContainsFunc(list, func(p Provide) bool { return p.ID == n.ID && p.Lang == lang })
	}
	for _, h := range r.installed {
		if h.certified() && named(h.man.Provides) {
			return true
		}
	}
	for _, s := range r.c.sources {
		if !s.certified {
			continue
		}
		for _, id := range sortedKeys(s.items) {
			it := s.items[id]
			if it.Kind != "library" {
				continue
			}
			list := it.Provides
			if len(list) == 0 {
				if rel := r.releases(s, id, ""); len(rel) > 0 {
					if step, err := r.c.fetch(s, id, rel[0]); err == nil {
						list = step.Package.Manifest.Provides
					}
				}
			}
			if named(list) {
				return true
			}
		}
	}
	return false
}

// kept is the library provider a package was given before: the choice does not change because
// another library arrives.
func (r *resolver) kept(consumer, name, lang string) string {
	for _, h := range r.installed {
		if h.world == r.world && h.rec.ID == consumer {
			for _, l := range h.rec.Requires {
				if l.Library == name && l.Lang == lang {
					return l.ID
				}
			}
		}
	}
	return ""
}

func (r *resolver) library(n Need, lang string, consumer *planned, trail []string) (Lock, error) {
	// A certified package takes a name certified sources provide only from them.
	only := consumer.certified() && r.certifiedProvide(n, lang)
	kept := r.kept(consumer.Package.Manifest.ID, n.ID, lang)
	for _, p := range r.out {
		if v, _ := r.provides(p.Package.Manifest, n, lang); v != "" && (!only || p.certified()) {
			return r.lockOf(p, n, n.ID, lang), nil
		}
	}
	// Installed: the one given before, then certified ones, then the others.
	for pass := range 3 {
		var best *have
		bestVersion := ""
		for i, h := range r.installed {
			if pass == 0 && h.rec.ID != kept || pass == 1 && !h.certified() || only && !h.certified() {
				continue
			}
			if v, _ := r.provides(h.man, n, lang); v != "" && r.usable(h) && !r.refresh[h.rec.ID] && r.good(h) &&
				(best == nil || h.world == best.world && h.rec.ID == best.rec.ID && newer(v, bestVersion)) {
				best, bestVersion = &r.installed[i], v
			}
		}
		if best != nil {
			return Lock{World: best.world, ID: best.rec.ID, Version: best.rec.Version, Manifest: best.rec.Manifest, Range: n.Version,
				Library: n.ID, Lang: lang, Optional: n.Optional}, nil
		}
		if pass == 0 && kept != "" {
			// A newer release of the one given before, before anyone else's.
			if lock, err := r.fromSources(n, lang, consumer.src, trail, kept, only); err == nil {
				return lock, nil
			}
		}
	}
	return r.fromSources(n, lang, consumer.src, trail, "", only)
}

// fromSources finds a library among what was offered and what the sources have; one is the
// only id to consider, "" for any.
func (r *resolver) fromSources(n Need, lang string, from *Source, trail []string, one string, only bool) (Lock, error) {
	var best *planned
	bestVersion := ""
	for _, p := range r.offered {
		if one != "" && p.Package.Manifest.ID != one || only && !p.certified() {
			continue
		}
		if v, _ := r.provides(p.Package.Manifest, n, lang); v != "" && (best == nil || newer(v, bestVersion)) {
			best, bestVersion = p, v
		}
	}
	var failed error
	// Certified sources first, then the others in the order added.
	for i, sources := 0, r.sourced(""); best == nil && i < len(sources); i++ {
		s := sources[i]
		if s.unverified && s != from || only && !s.certified {
			continue // an unverified source serves only its own packages
		}
		for _, id := range sortedKeys(s.items) {
			if s.items[id].Kind != "library" || artRole("library", s.items[id].Attributes) || one != "" && id != one {
				continue
			}
			// The index says what the latest release provides, so a library that does not
			// provide the name is not downloaded. A repository that does not say has its
			// releases read newest first, stopping at an item that does not provide the name.
			if p := s.items[id].Provides; len(p) > 0 &&
				!slices.ContainsFunc(p, func(p Provide) bool { return p.ID == n.ID && p.Lang == lang }) {
				continue
			}
			for _, rel := range r.releases(s, id, "") {
				step, err := r.c.fetch(s, id, rel)
				if err != nil {
					failed = err
					break
				}
				v, named := r.provides(step.Package.Manifest, n, lang)
				if v != "" {
					if best == nil || newer(v, bestVersion) {
						best, bestVersion = &planned{Step: step, src: s}, v
					}
					break
				}
				if !named {
					break
				}
			}
		}
	}
	if best == nil {
		if failed != nil {
			return Lock{}, failed
		}
		if v := builtInVersion(r.builtIn, n.ID, lang); v != "" {
			why := "no source has one that fits"
			if r.abiMiss != "" {
				why = r.abiMiss
			}
			return Lock{}, coded("missing_library", "%w: library %s %s: this client has %s %s built in, and %s", errMissing, n.ID, n.Version, n.ID, v, why)
		}
		if r.abiMiss != "" {
			return Lock{}, coded("abi_mismatch", "%w: library %s %s: %s", errMissing, n.ID, n.Version, r.abiMiss)
		}
		return Lock{}, coded("missing_library", "%w: library %s %s", errMissing, n.ID, n.Version)
	}
	id := best.Package.Manifest.ID
	if p, ok := r.chosen[id]; ok {
		return Lock{}, coded("conflict", "version conflict on %s: %s chosen, but library %s %s is needed", id, p.Package.Manifest.Version, n.ID, n.Version)
	}
	if err := r.add(best, trail); err != nil {
		return Lock{}, err
	}
	return r.lockOf(best, n, n.ID, lang), nil
}

// entries are the entry points this host could run, in order of preference.
func (r *resolver) entries(m Manifest) []*Entry {
	var out []*Entry
	for i := range m.Entries {
		e := &m.Entries[i]
		meets := !slices.ContainsFunc(e.Requires, func(t string) bool { return !slices.Contains(r.features, t) })
		runs := !slices.ContainsFunc(e.Langs(), func(l string) bool { return !slices.Contains(r.langs, l) })
		if runs && meets && (len(e.For) == 0 || slices.Contains(e.For, r.c.Platform)) {
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b *Entry) int { return a.Priority - b.Priority })
	return out
}

func (r *resolver) add(p *planned, trail []string) error {
	m := p.Package.Manifest
	if slices.Contains(trail, m.ID) {
		return fmt.Errorf("dependency cycle at %s", m.ID)
	}
	if _, ok := r.chosen[m.ID]; ok {
		return nil
	}
	if len(trail) >= rules.Limits.Depth {
		return errors.New("dependencies are too deep")
	}
	trail = append(slices.Clone(trail), m.ID)
	p.deps, p.entry = nil, nil
	// What is required first, so that an optional requirement never decides a version that a
	// required one cannot use (part III, section 7.2, rule 8).
	needs := slices.Clone(m.Requires)
	slices.SortStableFunc(needs, func(a, b Need) int {
		switch {
		case a.Optional == b.Optional:
			return 0
		case a.Optional:
			return 1
		}
		return -1
	})
	for _, n := range needs {
		if n.ID == "" {
			if r.caps != nil && !n.Optional && !r.capability(n) {
				return coded("missing_feature", "%w: this host does not have %s %s", errMissing, n.Capability, n.Version)
			}
			continue
		}
		outs := len(r.out)
		lock, err := r.need(n, trail)
		if errors.Is(err, errMissing) {
			// The requirer may name alternates it accepts; nothing else stands in.
			for _, alt := range n.Accepts {
				r.drop(outs)
				a := n
				a.ID = alt
				if lock, err = r.need(a, trail); err == nil {
					break
				}
			}
		}
		if err != nil {
			var code *codeError
			if n.Optional && (errors.Is(err, errMissing) || errors.As(err, &code) && code.code == "conflict") {
				r.drop(outs)
				r.unmet = append(r.unmet, fmt.Sprintf("%s: optional dependency %s %s is not met: %v", m.ID, n.ID, n.Version, err))
				continue
			}
			return err
		}
		p.deps = append(p.deps, lock)
	}
	// Exactly one entry runs: the first by preference whose libraries resolve.
	var failed error
	for _, e := range r.entries(m) {
		outs, deps := len(r.out), len(p.deps)
		failed = nil
		for _, n := range e.Libraries {
			if builtInMeets(r.builtIn, n, e.Lang) {
				continue // the program carries it: nothing to install
			}
			lock, err := r.library(n, e.Lang, p, trail)
			if err != nil {
				if n.Optional && errors.Is(err, errMissing) {
					continue
				}
				failed = err
				break
			}
			p.deps = append(p.deps, lock)
		}
		if failed == nil {
			p.entry = e
			break
		}
		if !errors.Is(failed, errMissing) {
			return failed
		}
		for _, q := range r.out[outs:] {
			delete(r.chosen, q.Package.Manifest.ID)
		}
		r.out, p.deps = r.out[:outs], p.deps[:deps]
	}
	if failed != nil {
		return failed
	}
	if err := r.oneLine(p); err != nil {
		return err
	}
	r.chosen[m.ID] = p
	r.out = append(r.out, p)
	return nil
}

// drop forgets what was planned after the first n steps.
func (r *resolver) drop(n int) {
	for _, q := range r.out[n:] {
		delete(r.chosen, q.Package.Manifest.ID)
	}
	r.out = r.out[:n]
}

func (r *resolver) capability(n Need) bool {
	if v, ok := r.caps[n.Capability]; ok && InRange(core(v), n.Version) {
		return true
	}
	supplies := func(m Manifest) bool {
		return slices.ContainsFunc(m.Provides, func(p Provide) bool { return p.Capability == n.Capability && InRange(p.Version, n.Version) })
	}
	return slices.ContainsFunc(r.out, func(p *planned) bool { return supplies(p.Package.Manifest) }) ||
		slices.ContainsFunc(r.installed, func(h have) bool { return r.usable(h) && supplies(h.man) })
}
