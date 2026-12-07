package gmcpkg

// What fits this installation (document 08, section 3B): the host says which kinds it
// accepts; a package says where it runs and what it needs. A package manager offers only
// what passes both.

import (
	"errors"
	"slices"
	"strings"
)

// ErrNotForThisClient marks a package this host does not take.
var ErrNotForThisClient = errors.New("not_for_this_client")

// GMCPPlusCapability is how a host says it speaks GMCP+: Config.Capabilities maps it to the
// edition. Without it a "gnext" target does not fit.
const GMCPPlusCapability = "protocol:gmcp-plus"

// defaultAccepts is the standard's starting declaration for a platform. For a platform it
// does not name, only the kinds that can declare nothing are taken: read-only content.
func defaultAccepts(platform string) []string {
	if a, ok := rules.DefaultAccepts[platform]; ok {
		return a
	}
	out := []string{}
	for _, name := range sortedKeys(rules.Kinds) {
		if k := rules.Kinds[name]; k == (kindRule{Scope: k.Scope}) {
			out = append(out, name)
		}
	}
	return out
}

// self is the host as targets see it.
func (m *Manager) self() *Client {
	return &Client{Platform: m.cfg.Platform, Version: m.cfg.Version, GMCPPlus: m.cfg.Capabilities[GMCPPlusCapability], Layers: m.cfg.Layers}
}

// cannotRun says why none of a listed item's code forms runs here (document 08, section 3B,
// rule 2). Such a package is left out of lists; asked for by id or file, its data installs.
func (m *Manager) cannotRun(languages []string) string {
	if len(languages) == 0 || slices.ContainsFunc(languages, func(l string) bool { return slices.Contains(m.cfg.Languages, l) }) {
		return ""
	}
	return "not_implemented: written in " + strings.Join(languages, ", ") + ", which this client does not run"
}

// accepts reports whether the host takes a kind, or that role of it.
func (m *Manager) accepts(kind string, attributes map[string]any) bool {
	role := RoleOf(kind, attributes)
	return slices.ContainsFunc(m.cfg.Accepts, func(a string) bool {
		return a == "*" || a == kind || role != "" && a == kind+"/"+role
	})
}

func (m *Manager) notAccepted(kind string, attributes map[string]any) string {
	if m.accepts(kind, attributes) {
		return ""
	}
	if role := RoleOf(kind, attributes); role != "" {
		kind += "/" + role
	}
	return "this client does not take " + kind + " packages"
}

// unobtainable says what a release needs that the host neither has nor can get.
func (m *Manager) unobtainable(r *resolver, requires []Need) string {
	for _, n := range requires {
		if n.Optional {
			continue
		}
		if n.ID == "" {
			if !r.capability(n) {
				return "needs " + n.Capability + " " + n.Version
			}
			continue
		}
		ids := append([]string{n.ID}, n.Accepts...)
		have := slices.ContainsFunc(r.installed, func(h have) bool { return slices.Contains(ids, h.rec.ID) })
		listed := slices.ContainsFunc(r.c.sources, func(s *Source) bool {
			return slices.ContainsFunc(ids, func(id string) bool { return len(s.releases[id]) > 0 })
		})
		if !have && !listed {
			return "needs " + n.ID + ", which no source has"
		}
	}
	return ""
}

// listingFit finds the newest release of a listed item that fits, or says why none does.
func (m *Manager) listingFit(r *resolver, s *Source, it indexItem) (version, why string) {
	if why := m.notAccepted(it.Kind, it.Attributes); why != "" {
		return "", why
	}
	if why := m.cannotRun(it.Languages); why != "" {
		return "", why
	}
	why = "no release is for this platform, version and features"
	for _, rel := range r.releases(s, it.ID, "") {
		if missing := m.unobtainable(r, rel.Requires); missing != "" {
			why = missing
			continue
		}
		return rel.Version, ""
	}
	return "", why
}

// markUnfit sets Unfit on records this client has no use for: something installed by another
// program sharing the folder, or before the host changed. A dependency follows what needs it.
func (m *Manager) markUnfit(d *disk) {
	r := &resolver{c: m.self(), features: m.cfg.Features}
	own := map[string]string{}
	for key, rec := range d.Installed {
		switch {
		case !r.fits(rec.Targets):
			own[key] = "not for this platform, version or features"
		case rec.Explicit:
			own[key] = m.notAccepted(rec.Kind, rec.Attributes)
		}
	}
	used := map[string]bool{}
	var use func(key string)
	use = func(key string) {
		if rec := d.Installed[key]; rec != nil && !used[key] {
			used[key] = true
			for _, l := range rec.Requires {
				use(recordKey(l.World, l.ID))
			}
		}
	}
	for key, rec := range d.Installed {
		if rec.Explicit && own[key] == "" {
			use(key)
		}
	}
	for key, rec := range d.Installed {
		rec.Unfit = own[key]
		if !rec.Explicit && !used[key] && rec.Unfit == "" {
			rec.Unfit = "nothing this client takes needs it"
		}
	}
}
