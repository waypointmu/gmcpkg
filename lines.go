package gmcpkg

// Library versions side by side (part III, section 7.7): one copy per compatibility line, the
// newest of that line. The record's own fields are the newest line's copy; Kept holds the
// others.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Line is a version's compatibility line: its major version, or "0.<minor>" below 1.0.
func Line(version string) string {
	v, ok := parseVersion(version)
	if !ok {
		return version
	}
	if v.n[0] > 0 {
		return strconv.Itoa(v.n[0])
	}
	return "0." + strconv.Itoa(v.n[1])
}

// Line is the compatibility line a loaded library module belongs to: what require("name@2")
// asks for.
func (l Library) Line() string { return Line(l.Version) }

// lineRange is every later release of a version's line.
func lineRange(version string) string {
	v, ok := parseVersion(version)
	if !ok {
		return version
	}
	next := strconv.Itoa(v.n[0]+1) + ".0.0"
	if v.n[0] == 0 {
		next = "0." + strconv.Itoa(v.n[1]+1) + ".0"
	}
	return ">=" + core(version) + " <" + next
}

// copies are a record's installed versions: itself, and what is kept beside it.
func (r *Installed) copies() []*Installed { return append([]*Installed{r}, pointers(r.Kept)...) }

// pick is the installed copy a lock means: the very one recorded, else the newest of its line
// that serves, else the newest that serves, else the record itself.
func (d *disk) pick(l Lock) *Installed {
	head := d.Installed[recordKey(l.World, l.ID)]
	if head == nil || head.Kind != "library" || len(head.Kept) == 0 {
		return head
	}
	var best, any *Installed
	for _, c := range head.copies() {
		if c.Manifest == l.Manifest {
			return c
		}
		if !satisfies(l, Manifest{Version: c.Version, Provides: c.Provides}) {
			continue
		}
		if Line(c.Version) == Line(l.Version) && (best == nil || newer(c.Version, best.Version)) {
			best = c
		}
		if any == nil || newer(c.Version, any.Version) {
			any = c
		}
	}
	switch {
	case best != nil:
		return best
	case any != nil:
		return any
	}
	return head
}

// survives reports whether a lock still has something to use once man is installed: man
// itself, or for a library a copy of another line.
func survives(rec *Installed, man Manifest, l Lock) bool {
	if satisfies(l, man) {
		return true
	}
	if rec == nil || rec.Kind != "library" {
		return false
	}
	return slices.ContainsFunc(rec.copies(), func(c *Installed) bool {
		return Line(c.Version) != Line(man.Version) && satisfies(l, Manifest{Version: c.Version, Provides: c.Provides})
	})
}

// everyLock calls fn for each requirement anything installed has, now or after a rollback.
func (d *disk) everyLock(fn func(Lock)) {
	for _, head := range d.Installed {
		for _, c := range head.copies() {
			for _, rec := range []*Installed{c, c.Previous} {
				if rec != nil {
					for _, l := range rec.Requires {
						fn(l)
					}
				}
			}
		}
	}
}

// dropLines removes the lines of a dependency library that nothing uses, and returns the
// records whose newest line changed with what was dropped.
func (d *disk) dropLines() map[string][]string {
	used := map[string]bool{}
	d.everyLock(func(l Lock) {
		if c := d.pick(l); c != nil {
			used[recordKey(l.World, l.ID)+"\x00"+c.Manifest] = true
		}
	})
	dropped := map[string][]string{}
	for key, head := range d.Installed {
		if head.Explicit || head.Kind != "library" || len(head.Kept) == 0 {
			continue
		}
		var stay []Installed
		for _, c := range head.copies() {
			if used[key+"\x00"+c.Manifest] {
				one := *c
				one.Kept = nil
				stay = append(stay, one)
			} else {
				dropped[key] = append(dropped[key], c.Manifest)
			}
		}
		if len(stay) == 0 || dropped[key] == nil {
			delete(dropped, key)
			continue
		}
		best := 0
		for i := range stay {
			if newer(stay[i].Version, stay[best].Version) {
				best = i
			}
		}
		next := stay[best]
		next.Kept = slices.Delete(stay, best, best+1)
		next.Default, next.Order, next.Worlds, next.Explicit, next.Pinned = head.Default, head.Order, head.Worlds, head.Explicit, head.Pinned
		next.Disabled, next.DisabledBy, next.Options = head.Disabled, head.DisabledBy, head.Options
		d.Installed[key] = &next
	}
	return dropped
}

// oneLine refuses a package that would load two versions of one library (section 7.7).
func (r *resolver) oneLine(p *planned) error {
	seen := map[string]string{}
	done := map[string]bool{}
	var walk func(locks []Lock) error
	walk = func(locks []Lock) error {
		for _, l := range locks {
			var requires []Lock
			library := l.Library != ""
			if c := r.chosen[l.ID]; c != nil && c.Package.SHA == l.Manifest {
				requires, library = c.deps, library || c.Package.Manifest.Kind == "library"
			} else if i := slices.IndexFunc(r.installed, func(h have) bool { return h.rec.ID == l.ID && h.rec.Manifest == l.Manifest }); i >= 0 {
				requires, library = r.installed[i].rec.Requires, library || r.installed[i].rec.Kind == "library"
			}
			if library {
				name, copy := l.ID, l.ID+" "+Line(l.Version)
				if l.Library != "" {
					name = l.Library + " (" + l.Lang + ")"
				}
				if other, ok := seen[name]; ok && other != copy {
					return coded("conflict", "%s would load two versions of %s: %s and %s", p.Package.Manifest.ID, name, other, copy)
				}
				seen[name] = copy
			}
			if !done[l.ID+l.Manifest] {
				done[l.ID+l.Manifest] = true
				if err := walk(requires); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(p.deps)
}

// LibraryLine is one installed library version a script can ask for.
type LibraryLine struct {
	Library
	Line    string `json:"line"`
	Default bool   `json:"default"` // what a bare name gets
}

// LibraryLines lists what a world's scripts can require: for each library name, language and
// compatibility line, the newest installed version whose code may run.
func (m *Manager) LibraryLines(world string) ([]LibraryLine, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	found := map[string]LibraryLine{}
	for _, h := range visible(d, world) {
		r := h.rec
		if r.Kind != "library" || r.Disabled || r.World == "" && world != "" && d.Installed[recordKey(world, r.ID)] != nil {
			continue
		}
		// Only what any script may use: not a game's or an unverified one.
		if h.world == "" && (strings.HasPrefix(r.Origin, "game:") || strings.HasPrefix(r.Origin, "unverified:")) {
			continue
		}
		pkg, dir, err := m.stored(r)
		if err != nil || m.rights(d, r, pkg, true) != nil {
			continue
		}
		for _, p := range pkg.Manifest.Provides {
			if p.ID == "" || !slices.Contains(m.cfg.Languages, p.Lang) {
				continue
			}
			l := LibraryLine{Library: Library{p.ID, p.Lang, r.ID, p.Version, dir, p.Module}, Line: Line(p.Version)}
			key := p.ID + "\x00" + p.Lang + "\x00" + l.Line
			old, ok := found[key]
			certified := func(id string) bool { h := d.Installed[recordKey("", id)]; return h != nil && h.Path == Sole }
			// A certified library is not shadowed by another of the same name.
			if !ok || certified(l.ID) && !certified(old.ID) || certified(l.ID) == certified(old.ID) && newer(l.Version, old.Version) {
				found[key] = l
			}
		}
	}
	out := []LibraryLine{}
	for _, key := range sortedKeys(found) {
		out = append(out, found[key])
	}
	// The default line: the player's choice, else the host's, else the newest.
	chosen := map[string]int{}
	rank := func(l LibraryLine) int {
		switch {
		case d.Lines[l.Name] == l.Line:
			return 3
		case m.builtAgainst(l.ID) == l.Line:
			return 2
		case d.Installed[recordKey("", l.ID)] != nil && d.Installed[recordKey("", l.ID)].Path == Sole:
			return 1
		}
		return 0
	}
	for i, l := range out {
		key := l.Name + "\x00" + l.Lang
		j, ok := chosen[key]
		if !ok || rank(l) > rank(out[j]) || rank(l) == rank(out[j]) && newer(l.Version, out[j].Version) {
			chosen[key] = i
		}
	}
	for _, i := range chosen {
		out[i].Default = true
	}
	return out, nil
}

// Require resolves what a script wrote: "name" for the default line, "name@2" (or
// "name@0.9") for a line.
func (m *Manager) Require(world, spec, lang string) (Library, error) {
	name, line, named := strings.Cut(spec, "@")
	all, err := m.LibraryLines(world)
	if err != nil {
		return Library{}, err
	}
	for _, l := range all {
		if l.Name == name && l.Lang == lang && (named && l.Line == line || !named && l.Default) {
			return l.Library, nil
		}
	}
	return Library{}, coded("missing_library", "%w: library %s for %s", errMissing, spec, lang)
}

// SetDefaultLine chooses the line a bare require of a library gets; "" forgets the choice.
func (m *Manager) SetDefaultLine(name, line string) error {
	if name == "" {
		return errors.New("a library name is needed")
	}
	return m.update(func(d *disk) error {
		if line == "" {
			delete(d.Lines, name)
			return nil
		}
		if line != Line(line+".0") && line != Line(line+".0.0") {
			return fmt.Errorf("%q is not a compatibility line", line)
		}
		d.Lines[name] = line
		return nil
	})
}
