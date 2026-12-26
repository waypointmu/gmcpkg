package gmcpkg

// Core libraries: a choice a host may make (Config.Core), not part of the standard; see
// docs/waypointmu-client.md. A core library is shipped with the host and seeded from signed
// releases, updated like anything else, cannot be removed or disabled, falls back to the
// previous or the shipped release when one fails, and may be used by every package and by
// the player's own scripts.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// CoreLibrary names a library package the host ships.
type CoreLibrary struct {
	ID string // the package, for example "c/waypointmu/cairn-lua"
	// Line is the compatibility line the host was built against: what a bare require gets
	// unless the player chooses another (SetDefaultLine).
	Line string
}

// ErrCore refuses removing or disabling a core library.
var ErrCore = errors.New("it is a core library of this client")

// originShipped marks what Seed installed.
const originShipped = "shipped"

func (m *Manager) isCore(id string) bool {
	return slices.ContainsFunc(m.cfg.Core, func(c CoreLibrary) bool { return c.ID == id })
}

// builtAgainst is the line the host was built against, for a core library.
func (m *Manager) builtAgainst(id string) string {
	for _, c := range m.cfg.Core {
		if c.ID == id {
			return c.Line
		}
	}
	return ""
}

func (m *Manager) shippedPath(id, line string) string {
	return m.path("shipped", idDir(id), line+".mudcpk")
}

// seedItem reads one shipped release. The host vouches for what it ships, so a signing
// certificate that has expired since still counts; the signature and revocations are checked.
func (m *Manager) seedItem(c *Client, b []byte) (*item, error) {
	pkg, err := openAny(b)
	if err != nil {
		return nil, err
	}
	man := pkg.Manifest
	if !(m.isCore(man.ID) && man.Kind == "library") && !slices.Contains(m.cfg.Shipped, man.ID) {
		return nil, fmt.Errorf("%s is not one of this client's core libraries or shipped packages", man.ID)
	}
	path, err := c.Verify(pkg, &Source{certified: true})
	if err != nil {
		return nil, err
	}
	if path != Sole {
		return nil, fmt.Errorf("%s is not signed by a signer the built-in root certifies", man.ID)
	}
	return &item{planned: &planned{Step: Step{Package: pkg, Archive: b, Path: path}}, origin: originShipped, listed: true, explicit: true}, nil
}

// offline is a session that reads no source.
func (m *Manager) offline() (*session, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	c, err := m.newClient(d)
	if err != nil {
		return nil, err
	}
	return &session{d: d, c: c, before: cloneState(d.Client), roots: slices.Clone(d.Roots), sources: map[string]*Source{}}, nil
}

func (m *Manager) install(s *session, items []*item) ([]Installed, error) {
	p, err := m.planGiven(s, "", "", items, nil, false)
	if err != nil {
		return nil, err
	}
	var a Approval
	for _, c := range p.Plan.Changes {
		if c.Action == ActionRefused {
			return nil, fmt.Errorf("%s: %s", c.ID, c.Error)
		}
		a.Run = append(a.Run, c.ID)
	}
	return p.Commit(a)
}

// Seed installs the signed core library releases that came with the host, without any
// network. A newer version already installed in the same line is never replaced. The host
// calls it at every start, or after it was upgraded; it returns what it installed.
func (m *Manager) Seed(_ context.Context, paths []string) ([]Installed, error) {
	s, err := m.offline()
	if err != nil {
		return nil, err
	}
	var items []*item
	for _, path := range paths {
		b, err := readLocal(path, m.cfg.Limits.archive())
		if err != nil {
			return nil, err
		}
		it, err := m.seedItem(s.c, b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		man := it.Package.Manifest
		// Kept for going back to, whatever is installed now.
		if err := writeFileAtomic(m.shippedPath(man.ID, Line(man.Version)), b, 0o600); err != nil {
			return nil, err
		}
		rec := s.d.Installed[recordKey("", man.ID)]
		if rec != nil && slices.ContainsFunc(rec.copies(), func(c *Installed) bool {
			if Line(c.Version) != Line(man.Version) || newer(man.Version, c.Version) {
				return false
			}
			_, _, err := m.stored(c)
			return err == nil // a broken copy is replaced
		}) {
			continue
		}
		if rec != nil && slices.Contains(rec.Failed, it.Package.SHA) {
			continue
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		return []Installed{}, nil
	}
	return m.install(s, items)
}

// Fallback is for a host whose core library failed to load: it returns to the previous
// release, or failing that to the one the host shipped with. The failed release is not
// offered again by itself.
func (m *Manager) Fallback(id string) (Installed, error) {
	if !m.isCore(id) {
		return Installed{}, fmt.Errorf("%s is not a core library; use Revert", id)
	}
	cur, err := m.Get("", id)
	if err != nil {
		return Installed{}, err
	}
	if cur.Previous != nil {
		if back, err := m.Revert("", id, true); err == nil {
			return back, nil
		}
	}
	s, err := m.offline()
	if err != nil {
		return Installed{}, err
	}
	// The shipped copy of the failed one's line, else of the line the host was built against.
	var shipped *item
	for _, line := range []string{Line(cur.Version), m.builtAgainst(id)} {
		b, err := readLocal(m.shippedPath(id, line), m.cfg.Limits.archive())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return Installed{}, err
		}
		it, err := m.seedItem(s.c, b)
		if err != nil {
			return Installed{}, err
		}
		if it.Package.SHA != cur.Manifest {
			shipped = it
			break
		}
	}
	if shipped == nil {
		return Installed{}, fmt.Errorf("%s %s failed and there is nothing earlier to go back to", id, cur.Version)
	}
	if _, err := m.install(s, []*item{shipped}); err != nil {
		return Installed{}, err
	}
	err = m.update(func(d *disk) error {
		r := d.Installed[recordKey("", id)]
		if r == nil {
			return ErrStale
		}
		r.Failed, r.Previous = append(r.Failed, cur.Manifest), nil
		// The failed copy is out of use.
		r.Kept = slices.DeleteFunc(r.Kept, func(k Installed) bool { return k.Manifest == cur.Manifest })
		if r.Manifest == cur.Manifest {
			for i, k := range r.Kept {
				if k.Manifest == shipped.Package.SHA {
					next := k
					next.Kept = slices.Delete(slices.Clone(r.Kept), i, i+1)
					next.Default, next.Order, next.Worlds, next.Explicit, next.Failed = r.Default, r.Order, r.Worlds, true, r.Failed
					d.Installed[recordKey("", id)] = &next
					break
				}
			}
		}
		d.relock()
		return nil
	})
	if err != nil {
		return Installed{}, err
	}
	if err := m.collect(); err != nil {
		return Installed{}, err
	}
	return m.Get("", id)
}

// coreModules are the core libraries a package may use without declaring them.
func (m *Manager) coreModules(world string, out *Loaded) {
	if len(m.cfg.Core) == 0 || out.Record.Entry == nil {
		return
	}
	lines, err := m.LibraryLines(world)
	if err != nil {
		return
	}
	for _, l := range lines {
		if l.Default && m.isCore(l.ID) && l.Lang == out.Record.Entry.Lang && l.ID != out.Record.ID &&
			!slices.ContainsFunc(out.Libraries, func(have Library) bool { return have.Name == l.Name }) {
			l.Dir = filepath.Clean(l.Dir)
			out.Libraries = append(out.Libraries, l.Library)
		}
	}
}
