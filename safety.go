package gmcpkg

// Never lose by accident (document 07, section 3B): data is deleted only after the removal is
// recorded, old data is kept until its replacement is complete, and state.json has a copy.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// leaf is where one record's data, values and snapshots live below data/<world>/,
// settings/ and previous/.
func leaf(r Installed) string { return idDir(r.ID) + r.Space }

// undo takes back a run of file moves, last first.
type undo []func()

func (u *undo) run() {
	for i := len(*u) - 1; i >= 0; i-- {
		(*u)[i]()
	}
	*u = nil
}

func (u *undo) rename(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		return err
	}
	*u = append(*u, func() { _ = os.Rename(to, from) })
	return nil
}

// holdsFiles reports whether anything but empty folders is there.
func holdsFiles(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil && !errors.Is(err, fs.ErrNotExist) || err == nil && !d.IsDir() {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

// aside is a fresh folder for data something else is taking the place of. It is listed with
// the leftover data and goes only when purged.
func (m *Manager) aside() (string, error) {
	if err := os.MkdirAll(m.path("replaced"), 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(m.path("replaced"), m.cfg.Now().UTC().Format("20060102T150405Z")+"-*")
}

// updateThen records a change and then, still holding the lock, does what must only happen
// once it is recorded.
func (m *Manager) updateThen(fn, then func(*disk) error) error {
	return m.locked(func() error {
		d, err := m.load()
		if err != nil {
			return err
		}
		if err := fn(d); err != nil {
			return err
		}
		if err := m.save(d); err != nil {
			return err
		}
		return then(d)
	})
}

// Snapshots: a record's data as it was before an update, one folder per world, named after
// the release it belongs to so that a failed update never touches the one already there.

func (m *Manager) snapshotPath(world, leaf, manifest string) string {
	return m.path("previous", leaf, worldDir(world)+"@"+Hash([]byte(manifest))[:16])
}

// snapshotOf finds the snapshot for going back to a release; earlier versions of this
// library named it after the world alone.
func (m *Manager) snapshotOf(world, leaf, manifest string) string {
	for _, p := range []string{m.snapshotPath(world, leaf, manifest), m.path("previous", leaf, worldDir(world))} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// pruneSnapshots drops a record's snapshots other than the one for keep.
func (m *Manager) pruneSnapshots(world, leaf, keep string) {
	all, _ := filepath.Glob(m.path("previous", leaf, worldDir(world)+"@*"))
	all = append(all, m.path("previous", leaf, worldDir(world)))
	for _, p := range all {
		if keep == "" || p != m.snapshotPath(world, leaf, keep) {
			_ = os.RemoveAll(p)
		}
	}
}

// snapshotData remembers the data of the record being replaced. Callers hold the lock.
func (m *Manager) snapshotData(d *disk, old Installed) error {
	if err := os.MkdirAll(m.path("tmp"), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.path("tmp"), "s-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, dir := range m.covered(d, old) {
		if err := copyTree(dir, filepath.Join(tmp, "s", worldOf(dir))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("keeping %s's data for going back: %w", old.ID, err)
		}
	}
	// The folder exists even when there is no data yet.
	if err := os.MkdirAll(filepath.Join(tmp, "s"), 0o700); err != nil {
		return err
	}
	at := m.snapshotPath(old.World, leaf(old), old.Manifest)
	if err := os.RemoveAll(at); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
		return err
	}
	return os.Rename(filepath.Join(tmp, "s"), at)
}

// restoreData puts the data back as the snapshot at has it. Only the worlds in the snapshot
// change; what it takes the place of is kept aside. Callers hold the lock, and undo u if what
// follows fails.
func (m *Manager) restoreData(d *disk, rec Installed, at string, u *undo) error {
	worlds, err := os.ReadDir(at)
	if err != nil {
		return err
	}
	own := m.ownWorlds(d, rec)
	if err := os.MkdirAll(m.path("tmp"), 0o700); err != nil {
		return err
	}
	var old string
	for _, w := range worlds {
		if own[w.Name()] {
			continue // that world has its own copy, with its own data
		}
		tmp, err := os.MkdirTemp(m.path("tmp"), "r-*")
		if err != nil {
			return err
		}
		if err := copyTree(filepath.Join(at, w.Name()), filepath.Join(tmp, "d")); err != nil {
			return err
		}
		dir := m.path("data", w.Name(), leaf(rec))
		if _, err := os.Lstat(dir); err == nil {
			if old == "" {
				if old, err = m.aside(); err != nil {
					return err
				}
			}
			if err := u.rename(dir, filepath.Join(old, w.Name(), leaf(rec))); err != nil {
				return err
			}
		}
		if err := u.rename(filepath.Join(tmp, "d"), dir); err != nil {
			return err
		}
	}
	return nil
}

// ownWorlds are the world folders a shared record leaves to a world's own copy.
func (m *Manager) ownWorlds(d *disk, rec Installed) map[string]bool {
	own := map[string]bool{}
	if rec.World == "" {
		for _, r := range d.Installed {
			if r.World != "" && leaf(*r) == leaf(rec) {
				own[worldDir(r.World)] = true
			}
		}
	}
	return own
}

// RollbackLoss lists the worlds ("" is client-wide use) whose stored data Revert would
// replace with the data from before the update, unless it is told to keep storage. A host
// shows this and asks before rolling back.
func (m *Manager) RollbackLoss(world, id string) ([]string, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	r, err := d.find(world, id)
	if err != nil {
		return nil, err
	}
	if r.Previous == nil {
		return nil, fmt.Errorf("%s has no previous version", id)
	}
	names := map[string]string{"_global": "", worldDir(world): world}
	for w := range r.Worlds {
		names[worldDir(w)] = w
	}
	if r.World != "" {
		names[worldDir(r.World)] = r.World
	}
	var out []string
	at := m.snapshotOf(r.World, leaf(*r), r.Previous.Manifest)
	if at == "" {
		return nil, nil
	}
	worlds, err := os.ReadDir(at)
	if err != nil {
		return nil, err
	}
	for _, w := range worlds {
		dir := m.path("data", w.Name(), leaf(*r))
		now, err1 := TreeHash(dir)
		then, err2 := TreeHash(filepath.Join(at, w.Name()))
		if errors.Is(err1, fs.ErrNotExist) || !holdsFiles(dir) || err1 == nil && err2 == nil && now == then {
			continue
		}
		name, ok := names[w.Name()]
		if !ok {
			name = w.Name()
		}
		out = append(out, name)
	}
	return out, nil
}

// removeData deletes what a removed record kept, after the removal is recorded in d.
func (m *Manager) removeData(d *disk, gone Installed) error {
	at := leaf(gone)
	m.pruneSnapshots(gone.World, at, "")
	others, shared := false, false
	for _, r := range d.Installed {
		if leaf(*r) == at {
			others, shared = true, shared || r.World == ""
		}
	}
	switch {
	case !others:
		for _, dir := range append(m.dataDirs(at), m.path("previous", at)) {
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
		}
		if err := os.Remove(m.valuesPath(at)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	case gone.World == "" || shared:
		// Worlds with their own copy may share these; and a shared copy goes on using the
		// data of a world whose own copy is removed.
		return nil
	}
	if err := os.RemoveAll(m.path("data", worldDir(gone.World), at)); err != nil {
		return err
	}
	v, err := readValues(m.valuesPath(at))
	if err != nil {
		return err
	}
	delete(v.Worlds, gone.World)
	return writeValues(m.valuesPath(at), v)
}

// sweep removes temporary files a killed process left, once old enough to be nobody's.
func (m *Manager) sweep() {
	for _, pattern := range []string{".tmp-*", "cache/*/.tmp-*", "settings/*/.tmp-*", "data/*/*/*/.tmp-*"} {
		files, _ := filepath.Glob(m.path(filepath.FromSlash(pattern)))
		for _, f := range files {
			if st, err := os.Lstat(f); err == nil && st.Mode().IsRegular() && time.Since(st.ModTime()) > time.Hour {
				_ = os.Remove(f)
			}
		}
	}
}

// ownerName is a folder name the store can have had for an owner before ids had a kind.
var ownerName = regexp.MustCompile(`^` + namePart + `$`)

// members are the JSON member names of a struct.
func members(v any) map[string]bool {
	out := map[string]bool{}
	t := reflect.TypeOf(v)
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		out[name] = true
	}
	return out
}

// keepUnknown carries members of the state as it was into the new one when this version of
// the library does not know them: a newer program may share the folder.
func keepUnknown(now, was []byte) ([]byte, error) {
	type object = map[string]json.RawMessage
	var o, n object
	if json.Unmarshal(was, &o) != nil {
		return now, nil
	}
	if err := json.Unmarshal(now, &n); err != nil {
		return nil, err
	}
	changed := false
	carry := func(into, from object, mine map[string]bool) {
		for k, v := range from {
			if !mine[k] {
				into[k], changed = v, true
			}
		}
	}
	carry(n, o, members(disk{}))
	var or, nr map[string]object
	if json.Unmarshal(o["installed"], &or) == nil && json.Unmarshal(n["installed"], &nr) == nil {
		mine := members(Installed{})
		inner := false
		for key, rec := range nr {
			before := changed
			changed = false
			if rec != nil {
				carry(rec, or[key], mine)
			}
			inner, changed = inner || changed, before
		}
		if inner {
			b, err := json.Marshal(nr)
			if err != nil {
				return nil, err
			}
			n["installed"], changed = b, true
		}
	}
	if !changed {
		return now, nil
	}
	return json.MarshalIndent(n, "", " ")
}

// upgradedIn is the client release that moved package ids to <kind>/<owner>/<package>: a folder last
// written by an older one, or never marked, is upgraded.
const upgradedIn = "0.4.7.0"

var releaseRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-[a-z]+\.(\d+))?`)

// appVersion is a release as the folder records it: "0.4.7-beta.1" is "0.4.7.1". "" when v is no release.
func appVersion(v string) string {
	p := releaseRe.FindStringSubmatch(v)
	if p == nil {
		return ""
	}
	if p[4] == "" {
		p[4] = "0"
	}
	return strings.Join(p[1:], ".")
}

// versionBefore compares two recorded versions, part by part as numbers. No version is before any.
func versionBefore(a, b string) bool {
	parts := func(v string) (out []int) {
		for _, s := range strings.Split(v, ".") {
			n, _ := strconv.Atoi(s)
			out = append(out, n)
		}
		return out
	}
	return slices.Compare(parts(a), parts(b)) < 0
}

// upgrade brings a folder an older client wrote up to date, once: what is recorded under old ids is
// wiped, with its files, and the folder is marked with this client's version. Data and settings stay.
func (m *Manager) upgrade(was *disk) error {
	if appVersion(m.cfg.AppVersion) == "" || !versionBefore(was.AppVersion, upgradedIn) {
		return nil
	}
	if _, err := os.Stat(m.path("state.json")); errors.Is(err, fs.ErrNotExist) {
		return nil // a new folder: its first save marks it
	}
	var dropped []string
	if err := m.update(func(d *disk) error {
		dropped = d.dropPreKind()
		return nil
	}); err != nil {
		return err
	}
	m.upgraded = true
	for _, id := range dropped {
		if owner, _, _ := strings.Cut(id, "/"); ownerName.MatchString(owner) {
			if err := os.RemoveAll(m.path("store", owner)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Upgraded reports that opening the folder upgraded it, for a client with more of its own to clean up.
func (m *Manager) Upgraded() bool { return m.upgraded }

// dropPreKind takes out everything recorded under an id from before ids had a kind (owner/name): it
// names nothing that can be loaded or updated now. It returns those ids.
func (d *disk) dropPreKind() []string {
	found := map[string]bool{}
	old := func(id string) bool {
		if preKindID(id) {
			found[id] = true
			return true
		}
		return false
	}
	maps.DeleteFunc(d.Installed, func(_ string, r *Installed) bool { return r != nil && old(r.ID) })
	maps.DeleteFunc(d.Spaces, func(id string, _ map[string]string) bool { return old(id) })
	maps.DeleteFunc(d.Files, func(id, _ string) bool { return old(id) })
	maps.DeleteFunc(d.Grants, func(key string, _ map[string]bool) bool {
		parts := strings.Split(key, "\x00")
		return len(parts) == 3 && old(parts[1])
	})
	return slices.Sorted(maps.Keys(found))
}

// preKindID reports an id from before ids had a kind (owner/name). Ids starting with "_" are the
// host's own packages (HostID) and are not that.
func preKindID(id string) bool { return !idRe.MatchString(id) && !strings.HasPrefix(id, "_") }

func parseState(b []byte) (*disk, error) {
	d := &disk{}
	if err := json.Unmarshal(b, d); err != nil {
		return nil, fmt.Errorf("state.json is damaged: %w", err)
	}
	if d.Format != 1 {
		return nil, fmt.Errorf("state.json has unknown format %d", d.Format)
	}
	d.init()
	return d, nil
}

// RestoreState puts back the copy of state.json kept from before its last change, for a data
// folder OpenManager cannot read. The unreadable file is kept as state.json.damaged. What a
// readable state learned about revocations and sequences is not forgotten.
func RestoreState(dir string) error {
	m := &Manager{cfg: Config{Dir: dir, Now: time.Now}}
	return m.locked(func() error {
		b, err := os.ReadFile(m.path("state.json.bak"))
		if err != nil {
			return fmt.Errorf("there is no earlier copy: %w", err)
		}
		back, err := parseState(b)
		if err != nil {
			return fmt.Errorf("the earlier copy is damaged too: %w", err)
		}
		cur, err := os.ReadFile(m.path("state.json"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if now, err := parseState(cur); err == nil {
			mergeState(&back.Client, cloneState(back.Client), now.Client)
			if b, err = json.MarshalIndent(back, "", " "); err != nil {
				return err
			}
		}
		if cur != nil {
			name := "state.json.replaced"
			if _, err := parseState(cur); err != nil {
				name = "state.json.damaged"
			}
			if err := writeFileAtomic(m.path(name), cur, 0o600); err != nil {
				return err
			}
		}
		return writeFileAtomic(m.path("state.json"), b, 0o600)
	})
}
