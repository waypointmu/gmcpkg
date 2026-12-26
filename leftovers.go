package gmcpkg

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func size(dir string) (n int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if st, err := d.Info(); err == nil {
				n += st.Size()
			}
		}
		return nil
	})
	return n
}

// Leftovers lists stored data and setting values that no installed package uses.
func (m *Manager) Leftovers() ([]Leftover, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, r := range d.Installed {
		used[leaf(*r)] = true
	}
	// Folder names do not always spell the id: match them against the ids ever seen.
	names := map[string]string{}
	for id := range d.Spaces {
		names[idDir(id)] = id
	}
	for _, r := range d.Installed {
		names[idDir(r.ID)] = r.ID
	}
	id := func(at string) string {
		plain, _, _ := strings.Cut(at, "~")
		if id, ok := names[plain]; ok {
			return id
		}
		return strings.ReplaceAll(filepath.ToSlash(plain), "+", "/")
	}
	out := []Leftover{}
	add := func(pattern string, fn func(rel string) (Leftover, bool)) error {
		found, err := filepath.Glob(m.path(filepath.FromSlash(pattern)))
		for _, p := range found {
			rel, err := filepath.Rel(m.cfg.Dir, p)
			if err != nil {
				return err
			}
			if l, ok := fn(rel); ok {
				l.Path, l.Bytes = filepath.ToSlash(rel), size(p)
				out = append(out, l)
			}
		}
		return err
	}
	err = errors.Join(
		add("data/*/*/*", func(rel string) (Leftover, bool) {
			parts := strings.Split(filepath.ToSlash(rel), "/")
			at := filepath.Join(parts[2], parts[3])
			return Leftover{ID: id(at), World: parts[1]}, !used[at] && holdsFiles(m.path(rel))
		}),
		add("settings/*/*.json", func(rel string) (Leftover, bool) {
			at := strings.TrimSuffix(strings.TrimPrefix(rel, "settings"+string(filepath.Separator)), ".json")
			return Leftover{ID: id(at)}, !used[at]
		}),
		add("replaced/*", func(string) (Leftover, bool) { return Leftover{}, true }),
	)
	return out, err
}

// Purge deletes the leftover data, values and remembered permissions of an id; "" purges
// everything that was set aside. Data an installed package uses is never touched.
func (m *Manager) Purge(id string) error {
	return m.locked(func() error {
		all, err := m.Leftovers()
		if err != nil {
			return err
		}
		for _, l := range all {
			if l.ID == id {
				if err := os.RemoveAll(m.path(filepath.FromSlash(l.Path))); err != nil {
					return err
				}
			}
		}
		if id == "" {
			return nil
		}
		d, err := m.load()
		if err != nil {
			return err
		}
		var gone []Installed
		for space := range d.Spaces[id] {
			if !slices.ContainsFunc(sortedKeys(d.Installed), func(k string) bool { r := d.Installed[k]; return r.ID == id && r.Space == space }) {
				if err := os.RemoveAll(m.path("previous", idDir(id)+space)); err != nil {
					return err
				}
				gone = append(gone, Installed{ID: id, Space: space})
			}
		}
		d.forget(gone)
		return m.save(d)
	})
}
