package gmcpkg

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Cache keeps verified downloads by hash, apart for each origin (document 07, section 4).
// What it returns is checked again by whoever asks, so a damaged entry is only a miss.
type Cache struct{ Dir string }

func (c *Cache) path(origin, sha string) (string, bool) {
	if c == nil || c.Dir == "" || len(sha) != 64 || !goodName(sha) {
		return "", false
	}
	return filepath.Join(c.Dir, Hash([]byte(origin))[:32], sha), true
}

func (c *Cache) get(origin, sha string) ([]byte, bool) {
	p, ok := c.path(origin, sha)
	if !ok {
		return nil, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	now := time.Now()
	_ = os.Chtimes(p, now, now)
	return b, true
}

// put is best effort: a cache that cannot be written costs a download.
func (c *Cache) put(origin, sha string, b []byte) {
	if p, ok := c.path(origin, sha); ok {
		_ = writeFileAtomic(p, b, 0o600)
	}
}

func (c *Cache) drop(origin, sha string) {
	if p, ok := c.path(origin, sha); ok {
		_ = os.Remove(p)
	}
}

// Prune removes the least recently used entries until the cache is within limit bytes.
// Installed packages keep their own copies, so nothing running is affected.
func (c *Cache) Prune(limit int64) error {
	type entry struct {
		path string
		size int64
		used time.Time
	}
	var all []entry
	var total int64
	err := filepath.WalkDir(c.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			all = append(all, entry{p, info.Size(), info.ModTime()})
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		return err
	}
	slices.SortFunc(all, func(p, q entry) int { return p.used.Compare(q.used) })
	for _, e := range all {
		if total <= limit {
			break
		}
		if err := os.Remove(e.path); err != nil {
			return err
		}
		total -= e.size
	}
	return nil
}
