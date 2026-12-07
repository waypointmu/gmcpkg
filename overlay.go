package gmcpkg

// Per-world package data over the shared, read-only installed files: copy on write. Reads
// fall through to the installed files; writes go to the world's own folder; deleting an
// installed file records a marker there. Two worlds share one installed copy and never see
// each other's writes, and ResetData gives the package its own files back.
//
// Markers follow the OCI image layer convention: ".wh.<name>" hides <name> below, and
// ".wh..wh..opq" in a folder hides everything below it there.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	whiteout = ".wh."
	opaque   = ".wh..wh..opq"
)

// Overlay is one package's files as it sees them in one world. A host with its own file layer
// may use Lower and Upper directly. It implements fs.FS and fs.ReadDirFS.
type Overlay struct {
	Lower string // the installed files, never written
	Upper string // the world's writes
}

// Overlay opens a package's view in a world, verifying the installed files first.
func (m *Manager) Overlay(world, id string) (*Overlay, error) {
	l, err := m.Load(world, id)
	if err != nil {
		return nil, err
	}
	s, err := m.Storage(world, l.Record.ID)
	if err != nil {
		return nil, err
	}
	o := &Overlay{Lower: l.Dir, Upper: filepath.Join(s.Dir, "files")}
	if st, err := os.Stat(o.Lower); err != nil || !st.IsDir() {
		// A linked single file has no folder; its neighbours are the player's, not its own.
		return nil, fmt.Errorf("%s has no folder of files", id)
	}
	return o, os.MkdirAll(o.Upper, 0o700)
}

func overlayName(op, name string) error {
	if !fs.ValidPath(name) || !filepath.IsLocal(filepath.FromSlash(name)) && name != "." ||
		slices.ContainsFunc(strings.Split(name, "/"), func(s string) bool { return strings.HasPrefix(s, whiteout) }) {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	return nil
}

// inRoot runs fn on a folder that cannot be left, even through a link inside it.
func inRoot(dir string, fn func(*os.Root) error) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return fn(r)
}

func lstat(dir, name string) (info fs.FileInfo, err error) {
	err = inRoot(dir, func(r *os.Root) error {
		info, err = r.Lstat(filepath.FromSlash(name))
		return err
	})
	return info, err
}

// lowerShows reports whether the installed files at name are still seen.
func (o *Overlay) lowerShows(name string) bool {
	if name == "." {
		return true
	}
	at := "."
	for _, part := range strings.Split(name, "/") {
		if _, err := lstat(o.Upper, path.Join(at, whiteout+part)); err == nil {
			return false
		}
		if _, err := lstat(o.Upper, path.Join(at, opaque)); err == nil {
			return false
		}
		at = path.Join(at, part)
		if st, err := lstat(o.Upper, at); err == nil && !st.IsDir() && at != name {
			return false // a file replaced the folder
		}
	}
	return true
}

// where is the folder that holds name as seen, or "".
func (o *Overlay) where(name string) (string, fs.FileInfo) {
	if st, err := lstat(o.Upper, name); err == nil {
		return o.Upper, st
	}
	if o.lowerShows(name) {
		if st, err := lstat(o.Lower, name); err == nil {
			return o.Lower, st
		}
	}
	return "", nil
}

// Path is the file to read for name.
func (o *Overlay) Path(name string) (string, error) {
	if err := overlayName("open", name); err != nil {
		return "", err
	}
	dir, st := o.where(name)
	if dir == "" || !st.IsDir() && !st.Mode().IsRegular() {
		return "", &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return filepath.Join(dir, filepath.FromSlash(name)), nil
}

// Stat describes name.
func (o *Overlay) Stat(name string) (fs.FileInfo, error) {
	p, err := o.Path(name)
	if err != nil {
		return nil, err
	}
	return os.Lstat(p)
}

type overlayDir struct {
	info    fs.FileInfo
	entries []fs.DirEntry
}

func (d *overlayDir) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *overlayDir) Read([]byte) (int, error)   { return 0, errors.New("is a directory") }
func (d *overlayDir) Close() error               { return nil }
func (d *overlayDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		out := d.entries
		d.entries = nil
		return out, nil
	}
	if len(d.entries) == 0 {
		return nil, io.EOF
	}
	n = min(n, len(d.entries))
	out := d.entries[:n]
	d.entries = d.entries[n:]
	return out, nil
}

// Open implements fs.FS.
func (o *Overlay) Open(name string) (fs.File, error) {
	p, err := o.Path(name)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		entries, err := o.ReadDir(name)
		return &overlayDir{st, entries}, err
	}
	return os.Open(p)
}

// ReadDir lists a folder as seen.
func (o *Overlay) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := overlayName("readdir", name); err != nil {
		return nil, err
	}
	dir, st := o.where(name)
	if dir == "" || !st.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	seen := map[string]bool{}
	var out []fs.DirEntry
	hidden := false
	if upper, err := os.ReadDir(filepath.Join(o.Upper, filepath.FromSlash(name))); err == nil {
		for _, e := range upper {
			switch n := e.Name(); {
			case n == opaque:
				hidden = true
			case strings.HasPrefix(n, whiteout):
				seen[strings.TrimPrefix(n, whiteout)] = true
			default:
				seen[n] = true
				out = append(out, e)
			}
		}
	}
	if !hidden && o.lowerShows(name) {
		lower, err := os.ReadDir(filepath.Join(o.Lower, filepath.FromSlash(name)))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for _, e := range lower {
			if !seen[e.Name()] && !strings.HasPrefix(e.Name(), whiteout) {
				out = append(out, e)
			}
		}
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// Mkdir makes a folder, and any above it, in the world's data.
func (o *Overlay) Mkdir(name string) error {
	if err := overlayName("mkdir", name); err != nil {
		return err
	}
	if name == "." {
		return nil
	}
	return inRoot(o.Upper, func(r *os.Root) error {
		at := "."
		for _, part := range strings.Split(name, "/") {
			marker := filepath.FromSlash(path.Join(at, whiteout+part))
			at = path.Join(at, part)
			removed := false
			if _, err := r.Lstat(marker); err == nil {
				removed = true
			}
			if err := r.Mkdir(filepath.FromSlash(at), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			if removed {
				// What was removed stays removed: the new folder starts empty.
				if err := r.WriteFile(filepath.FromSlash(path.Join(at, opaque)), nil, 0o600); err != nil {
					return err
				}
				if err := r.Remove(marker); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// WritePath prepares name for writing in place and returns the path to write: an installed
// file is copied into the world's data first.
func (o *Overlay) WritePath(name string) (string, error) {
	if err := overlayName("write", name); err != nil || name == "." {
		return "", &fs.PathError{Op: "write", Path: name, Err: fs.ErrInvalid}
	}
	dir, st := o.where(name)
	if dir != "" && !st.Mode().IsRegular() {
		return "", &fs.PathError{Op: "write", Path: name, Err: errors.New("not a file")}
	}
	var old []byte
	if dir == o.Lower {
		if err := inRoot(o.Lower, func(r *os.Root) (err error) {
			old, err = r.ReadFile(filepath.FromSlash(name))
			return err
		}); err != nil {
			return "", err
		}
	}
	if err := o.Mkdir(path.Dir(name)); err != nil {
		return "", err
	}
	err := inRoot(o.Upper, func(r *os.Root) error {
		if err := r.Remove(filepath.FromSlash(path.Join(path.Dir(name), whiteout+path.Base(name)))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if dir == o.Lower {
			return r.WriteFile(filepath.FromSlash(name), old, 0o600)
		}
		return nil
	})
	return filepath.Join(o.Upper, filepath.FromSlash(name)), err
}

// WriteFile replaces a file's contents in this world.
func (o *Overlay) WriteFile(name string, b []byte) error {
	if _, err := o.WritePath(name); err != nil {
		return err
	}
	return inRoot(o.Upper, func(r *os.Root) error { return r.WriteFile(filepath.FromSlash(name), b, 0o600) })
}

// RemoveAll removes a file or folder in this world only.
func (o *Overlay) RemoveAll(name string) error {
	if err := overlayName("remove", name); err != nil || name == "." {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrInvalid}
	}
	below := false
	if o.lowerShows(name) {
		_, err := lstat(o.Lower, name)
		below = err == nil
	}
	if err := inRoot(o.Upper, func(r *os.Root) error { return r.RemoveAll(filepath.FromSlash(name)) }); err != nil {
		return err
	}
	if !below {
		return nil
	}
	if err := o.Mkdir(path.Dir(name)); err != nil {
		return err
	}
	return inRoot(o.Upper, func(r *os.Root) error {
		return r.WriteFile(filepath.FromSlash(path.Join(path.Dir(name), whiteout+path.Base(name))), nil, 0o600)
	})
}
