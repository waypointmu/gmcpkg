package gmcpkg

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// writeFileAtomic replaces a file so that a reader, or a crash, sees the old or the new one.
func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails harmlessly after the rename
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return nil
}

// readLocal reads a regular file of at most max bytes that the player named.
func readLocal(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file: " + path)
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err == nil && len(b) > max {
		err = fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return b, err
}

// hashFile hashes a file without holding it.
func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// copyTree copies a folder's regular files into dst; links and special files are skipped.
// The copies are writable by the owner.
func copyTree(src, dst string) error {
	if _, err := os.Stat(src); err != nil {
		return err
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		return err
	})
}

// clip shortens text to at most max characters.
func clip(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max])
	}
	return s
}

var plainDirRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

var hostDirRe = regexp.MustCompile(`^_[a-z][a-z-]{0,23}$`)

// dirName makes a folder name for an id part or a world: itself when every file system takes
// it, else a hash, which no plain name can equal because it starts with "_".
func dirName(s string) string {
	stem, _, _ := strings.Cut(s, ".")
	reserved := stem == "con" || stem == "nul" || stem == "aux" || stem == "prn" ||
		(len(stem) == 4 && (strings.HasPrefix(stem, "com") || strings.HasPrefix(stem, "lpt")))
	// The namespaces of host packages (HostID) keep their names; a hashed name is longer.
	if hostDirRe.MatchString(s) || plainDirRe.MatchString(s) && !strings.HasSuffix(s, ".") && !reserved {
		return s
	}
	return "_" + Hash([]byte(s))[:32]
}

// idDir is always two folders deep: the publisher, then the package. "+" is in no name, so "<kind>+<owner>" stands for
// one publisher only. A host package's id has two parts.
func idDir(id string) string {
	parts := strings.SplitN(id, "/", 3)
	if len(parts) == 3 {
		return filepath.Join(parts[0]+"+"+dirName(parts[1]), dirName(parts[2]))
	}
	ns, name, _ := strings.Cut(id, "/")
	return filepath.Join(dirName(ns), dirName(name))
}
