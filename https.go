package gmcpkg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"strings"
	"time"
)

func checkHTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("not an https address: %s", u.Redacted())
	}
	return u, nil
}

type httpRepo struct {
	ctx      context.Context
	base     *url.URL
	o        HTTPOptions
	deadline time.Time // while its lists are read
}

// HTTPRepo reads a static repository served over HTTPS, for AddRepo. Every read is bounded;
// ctx cancels them.
func HTTPRepo(ctx context.Context, base string, o HTTPOptions) (fs.FS, error) {
	u, err := checkHTTPS(base)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("a repository address has no query or fragment")
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path, u.RawPath = u.Path+"/", ""
	}
	return &httpRepo{ctx: ctx, base: u, o: o}, nil
}

// readMax is the bounded read; names are repository paths, which cannot leave the base.
func (h *httpRepo) readMax(name string, max int) ([]byte, error) {
	if !goodName(name) || !fs.ValidPath(name) {
		return nil, fmt.Errorf("bad path %q", name)
	}
	ctx := h.ctx
	if !h.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, h.deadline)
		defer cancel()
	}
	return fetchURL(ctx, h.o, h.base.String()+name, max)
}

// ReadFile is for repository metadata; archives are read with their own limit.
func (h *httpRepo) ReadFile(name string) ([]byte, error) { return h.readMax(name, maxMetadata) }

func (h *httpRepo) Open(name string) (fs.File, error) {
	b, err := h.ReadFile(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &memFile{bytes.NewReader(b), name, int64(len(b))}, nil
}

type memFile struct {
	*bytes.Reader
	name string
	size int64
}

func (f *memFile) Close() error               { return nil }
func (f *memFile) Stat() (fs.FileInfo, error) { return f, nil }
func (f *memFile) Name() string               { return f.name }
func (f *memFile) Size() int64                { return f.size }
func (f *memFile) Mode() fs.FileMode          { return 0o444 }
func (f *memFile) ModTime() time.Time         { return time.Time{} }
func (f *memFile) IsDir() bool                { return false }
func (f *memFile) Sys() any                   { return nil }

// readBounded reads a repository file of at most max bytes from any source.
func readBounded(files fs.FS, name string, max int) ([]byte, error) {
	if h, ok := files.(interface {
		readMax(string, int) ([]byte, error)
	}); ok {
		return h.readMax(name, max)
	}
	f, err := files.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err == nil && len(b) > max {
		err = fmt.Errorf("%s: larger than %d bytes", name, max)
	}
	return b, err
}
