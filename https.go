package gmcpkg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// HTTPOptions configures fetching over HTTPS.
type HTTPOptions struct {
	Client *http.Client // nil for a default with a timeout; its redirect policy is replaced
	// AllowHosts are other hosts a redirect (or a game's offer) may lead to. The player
	// allows them (document 07, section 1).
	AllowHosts []string
}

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

// fetchURL gets at most max bytes. Every redirect must stay on https and on an allowed host.
func fetchURL(ctx context.Context, o HTTPOptions, raw string, max int) ([]byte, error) {
	u, err := checkHTTPS(raw)
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: 10 * time.Minute}
	if o.Client != nil {
		client = *o.Client
	}
	hosts := append([]string{u.Hostname()}, o.AllowHosts...)
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if r.URL.Scheme != "https" {
			return fmt.Errorf("refused a redirect to %s: not https", r.URL.Redacted())
		}
		if !slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, r.URL.Hostname()) }) {
			return fmt.Errorf("refused a redirect to another host, %s", r.URL.Hostname())
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%s: %w", u.Redacted(), fs.ErrNotExist)
	case res.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s: %s", u.Redacted(), res.Status)
	case res.ContentLength > int64(max):
		return nil, fmt.Errorf("%s: larger than %d bytes", u.Redacted(), max)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", u.Redacted(), max)
	}
	return b, nil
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
