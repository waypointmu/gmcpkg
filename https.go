package gmcpkg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

func checkHTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("not an https address") // the parser's error would carry the whole of it
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("not an https address: %s", safeURL(u))
	}
	return u, nil
}

// safeURL is u as a message may give it: without the user, the query or the fragment, any of which
// may be what lets its holder in (a game's signed link).
func safeURL(u *url.URL) string {
	c := *u
	c.User, c.RawQuery, c.ForceQuery, c.Fragment, c.RawFragment = nil, "", false, "", ""
	return c.String()
}

// githubAssetHosts are where github.com sends a release asset download (the "actions" domains of
// https://api.github.com/meta).
var githubAssetHosts = []string{"release-assets.githubusercontent.com", "objects.githubusercontent.com"}

// redirectHosts are the hosts a fetch of u may end at. What comes back is still checked against its listed hash.
func redirectHosts(u *url.URL, allow []string) []string {
	hosts := append([]string{u.Hostname()}, allow...)
	if strings.EqualFold(u.Host, "github.com") && strings.Contains(u.Path, "/releases/") {
		hosts = append(hosts, githubAssetHosts...)
	}
	return hosts
}

// archiveAddress checks a release's own address against the repository that lists it (part VI, section 6): its own
// origin; a GitHub release asset when the repository is on GitHub; or a host the player allowed. Off its own origin
// the address must also be a public one, and the options that come back say so to the fetch.
func archiveAddress(files fs.FS, raw string, o HTTPOptions) (HTTPOptions, error) {
	u, err := checkHTTPS(raw)
	if err != nil {
		return o, err
	}
	var repo *url.URL
	if h, ok := files.(*httpRepo); ok {
		repo = h.base
	}
	if repo != nil && strings.EqualFold(u.Host, repo.Host) {
		return o, nil
	}
	onGitHub := repo != nil && (strings.EqualFold(repo.Host, "github.com") || strings.EqualFold(repo.Host, "raw.githubusercontent.com"))
	release := onGitHub && strings.EqualFold(u.Host, "github.com") && strings.Contains(u.Path, "/releases/download/")
	if !release && !slices.ContainsFunc(o.AllowHosts, func(h string) bool { return strings.EqualFold(h, u.Hostname()) }) {
		return o, fmt.Errorf("refused an archive address on another host, %s", u.Hostname())
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	ip, err := netip.ParseAddr(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || err == nil && !publicAddr(ip) {
		return o, fmt.Errorf("refused an archive address on a private host, %s", host)
	}
	o.publicOnly = true
	return o, nil
}

var sharedSpace = netip.MustParsePrefix("100.64.0.0/10") // carrier NAT (RFC 6598)

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedSpace.Contains(ip)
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
