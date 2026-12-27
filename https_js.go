//go:build js

package gmcpkg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HTTPOptions configures fetching over HTTPS. A browser build carries no net/http and no client to
// supply: the program registers how to fetch, and the browser checks certificates itself.
type HTTPOptions struct {
	// AllowHosts are other hosts a redirect (or a game's offer) may lead to. The player
	// allows them (document 07, section 1).
	AllowHosts []string

	publicOnly bool // the browser connects; only the address as written is checked
}

// FetchResponse is the answer to a registered Fetcher's request.
type FetchResponse struct {
	URL           string // the address the answer came from
	Redirected    bool
	Status        int
	StatusText    string
	ContentLength int64 // of Body as read; -1 when it is not known (a compressed answer)
	// Body streams the rest; Close drops what was not read.
	Body io.ReadCloser
}

// Fetcher gets address (always https), checking the server's certificate. Cancelling ctx ends the
// request and the reading of its body.
type Fetcher func(ctx context.Context, address string) (*FetchResponse, error)

var fetcher Fetcher

// RegisterFetch sets the program's Fetcher, once, before the first fetch.
func RegisterFetch(f Fetcher) {
	if fetcher != nil {
		panic("gmcpkg: a fetcher is already registered")
	}
	fetcher = f
}

var errNoFetcher = errors.New("fetching over https is not available on this platform")

// fetchURL gets at most max bytes. The browser follows redirects itself, so what is checked is the
// address it ended at: it must be https and on an allowed host, or the answer is thrown away.
func fetchURL(ctx context.Context, o HTTPOptions, raw string, max int) ([]byte, error) {
	u, err := checkHTTPS(raw)
	if err != nil {
		return nil, err
	}
	hosts := redirectHosts(u, o.AllowHosts)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	// a transport failure is a *url.Error, as net/http gives: ErrorCode reads it as unreachable
	failed := func(e error) error {
		if ce := ctx.Err(); ce != nil {
			e = ce
		}
		var ue *url.Error // it would name the whole address
		if errors.As(e, &ue) {
			e = ue.Err
		}
		return &url.Error{Op: "Get", URL: safeURL(u), Err: e}
	}
	if fetcher == nil {
		return nil, failed(errNoFetcher)
	}
	res, err := fetcher(ctx, u.String())
	if err != nil {
		return nil, failed(err)
	}
	defer res.Body.Close()
	if res.Redirected {
		to, err := checkHTTPS(res.URL)
		if err != nil {
			return nil, fmt.Errorf("refused a redirect: %w", err)
		}
		if !slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, to.Hostname()) }) {
			return nil, fmt.Errorf("refused a redirect to another host, %s", to.Hostname())
		}
	}
	switch {
	case res.Status == 404:
		return nil, fmt.Errorf("%s: %w", safeURL(u), fs.ErrNotExist)
	case res.Status != 200:
		return nil, fmt.Errorf("%s: %s", safeURL(u), strings.TrimSpace(strconv.Itoa(res.Status)+" "+res.StatusText))
	case res.ContentLength > int64(max):
		return nil, fmt.Errorf("%s: larger than %d bytes", safeURL(u), max)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(max)+1))
	if err != nil {
		return nil, failed(err)
	}
	if len(b) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", safeURL(u), max)
	}
	return b, nil
}
