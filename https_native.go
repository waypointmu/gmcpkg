//go:build !js

package gmcpkg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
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

	publicOnly bool // connect to public addresses only (archiveAddress)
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
	hosts := redirectHosts(u, o.AllowHosts)
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if r.URL.Scheme != "https" {
			return fmt.Errorf("refused a redirect to %s: not https", safeURL(r.URL))
		}
		if !slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, r.URL.Hostname()) }) {
			return fmt.Errorf("refused a redirect to another host, %s", r.URL.Hostname())
		}
		return nil
	}
	if o.publicOnly {
		client.Transport = publicTransport(client.Transport)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		var ue *url.Error // it names the whole address
		if errors.As(err, &ue) {
			err = &url.Error{Op: ue.Op, URL: safeURL(u), Err: ue.Err}
		}
		return nil, err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%s: %w", safeURL(u), fs.ErrNotExist)
	case res.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s: %s", safeURL(u), res.Status)
	case res.ContentLength > int64(max):
		return nil, fmt.Errorf("%s: larger than %d bytes", safeURL(u), max)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", safeURL(u), max)
	}
	return b, nil
}

// publicTransport is base refusing a connection that ends at a private or loopback address, whatever name led there.
// Behind a proxy the proxy resolves names, so only the address as written is checked.
func publicTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	t, ok := base.(*http.Transport)
	if !ok {
		return base
	}
	t = t.Clone()
	if t.Proxy != nil {
		if p, err := t.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "github.com"}}); err == nil && p != nil {
			return t
		}
	}
	dial := t.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 30 * time.Second}).DialContext
	}
	t.DisableKeepAlives, t.DialTLSContext = true, nil
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if a, err := netip.ParseAddrPort(c.RemoteAddr().String()); err != nil || !publicAddr(a.Addr()) {
			c.Close()
			return nil, fmt.Errorf("refused a private address for %s", addr)
		}
		return c, nil
	}
	return t
}
