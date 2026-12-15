//go:build !js

package gmcpkg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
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
