//go:build !js

package gmcpkg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// FetchRevocationList reads the root's revocation list over https (no other scheme, no redirect to another host).
func FetchRevocationList(ctx context.Context, address string) ([]byte, error) {
	u, err := checkHTTPS(address)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" || !strings.EqualFold(r.URL.Hostname(), u.Hostname()) {
			return errors.New("refused a redirect")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u.Redacted(), res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20+1))
	if err != nil || len(b) > 4<<20 {
		return nil, fmt.Errorf("%s: unreadable or over 4 MiB", u.Redacted())
	}
	return b, nil
}
