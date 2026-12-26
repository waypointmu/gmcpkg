package gmcpkg

import (
	"crypto/tls"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The configured trust location is the only one read: a repository's own list is ignored.
func TestTrustFromOneLocation(t *testing.T) {
	s := newSolo(t)
	repo := fmt.Sprint(s.publish(t, 7, nil, s.pack(t, library(t, "dev/waypointmu/cairn-lua", "1.0.0"))))
	trust := fmt.Sprint(s.publish(t, 3, nil))
	m := must(OpenManager(Config{Dir: t.TempDir(), Platform: "mudlet", Version: "4.19.0", Languages: []string{"lua"},
		Roots: []Object{s.root}, TrustLocation: trust, Now: func() time.Time { return t0.Add(time.Hour) }}))
	info := must(m.AddSource(ctx, SourceConfig{Name: "main", Location: repo}))
	if info.Error != "" {
		t.Fatal(info.Error)
	}
	if got := must(m.TrustState()).List.Sequence; got != 3 {
		t.Fatal("went by list", got)
	}
}

// A release may name an https address of its own; what comes from there must have the listed hash.
func TestReleaseFromItsOwnAddress(t *testing.T) {
	s := newSolo(t)
	b := s.pack(t, library(t, "dev/waypointmu/cairn-lua", "1.0.0"))
	served := b
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(served) }))
	defer srv.Close()
	srv.Client().Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS12
	c := s.client(t0)
	c.HTTP.Client = srv.Client()
	var r Release
	r.Manifest = must(Open(b)).SHA
	r.Archive.URL, r.Archive.SHA = srv.URL+"/x.mudcpk", Hash(b)
	own := &Source{files: must(HTTPRepo(ctx, srv.URL, c.HTTP))}
	if _, _, err := c.download(own, "dev/waypointmu/cairn-lua", r); err != nil {
		t.Fatal(err)
	}
	served = append([]byte("x"), b...)
	if _, _, err := c.download(own, "dev/waypointmu/cairn-lua", r); err == nil {
		t.Fatal("other bytes than the listed ones were taken")
	}

	// where an address may lead
	official := must(HTTPRepo(ctx, "https://raw.githubusercontent.com/waypointmu/packages/main/", c.HTTP))
	other := must(HTTPRepo(ctx, "https://example.com/repo/", c.HTTP))
	asset := "https://github.com/waypointmu/packages/releases/download/pub-1/x.mudcpk"
	allowed := HTTPOptions{AllowHosts: []string{"cdn.example.org", "127.0.0.1", "10.0.0.1", "localhost"}}
	for _, k := range []struct {
		repo fs.FS
		url  string
		o    HTTPOptions
		ok   bool
	}{
		{official, asset, HTTPOptions{}, true},
		{other, asset, HTTPOptions{}, false},
		{other, "https://example.com/x", HTTPOptions{}, true},
		{other, "https://cdn.example.org/x", HTTPOptions{}, false},
		{other, "https://cdn.example.org/x", allowed, true},
		{other, "https://127.0.0.1/x", allowed, false},
		{other, "https://10.0.0.1/x", allowed, false},
		{other, "https://localhost/x", allowed, false},
	} {
		if _, err := archiveAddress(k.repo, k.url, k.o); (err == nil) != k.ok {
			t.Fatal(k.url, err)
		}
	}
	// a name that resolves to a private address is caught when the connection is made
	if _, err := fetchURL(ctx, HTTPOptions{Client: srv.Client(), publicOnly: true}, srv.URL, 1<<20); err == nil {
		t.Fatal("connected to a loopback address")
	}
}

func TestGitHubAssetRedirectHosts(t *testing.T) {
	for raw, want := range map[string]int{
		"https://github.com/o/r/releases/download/v1/x.mudcpk": 3,
		"https://github.com/o/r/raw/main/x":                    1,
		"https://example.com/o/r/releases/download/v1/x":       1,
	} {
		if got := redirectHosts(must(checkHTTPS(raw)), nil); len(got) != want {
			t.Fatal(raw, got)
		}
	}
}
