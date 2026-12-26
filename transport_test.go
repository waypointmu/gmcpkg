//go:build !js

package gmcpkg

import (
	"archive/tar"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestRepositoryOverHTTPS(t *testing.T) {
	b := newBench(t)
	dir := b.repo("", 1, nil, false, b.release(pkgSpec{version: "1.0.0"}), b.release(pkgSpec{id: appID, version: "1.0.0", needs: "^1.0"}))
	var mu sync.Mutex
	hits := map[string]int{}
	plain := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer plain.Close()
	files := http.FileServer(http.Dir(dir))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/plain/"):
			http.Redirect(w, r, plain.URL+strings.TrimPrefix(r.URL.Path, "/plain"), http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/away/"):
			http.Redirect(w, r, "https://elsewhere.invalid/", http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/huge/"):
			io.CopyN(w, zeros{}, int64(maxMetadata)+1)
		default:
			http.StripPrefix("/repo", files).ServeHTTP(w, r)
		}
	}))
	defer srv.Close()
	b.cfg.HTTP = HTTPOptions{Client: srv.Client()}
	b.reopen()

	for location, about := range map[string]string{
		srv.URL + "/plain/": "not https",
		srv.URL + "/away/":  "another host",
		srv.URL + "/huge/":  "larger than",
		plain.URL:           "not an https",
		srv.URL + "/none/":  "not exist",
	} {
		_, err := b.m.AddSource(ctx, SourceConfig{Name: "x", Location: location})
		refused(t, err, about)
	}
	b.add("web", srv.URL+"/repo", SourceConfig{})
	b.install(Request{ID: appID}, Approval{})
	must(b.m.Uninstall("", appID, RemoveOptions{}))
	b.install(Request{ID: appID}, Approval{})
	for path, n := range hits {
		if (strings.HasSuffix(path, ".mudcpk") || strings.HasSuffix(path, "releases.json")) && n != 1 {
			t.Errorf("%s fetched %d times", path, n)
		}
	}
	srv.Close()
	if !must(b.m.Load("", appID)).RunsCode {
		t.Fatal("an installed package must start without the network")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestTarZstd(t *testing.T) {
	s := newSolo(t)
	z := s.pack(t, app1(t))
	alt := must(ToTarZstd(z))
	if must(OpenTarZstd(alt)).SHA != must(Open(z)).SHA {
		t.Fatal("not the same release")
	}

	// Anything but regular files and directories, and anything unlisted, is refused.
	build := func(h tar.Header, body string) []byte {
		var raw bytes.Buffer
		w := tar.NewWriter(&raw)
		h.Size = int64(len(body))
		h.Mode = 0o644
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
		w.Close()
		enc := must(zstd.NewWriter(nil))
		return enc.EncodeAll(raw.Bytes(), nil)
	}
	_, err := OpenTarZstd(build(tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, ""))
	refused(t, err, "regular files")
	_, err = OpenTarZstd(build(tar.Header{Name: "../out", Typeflag: tar.TypeReg}, "x"))
	if err == nil {
		t.Fatal("path traversal accepted")
	}
	_, err = OpenTarZstd(build(tar.Header{Name: "a.txt", Typeflag: tar.TypeReg}, "x"))
	refused(t, err, "mudpackage.json")

	// A repository's alternate is used when good, and the .mudcpk when it is not.
	b := newBench(t)
	dir := b.repo("", 1, nil, true, b.release(pkgSpec{id: appID, version: "1.0.0"}))
	found, _ := filepath.Glob(filepath.Join(dir, "blob", "*.wpkz"))
	if len(found) != 1 {
		t.Fatal("no alternate was posted")
	}
	b.add("main", dir, SourceConfig{})
	first := b.install(Request{ID: appID}, Approval{})
	if got := must(os.ReadFile(b.m.path(first[0].Dir, "package"))); !bytes.HasPrefix(got, zstdMagic) {
		t.Fatal("alternate not used")
	}
	must(b.m.Load("", appID))
	os.WriteFile(found[0], []byte("broken"), 0o644)
	os.RemoveAll(b.m.path("cache"))
	must(b.m.Uninstall("", appID, RemoveOptions{}))
	second := b.install(Request{ID: appID}, Approval{})
	if got := must(os.ReadFile(b.m.path(second[0].Dir, "package"))); !bytes.HasPrefix(got, []byte("PK")) {
		t.Fatal("no fallback to .mudcpk")
	}
}

func app1(t *testing.T) string { return pkgSpec{id: "dev/waypointmu/vitals", version: "1.0.0"}.app(t) }
