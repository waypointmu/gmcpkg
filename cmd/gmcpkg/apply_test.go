package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/waypointmu/gmcpkg"
)

// A stand-in for the web app: login by key, then one application, with or without room for contact details.
func TestApplyToTheWebApp(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "apply passphrase")
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	mustRun(t, "keygen", "-out", p("key"))
	mustRun(t, "keygen", "-out", p("other"))
	mustRun(t, "keygen", "-out", p("root.key"))
	mustRun(t, "root", "-key", p("root.key"), "-namespaces", "dev/me/*", "-out", p("root-1.json"))
	mustRun(t, "request", "make", "-key", p("key"), "-kind", "game", "-namespaces", "mu/me/*", "-origins", "game.example:4201", "-out", p("request.json"))

	const code = "K7QJ-2M4X"
	takesContact, contact, posts := true, "", 0
	var base string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reply := func(status int, v any) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(v)
		}
		switch r.URL.Path {
		case "/api/v1/root":
			b, _ := os.ReadFile(p("root-1.json"))
			w.Write(b)
		case "/api/v1/login/code":
			reply(200, map[string]string{"code": code})
		case "/api/v1/login/key":
			o, err := gmcpkg.Parse(body)
			if err == nil {
				_, err = gmcpkg.VerifyLogin(nil, o, base, code)
			}
			if err != nil {
				reply(401, map[string]string{"error": err.Error()})
				return
			}
			reply(200, map[string]string{"token": "t0ken"})
		case "/api/v1/requests":
			posts++
			o, err := gmcpkg.Parse(body)
			if err != nil || r.Header.Get("Authorization") != "Bearer t0ken" {
				reply(401, map[string]string{"error": "Sign in first."})
				return
			}
			if inner, ok := o["request"].(map[string]any); ok && takesContact {
				contact, _ = o["contact"].(string)
				o = inner
			}
			if _, err := gmcpkg.VerifyRequest(o, time.Now()); err != nil {
				reply(422, map[string]string{"error": err.Error()})
				return
			}
			reply(200, map[string]any{"id": "7", "state": "waiting"})
		default:
			reply(404, map[string]string{"error": "Not found."})
		}
	}))
	defer s.Close()
	base = s.URL
	apply := func(server, key string, more ...string) error {
		return run(append([]string{"apply", "-server", server, "-key", p(key), "-request", p("request.json")}, more...))
	}
	refusedAs := func(err error, code string) {
		t.Helper()
		var r *refused
		if !errors.As(err, &r) || r.code != code {
			t.Fatalf("want %s, got %v", code, err)
		}
	}

	if err := apply(s.URL, "key", "-contact", "me@example.org"); err != nil || contact != "me@example.org" || posts != 1 {
		t.Fatal(err, contact, posts)
	}
	takesContact = false
	if err := apply(s.URL, "key", "-contact", "me@example.org"); err != nil || posts != 3 {
		t.Fatal("a server with no contact field", err, posts)
	}
	posts = 0
	refusedAs(apply(s.URL, "other"), "wrong_key")
	refusedAs(apply("http://packages.example", "key"), "insecure_server")
	refusedAs(run([]string{"apply", "-server", s.URL, "-key", p("root.key"), "-request", p("root-1.json")}), "bad_request")
	mustRun(t, "request", "make", "-key", p("root.key"), "-kind", "author", "-namespaces", "dev/me/*", "-out", p("request.json"))
	refusedAs(apply(s.URL, "root.key"), "root_key")

	// a redirect to elsewhere is not followed
	elsewhere := false
	away := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere = true }))
	defer away.Close()
	sends := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, away.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer sends.Close()
	refusedAs(apply(sends.URL, "root.key"), "server_refused")
	if elsewhere || posts != 0 {
		t.Fatal("something was sent on")
	}
}

// A game owner at the command line gets the lines for the connect screen, which the site's probe accepts.
func TestRequestMakePrintsProofLines(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "game pass")
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	mustRun(t, "keygen", "-out", p("game.key"))
	said := printed(t, "request", "make", "-key", p("game.key"), "-kind", "game", "-namespaces", "mu/me/*",
		"-origins", "play.example.org:4201,play.example.org:4202", "-days", "7", "-out", p("request.json"))
	var got struct {
		Nonce string   `json:"nonce"`
		Lines []string `json:"proof_lines"`
	}
	if err := json.Unmarshal(said, &got); err != nil || len(got.Lines) != 2 {
		t.Fatal(err, string(said))
	}
	k, err := gmcpkg.LoadKey(p("game.key"), "game pass")
	if err != nil {
		t.Fatal(err)
	}
	screen := "Welcome\r\n" + strings.Join(got.Lines, "\r\n") + "\r\n"
	for _, origin := range []string{"play.example.org:4201", "play.example.org:4202"} {
		if err := gmcpkg.CheckOriginProof(screen, k.Public(), got.Nonce, origin); err != nil {
			t.Fatal(origin, err)
		}
	}
}

// printed runs a command and returns what it wrote to standard output.
func printed(t *testing.T, args ...string) []byte {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	was := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = was; f.Close() }()
	mustRun(t, args...)
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return b
}
