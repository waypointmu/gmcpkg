package gmcpkg

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// One developer, three key files, no second person, scanner, log or witness.

var t0 = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

type solo struct {
	rootKey, everyday Key
	root, cert        Object
	chain             *Chain
	repoCert          Object
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newSolo(t *testing.T) solo {
	t.Helper()
	s := solo{rootKey: must(NewKey()), everyday: must(NewKey())}
	s.root = must(NewBootstrapRoot(s.rootKey, []string{"dev/waypointmu/*"}, t0, t0.AddDate(1, 0, 0)))
	s.cert = must(CertifySole(s.rootKey, 1, s.everyday.Public(), []string{"dev/waypointmu/*"}, t0, t0.AddDate(1, 0, 0)))
	s.repoCert = must(CertifyRepository(s.rootKey, 1, s.everyday.Public(), []string{"dev/waypointmu/*"}, t0, t0.AddDate(1, 0, 0)))
	s.chain = must(VerifyChain(s.root))
	return s
}

func source(t *testing.T, manifest string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files["mudpackage.json"] = manifest
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func library(t *testing.T, id, version string) string {
	return source(t, `{"format":1,"id":"`+id+`","kind":"library","version":"`+version+`","title":"cairn",
		"targets":[{"platform":"mudlet","versions":">=4.17"}],
		"provides":[{"id":"cairn","lang":"lua","version":"`+version+`","module":"lib/cairn.lua"}]}`,
		map[string]string{"lib/cairn.lua": "return { v = '" + version + "' }\n"})
}

func app(t *testing.T, id string) string {
	return source(t, `{"format":1,"id":"`+id+`","kind":"world","version":"1.0.0","title":"Vitals",
		"targets":[{"platform":"mudlet","versions":">=4.17"}],
		"entries":[{"lang":"lua","file":"main.lua","priority":1,"libraries":[{"id":"cairn","version":"^1.0"}]}]}`,
		map[string]string{"main.lua": "local c = require('cairn')\n"})
}

func (s solo) publish(t *testing.T, seq int, revs []Object, archives ...[]byte) fs.FS {
	t.Helper()
	dir := t.TempDir()
	trust := bundle(t, s.rootKey, s.root, seq, t0, revs, nil)
	err := BuildRepo(dir, RepoOptions{ID: "dev/waypointmu/main", Name: "Main", Role: "registry",
		Namespaces: []string{"dev/waypointmu/*"}, Sequence: seq, Now: t0, Expires: t0.AddDate(1, 0, 0),
		Signer: s.everyday, Cert: s.repoCert, Roots: []Object{s.root}, Trust: trust}, archives)
	if err != nil {
		t.Fatal(err)
	}
	return os.DirFS(dir)
}

func (s solo) client(at time.Time) *Client {
	c := NewClient(s.chain, "mudlet", "4.19.0")
	c.Now = func() time.Time { return at }
	return c
}

func (s solo) pack(t *testing.T, dir string) []byte {
	t.Helper()
	return must(Pack(dir, s.everyday, s.cert, t0))
}

func TestOneDeveloperPublishesAndInstalls(t *testing.T) {
	s := newSolo(t)
	repo := s.publish(t, 1, nil, s.pack(t, library(t, "dev/waypointmu/cairn-lua", "1.0.0")),
		s.pack(t, library(t, "dev/waypointmu/cairn-lua", "1.2.0")), s.pack(t, app(t, "dev/waypointmu/vitals")))
	c := s.client(t0.Add(time.Hour))
	if _, err := c.AddRepo("main", repo, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	plan, err := c.Plan("dev/waypointmu/vitals", "", "lua")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, st := range plan {
		got = append(got, st.Package.Manifest.ID+"@"+st.Package.Manifest.Version+" "+string(st.Path))
	}
	want := "dev/waypointmu/cairn-lua@1.2.0 sole-signed, dev/waypointmu/vitals@1.0.0 sole-signed"
	if strings.Join(got, ", ") != want {
		t.Fatalf("plan = %v", got)
	}
}

func refused(t *testing.T, err error, about string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), about) {
		t.Fatalf("want an error about %q, got %v", about, err)
	}
}

func TestRefusals(t *testing.T) {
	s := newSolo(t)
	good := s.pack(t, app(t, "dev/waypointmu/vitals"))
	repo := s.publish(t, 5, nil, good)

	t.Run("rollback", func(t *testing.T) {
		c := s.client(t0.Add(time.Hour))
		must(c.AddRepo("a", repo, AddOptions{}))
		_, err := c.AddRepo("old", s.publish(t, 4, nil, good), AddOptions{})
		refused(t, err, "rollback")
	})
	t.Run("expired repository", func(t *testing.T) {
		_, err := s.client(t0.AddDate(2, 0, 0)).AddRepo("a", repo, AddOptions{})
		refused(t, err, "valid")
	})
	t.Run("outside the grant", func(t *testing.T) {
		p := must(Open(signedOutside(t, "dev/other/vitals", s.everyday, s.cert)))
		_, err := s.client(t0).Verify(p, nil)
		refused(t, err, "may not sign")
	})
	t.Run("someone else's key in our namespace", func(t *testing.T) {
		p := must(Open(must(Pack(app(t, "dev/waypointmu/vitals"), must(NewKey()), nil, t0))))
		_, err := s.client(t0).Verify(p, nil)
		refused(t, err, "reserved")
	})
	t.Run("a certificate the root did not sign", func(t *testing.T) {
		thief := must(NewKey())
		forged := must(CertifySole(must(NewKey()), 1, thief.Public(), []string{"dev/waypointmu/*"}, t0, t0.AddDate(1, 0, 0)))
		p := must(Open(must(Pack(app(t, "dev/waypointmu/vitals"), thief, forged, t0))))
		_, err := s.client(t0).Verify(p, nil)
		refused(t, err, "signature")
	})
	t.Run("revoked, and not forgotten", func(t *testing.T) {
		rev := must(Revoke(s.rootKey, s.everyday.ID(), "compromised", t0, false))
		c := s.client(t0.Add(time.Hour))
		_, err := c.AddRepo("a", s.publish(t, 6, []Object{rev}, good), AddOptions{})
		refused(t, err, "revoked")
		// A later list that omits the entry does not undo it.
		_, err = c.AddRepo("a", s.publish(t, 7, nil, good), AddOptions{})
		refused(t, err, "revoked")
	})
	t.Run("root key as everyday key", func(t *testing.T) {
		_, err := CertifySole(s.rootKey, 1, s.rootKey.Public(), []string{"dev/waypointmu/*"}, t0, t0.AddDate(0, 6, 0))
		refused(t, err, "never signs")
	})
}

func TestSelfHostedRepository(t *testing.T) {
	s := newSolo(t)
	other := must(NewKey())
	dir := t.TempDir()
	lib := must(Pack(library(t, "dev/someone/cairn-lua", "1.0.0"), other, nil, t0))
	ap := must(Pack(app(t, "dev/someone/vitals"), other, nil, t0))
	err := BuildRepo(dir, RepoOptions{ID: "dev/someone/repo", Name: "Someone", Role: "independent",
		Namespaces: []string{"dev/someone/*"}, Sequence: 1, Now: t0, Expires: t0.AddDate(1, 0, 0), Signer: other},
		[][]byte{lib, ap})
	if err != nil {
		t.Fatal(err)
	}
	plan := func(c *Client, opt AddOptions) []Step {
		t.Helper()
		if _, err := c.AddRepo("s", os.DirFS(dir), opt); err != nil {
			t.Fatal(err)
		}
		return must(c.Plan("dev/someone/vitals", "", "lua"))
	}
	if got := plan(s.client(t0), AddOptions{Fingerprint: other.ID()})[1].Path; got != DataOnly {
		t.Fatal("added but not trusted should be data only, got", got)
	}
	if got := plan(s.client(t0), AddOptions{Fingerprint: other.ID(), TrustCode: true})[1].Path; got != Trusted {
		t.Fatal("trusted repository should run code, got", got)
	}
	_, err = s.client(t0).AddRepo("s", os.DirFS(dir), AddOptions{Fingerprint: "wrong"})
	refused(t, err, "not the one you accepted")
	_, err = s.client(t0).AddRepo("s", os.DirFS(dir), AddOptions{Unverified: true})
	refused(t, err, "developer mode")
	dev := s.client(t0)
	dev.Developer = true
	if got := plan(dev, AddOptions{Unverified: true})[1].Path; got != Developer {
		t.Fatal("developer mode, got", got)
	}
}

func TestRootRotationKeepsOldCertificates(t *testing.T) {
	s := newSolo(t)
	next := must(NewKey())
	v2 := must(NextRoot(s.root, s.rootKey, next, []string{"dev/waypointmu/*"}, t0.AddDate(0, 6, 0), t0.AddDate(1, 6, 0)))
	s.chain = must(VerifyChain(s.root, v2))
	p := must(Open(s.pack(t, app(t, "dev/waypointmu/vitals"))))
	if got := must(s.client(t0.AddDate(0, 7, 0)).Verify(p, nil)); got != Sole {
		t.Fatal(got)
	}
	bad := must(NextRoot(s.root, must(NewKey()), next, nil, t0, t0.AddDate(1, 0, 0)))
	_, err := VerifyChain(s.root, bad)
	refused(t, err, "previous holders")
}

func TestRanges(t *testing.T) {
	for _, c := range []struct {
		v, r string
		ok   bool
	}{{"1.2.0", "^1.0", true}, {"2.0.0", "^1.0", false}, {"0.3.0", "^0.2", false}, {"1.9.9", "1", true},
		{"4.18.0", "4.17", false}, {"2.5.0", ">=2.1 <3", true}, {"1.0.0-rc.1", "^1.0", false}} {
		if InRange(c.v, c.r) != c.ok {
			t.Errorf("InRange(%q,%q) != %v", c.v, c.r, c.ok)
		}
	}
}
