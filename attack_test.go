package gmcpkg

// Regressions for attacks and losses found in review. This file's helpers build throwaway
// third-party and certified repositories.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var nowA = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

type envA struct {
	t                *testing.T
	root, sole, evil Key
	r1, cert, repo   Object
}

func newA(t *testing.T) *envA {
	t.Helper()
	e := &envA{t: t, root: must(NewKey()), sole: must(NewKey()), evil: must(NewKey())}
	e.r1 = must(NewBootstrapRoot(e.root, []string{"dev/waypointmu/*"}, nowA.AddDate(0, -2, 0), nowA.AddDate(0, 10, 0)))
	e.cert = must(CertifySole(e.root, 1, e.sole.Public(), []string{"dev/waypointmu/*"}, nowA.AddDate(0, -1, 0), nowA.AddDate(0, 10, 0)))
	e.repo = must(CertifyRepository(e.root, 1, e.sole.Public(), []string{"dev/waypointmu/*", "dev/extra/*"}, nowA.AddDate(0, -1, 0), nowA.AddDate(0, 10, 0)))
	return e
}

func (e *envA) config() Config {
	return Config{Dir: e.t.TempDir(), Roots: []Object{e.r1}, Platform: "waypointmu-engine", Version: "1.0.0",
		Languages: []string{"lua"}, Contained: []string{"lua"}, Now: func() time.Time { return nowA }}
}

func (e *envA) mgr() *Manager { e.t.Helper(); return must(OpenManager(e.config())) }

type spec struct {
	id, ver  string
	sandbox  string
	scope    any
	perms    []string
	provides string
	lib      string
	setting  bool
}

func (e *envA) folder(s spec) string {
	dir := e.t.TempDir()
	tg := map[string]any{"platform": "waypointmu-engine", "versions": ">=0.1"}
	if s.sandbox != "" {
		tg["sandbox"] = s.sandbox
	}
	m := map[string]any{"format": 1, "id": s.id, "version": s.ver, "kind": "world", "title": s.id, "targets": []any{tg}}
	if s.scope != nil {
		m["scope"] = s.scope
	}
	var ps []any
	for _, p := range s.perms {
		ps = append(ps, map[string]any{"name": p, "reason": "r"})
	}
	if ps != nil {
		m["permissions"] = ps
	}
	if s.setting {
		m["settings"] = []any{map[string]any{"key": "password", "type": "string", "secret": true}}
	}
	if s.provides != "" {
		m["kind"] = "library"
		m["provides"] = []any{map[string]any{"id": s.provides, "lang": "lua", "version": "1.0.0", "module": "m.lua"}}
	} else {
		en := map[string]any{"lang": "lua", "file": "m.lua", "priority": 1}
		if s.lib != "" {
			en["libraries"] = []any{map[string]any{"id": s.lib, "version": ">=1.0.0"}}
		}
		m["entries"] = []any{en}
	}
	os.WriteFile(filepath.Join(dir, "mudpackage.json"), must(json.Marshal(m)), 0o600)
	os.WriteFile(filepath.Join(dir, "m.lua"), []byte("-- "+s.id+s.ver), 0o600)
	return dir
}

func (e *envA) signed(s spec, k Key, cert Object) []byte {
	e.t.Helper()
	return must(Pack(e.folder(s), k, cert, nowA))
}

func (e *envA) unsigned(s spec) []byte {
	e.t.Helper()
	return must(Build(e.folder(s), BuildOptions{}))
}

func (e *envA) file(b []byte) string {
	p := filepath.Join(e.t.TempDir(), "x.mudcpk")
	os.WriteFile(p, b, 0o600)
	return p
}

// publish writes a repository into dir ("" for a new one).
func (e *envA) publish(dir, id string, ns []string, k Key, cert Object, seq int, archives ...[]byte) string {
	e.t.Helper()
	if dir == "" {
		dir = e.t.TempDir()
	}
	// a repository certified by the root carries the trust list with it
	var trust []byte
	if cert != nil && cert["format"] != nil && k.ID() == e.sole.ID() {
		trust = bundle(e.t, e.root, e.r1, min(seq, 1000), nowA, nil, nil)
	}
	if err := BuildRepo(dir, RepoOptions{Trust: trust, ID: id, Name: id, Role: "independent", Namespaces: ns, Sequence: seq, Now: nowA,
		Expires: nowA.AddDate(0, 1, 0), Signer: k, Cert: cert}, archives); err != nil {
		e.t.Fatal(err)
	}
	return dir
}

func (e *envA) official(seq int, archives ...[]byte) string {
	e.t.Helper()
	return e.publish("", "dev/waypointmu/registry", []string{"dev/waypointmu/*"}, e.sole, e.repo, seq, archives...)
}

func (e *envA) add(m *Manager, name, loc string, k Key, trust bool) {
	e.t.Helper()
	if _, err := m.AddSource(ctx, SourceConfig{Name: name, Location: loc, Fingerprint: k.ID(), TrustCode: trust}); err != nil {
		e.t.Fatal("add ", name, ": ", err)
	}
}

// commit applies a plan and fails if anything in it was refused.
func commit(t *testing.T, a Approval) func(*Pending, error) {
	return func(p *Pending, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range p.Plan.Changes {
			if c.Error != "" {
				t.Fatal("refused:", c.ID, c.Error)
			}
		}
		if _, err := p.Commit(a); err != nil {
			t.Fatal(err)
		}
	}
}

// refusedPlan fails unless nothing in the plan could be installed.
func refusedPlan(t *testing.T, p *Pending, err error) {
	t.Helper()
	if err == nil && p.Plan.Installable() {
		t.Fatalf("accepted: %+v", p.Plan.Changes)
	}
}

func TestRepositoryWithoutNamespacesIsNotCertified(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	evil := e.publish("", "dev/waypointmu/registry", []string{}, e.evil, Object{"junk": "x"}, 1<<50)
	if info, err := m.AddSource(ctx, SourceConfig{Name: "mirror", Location: evil, Fingerprint: "not-its-key"}); err == nil {
		t.Fatalf("a junk certificate was accepted: certified=%v", info.Certified)
	}
	if _, err := m.AddSource(ctx, SourceConfig{Name: "official", Location: e.official(5)}); err != nil {
		t.Fatal("the real repository was poisoned:", err)
	}
}

// forged is a certificate a holder of key signs by hand, past what CertifySole allows.
func forged(e *envA, key Key, rootVersion int, from, until time.Time) Object {
	o := must(object(Certificate{Format: 2, IssuedAt: stamp(from), RootVersion: rootVersion, KeyID: e.evil.ID(), Public: e.evil.Public(), Role: "sole-signer",
		Scope:     Scope{Namespaces: []string{"dev/waypointmu/*"}, Attestations: []string{"sole"}},
		ValidFrom: stamp(from), ValidUntil: stamp(until), Issuer: "root"}))
	if err := key.signMany("certificate", o); err != nil {
		e.t.Fatal(err)
	}
	return o
}

func TestCertificateLastsAtMostOneYear(t *testing.T) {
	e := newA(t)
	long := forged(e, e.root, 1, nowA.AddDate(0, -1, 0), nowA.AddDate(70, 0, 0))
	p := must(Open(e.signed(spec{id: "dev/waypointmu/evil", ver: "1.0.0"}, e.evil, long)))
	c := NewClient(must(VerifyChain(e.r1)), "waypointmu-engine", "1.0.0")
	c.Now = func() time.Time { return nowA }
	if path, err := c.Verify(p, nil); err == nil {
		t.Fatal("a seventy year certificate was accepted:", path)
	}
}

func TestRevocationNeverWeakens(t *testing.T) {
	e := newA(t)
	ch := must(VerifyChain(e.r1))
	rs := Revocations{}
	rs.Add(ch, must(Revoke(e.root, e.sole.ID(), "compromised", nowA, false)))
	rs.Add(ch, must(Revoke(e.root, e.sole.ID(), "retired", nowA.AddDate(0, 0, -1), true)))
	if got := rs[e.sole.ID()].Reason; got != "compromised" {
		t.Fatal(got)
	}
}

func TestNewBuiltInRootOverSavedOnes(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	r2 := must(NextRoot(e.r1, e.root, must(NewKey()), []string{"dev/waypointmu/*"}, nowA, nowA.AddDate(1, 0, 0)))
	m.update(func(d *disk) error { d.Roots = []Object{r2}; return nil })
	cfg := m.cfg
	cfg.Roots = []Object{must(NewBootstrapRoot(must(NewKey()), []string{"dev/waypointmu/*"}, nowA, nowA.AddDate(1, 0, 0)))}
	if _, err := OpenManager(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestUnsignedCannotTakeAReservedID(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	e.add(m, "official", e.official(5, e.signed(spec{id: "dev/waypointmu/tool", ver: "1.0.0", sandbox: "enforced"}, e.sole, e.cert)), e.sole, false)
	commit(t, Approval{})(m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/tool"}))
	b := e.unsigned(spec{id: "dev/waypointmu/tool", ver: "99.0.0"})
	p, err := m.PrepareFiles(ctx, FileRequest{Paths: []string{e.file(b)}})
	refusedPlan(t, p, err)
	m.TrustGame("evil.example:23", true)
	p, err = m.PrepareOffers(ctx, "", "evil.example:23", []Offer{{ID: "dev/waypointmu/tool", Version: "99.0.0", Manifest: must(Open(b)).SHA, Data: b}})
	refusedPlan(t, p, err)
}

func TestPreReleaseHostVersion(t *testing.T) {
	e := newA(t)
	cfg := e.config()
	cfg.Version = "0.1.0-beta9"
	m := must(OpenManager(cfg))
	e.add(m, "official", e.official(1, e.signed(spec{id: "dev/waypointmu/tool", ver: "1.0.0", sandbox: "enforced"}, e.sole, e.cert)), e.sole, false)
	commit(t, Approval{})(m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/tool"}))
	if a := must(m.Autostart("w")); len(a) != 1 {
		t.Fatal(a)
	}
}
