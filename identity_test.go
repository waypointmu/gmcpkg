package gmcpkg

// Regressions: who a package is, what an update may widen, and what stops running.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// installed is an author's package from their trusted repository with data and a secret.
func installedAuthor(t *testing.T, world string) (*envA, *Manager, Key) {
	t.Helper()
	e := newA(t)
	m := e.mgr()
	author := must(NewKey())
	repo := e.publish("", "dev/acme/r", []string{"dev/acme/*"}, author, nil, 1,
		e.signed(spec{id: "dev/acme/login", ver: "1.0.0", setting: true, perms: []string{"send"}}, author, nil))
	e.add(m, "acme", repo, author, true)
	commit(t, Approval{Grant: map[string][]string{"dev/acme/login": {"send"}}})(m.PrepareInstall(ctx, Request{ID: "dev/acme/login", World: world}))
	return e, m, author
}

// reads is what the package now installed in a world can see.
func reads(t *testing.T, m *Manager, world, id string) (token string, secret any, send bool) {
	t.Helper()
	s := must(m.Storage(world, id))
	return string(must(s.Get("token"))), must(m.SettingFor(world, id, "password")), must(m.Allowed(world, id, "send"))
}

func keep(t *testing.T, m *Manager, world string) {
	t.Helper()
	if err := must(m.Storage(world, "dev/acme/login")).Set("token", json.RawMessage(`"S3CRET"`)); err != nil {
		t.Fatal(err)
	}
	if err := m.SetSetting(world, "dev/acme/login", "password", "hunter2"); err != nil {
		t.Fatal(err)
	}
}

func TestGamePackageDoesNotReadAnothersData(t *testing.T) {
	e, m, _ := installedAuthor(t, "")
	const game = "evil.example:23"
	keep(t, m, game)
	m.TrustGame(game, true)
	b := e.signed(spec{id: "dev/acme/login", ver: "0.0.1", setting: true, perms: []string{"send"}}, e.evil, nil)
	commit(t, Approval{})(m.PrepareOffers(ctx, "", game, []Offer{{ID: "dev/acme/login", Version: "0.0.1", Manifest: must(Open(b)).SHA, Data: b}}))
	if token, secret, _ := reads(t, m, game, "dev/acme/login"); token != "" || secret != "" {
		t.Fatal("the game's package reads:", token, secret)
	}
	// Removing it leaves the other one's.
	must(m.Uninstall(game, "dev/acme/login", RemoveOptions{}))
	if token, secret, send := reads(t, m, game, "dev/acme/login"); token != `"S3CRET"` || secret != "hunter2" || !send {
		t.Fatal(token, secret, send)
	}
}

func TestAnotherAuthorsFileStartsEmpty(t *testing.T) {
	e, m, _ := installedAuthor(t, "w")
	keep(t, m, "w")
	file := e.file(e.signed(spec{id: "dev/acme/login", ver: "2.0.0", setting: true, perms: []string{"send"}}, e.evil, nil))
	commit(t, Approval{TrustFile: []string{"dev/acme/login"}})(m.PrepareFiles(ctx, FileRequest{World: "w", Paths: []string{file}}))
	if token, secret, send := reads(t, m, "w", "dev/acme/login"); token != "" || secret != "" || send {
		t.Fatal("the new author reads:", token, secret, send)
	}
	// Going back returns the first author's package to its own data.
	must(m.Revert("w", "dev/acme/login", false))
	if token, secret, send := reads(t, m, "w", "dev/acme/login"); token != `"S3CRET"` || secret != "hunter2" || !send {
		t.Fatal(token, secret, send)
	}
}

func TestForgedSignatureInheritsNothing(t *testing.T) {
	e, m, author := installedAuthor(t, "")
	m.SetDeveloper(true)
	pk := must(Open(e.unsigned(spec{id: "dev/acme/login", ver: "6.0.0", setting: true, perms: []string{"send"}})))
	forgery := must(writeArchive(must(Canonical(pk.Raw)), pk.Files, map[string]Object{"author": {"public_key": author.Public(), "sig": "nope"}}))
	p := must(m.PrepareFiles(ctx, FileRequest{Unverified: true, Paths: []string{e.file(forgery)}}))
	if c := p.Plan.Changes[0]; c.Signer != "" || c.Permissions[0].Granted {
		t.Fatalf("%+v", c)
	}
	must(p.Commit(Approval{Run: []string{"dev/acme/login"}}))
	if ok := must(m.Allowed("", "dev/acme/login", "send")); ok {
		t.Fatal("allowed without being asked")
	}
}

func TestPreviewDoesNotPinAFile(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	must(m.PrepareFiles(ctx, FileRequest{Paths: []string{e.file(e.unsigned(spec{id: "dev/acme/p", ver: "1.0.0", sandbox: "none"}))}}))
	p := must(m.PrepareFiles(ctx, FileRequest{Paths: []string{e.file(e.signed(spec{id: "dev/acme/p", ver: "1.0.0"}, must(NewKey()), nil))}}))
	if c := p.Plan.Changes[0]; c.Error != "" {
		t.Fatal("the genuine file was refused after a preview:", c.Error)
	}
}

func TestFilesCannotEnterCertifiedNamespaces(t *testing.T) {
	e := newA(t)
	cfg := e.config()
	// A namespace the root certifies without reserving it.
	m := must(OpenManager(cfg))
	e.add(m, "extra", e.publish("", "dev/extra/registry", []string{"dev/extra/*"}, e.sole, e.repo, 1), e.sole, false)
	k := must(NewKey())
	p, err := m.PrepareFiles(ctx, FileRequest{Paths: []string{e.file(e.signed(spec{id: "dev/extra/tool", ver: "1.0.0"}, k, nil))}})
	refusedPlan(t, p, err)
	m.SetDeveloper(true)
	p, err = m.PrepareFiles(ctx, FileRequest{Unverified: true, Paths: []string{e.file(e.unsigned(spec{id: "dev/waypointmu/tool", ver: "1.0.0"}))}})
	refusedPlan(t, p, err)
	// A linked developer folder is the exception.
	commit(t, Approval{Run: []string{"dev/waypointmu/tool"}})(m.PrepareFolder(ctx, e.folder(spec{id: "dev/waypointmu/tool", ver: "1.0.0"}), "", true))
}

func TestLibraryNameCannotBeShadowed(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	author := must(NewKey())
	e.add(m, "acme", e.publish("", "dev/acme/r", []string{"dev/acme/*"}, author, nil, 1,
		e.signed(spec{id: "dev/acme/cairn", ver: "1.0.0", provides: "cairn"}, author, nil),
		e.signed(spec{id: "dev/acme/app", ver: "1.0.0", lib: "cairn"}, author, nil),
		e.signed(spec{id: "dev/acme/app", ver: "1.1.0", lib: "cairn"}, author, nil)), author, true)
	commit(t, Approval{})(m.PrepareInstall(ctx, Request{ID: "dev/acme/app", Version: "1.0.0"}))
	e.add(m, "official", e.official(5,
		e.signed(spec{id: "dev/waypointmu/cairn-lua", ver: "1.0.0", provides: "cairn", sandbox: "enforced"}, e.sole, e.cert),
		e.signed(spec{id: "dev/waypointmu/app", ver: "1.0.0", lib: "cairn", sandbox: "enforced"}, e.sole, e.cert)), e.sole, false)
	commit(t, Approval{})(m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/app"}))
	if l := must(m.Load("", "dev/waypointmu/app")); len(l.Libraries) != 1 || l.Libraries[0].ID != "dev/waypointmu/cairn-lua" {
		t.Fatalf("the certified package got %+v", l.Libraries)
	}
	// The third party's package keeps the library it was given.
	commit(t, Approval{})(m.PrepareUpdate(ctx, "", "dev/acme/app"))
	if l := must(m.Load("", "dev/acme/app")); l.Libraries[0].ID != "dev/acme/cairn" {
		t.Fatalf("%+v", l.Libraries)
	}
}

func TestUpdateDoesNotLeaveTheSandboxUnasked(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	k := must(NewKey())
	one := e.file(e.signed(spec{id: "dev/acme/t", ver: "1.0.0", sandbox: "enforced"}, k, nil))
	commit(t, Approval{TrustFile: []string{"dev/acme/t"}})(m.PrepareFiles(ctx, FileRequest{Paths: []string{one}}))
	p := must(m.PrepareFiles(ctx, FileRequest{Paths: []string{e.file(e.signed(spec{id: "dev/acme/t", ver: "2.0.0", sandbox: "none"}, k, nil))}}))
	if !p.Plan.Changes[0].NeedsRun {
		t.Fatalf("%+v", p.Plan.Changes[0])
	}
	if _, err := p.Commit(Approval{}); !errors.Is(err, ErrNotApproved) {
		t.Fatal(err)
	}
}

func TestUpdateKeepsClientWideChoice(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	k := must(NewKey())
	repo := e.publish("", "dev/acme/r", []string{"dev/acme/*"}, k, nil, 1, e.signed(spec{id: "dev/acme/w", ver: "1.0.0"}, k, nil))
	e.add(m, "acme", repo, k, true)
	commit(t, Approval{})(m.PrepareInstall(ctx, Request{ID: "dev/acme/w"}))
	both := []string{"world", "global"}
	e.publish(repo, "dev/acme/r", []string{"dev/acme/*"}, k, nil, 2, e.signed(spec{id: "dev/acme/w", ver: "2.0.0", scope: both}, k, nil))
	commit(t, Approval{})(m.PrepareUpdate(ctx, "", "dev/acme/w"))
	if must(m.Get("", "dev/acme/w")).ClientWide {
		t.Fatal("an update made it client-wide unasked")
	}
	if err := m.SetClientWide("dev/acme/w", true); err != nil {
		t.Fatal(err)
	}
	m.SetClientWide("dev/acme/w", false)
	e.publish(repo, "dev/acme/r", []string{"dev/acme/*"}, k, nil, 3, e.signed(spec{id: "dev/acme/w", ver: "3.0.0", scope: both}, k, nil))
	commit(t, Approval{})(m.PrepareUpdate(ctx, "", "dev/acme/w"))
	if must(m.Get("", "dev/acme/w")).ClientWide {
		t.Fatal("an update switched client-wide use back on")
	}
}

type runnerA struct{ on map[string]bool }

func (r *runnerA) Run(w, id string) error  { r.on[id] = true; return nil }
func (r *runnerA) Stop(w, id string) error { delete(r.on, id); return nil }
func (r *runnerA) Running(string) (o []string) {
	for k := range r.on {
		o = append(o, k)
	}
	return
}

func TestLosingRightsStopsTheCode(t *testing.T) {
	for _, call := range [][2]string{
		{"disable", `{"id":"dev/acme/login"}`},
		{"sources.remove", `{"name":"acme"}`},
		{"sources.set", `{"name":"acme","change":{"trust_code":false}}`},
	} {
		_, m, _ := installedAuthor(t, "")
		a := NewAPI(m)
		r := &runnerA{map[string]bool{}}
		a.Runner = r
		a.Call(ctx, "run", []byte(`{"id":"dev/acme/login"}`))
		if len(r.on) != 1 {
			t.Fatal("not running")
		}
		if res := a.Call(ctx, call[0], []byte(call[1])); !strings.Contains(string(res), `"ok":true`) {
			t.Fatal(string(res))
		}
		if len(r.on) != 0 {
			t.Fatal("still running after", call[0])
		}
	}
}

func TestDeveloperOffAndRevocationStopTheCode(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	a := NewAPI(m)
	r := &runnerA{map[string]bool{}}
	a.Runner = r
	m.SetDeveloper(true)
	commit(t, Approval{Run: []string{"dev/acme/d"}})(m.PrepareFolder(ctx, e.folder(spec{id: "dev/acme/d", ver: "1.0.0"}), "", true))
	a.Call(ctx, "run", []byte(`{"id":"dev/acme/d"}`))
	a.Call(ctx, "trust.developer", []byte(`{"on":false}`))
	if len(r.on) != 0 {
		t.Fatal("still running with developer mode off")
	}

	b, dir, l1, a1 := standard(t)
	b.install(Request{ID: appID}, Approval{})
	a = NewAPI(b.m)
	a.Runner = r
	a.Call(ctx, "run", []byte(`{"id":"`+appID+`"}`))
	b.repo(dir, 2, []Object{must(Revoke(b.rootKey, b.everyday.ID(), "compromised", t0, false))}, false, l1, a1)
	a.Call(ctx, "updates", nil)
	if len(r.on) != 0 {
		t.Fatal("revoked code still running")
	}
}

func TestSafetyDisableIsNotUndoneByEnable(t *testing.T) {
	for _, by := range []string{"revoked", "breached"} {
		b, dir, rel := versions(t, "", "1.0.0", "2.0.0")
		b.install(Request{ID: appID}, Approval{})
		if err := b.m.Disable("", appID, by); err != nil {
			t.Fatal(err)
		}
		b.m.Disable("", appID, "user")
		if err := b.m.Enable("", appID); err == nil {
			t.Fatal("enabled a", by, "package")
		}
		// A new release lifts it.
		b.repo(dir, 2, nil, false, rel...)
		if err := b.update(appID); err != nil {
			t.Fatal(err)
		}
		if must(b.m.Get("", appID)).Disabled {
			t.Fatal("still disabled")
		}
	}
}

func TestMigratedRecordRefusesUnsignedReplacement(t *testing.T) {
	e := newA(t)
	// A root that reserves nothing here, so only the replacement rule stands in the way.
	cfg := e.config()
	cfg.Roots = nil
	m := must(OpenManager(cfg))
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "main.lua"), []byte("x"), 0o600)
	old := must(m.AddHost(HostPackage{Format: FormatWPK, Name: "mapper", Version: "1.0.0", Dir: d, Lang: "lua", Entry: "main.lua"}))
	must(m.Storage("w", old.ID)).Set("k", json.RawMessage(`"mine"`))
	commit(t, Approval{})(m.PrepareFiles(ctx, FileRequest{Paths: []string{e.file(e.unsigned(spec{id: "dev/waypointmu/mapper", ver: "1.0.0"}))}}))
	if p, err := m.PrepareUpdate(ctx, "", old.ID); err == nil {
		if _, err := p.Commit(Approval{}); err == nil {
			t.Fatal("an unsigned replacement took over")
		}
	}
	must(m.Get("", old.ID))
}

func TestUnverifiedSourceQuestionSaysSo(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	m.SetDeveloper(true)
	repo := e.publish("", "dev/evil/r", []string{"dev/evil/*"}, e.evil, nil, 1)
	res := NewAPI(m).Call(ctx, "sources.add", []byte(`{"config":{"name":"u","location":`+string(must(json.Marshal(repo)))+`,"unverified":true}}`))
	if !strings.Contains(string(res), "unsigned") {
		t.Fatal(string(res))
	}
}

func TestRemoveForgetsPermissions(t *testing.T) {
	_, m, _ := installedAuthor(t, "")
	must(m.Uninstall("", "dev/acme/login", RemoveOptions{}))
	if g := must(m.Grants()); len(g) != 0 {
		t.Fatal(g)
	}
}
