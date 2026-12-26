package gmcpkg

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A self-hosted repository changes its key; the host follows only the old key's hand-over.
func TestRepositoryRotation(t *testing.T) {
	b := newBench(t)
	old, next, other := must(NewKey()), must(NewKey()), must(NewKey())
	dir := t.TempDir()
	app := must(Pack(pkgSpec{id: "me/hud", version: "1.0.0"}.app(t), old, nil, t0))
	publish := func(k Key, seq int, rotation Object) {
		t.Helper()
		if err := BuildRepo(dir, RepoOptions{ID: "me/repo", Name: "Mine", Role: "independent", Namespaces: []string{"me/*"},
			Sequence: seq, Now: t0, Expires: t0.AddDate(1, 0, 0), Signer: k, Rotation: rotation}, [][]byte{app}); err != nil {
			t.Fatal(err)
		}
	}
	publish(old, 5, nil)
	b.add("mine", dir, SourceConfig{Fingerprint: old.ID(), TrustCode: true})
	b.install(Request{ID: "me/hud"}, Approval{})

	search := func() []string {
		t.Helper()
		_, warnings, err := b.m.Search(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		return warnings
	}
	publish(next, 6, nil)
	if w := search(); len(w) != 1 || !strings.Contains(w[0], "not the one you accepted") {
		t.Fatal(w)
	}
	publish(next, 6, must(Rotate(other, next.Public(), t0)))
	if w := search(); len(w) != 1 {
		t.Fatal("followed a hand-over from a stranger", w)
	}
	publish(next, 4, must(Rotate(old, next.Public(), t0)))
	if w := search(); len(w) != 1 || !strings.Contains(w[0], "rollback") {
		t.Fatal("the sequence must survive rotation", w)
	}
	publish(next, 6, must(Rotate(old, next.Public(), t0)))
	if w := search(); len(w) != 0 {
		t.Fatal(w)
	}
	if got := must(b.m.Sources())[0].Fingerprint; got != next.ID() {
		t.Fatal("fingerprint not updated")
	}
	if r := must(b.m.List())[0]; r.Origin != next.ID() || !must(b.m.Load("", "me/hud")).RunsCode {
		t.Fatalf("%+v", r)
	}
	publish(next, 7, nil) // the record need not stay
	if w := search(); len(w) != 0 {
		t.Fatal(w)
	}
}

// A library is found by name from the index, without downloading others.
func TestIndexCarriesProvides(t *testing.T) {
	b := newBench(t)
	dir := b.repo("", 1, nil, false, b.release(pkgSpec{version: "1.0.0"}))
	c := NewClient(must(VerifyChain(b.root)), "mudlet", "4.19.0")
	c.Now = b.cfg.Now
	files := must(b.m.files(ctx, dir))
	src := must(c.AddRepo("x", files, AddOptions{}))
	if p := src.items[libID].Provides; len(p) != 1 || p[0].ID != "cairn" {
		t.Fatalf("%+v", p)
	}
}

// A game's own world package needs no lines or send; the player may still refuse them.
// A converted package is not the game's own, even when the game offers it.
func TestConvertedPackageIsNotImpliedByGame(t *testing.T) {
	for id, want := range map[string]bool{"waypointmu/hud": true, "converted/hud": false, "cv/mudlet/hud-0123abcd": false} {
		for _, name := range []string{"lines", "send"} {
			if got := impliedByGame("game:game.example:4000", id, "world", name); got != want {
				t.Error(id, name, got)
			}
		}
	}
}

func TestGameImpliedPermissions(t *testing.T) {
	b := newBench(t)
	archive := b.release(pkgSpec{id: "waypointmu/hud", version: "1.0.0",
		extra: `,"permissions":[{"name":"send","reason":"r"},{"name":"input","reason":"r"}]`})
	p := must(Open(archive))
	origin := must(GameOrigin("game.example", 4000))
	pending := must(b.m.PrepareOffers(ctx, "w", origin, []Offer{{ID: p.Manifest.ID, Version: "1.0.0", Manifest: p.SHA, Data: archive}}))
	var asked []string
	for _, a := range pending.Plan.Changes[0].Permissions {
		asked = append(asked, a.Name)
	}
	if !slices.Equal(asked, []string{"input"}) {
		t.Fatal(asked)
	}
	must(pending.Commit(Approval{Run: []string{p.Manifest.ID}}))
	for name, want := range map[string]bool{"lines": true, "send": true, "input": false, "notify": false} {
		if got := must(b.m.Allowed("w", p.Manifest.ID, name)); got != want {
			t.Error(name, got)
		}
	}
	no := false
	if err := b.m.SetGrant("w", p.Manifest.ID, "w", "send", &no); err != nil || must(b.m.Allowed("w", p.Manifest.ID, "send")) {
		t.Fatal("a refusal counts", err)
	}
}

// A package in a code form this client cannot run is left out of lists, but installs when
// asked for; a layer makes another platform's packages fit.
func TestCodeFormsAndLayers(t *testing.T) {
	b := newBench(t)
	b.cfg.Platform, b.cfg.Version = "waypointmu-engine", "1.0.0"
	b.reopen()
	carried := b.pack(t, source(t, `{"format":1,"id":"waypointmu/mapper","kind":"world","version":"1.0.0","title":"Mapper",
		"targets":[{"platform":"mudlet","versions":">=4.17","sandbox":"none"},{"platform":"waypointmu-engine","versions":"*"}],
		"entries":[{"lang":"mpackage","file":"mapper.mpackage","priority":1}]}`, map[string]string{"mapper.mpackage": "PK"}))
	b.add("main", b.repo("", 1, nil, false, carried), SourceConfig{})
	if got := must2(b.m.Search(ctx, "")); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	p := must(b.m.PrepareInstall(ctx, Request{ID: "waypointmu/mapper"}))
	if !strings.Contains(strings.Join(p.Plan.Warnings, " "), "not_implemented") || p.Plan.Changes[0].HasCode {
		t.Fatalf("%+v", p.Plan)
	}
	b.cfg.Languages = []string{"lua", "mpackage"}
	b.cfg.Contained = []string{"lua", "mpackage"}
	b.reopen()
	if got := must2(b.m.Search(ctx, "")); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	p = must(b.m.PrepareInstall(ctx, Request{ID: "waypointmu/mapper"}))
	if c := p.Plan.Changes[0]; c.Language != LangMpackage || c.Contained || !c.NeedsRun {
		t.Fatalf("a carried package is never contained: %+v", c)
	}

	mudletOnly := b.pack(t, source(t, `{"format":1,"id":"waypointmu/other","kind":"world","version":"1.0.0","title":"Other",
		"targets":[{"platform":"mudlet","versions":">=4.17"}]}`, map[string]string{"a.txt": "x"}))
	b.repo(must(b.m.Sources())[0].Location, 2, nil, false, carried, mudletOnly)
	_, err := b.m.PrepareInstall(ctx, Request{ID: "waypointmu/other"})
	if !errors.Is(err, errMissing) {
		t.Fatal(err)
	}
	b.cfg.Layers = map[string]string{"mudlet": "4.19.0"}
	b.reopen()
	b.install(Request{ID: "waypointmu/other"}, Approval{})
	if r := must(b.m.List())[0]; r.Unfit != "" {
		t.Fatal(r.Unfit)
	}
}

func must2[T any](v T, _ []string, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Rolling back restores the storage and data files as they were before the upgrade.
func TestRevertRestoresData(t *testing.T) {
	b := newBench(t)
	dir := b.repo("", 1, nil, false, b.release(pkgSpec{id: appID, version: "1.0.0"}))
	b.add("main", dir, SourceConfig{})
	b.install(Request{ID: appID}, Approval{})
	one, two := must(b.m.Storage("w1", appID)), must(b.m.Storage("w2", appID))
	if err := one.Set("k", json.RawMessage(`1`)); err != nil {
		t.Fatal(err)
	}
	writeTest(t, one.Dir, "map.db", "old")
	b.repo(dir, 2, nil, false, b.release(pkgSpec{id: appID, version: "1.0.0"}), b.release(pkgSpec{id: appID, version: "2.0.0"}))
	p := must(b.m.PrepareUpdate(ctx, "", appID))
	must(p.Commit(Approval{}))
	one.Set("k", json.RawMessage(`2`))
	two.Set("new", json.RawMessage(`true`)) // did not exist before the upgrade
	writeTest(t, one.Dir, "map.db", "new")
	writeTest(t, one.Dir, "added.txt", "new")
	must(b.m.Revert("", appID, false))
	if got := string(must(one.Get("k"))); got != "1" {
		t.Fatal(got)
	}
	if got := readTest(one.Dir, "map.db") + "|" + readTest(one.Dir, "added.txt") + "|" + string(must(two.Get("new"))); got != "old||" {
		t.Fatal(got)
	}
}

func writeTest(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTest(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	return string(b)
}
