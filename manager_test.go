package gmcpkg

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var ctx = context.Background()

// pkgSpec is a throwaway package for tests.
type pkgSpec struct {
	id, version string
	needs       string // library range for an app; "" for none
	extra       string // further manifest members, with a leading comma
	files       map[string]string
}

func (p pkgSpec) lib(t *testing.T) string {
	files := map[string]string{"lib/cairn.lua": "return '" + p.version + "'\n"}
	return source(t, `{"format":1,"id":"`+p.id+`","kind":"library","version":"`+p.version+`","title":"cairn",
		"targets":[{"platform":"mudlet","versions":">=4.17","sandbox":"enforced"}],
		"provides":[{"id":"cairn","lang":"lua","version":"`+p.version+`","module":"lib/cairn.lua"}]`+p.extra+`}`, files)
}

func (p pkgSpec) app(t *testing.T) string {
	libs := ""
	if p.needs != "" {
		libs = `,"libraries":[{"id":"cairn","version":"` + p.needs + `"}]`
	}
	files := map[string]string{"main.lua": "-- " + p.version + "\n"}
	for k, v := range p.files {
		files[k] = v
	}
	return source(t, `{"format":1,"id":"`+p.id+`","kind":"world","version":"`+p.version+`","title":"Vitals",
		"targets":[{"platform":"mudlet","versions":">=4.17","sandbox":"enforced"}],
		"entries":[{"lang":"lua","file":"main.lua","priority":1`+libs+`}]`+p.extra+`}`, files)
}

type bench struct {
	solo
	t   *testing.T
	cfg Config
	m   *Manager
	now time.Time
}

func newBench(t *testing.T) *bench {
	b := &bench{solo: newSolo(t), t: t, now: t0.Add(time.Hour)}
	b.cfg = Config{Dir: t.TempDir(), Roots: []Object{b.root}, Platform: "mudlet", Version: "4.19.0",
		Languages: []string{"lua"}, Contained: []string{"lua"}, Now: func() time.Time { return b.now }}
	b.reopen()
	return b
}

func (b *bench) reopen() {
	b.t.Helper()
	b.m = must(OpenManager(b.cfg))
}

// repo publishes the certified repository into one folder, again and again.
func (b *bench) repo(dir string, seq int, revs []Object, wpkz bool, archives ...[]byte) string {
	b.t.Helper()
	if dir == "" {
		dir = b.t.TempDir()
	}
	trust := bundle(b.t, b.rootKey, b.root, seq, t0, revs, nil)
	err := BuildRepo(dir, RepoOptions{ID: "dev/waypointmu/main", Name: "Main", Role: "registry", Namespaces: []string{"dev/waypointmu/*"},
		Sequence: seq, Now: t0, Expires: t0.AddDate(1, 0, 0), Signer: b.everyday, Cert: b.repoCert, Roots: []Object{b.root},
		Trust: trust, TarZstd: wpkz}, archives)
	if err != nil {
		b.t.Fatal(err)
	}
	return dir
}

func (b *bench) add(name, location string, cfg SourceConfig) {
	b.t.Helper()
	cfg.Name, cfg.Location = name, location
	if _, err := b.m.AddSource(ctx, cfg); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) install(req Request, a Approval) []Installed {
	b.t.Helper()
	p, err := b.m.PrepareInstall(ctx, req)
	if err != nil {
		b.t.Fatal(err)
	}
	return must(p.Commit(a))
}

func (b *bench) ids() string {
	b.t.Helper()
	var out []string
	for _, r := range must(b.m.List()) {
		out = append(out, r.ID+"@"+r.Version)
	}
	return strings.Join(out, " ")
}

const libID, appID = "dev/waypointmu/cairn-lua", "dev/waypointmu/vitals"

func (b *bench) release(spec pkgSpec) []byte {
	b.t.Helper()
	spec.id = map[bool]string{true: libID, false: spec.id}[spec.id == ""]
	if spec.id == libID {
		return b.pack(b.t, spec.lib(b.t))
	}
	return b.pack(b.t, spec.app(b.t))
}

// standard is a bench with the library and app at 1.0.0 published and added.
func standard(t *testing.T) (*bench, string, []byte, []byte) {
	b := newBench(t)
	l1 := b.release(pkgSpec{version: "1.0.0"})
	a1 := b.release(pkgSpec{id: appID, version: "1.0.0", needs: "^1.0"})
	dir := b.repo("", 1, nil, false, l1, a1)
	b.add("main", dir, SourceConfig{})
	return b, dir, l1, a1
}

func TestInstallLoadAndRemove(t *testing.T) {
	b, _, _, _ := standard(t)
	p := must(b.m.PrepareInstall(ctx, Request{ID: appID}))
	if len(p.Plan.Changes) != 2 || p.Plan.Changes[0].ID != libID || !p.Plan.Changes[0].Dependency {
		t.Fatalf("plan: %+v", p.Plan.Changes)
	}
	if c := p.Plan.Changes[1]; c.Action != ActionNew || c.Trust != Sole || c.NeedsRun || !c.Contained || c.Signer == "" || len(c.Files) != 1 {
		t.Fatalf("consent: %+v", c)
	}
	if b.ids() != "" {
		t.Fatal("planning installed something")
	}
	must(p.Commit(Approval{}))
	l := must(b.m.Load("", appID))
	if !l.RunsCode || len(l.Libraries) != 1 || l.Libraries[0].Name != "cairn" {
		t.Fatalf("load: %+v", l)
	}
	if _, err := os.Stat(filepath.Join(l.Libraries[0].Dir, l.Libraries[0].Module)); err != nil {
		t.Fatal(err)
	}
	var used *InUseError
	if _, err := b.m.Uninstall("", libID, RemoveOptions{}); !errors.As(err, &used) || used.By[0] != appID {
		t.Fatal("a needed library was removed:", err)
	}
	if err := b.m.Disable("", libID, "user"); !errors.As(err, &used) {
		t.Fatal("a needed library was disabled:", err)
	}
	if err := b.m.Disable("", appID, "user"); err != nil {
		t.Fatal(err)
	}
	if l := must(b.m.Load("", appID)); l.RunsCode || l.Why != "disabled" {
		t.Fatal("a disabled package runs")
	}
	if err := b.m.Enable("", appID); err != nil {
		t.Fatal(err)
	}
	s := must(b.m.Storage("w", appID))
	if err := s.Set("k", json.RawMessage(`1`)); err != nil {
		t.Fatal(err)
	}
	gone := must(b.m.Uninstall("", appID, RemoveOptions{}))
	if len(gone) != 2 || b.ids() != "" {
		t.Fatal("the unused dependency stayed:", b.ids())
	}
	if _, err := os.Stat(s.Dir); err == nil {
		t.Fatal("storage stayed")
	}
	if left, _ := filepath.Glob(b.m.path("store", "*")); len(left) != 0 {
		t.Fatal("stored files stayed", left)
	}
}

func TestDependencySharedByTwo(t *testing.T) {
	b, dir, l1, a1 := standard(t)
	other := b.release(pkgSpec{id: "dev/waypointmu/other", version: "1.0.0", needs: "^1.0"})
	b.repo(dir, 2, nil, false, l1, a1, other)
	b.install(Request{ID: appID}, Approval{})
	b.install(Request{ID: "dev/waypointmu/other"}, Approval{})
	must(b.m.Uninstall("", appID, RemoveOptions{}))
	if b.ids() != libID+"@1.0.0 dev/waypointmu/other@1.0.0" {
		t.Fatal(b.ids())
	}
}

func TestUpdateAndRollback(t *testing.T) {
	b, dir, l1, a1 := standard(t)
	b.install(Request{ID: appID}, Approval{})
	st := must(b.m.Storage("w", appID))
	st.Set("schema", json.RawMessage(`"one"`))
	if _, err := b.m.Revert("", appID, false); err == nil {
		t.Fatal("rolled back with nothing to go back to")
	}

	// Version 2 needs a library that only version 2 of cairn gives, so both move.
	l2 := b.release(pkgSpec{version: "2.0.0"})
	a2 := b.release(pkgSpec{id: appID, version: "2.0.0", needs: "^2.0"})
	b.repo(dir, 2, nil, false, l1, a1, l2, a2)
	ups, _, err := b.m.Updates(ctx)
	if err != nil || len(ups) != 2 {
		t.Fatal(ups, err)
	}
	p := must(b.m.PrepareUpdate(ctx, "", appID))
	if c := p.Plan.Changes[1]; c.Action != ActionUpdate || c.From != "1.0.0" {
		t.Fatalf("%+v", c)
	}
	must(p.Commit(Approval{}))
	st.Set("schema", json.RawMessage(`"two"`))
	if b.ids() != libID+"@2.0.0 "+appID+"@2.0.0" {
		t.Fatal(b.ids())
	}
	if _, err := b.m.Revert("", libID, false); err == nil {
		t.Fatal("the library went back from under its user")
	}
	r := must(b.m.Revert("", appID, false))
	if r.Version != "1.0.0" || b.ids() != libID+"@1.0.0 "+appID+"@1.0.0" {
		t.Fatal("rollback:", b.ids())
	}
	if v := must(st.Get("schema")); string(v) != `"one"` {
		t.Fatalf("storage = %s", v)
	}
	if l := must(b.m.Load("", appID)); !l.RunsCode || l.Libraries[0].Version != "1.0.0" {
		t.Fatalf("after rollback: %+v", l)
	}
	// The failed releases are not offered again by themselves.
	ups, _, _ = b.m.Updates(ctx)
	if len(ups) != 0 {
		t.Fatal(ups)
	}
}

func TestPinConflictAndFailureChangeNothing(t *testing.T) {
	b, dir, l1, a1 := standard(t)
	b.install(Request{ID: appID, Pin: true}, Approval{})
	l2 := b.release(pkgSpec{version: "2.0.0"})
	other := b.release(pkgSpec{id: "dev/waypointmu/other", version: "1.0.0", needs: "^2.0"})
	clash := b.release(pkgSpec{id: "dev/waypointmu/clash", version: "1.0.0", extra: `,"conflicts":["` + appID + `"]`})
	b.repo(dir, 2, nil, false, l1, a1, l2, other, clash, b.release(pkgSpec{id: appID, version: "1.1.0", needs: "^1.0"}))
	_, err := b.m.PrepareUpdate(ctx, "", appID)
	refused(t, err, "pinned")
	// A new line goes beside the one the pinned package uses.
	if c := must(b.m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/other"})).Plan.Changes[0]; c.ID != libID || !c.Alongside {
		t.Fatalf("%+v", c)
	}
	_, err = b.m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/clash"})
	refused(t, err, "conflicts")
	_, err = b.m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/none"})
	refused(t, err, "missing")
	if b.ids() != libID+"@1.0.0 "+appID+"@1.0.0" {
		t.Fatal(b.ids())
	}
	// A plan made before another change is not applied over it.
	b.m.Pin("", appID, false)
	p := must(b.m.PrepareUpdate(ctx, "", appID))
	must(b.m.Uninstall("", appID, RemoveOptions{}))
	if _, err := p.Commit(Approval{}); !errors.Is(err, ErrStale) {
		t.Fatal("stale plan applied:", err)
	}
}

func TestApprovalAndPermissions(t *testing.T) {
	b := newBench(t)
	b.cfg.Contained = nil
	b.cfg.Permissions = map[string]bool{"mudlet/speech": false}
	b.reopen()
	perms := `,"permissions":[{"name":"net:*.example.org","reason":"News"},{"name":"notify","reason":"Alerts"},
		{"name":"mudlet/speech","reason":"Talk"},{"name":"qmud/other","reason":"Elsewhere"}]`
	a := b.release(pkgSpec{id: appID, version: "1.0.0", extra: perms})
	bad := b.release(pkgSpec{id: "dev/waypointmu/bad", version: "1.0.0", extra: `,"permissions":[{"name":"mudlet/nothing","reason":"x"}]`})
	b.add("main", b.repo("", 1, nil, false, a, bad), SourceConfig{})

	_, err := b.m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/bad"})
	refused(t, err, "does not define")
	p := must(b.m.PrepareInstall(ctx, Request{ID: appID}))
	c := p.Plan.Changes[0]
	if !c.NeedsRun || !c.FullAccess || len(c.Permissions) != 3 {
		t.Fatalf("%+v", c)
	}
	if _, err := p.Commit(Approval{}); !errors.Is(err, ErrNotApproved) || b.ids() != "" {
		t.Fatal("installed without approval:", err)
	}
	_, err = p.Commit(Approval{Run: []string{appID}, Grant: map[string][]string{appID: {"process"}}})
	refused(t, err, "does not ask")
	must(p.Commit(Approval{Run: []string{appID}, Grant: map[string][]string{appID: {"net:*.example.org"}}}))
	for name, want := range map[string]bool{"net:news.example.org": true, "net:example.org": false,
		"net:evil.org": false, "notify": false, "qmud/other": false, "process": false} {
		if got := must(b.m.Allowed("w", appID, name)); got != want {
			t.Errorf("Allowed(%s) = %v", name, got)
		}
	}
	no, yes := false, true
	b.m.SetGrant("", appID, "w", "net:*.example.org", &no)
	b.m.SetGrant("", appID, "*", "notify", &yes)
	if must(b.m.Allowed("w", appID, "net:news.example.org")) || !must(b.m.Allowed("x", appID, "net:news.example.org")) || !must(b.m.Allowed("w", appID, "notify")) {
		t.Fatal("per-world choices")
	}
}

func TestStateSurvivesAndRevocationStopsCode(t *testing.T) {
	b, dir, l1, a1 := standard(t)
	b.install(Request{ID: appID}, Approval{})
	b.repo(dir, 5, nil, false, l1, a1)
	search(t, b)
	b.reopen()
	b.repo(dir, 4, nil, false, l1, a1)
	_, warnings, err := b.m.Search(ctx, "")
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "rollback") {
		t.Fatal("an older repository was accepted:", warnings, err)
	}
	rev := must(Revoke(b.rootKey, b.everyday.ID(), "compromised", t0, false))
	b.repo(dir, 6, []Object{rev}, false, l1, a1)
	search(t, b)
	b.reopen()
	l := must(b.m.Load("", appID))
	if l.RunsCode || !strings.Contains(l.Why, "revoked") {
		t.Fatalf("revoked code runs: %+v", l.Why)
	}
	if err := os.WriteFile(b.m.path("state.json"), []byte("{oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = OpenManager(b.cfg)
	refused(t, err, "damaged")
}

// A key that was only retired stops nothing that is installed.
func TestRetiredKeyLeavesInstalledCodeRunning(t *testing.T) {
	b, dir, l1, a1 := standard(t)
	b.install(Request{ID: appID}, Approval{})
	rev := must(Revoke(b.rootKey, b.everyday.ID(), "retired", t0, true))
	b.repo(dir, 6, []Object{rev}, false, l1, a1)
	search(t, b)
	b.reopen()
	if l := must(b.m.Load("", appID)); !l.RunsCode {
		t.Fatalf("installed code stopped by a retired key: %s", l.Why)
	}
}

func search(t *testing.T, b *bench) {
	t.Helper()
	if _, _, err := b.m.Search(ctx, ""); err != nil {
		t.Fatal(err)
	}
}

func TestTamperedFiles(t *testing.T) {
	b, _, _, _ := standard(t)
	b.install(Request{ID: appID}, Approval{})
	l := must(b.m.Load("", appID))
	os.WriteFile(filepath.Join(l.Dir, "main.lua"), []byte("evil()"), 0o600)
	_, err := b.m.Load("", appID)
	refused(t, err, "broken")
	if err := b.m.Repair("", appID); err != nil {
		t.Fatal(err)
	}
	must(b.m.Load("", appID))
	os.WriteFile(filepath.Join(l.Dir, "extra.lua"), []byte("evil()"), 0o600)
	_, err = b.m.Load("", appID)
	refused(t, err, "unlisted")
}

func TestSelfHostedTrustCanBeWithdrawn(t *testing.T) {
	b := newBench(t)
	other := must(NewKey())
	dir := t.TempDir()
	ap := must(Pack(pkgSpec{id: "dev/someone/vitals", version: "1.0.0"}.app(t), other, nil, t0))
	err := BuildRepo(dir, RepoOptions{ID: "dev/someone/repo", Name: "S", Role: "independent", Namespaces: []string{"dev/someone/*"},
		Sequence: 1, Now: t0, Expires: t0.AddDate(1, 0, 0), Signer: other}, [][]byte{ap})
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.m.AddSource(ctx, SourceConfig{Name: "s", Location: dir})
	refused(t, err, "not the one you accepted")
	if info := must(b.m.InspectSource(ctx, dir)); info.KeyID != other.ID() || info.Certified {
		t.Fatalf("%+v", info)
	}
	b.add("s", dir, SourceConfig{Fingerprint: other.ID(), TrustCode: true})
	b.install(Request{ID: "dev/someone/vitals"}, Approval{})
	if !must(b.m.Load("", "dev/someone/vitals")).RunsCode {
		t.Fatal("trusted source")
	}
	no := false
	b.m.SetSource("s", SourceChange{TrustCode: &no})
	if must(b.m.Load("", "dev/someone/vitals")).RunsCode {
		t.Fatal("trust was withdrawn")
	}
}

func TestSettingsActivationAndWorlds(t *testing.T) {
	b := newBench(t)
	settings := `,"autorun":false,"settings":[{"key":"size","type":"int","default":3,"min":1,"max":9},
		{"key":"scale","type":"number","default":"1.5","min":"0.5"},{"key":"token","type":"string","secret":true}]`
	a1 := b.release(pkgSpec{id: appID, version: "1.0.0", extra: settings})
	a2 := b.release(pkgSpec{id: appID, version: "1.1.0", extra: `,"settings":[{"key":"size","type":"int","max":4}]`})
	dir := b.repo("", 1, nil, false, a1)
	b.add("main", dir, SourceConfig{})
	b.install(Request{ID: appID}, Approval{})

	if err := b.m.SetSetting("w", appID, "size", 20); !errors.Is(err, ErrSettingValue) {
		t.Fatal("out of range accepted", err)
	}
	for key, v := range map[string]any{"size": "7", "token": "hunter2", "scale": 2.25} {
		if err := b.m.SetSetting("w", appID, key, v); err != nil {
			t.Fatal(key, err)
		}
	}
	view := must(b.m.Settings("w", appID))
	if view[0].Value != int64(7) || view[2].Value != nil || !view[2].Set {
		t.Fatalf("%+v", view)
	}
	if must(b.m.SettingFor("w", appID, "token")) != "hunter2" || must(b.m.SettingFor("x", appID, "size")) != int64(3) {
		t.Fatal("per world values")
	}

	if len(must(b.m.Active("w"))) != 1 || len(must(b.m.Autostart("w"))) != 0 {
		t.Fatal("autorun false still starts")
	}
	yes, no := true, false
	b.m.SetAutoStart("", appID, &yes)
	if len(must(b.m.Autostart("w"))) != 1 {
		t.Fatal("the player's choice wins")
	}
	b.m.Activate("", appID, "w", Activation{Active: &no, Reason: "breached"})
	if len(must(b.m.Active("w"))) != 0 || len(must(b.m.Active("x"))) != 1 {
		t.Fatal("per world activation")
	}
	if err := b.m.RenameWorld("w", "z"); err != nil {
		t.Fatal(err)
	}
	if len(must(b.m.Active("z"))) != 0 || must(b.m.SettingFor("z", appID, "size")) != int64(7) {
		t.Fatal("rename lost choices")
	}

	// A value the new version rejects reads as the default and is kept.
	b.repo(dir, 2, nil, false, a1, a2)
	p := must(b.m.PrepareUpdate(ctx, "", appID))
	must(p.Commit(Approval{}))
	if must(b.m.SettingFor("z", appID, "size")) != int64(0) {
		t.Fatal("rejected value should read as default")
	}
	must(b.m.Revert("", appID, false))
	if must(b.m.SettingFor("z", appID, "size")) != int64(7) {
		t.Fatal("the value was thrown away")
	}
}

func TestGameOffers(t *testing.T) {
	b := newBench(t)
	author, next := must(NewKey()), must(NewKey())
	build := func(id, version string, k Key, records map[string]Object) Offer {
		data := must(PackWith(pkgSpec{id: id, version: version}.app(t), k, nil, t0, records))
		p := must(Open(data))
		return Offer{ID: id, Version: version, Manifest: p.SHA, Size: len(data), Data: data}
	}
	origin := must(GameOrigin("Game.Example.org.", 4000))
	offer := func(world, from string, o Offer) (*Pending, error) {
		return b.m.PrepareOffers(ctx, world, from, []Offer{o})
	}
	v1 := build("mu/game/hud", "1.0.0", author, nil)

	p := must(offer("mud", origin, v1))
	if c := p.Plan.Changes[0]; c.Trust != DataOnly || c.CanTrustGame != origin || c.World != "mud" {
		t.Fatalf("%+v", c)
	}
	must(p.Commit(Approval{}))
	if must(b.m.Load("mud", "mu/game/hud")).RunsCode {
		t.Fatal("an untrusted game ran code")
	}
	b.m.TrustGame(origin, true)
	// Another port of the same host is another origin.
	if c := must(offer("mud2", must(GameOrigin("game.example.org", 4001)), v1)).Plan.Changes[0]; c.Trust != DataOnly {
		t.Fatal("trust crossed ports")
	}
	p = must(offer("mud", origin, v1))
	if c := p.Plan.Changes[0]; c.Trust != Game {
		t.Fatalf("%+v", c)
	}
	must(p.Commit(Approval{}))
	l := must(b.m.Load("mud", "mu/game/hud"))
	if !l.RunsCode || !l.FromGame {
		t.Fatal("trusted game", l.Why)
	}

	reason := func(o Offer) string {
		p := must(offer("mud", origin, o))
		if p.Plan.Changes[0].Action != ActionRefused {
			t.Fatalf("not refused: %+v", p.Plan.Changes[0])
		}
		return p.Plan.Changes[0].Error
	}
	bad := v1
	bad.Manifest = strings.Repeat("0", 64)
	if !strings.Contains(reason(bad), "not the offered release") {
		t.Fatal("wrong hash")
	}
	if !strings.Contains(reason(build("dev/waypointmu/hud", "1.0.0", author, nil)), "reserved") {
		t.Fatal("reserved namespace")
	}
	if !strings.Contains(reason(Offer{ID: "mu/game/x", Version: "1.0.0", Manifest: strings.Repeat("1", 64), URL: "https://elsewhere.example.com/x.mudcpk"}), "own host") {
		t.Fatal("another host")
	}
	if !strings.Contains(reason(Offer{ID: "mu/game/x", Version: "1.0.0", Manifest: strings.Repeat("1", 64), URL: "http://game.example.org/x.mudcpk"}), "https") {
		t.Fatal("plain http")
	}

	// A new key asks again, unless the old key handed over.
	_, err := offer("mud", origin, build("mu/game/hud", "1.1.0", next, nil))
	var changed *KeyChangedError
	if !errors.As(err, &changed) || changed.Old != author.ID() || changed.New != next.ID() {
		t.Fatal("changed key accepted:", err)
	}
	forged := must(Rotate(author, next.Public(), t0))
	forged["new_public_key"] = must(NewKey()).Public()
	if p := must(offer("mud", origin, build("mu/game/hud", "1.2.0", next, map[string]Object{"rotation": forged}))); p.Plan.Changes[0].Action != ActionRefused {
		t.Fatal("a tampered rotation record was accepted")
	}
	rot := map[string]Object{"rotation": must(Rotate(author, next.Public(), t0))}
	p = must(offer("mud", origin, build("mu/game/hud", "1.3.0", next, rot)))
	if c := p.Plan.Changes[0]; c.Trust != Game || c.Action != ActionUpdate {
		t.Fatalf("rotation: %+v", c)
	}
	must(p.Commit(Approval{}))
	_, err = offer("mud", origin, build("mu/game/hud", "1.4.0", author, nil))
	if !errors.As(err, &changed) {
		t.Fatal("the old key still counts")
	}
}

func TestRotationByARevokedKeyDoesNotCount(t *testing.T) {
	s := newSolo(t)
	old, next := must(NewKey()), must(NewKey())
	p := must(Open(must(PackWith(pkgSpec{id: "dev/someone/x", version: "1.0.0"}.app(t), next, nil, t0,
		map[string]Object{"rotation": must(Rotate(old, next.Public(), t0))}))))
	revs := Revocations{}
	if err := revs.Add(s.chain, must(Revoke(s.rootKey, old.ID(), "compromised", t0, false))); err != nil {
		t.Fatal(err)
	}
	ok, err := rotated(p, revs, old.ID(), next.ID(), t0)
	if ok {
		t.Fatal("a stolen key handed over")
	}
	refused(t, err, "revoked")
}

func TestOpenedFiles(t *testing.T) {
	b := newBench(t)
	author, thief := must(NewKey()), must(NewKey())
	write := func(name string, data []byte) string {
		p := filepath.Join(t.TempDir(), name)
		os.WriteFile(p, data, 0o600)
		return p
	}
	build := func(id, version string, k Key) string {
		return write("a file (1).mudcpk", must(Pack(pkgSpec{id: id, version: version}.app(t), k, nil, t0)))
	}
	open := func(paths ...string) *Pending { return must(b.m.PrepareFiles(ctx, FileRequest{Paths: paths})) }

	p := open(build("dev/friend/tool", "1.0.0", author), write("junk.mudcpk", []byte("junk")), build("dev/waypointmu/tool", "1.0.0", author))
	if n := len(p.Plan.Changes); n != 3 || p.Plan.Changes[1].Action != ActionRefused || p.Plan.Changes[2].Action != ActionRefused {
		t.Fatalf("%+v", p.Plan.Changes)
	}
	if c := p.Plan.Changes[0]; !c.CanTrustFile || c.Trust != DataOnly || c.Signer != author.ID() {
		t.Fatalf("%+v", c)
	}
	must(p.Commit(Approval{})) // the default is not to run it
	if must(b.m.Load("", "dev/friend/tool")).RunsCode {
		t.Fatal("ran without the choice")
	}
	p = open(build("dev/friend/tool", "1.1.0", author))
	must(p.Commit(Approval{TrustFile: []string{"dev/friend/tool"}}))
	if l := must(b.m.Load("", "dev/friend/tool")); !l.RunsCode || l.Record.Path != FileAuthor {
		t.Fatal("trusted file", l.Why)
	}
	c := open(build("dev/friend/tool", "1.2.0", thief)).Plan.Changes[0]
	if c.OldSigner != author.ID() || !c.CanTrustFile || c.Trust != DataOnly {
		t.Fatalf("another key: %+v", c)
	}
	if c := open(build("dev/friend/tool", "1.0.0", author)).Plan.Changes[0]; c.Action != ActionOlder {
		t.Fatalf("%+v", c)
	}
	_, err := b.m.PrepareFiles(ctx, FileRequest{Unverified: true})
	refused(t, err, "developer mode")
}

func TestLinkedFolderNeedsDeveloperMode(t *testing.T) {
	b := newBench(t)
	dir := pkgSpec{id: "dev/waypointmu/wip", version: "0.1.0"}.app(t)
	_, err := b.m.PrepareFolder(ctx, dir, "", true)
	refused(t, err, "developer mode")
	b.m.SetDeveloper(true)
	p := must(b.m.PrepareFolder(ctx, dir, "", true))
	must(p.Commit(Approval{}))
	os.WriteFile(filepath.Join(dir, "main.lua"), []byte("-- edited\n"), 0o600)
	l := must(b.m.Load("", "dev/waypointmu/wip"))
	if !l.RunsCode || l.Dir != dir {
		t.Fatalf("%+v", l)
	}
	b.m.SetDeveloper(false)
	if must(b.m.Load("", "dev/waypointmu/wip")).RunsCode {
		t.Fatal("developer mode off must stop it")
	}
}

func TestKindRules(t *testing.T) {
	s := newSolo(t)
	tf := `{"format":1,"id":"dev/waypointmu/t","kind":"world","version":"1.0.0","title":"t",
		"targets":[{"platform":"any","versions":"*"}],"entries":[{"lang":"tf","file":"a.tf","priority":1}]}`
	_, err := Pack(source(t, tf, map[string]string{"a.tf": "/echo\n"}), s.everyday, s.cert, t0)
	refused(t, err, "client extension")
	for _, c := range []struct {
		v, r string
		ok   bool
	}{{"1.2.9", "~1.2", true}, {"1.3.0", "~1.2", false}, {"9.0.0", "*", true}, {"1.9.0", "~1", true}} {
		if InRange(c.v, c.r) != c.ok {
			t.Errorf("InRange(%q,%q)", c.v, c.r)
		}
	}
	b := newBench(t)
	b.cfg.Limits = Limits{Files: 1}
	b.reopen()
	two := b.release(pkgSpec{id: appID, version: "1.0.0", files: map[string]string{"b.txt": "x"}})
	b.add("main", b.repo("", 1, nil, false, two), SourceConfig{})
	_, err = b.m.PrepareInstall(ctx, Request{ID: appID})
	refused(t, err, "more than 1 files")
}

func TestSpecManifestFixtures(t *testing.T) {
	files, _ := filepath.Glob("../gmcpkg-std/tests/valid/manifest*.json")
	if len(files) == 0 {
		t.Skip("spec checkout not beside this repository")
	}
	for _, f := range files {
		o := must(Parse(must(os.ReadFile(f))))
		var m Manifest
		if err := decode(o, &m); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		} else if err := m.validate(); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
		if err := CheckAuthoring(o); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
	}
	bad, _ := filepath.Glob("../gmcpkg-std/tests/invalid/manifest.*.json")
	for _, f := range bad {
		o := must(Parse(must(os.ReadFile(f))))
		if _, e := checkObject(o); len(e) == 0 {
			t.Errorf("%s accepted", filepath.Base(f))
		}
	}
}

func TestManagementAPI(t *testing.T) {
	b := newBench(t)
	api := NewAPI(b.m)
	call := func(method string, params any) (map[string]any, string) {
		var res struct {
			OK     bool
			Result json.RawMessage
			Error  *APIError
		}
		if err := json.Unmarshal(api.Call(ctx, method, must(json.Marshal(params))), &res); err != nil {
			t.Fatal(err)
		}
		if !res.OK {
			return nil, res.Error.Code
		}
		out := map[string]any{}
		_ = json.Unmarshal(res.Result, &out)
		return out, ""
	}
	dir := b.repo("", 1, nil, false, b.release(pkgSpec{id: appID, version: "1.0.0"}), b.release(pkgSpec{id: "dev/waypointmu/two", version: "1.0.0"}))
	add, code := call("sources.add", map[string]any{"config": map[string]any{"name": "main", "location": dir}})
	if code != "" || len(must(b.m.Sources())) != 0 {
		t.Fatal("added without approval", code)
	}
	if _, code := call("apply", map[string]any{"plan": add["plan"], "approval": "guess"}); code != "not_approved" {
		t.Fatal(code)
	}
	token := must(api.Approve(add["plan"].(string), Approval{}))
	if _, code := call("apply", map[string]any{"plan": add["plan"], "approval": token}); code != "" {
		t.Fatal(code)
	}
	one, _ := call("plan.install", map[string]any{"id": appID})
	two, _ := call("plan.install", map[string]any{"id": "dev/waypointmu/two"})
	tokenOne := must(api.Approve(one["plan"].(string), Approval{}))
	if _, code := call("apply", map[string]any{"plan": two["plan"], "approval": tokenOne}); code != "not_approved" || b.ids() != "" {
		t.Fatal("a token for one plan applied another:", code)
	}
	if _, code := call("apply", map[string]any{"plan": one["plan"], "approval": tokenOne}); code != "" {
		t.Fatal(code)
	}
	if _, code := call("apply", map[string]any{"plan": one["plan"], "approval": tokenOne}); code != "not_approved" {
		t.Fatal("a token worked twice")
	}
	b.now = b.now.Add(time.Hour)
	if _, err := api.Approve(two["plan"].(string), Approval{}); err == nil {
		t.Fatal("an expired plan was approved")
	}
	// Asking for trust through the API only ever produces a question.
	for _, c := range []struct {
		method string
		params map[string]any
	}{{"trust.developer", map[string]any{"on": true}}, {"trust.game", map[string]any{"on": true, "origin": "a:1"}},
		{"sources.set", map[string]any{"name": "main", "change": map[string]any{"trust_code": true}}}} {
		if v, code := call(c.method, c.params); code != "" || v["plan"] == nil {
			t.Fatal(c.method, code, v)
		}
	}
	o := must(b.m.Overview())
	if o.Developer || o.Games["a:1"] || o.Sources[0].TrustCode {
		t.Fatalf("trust changed without approval: %+v", o)
	}
	for _, method := range []string{"approve", "plan.offers", "nonsense"} {
		if _, code := call(method, map[string]any{}); code == "" {
			t.Fatal(method, "is reachable")
		}
	}
	state, _ := call("state", map[string]any{})
	if ids := state["installed"].([]any); len(ids) != 1 || !slices.Contains([]any{appID}, ids[0].(map[string]any)["id"]) {
		t.Fatal(state)
	}
}

func TestReferencePacksSideBySide(t *testing.T) {
	b := newBench(t)
	b.cfg.Platform, b.cfg.Languages = "studio", nil
	b.reopen()
	pack := func(version string) []byte {
		return b.pack(t, source(t, `{"format":1,"id":"dev/waypointmu/mudlet-api","kind":"doc","version":"`+version+`","title":"API","attributes":{"role":"api-reference"}}`,
			map[string]string{"reference.json": `{"format":1,"v":"` + version + `"}`}))
	}
	const id = "dev/waypointmu/mudlet-api"
	b.add("main", b.repo("", 1, nil, false, pack("1.0.0"), pack("2.0.0")), SourceConfig{})
	versions := func() string {
		var out []string
		for _, r := range must(b.m.Versions("", id)) {
			out = append(out, r.Version)
		}
		return strings.Join(out, " ")
	}
	b.install(Request{ID: id, Version: "1.0.0"}, Approval{})
	b.install(Request{ID: id, SideBySide: true}, Approval{})
	b.install(Request{ID: id, Version: "1.0.0", SideBySide: true}, Approval{}) // already there
	if versions() != "2.0.0 1.0.0" {
		t.Fatal(versions())
	}
	for _, v := range []string{"1.0.0", "2.0.0"} {
		l := must(b.m.LoadVersion("", id, v))
		if got := must(os.ReadFile(filepath.Join(l.Dir, "reference.json"))); !strings.Contains(string(got), v) {
			t.Fatal(v, string(got))
		}
	}
	if err := b.m.RemoveVersion("", id, "9.0.0", RemoveOptions{}); err == nil {
		t.Fatal("removed a version that is not there")
	}
	if err := b.m.RemoveVersion("", id, "2.0.0", RemoveOptions{}); err != nil || versions() != "1.0.0" {
		t.Fatal(err, versions())
	}
	// Without being asked, a new version replaces; code never sits side by side.
	b.install(Request{ID: id, Version: "2.0.0"}, Approval{})
	if versions() != "2.0.0" {
		t.Fatal(versions())
	}
	if err := b.m.RemoveVersion("", id, "2.0.0", RemoveOptions{}); err != nil || b.ids() != "" {
		t.Fatal(err, b.ids())
	}
}

func TestSharingOneDataFolder(t *testing.T) {
	b, _, _, _ := standard(t)
	b.install(Request{ID: appID}, Approval{})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			other := must(OpenManager(b.cfg))
			if err := other.SetHostData(strconv.Itoa(i), json.RawMessage(`true`)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for i := range 8 {
		if string(must(b.m.HostData(strconv.Itoa(i)))) != "true" {
			t.Fatal("a concurrent change was lost")
		}
	}
}

func TestOnlyWhatFitsThisClient(t *testing.T) {
	b := newBench(t)
	build := func(id, kind, targets, extra string) []byte {
		entries := `,"entries":[{"lang":"lua","file":"main.lua","priority":1}]`
		if kind != "world" {
			entries = ""
		}
		return b.pack(t, source(t, `{"format":1,"id":"dev/waypointmu/`+id+`","kind":"`+kind+`","version":"1.0.0","title":"`+id+`"`+targets+entries+extra+`}`,
			map[string]string{"main.lua": "x"}))
	}
	here := `,"targets":[{"platform":"mudlet","versions":">=4.17"}]`
	gmcp := `,"targets":[{"platform":"gnext","versions":"1"}]`
	all := [][]byte{
		build("plain", "world", here, ""),
		build("gmcp", "world", gmcp, ""),
		build("elsewhere", "world", `,"targets":[{"platform":"qmud","versions":"*"}]`, ""),
		build("skin", "skin", "", ""),
		build("newer", "world", here, `,"requires":[{"capability":"api:future","version":"*"}]`),
	}
	b.add("main", b.repo("", 1, nil, false, all...), SourceConfig{})
	found := func(f Filter) string {
		items, _, err := b.m.Find(ctx, f)
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, i := range items {
			name := i.ID[strings.LastIndex(i.ID, "/")+1:]
			if !i.Fits {
				name += "!"
			}
			out = append(out, name)
		}
		return strings.Join(out, " ")
	}
	if got := found(Filter{}); got != "plain" {
		t.Fatal(got)
	}
	if got := found(Filter{All: true}); !strings.Contains(got, "developer mode") {
		t.Fatal(got)
	}
	for id, about := range map[string]string{"skin": "not_for_this_client", "elsewhere": "missing", "gmcp": "missing"} {
		_, err := b.m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/" + id})
		refused(t, err, about)
	}
	path := filepath.Join(t.TempDir(), "s.mudcpk")
	os.WriteFile(path, all[3], 0o600)
	p := must(b.m.PrepareFiles(ctx, FileRequest{Paths: []string{path}}))
	if c := p.Plan.Changes[0]; c.Action != ActionRefused || c.Code != "not_for_this_client" || p.Plan.Installable() {
		t.Fatalf("%+v", c)
	}
	b.m.SetDeveloper(true)
	if got := found(Filter{All: true}); got != "elsewhere! gmcp! newer! plain skin!" {
		t.Fatal(got)
	}

	// A host that speaks GMCP+ takes its packages.
	b.cfg.Capabilities = map[string]string{GMCPPlusCapability: "1"}
	b.reopen()
	b.install(Request{ID: "dev/waypointmu/gmcp"}, Approval{Run: []string{"dev/waypointmu/gmcp"}})
	// Another program sharing the folder that does not speak it has no use for the record.
	b.cfg.Capabilities = nil
	b.reopen()
	if r := must(b.m.List())[0]; r.Unfit == "" || len(must(b.m.Active("w"))) != 0 {
		t.Fatalf("%+v", r)
	}
	b.cfg.Platform, b.cfg.Accepts = "unheard-of", nil
	b.reopen()
	if got := strings.Join(b.m.cfg.Accepts, " "); got != "doc skin" {
		t.Fatal(got)
	}
}

// A release whose files did not change is not hashed again, but one whose file changed is, even
// to the same size.
func TestTamperedSameSizeAfterCachedCheck(t *testing.T) {
	b, _, _, _ := standard(t)
	b.install(Request{ID: appID}, Approval{})
	l := must(b.m.Load("", appID))
	must(b.m.Load("", appID)) // the second load is served from what the first verified
	p := filepath.Join(l.Dir, "main.lua")
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	evil := []byte(strings.Repeat("x", len(old)))
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(p, evil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = b.m.Load("", appID)
	refused(t, err, "broken")
}

// A data folder two clients share holds releases installed for one of them: the other does not run them.
func TestForThisHost(t *testing.T) {
	b, _, _, _ := standard(t)
	here := Target{Platform: b.cfg.Platform, Versions: ">=0.0.0"}
	other := Target{Platform: "some-other-client", Versions: ">=0.0.0"}
	if !b.m.ForThisHost(Installed{}) || !b.m.ForThisHost(Installed{Targets: []Target{here}}) ||
		!b.m.ForThisHost(Installed{Targets: []Target{other, here}}) {
		t.Error("a release for this host is refused")
	}
	if b.m.ForThisHost(Installed{Targets: []Target{other}}) {
		t.Error("a release for another client is run here")
	}
}
