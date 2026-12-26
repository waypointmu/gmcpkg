package gmcpkg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// snapshotTree is every file of a folder with its hash, to show nothing changed.
func snapshotTree(t *testing.T, dir string) string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		sum, _, err := hashFile(p)
		rel, _ := filepath.Rel(dir, p)
		out = append(out, rel+" "+sum)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, "\n")
}

func priority(raw json.RawMessage) int {
	var v struct{ Priority int }
	_ = json.Unmarshal(raw, &v)
	return v.Priority
}

// oldData writes a data folder as the engine's library build left it.
func oldData(t *testing.T) string {
	dir := t.TempDir()
	write := func(name, content string) { writeTest(t, dir, name, content) }
	lib := func(id, key string, files map[string]string) (path, tree string) {
		for n, c := range files {
			write("packages/library/"+id+"/"+key+"/"+n, c)
		}
		path = filepath.Join(dir, "packages", "library", id, key)
		return path, must(TreeHash(path))
	}
	v := func(id, key, installed string, files map[string]string, extra string) string {
		path, tree := lib(id, key, files)
		return fmt.Sprintf(`{"key":%q,"version":%q,"sha256":%q,"tree":%q,"path":%q,"installed":%q%s}`,
			key, key, Hash([]byte(id+key)), tree, path, installed, extra)
	}
	gm := `,"origin":"registry","signer":"generic-map-2026","lang":"lua","entry":"init.lua","info":{"title":"Generic map"},` +
		`"settings":[{"key":"size","type":"int","default":3,"min":1,"max":9},{"key":"token","type":"string","secret":true}]`
	write("packages/library.json", `{"schema":1,"packages":[
	 {"id":"generic-map","kind":"wpk","scope":"world","scopes":["world"],"trust":"user","pinned":"1.1.0",
	  "auto_add":{"all":true,"excluded":["other"]},
	  "versions":[`+v("generic-map", "1.0.0", "2026-01-01T00:00:00Z", map[string]string{"init.lua": "one"}, gm)+`,`+
		v("generic-map", "1.1.0", "2026-02-01T00:00:00Z", map[string]string{"init.lua": "two"}, gm)+`]},
	 {"id":"Echo Pack","kind":"mudlet","scope":"world","trust":"user",
	  "versions":[`+v("Echo Pack", "2", "2026-01-01T00:00:00Z", map[string]string{"Echo.xml": "<MudletPackage/>", "sounds/a.wav": "a"},
		`,"origin":"file","source":"/tmp/echo.mpackage"`)+`]},
	 {"id":"pushed","kind":"mudlet","scope":"world","trust":"game",
	  "versions":[`+v("pushed", "1", "2026-01-01T00:00:00Z", map[string]string{"p.xml": "x"}, `,"origin":"game"`)+`]},
	 {"id":"theme","kind":"wpk","scope":"global","trust":"user","global_approved":"2026-03-01T00:00:00Z","suspended":true,"suspended_by":"user",
	  "versions":[`+v("theme", "1.0.0", "2026-01-01T00:00:00Z", map[string]string{"a.lua": "t"}, `,"origin":"registry","lang":"lua","entry":"a.lua"`)+`]},
	 {"id":"broken","kind":"wpk","scope":"world","trust":"user",
	  "versions":[{"key":"1","version":"1","sha256":"ab","tree":"cd","path":"/nowhere","installed":"2026-01-01T00:00:00Z"}]}
	]}`)
	write("packages/activations.json", `{"schema":1,"global":[{"id":"theme","state":"active","excluded":["achaea"]}],
	 "worlds":{"*":[{"id":"cmcp-0.2","state":"active"}]}}`)
	write("packages/nexus_mud/index.json", `{"schema":2,"activations":[
	 {"id":"Echo Pack","kind":"mudlet","version":"2","state":"active","installed":"2026-01-01T00:00:00Z","priority":4,
	  "grants":["fs:write:/profile/shared"]},
	 {"id":"generic-map","kind":"wpk","version":"1.1.0","state":"active","installed":"2026-01-01T00:00:00Z"},
	 {"id":"pushed","kind":"mudlet","version":"1","state":"active","trust":"game","origin":"game","installed":"2026-01-01T00:00:00Z"}
	],"declined":["https://x/y.mpackage 2"],"push_noticed":true}`)
	write("packages/achaea/index.json", `{"schema":2,"activations":[
	 {"id":"generic-map","kind":"wpk","version":"1.1.0","state":"inactive","installed":"2026-01-01T00:00:00Z"},
	 {"id":"Echo Pack","kind":"mudlet","version":"2","state":"active","breached":true,"installed":"2026-01-01T00:00:00Z"}]}`)
	write("packages/nexus_mud/data/Echo Pack/saved.lua", "mine")
	write("packages/nexus_mud/data/Echo Pack/.wh.sounds", "")
	write("packages/nexus_mud/data/generic-map.settings.json", `{"schema":1,"values":{"size":7,"token":"hunter2"}}`)
	write("packages/global/theme.settings.json", `{"schema":1,"values":{"x":true}}`)
	write("packages/global/theme/cache.txt", "c")
	write("client-grants.json", `{"version":1,"grants":[
	 {"world":"*","subject":"generic-map","key":"generic-map-2026","perm":"gmcp:Room","since":"2026-01-01"},
	 {"world":"Nexus MUD","subject":"generic-map","key":"`+Hash([]byte("generic-map1.1.0"))+`","perm":"session:send"},
	 {"world":"Nexus MUD","subject":"generic-map","key":"`+Hash([]byte("an older build"))+`","perm":"process"},
	 {"world":"Nexus MUD","subject":"generic-map","key":"","perm":"worlds:all"},
	 {"world":"","subject":"someone-else","key":"k","perm":"notify"}]}`)
	write("grants.tf", "; comment\n/grant -w achaea -s 2026-01-01 theme k net:maps.example\n")
	return dir
}

func TestMigrate(t *testing.T) {
	from := oldData(t)
	before := snapshotTree(t, from)
	b := newBench(t)
	b.cfg.Platform, b.cfg.Languages = "waypointmu-engine", []string{"lua"}
	b.cfg.Dir = filepath.Join(from, "gmcpkg") // beside the earlier files, as an engine would
	b.reopen()
	opts := MigrateOptions{From: from, Worlds: []string{"Nexus MUD", "achaea"}, DryRun: true}

	dry, err := b.m.Migrate(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.cfg.Dir + "/state.json"); err == nil || b.ids() != "" {
		t.Fatal("a dry run wrote something")
	}
	opts.DryRun = false
	got, err := b.m.Migrate(opts)
	if err != nil {
		t.Fatal(err)
	}
	if got.Data != dry.Data || got.Settings != dry.Settings || got.Grants != dry.Grants || len(got.Packages) != len(dry.Packages) {
		t.Fatalf("the dry run differs:\n%+v\n%+v", dry, got)
	}
	if got.Grants != 4 || got.Settings != 2 || got.Data != 2 {
		t.Fatalf("%+v", got)
	}
	after := strings.Split(snapshotTree(t, from), "\n")
	for _, line := range strings.Split(before, "\n") {
		if !slices.Contains(after, line) {
			t.Fatal("an earlier file was changed or removed:", line)
		}
	}
	skipped := ""
	for _, p := range got.Packages {
		if p.Action == MigrateSkip {
			skipped += p.Name
		}
	}
	if skipped != "broken" {
		t.Fatal(skipped, got.Packages)
	}

	gm, echo := HostID(FormatWPK, "generic-map"), HostID("mudlet", "Echo Pack")
	r := must(b.m.Get("", gm))
	if r.Version != "1.1.0" || !r.Pinned || r.Previous == nil || r.Previous.Version != "1.0.0" || r.Origin != "registry" ||
		!r.ActiveIn("Nexus MUD") || r.ActiveIn("achaea") || r.ActiveIn("new") || r.Worlds["Nexus MUD"].Order != 2 || r.Options["auto_add"] == nil {
		t.Fatalf("%+v %+v", r, r.Previous)
	}
	if !must(b.m.Load("Nexus MUD", gm)).RunsCode {
		t.Fatal("does not run")
	}
	for key, want := range map[string]any{"size": int64(7), "token": "hunter2"} {
		if v := must(b.m.SettingFor("Nexus MUD", gm, key)); v != want {
			t.Fatalf("%s: %#v", key, v)
		}
	}
	for name, want := range map[string]bool{"waypointmu-engine/gmcp:Room.Info": true, "send": true, "process": false, "worlds:all": false} {
		if ok := must(b.m.Allowed("Nexus MUD", gm, name)); ok != want {
			t.Error(name, ok)
		}
	}

	e := must(b.m.Get("", echo))
	if !e.ActiveIn("Nexus MUD") || e.ActiveIn("achaea") || e.Worlds["achaea"].Reason != "breached" ||
		priority(e.Options["world:Nexus MUD"]) != 4 {
		t.Fatalf("%+v", e)
	}
	if !must(b.m.Allowed("Nexus MUD", echo, "fs:read:/profile/shared/a")) {
		t.Fatal("folder grant")
	}
	view := must(b.m.Overlay("Nexus MUD", echo))
	if s, _ := fs.ReadFile(view, "saved.lua"); string(s) != "mine" {
		t.Fatal("data lost")
	}
	if _, err := view.Stat("sounds/a.wav"); err == nil {
		t.Fatal("a deletion was forgotten")
	}
	if _, err := must(b.m.Overlay("achaea", echo)).Stat("sounds/a.wav"); err != nil {
		t.Fatal(err)
	}

	pushed := must(b.m.Get("Nexus MUD", HostID("mudlet", "pushed")))
	if pushed.World != "Nexus MUD" || pushed.Origin != "game:Nexus MUD" || pushed.ClientWide {
		t.Fatalf("%+v", pushed)
	}
	theme := must(b.m.Get("", HostID(FormatWPK, "theme")))
	if !theme.ClientWide || !theme.Disabled || theme.DisabledBy != "user" || !theme.Default || *theme.Worlds["achaea"].Active {
		t.Fatalf("%+v", theme)
	}
	if offers := must(b.m.HostData("waypointmu/offers/Nexus MUD")); !strings.Contains(string(offers), "y.mpackage") {
		t.Fatal(string(offers))
	}
	if !strings.Contains(string(must(b.m.HostData("waypointmu/activations"))), "cmcp-0.2") {
		t.Fatal("the engine's own activation was lost")
	}

	// Rollback works for what was brought over.
	if back := must(b.m.Revert("", gm, false)); back.Version != "1.0.0" || !must(b.m.Load("Nexus MUD", gm)).RunsCode {
		t.Fatalf("%+v", back)
	}

	// Again: nothing is added, and what the player removed stays removed.
	must(b.m.Uninstall("", echo, RemoveOptions{}))
	again, err := b.m.Migrate(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range again.Packages {
		if p.Action == MigrateAdd {
			t.Fatalf("%+v", p)
		}
	}
	if _, err := b.m.Get("", echo); err == nil || again.Grants != 0 || again.Data != 0 {
		t.Fatalf("%+v", again)
	}

	bad := *b
	bad.cfg.Dir = from
	if m, err := OpenManager(bad.cfg); err == nil {
		_, err = m.Migrate(opts)
		refused(t, err, "must not be the earlier one")
	}
}

// The layout from before the library: each world has its own copy.
func TestMigrateSchema1(t *testing.T) {
	from := t.TempDir()
	one, two := filepath.Join(from, "mudlet", "a", "packages", "map"), filepath.Join(from, "mudlet", "b", "packages", "map")
	writeTest(t, one, "map.xml", "one")
	writeTest(t, two, "map.xml", "two")
	for world, path := range map[string]string{"a": one, "b": two} {
		ix := map[string]any{"schema": 1, "packages": []any{map[string]any{"name": "map", "kind": "mudlet", "path": path,
			"origin": "file", "version": "1." + world, "enabled": true, "installed": "2026-01-01T00:00:00Z"}}}
		writeTest(t, from, "packages/"+world+"/index.json", string(must(json.Marshal(ix))))
	}
	b := newBench(t)
	report, err := b.m.Migrate(MigrateOptions{From: from, Worlds: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	id := HostID("mudlet", "map")
	for _, world := range []string{"a", "b"} {
		l := must(b.m.Load(world, id))
		if readTest(l.Dir, "map.xml") != map[string]string{"a": "one", "b": "two"}[world] || !l.Record.ActiveIn(world) {
			t.Fatalf("%s: %+v %+v", world, l, report)
		}
	}
}

// A record from a retired format is replaced by the release published as waypointmu/<name>;
// until there is one, Updates says so.
func TestRetiredRecords(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	old := must(b.m.AddHost(HostPackage{Format: FormatGNPK, Name: "vitals", Version: "3.0.0", In: "w",
		Dir: source(t, "{}", map[string]string{"main.lua": "x"})}))
	ups, _, err := b.m.Updates(ctx)
	if err != nil || len(ups) != 1 || ups[0].To != "" || ups[0].Replacement != "c/waypointmu/vitals" ||
		!strings.Contains(ups[0].Status, "no .mudcpk replacement is published") {
		t.Fatalf("%+v %v", ups, err)
	}
	_, err = b.m.PrepareUpdate(ctx, "", old.ID)
	refused(t, err, "retired format")

	id := ReplacementID("vitals")
	// c/ names are a community's: its release signer stands under the community's certificate
	ns, until := []string{"c/waypointmu/*"}, t0.AddDate(1, 0, 0)
	communityKey := must(NewKey())
	community := must(Certify(b.rootKey, CertificateSpec{Role: RoleIntermediate, Public: communityKey.Public(), RootVersion: 1,
		ValidFrom: t0, ValidUntil: until, Scope: Scope{Namespaces: ns, Attestations: []string{AttestSole}}}))
	signer := must(under(communityKey, []Object{community}, RoleSole, b.everyday.Public(), Scope{Namespaces: ns, Attestations: []string{AttestSole}}, t0, until))
	release := must(PackFolder(pkgSpec{id: id, version: "1.0.0"}.app(t), b.everyday, signer, t0, nil, BuildOptions{Parents: []Object{community}}))
	dir := t.TempDir()
	must0(t, BuildRepo(dir, RepoOptions{ID: "c/waypointmu/main", Name: "Main", Role: "registry", Namespaces: ns, Sequence: 1, Now: t0, Expires: until,
		Signer: b.everyday, Cert: must(CertifyRepository(b.rootKey, 1, b.everyday.Public(), ns, t0, until)), Roots: []Object{b.root},
		Trust: bundle(t, b.rootKey, b.root, 1, t0, nil, nil)}, [][]byte{release}))
	b.add("main", dir, SourceConfig{})
	ups, _, err = b.m.Updates(ctx)
	if err != nil || len(ups) != 1 || ups[0].To != "1.0.0" || ups[0].Status != "" {
		t.Fatalf("%+v %v", ups, err)
	}
	p := must(b.m.PrepareUpdate(ctx, "", old.ID))
	if len(p.Plan.Changes) != 1 || p.Plan.Changes[0].Replaces != old.ID {
		t.Fatalf("%+v", p.Plan)
	}
	if _, err := p.Commit(Approval{}); !errors.Is(err, ErrNotApproved) {
		t.Fatal("handed the data over without a yes:", err)
	}
	got := must(p.Commit(Approval{Run: []string{id}, TakeOver: []string{id}}))
	if len(got) != 1 || !got[0].ActiveIn("w") || got[0].ActiveIn("x") || b.ids() != id+"@1.0.0" {
		t.Fatalf("%+v %s", got, b.ids())
	}
}

// A package from before the standard, published again, takes over the player's choices.
func TestReplace(t *testing.T) {
	b := newBench(t)
	old := must(b.m.AddHost(HostPackage{Format: FormatWPK, Name: "vitals", Version: "1.0.0", Signer: "k", In: "w",
		Dir: source(t, "{}", map[string]string{"main.lua": "x"}), Settings: []Setting{{Key: "n", Type: "int"}}}))
	if err := b.m.SetSetting("w", old.ID, "n", 4); err != nil {
		t.Fatal(err)
	}
	yes := true
	b.m.SetGrant("", old.ID, "w", "notify", &yes)
	b.m.SetGrant("", old.ID, "w", "process", &yes)
	s := must(b.m.Storage("w", old.ID))
	s.Set("k", json.RawMessage(`1`))
	b.add("main", b.repo("", 1, nil, false, b.release(pkgSpec{id: appID, version: "2.0.0",
		extra: `,"permissions":[{"name":"notify","reason":"r"}],"settings":[{"key":"n","type":"int"}]`})), SourceConfig{})
	b.install(Request{ID: appID, NoActivate: true}, Approval{})
	if err := b.m.Replace(old.ID, appID); err != nil {
		t.Fatal(err)
	}
	r := must(b.m.Get("", appID))
	if !r.ActiveIn("w") || r.ActiveIn("x") || must(b.m.SettingFor("w", appID, "n")) != int64(4) ||
		string(must(must(b.m.Storage("w", appID)).Get("k"))) != "1" || !must(b.m.Allowed("w", appID, "notify")) ||
		must(b.m.Allowed("w", appID, "process")) || b.ids() != appID+"@2.0.0" {
		t.Fatalf("%+v %s", r, b.ids())
	}
}
