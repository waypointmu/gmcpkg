package gmcpkg

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestUpdateDoesNotReinstallARolledBackRelease(t *testing.T) {
	b, dir, rel := versions(t, "", "1.0.0", "2.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.repo(dir, 2, nil, false, rel...)
	if err := b.update(appID); err != nil {
		t.Fatal(err)
	}
	must(b.m.Revert("", appID, false))
	if err := b.update(appID); err != nil {
		t.Fatal(err)
	}
	want(t, b.ids(), appID+"@1.0.0")
}

func TestVanishedReleaseAndHalfPublishedItem(t *testing.T) {
	b, _, rel := versions(t, "", "1.0.0", "2.0.0")
	other := b.release(pkgSpec{id: "waypointmu/other", version: "1.0.0"})
	b.install(Request{ID: appID}, Approval{})
	dir := b.repo("", 3, nil, false, rel[1], other)
	b.m.RemoveSource("main")
	b.add("main", dir, SourceConfig{})
	ups, _, err := b.m.Updates(ctx)
	if err != nil || len(ups) != 1 || !ups[0].Gone {
		t.Fatalf("%+v %v", ups, err)
	}
	lists := must(filepathGlob(dir, "items/*/waypointmu/other/releases.json"))
	removeAll(t, lists[0])
	removeAll(t, b.m.path("cache"))
	found, warnings, err := b.m.Search(ctx, "")
	if err != nil || len(found) != 1 || !strings.Contains(strings.Join(warnings, " "), "waypointmu/other") {
		t.Fatal("one missing list hid the source:", found, warnings, err)
	}
}

func TestErrorsSayWhatToDo(t *testing.T) {
	code := func(b *bench, id string) string {
		res := string(NewAPI(b.m).Call(ctx, "plan.install", []byte(`{"id":"`+id+`"}`)))
		_, after, _ := strings.Cut(res, `"code":"`)
		c, _, _ := strings.Cut(after, `"`)
		return c
	}
	b := newBench(t)
	want(t, code(b, appID), "no_sources")
	b, dir, _, _ := standard(t)
	want(t, code(b, "waypointmu/nothing"), "unknown_name")
	want(t, code(b, "cairn"), "library_name")
	a := b.release(pkgSpec{id: "waypointmu/needy", version: "1.0.0", needs: "^7"})
	c := b.release(pkgSpec{id: "waypointmu/capable", version: "1.0.0", extra: `,"requires":[{"capability":"api:nothing","version":">=1"}]`})
	b.repo(dir, 2, nil, false, a, c, b.release(pkgSpec{version: "1.0.0"}))
	want(t, code(b, "waypointmu/needy"), "missing_library")
	want(t, code(b, "waypointmu/capable"), "missing_feature")
	removeAll(t, dir)
	want(t, code(b, appID), "unreachable")
}

func TestEachProgramChoosesItsOwnEntry(t *testing.T) {
	b := newBench(t)
	mk := func(v string) []byte {
		return b.pack(t, source(t, `{"format":1,"id":"`+appID+`","kind":"world","version":"`+v+`","title":"V",
		"targets":[{"platform":"mudlet","versions":">=4.17","sandbox":"enforced"}],
		"entries":[{"lang":"lua","file":"main.lua","priority":1},{"lang":"js","file":"main.js","priority":2}]}`,
			map[string]string{"main.lua": "--" + v, "main.js": "//" + v}))
	}
	a1, a2 := mk("1.0.0"), mk("1.1.0")
	dir := b.repo("", 1, nil, false, a1)
	b.add("main", dir, SourceConfig{})
	b.install(Request{ID: appID}, Approval{})
	cfg := b.cfg
	cfg.Languages, cfg.Contained = []string{"js"}, []string{"js"}
	other := must(OpenManager(cfg))
	b.repo(dir, 2, nil, false, a1, a2)
	must(must(other.PrepareUpdate(ctx, "", appID)).Commit(Approval{}))
	l := must(b.m.Load("", appID))
	if l.Record.Entry.Lang != "lua" || !l.RunsCode || !slices.Contains(b.cfg.Languages, l.Record.Entry.Lang) {
		t.Fatalf("%+v %v %s", l.Record.Entry, l.RunsCode, l.Why)
	}
}

func TestNewestCompatibleIsOffered(t *testing.T) {
	b, dir, l1, a1 := standard(t)
	b.install(Request{ID: appID}, Approval{})
	b.repo(dir, 2, nil, false, l1, a1, b.release(pkgSpec{version: "1.1.0"}), b.release(pkgSpec{version: "2.0.0"}))
	ups, _, err := b.m.Updates(ctx)
	if err != nil || len(ups) != 1 || ups[0].To != "1.1.0" || ups[0].Newer != "2.0.0" || ups[0].NeededBy[0] != appID {
		t.Fatalf("%+v %v", ups, err)
	}
	if err := b.update(libID); err != nil {
		t.Fatal(err)
	}
	if l := must(b.m.Load("", appID)); l.Libraries[0].Version != "1.1.0" {
		t.Fatalf("%+v", l.Libraries)
	}
}

func filepathGlob(dir, pattern string) ([]string, error) {
	return filepath.Glob(filepath.Join(dir, filepath.FromSlash(pattern)))
}

func removeAll(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
}
