package gmcpkg

// Regressions for ways data was lost (document 07, section 3B).

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const withSetting = `,"settings":[{"key":"name","type":"string","perWorld":true}]`

// versions is a bench with the app's releases, the first of them published and added.
func versions(t *testing.T, extra string, list ...string) (*bench, string, [][]byte) {
	b := newBench(t)
	var rel [][]byte
	for _, v := range list {
		rel = append(rel, b.release(pkgSpec{id: appID, version: v, extra: extra}))
	}
	dir := b.repo("", 1, nil, false, rel[0])
	b.add("main", dir, SourceConfig{})
	return b, dir, rel
}

func (b *bench) get(world, id string) string {
	b.t.Helper()
	s, err := b.m.Storage(world, id)
	if err != nil {
		b.t.Fatal(err)
	}
	return string(must(s.Get("k")))
}

func (b *bench) set(world, id, v string) {
	b.t.Helper()
	if err := must(b.m.Storage(world, id)).Set("k", json.RawMessage(`"`+v+`"`)); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) update(id string) error {
	b.t.Helper()
	p, err := b.m.PrepareUpdate(ctx, "", id)
	if err != nil {
		return err
	}
	_, err = p.Commit(Approval{})
	return err
}

func want(t *testing.T, got, expected string) {
	t.Helper()
	if got != expected {
		t.Fatalf("got %q, want %q", got, expected)
	}
}

func TestMissingReleaseFolderCanBeRecovered(t *testing.T) {
	for _, repair := range []bool{true, false} {
		b, _, _ := versions(t, "", "1.0.0")
		b.install(Request{ID: appID}, Approval{})
		os.RemoveAll(b.m.path(filepath.FromSlash(must(b.m.Get("", appID)).Dir)))
		if repair {
			if err := b.m.Repair("", appID); err != nil {
				t.Fatal("repair:", err)
			}
		} else {
			b.install(Request{ID: appID}, Approval{})
		}
		if _, err := b.m.Load("", appID); err != nil {
			t.Fatal(repair, err)
		}
	}
	// A broken dependency is fetched again when what needs it is installed again.
	b, _, _, _ := standard(t)
	b.install(Request{ID: appID}, Approval{})
	os.RemoveAll(b.m.path(filepath.FromSlash(must(b.m.Get("", libID)).Dir)))
	b.install(Request{ID: appID}, Approval{})
	if _, err := b.m.Load("", appID); err != nil {
		t.Fatal(err)
	}
}

func TestFailedRemoveKeepsData(t *testing.T) {
	b, _, _ := versions(t, "", "1.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.set("w", appID, "precious")
	os.Chmod(b.cfg.Dir, 0o500) // state.json cannot be replaced
	defer os.Chmod(b.cfg.Dir, 0o700)
	if _, err := b.m.Uninstall("", appID, RemoveOptions{}); err == nil {
		t.Skip("running with rights that ignore permissions")
	}
	os.Chmod(b.cfg.Dir, 0o700)
	want(t, b.get("w", appID), `"precious"`)
}

func TestFailedUpdateKeepsTheRollback(t *testing.T) {
	b, dir, rel := versions(t, "", "1.0.0", "2.0.0", "3.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.set("w", appID, "v1data")
	b.repo(dir, 2, nil, false, rel[:2]...)
	if err := b.update(appID); err != nil {
		t.Fatal(err)
	}
	b.set("w", appID, "v2data")
	// A file that cannot be copied stands in for a full disk part way through.
	bad := filepath.Join(must(b.m.Storage("w", appID)).Dir, "a.bin")
	os.WriteFile(bad, []byte("x"), 0o000)
	b.repo(dir, 3, nil, false, rel...)
	if err := b.update(appID); err == nil {
		t.Skip("running with rights that ignore permissions")
	}
	os.Remove(bad)
	want(t, b.get("w", appID), `"v2data"`)
	must(b.m.Revert("", appID, false))
	want(t, b.get("w", appID), `"v1data"`)
}

func TestInterruptedRollbackCanBeRepeated(t *testing.T) {
	b, dir, rel := versions(t, "", "1.0.0", "2.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.set("w", appID, "v1")
	b.repo(dir, 2, nil, false, rel...)
	if err := b.update(appID); err != nil {
		t.Fatal(err)
	}
	b.set("w", appID, "v2")
	parent := b.m.path("data", "w", "waypointmu")
	os.Chmod(parent, 0o500)
	defer os.Chmod(parent, 0o700)
	_, err := b.m.Revert("", appID, false)
	os.Chmod(parent, 0o700)
	if err == nil {
		t.Skip("running with rights that ignore permissions")
	}
	want(t, b.get("w", appID), `"v2"`)
	must(b.m.Revert("", appID, false))
	want(t, b.get("w", appID), `"v1"`)
}

func TestRollbackLeavesOtherWorlds(t *testing.T) {
	b, dir, rel := versions(t, "", "1.0.0", "2.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.set("A", appID, "a1")
	b.repo(dir, 2, nil, false, rel...)
	if err := b.update(appID); err != nil {
		t.Fatal(err)
	}
	b.set("A", appID, "a2")
	b.set("NewWorld", appID, "new")
	must(b.m.Revert("", appID, false))
	want(t, b.get("A", appID), `"a1"`)
	want(t, b.get("NewWorld", appID), `"new"`)
}

func TestRemovingAWorldCopyKeepsSharedData(t *testing.T) {
	b, _, _ := versions(t, withSetting, "1.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.set("w", appID, "months")
	b.m.SetSetting("w", appID, "name", "bob")
	b.install(Request{ID: appID, World: "w"}, Approval{})
	must(b.m.Uninstall("w", appID, RemoveOptions{}))
	want(t, b.get("w", appID), `"months"`)
	if v := must(b.m.SettingFor("w", appID, "name")); v != "bob" {
		t.Fatal(v)
	}
}

func TestRenameWorldIsAllOrNothing(t *testing.T) {
	b, _, _ := versions(t, withSetting, "1.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.set("A", appID, "a")
	b.set("B", appID, "old-b") // a world the player deleted
	b.m.SetSetting("A", appID, "name", "bob")
	off := false
	b.m.Activate("", appID, "A", Activation{Active: &off})
	if err := b.m.RenameWorld("A", "B"); err == nil {
		t.Fatal("renamed over another world's data")
	}
	if v := must(b.m.SettingFor("A", appID, "name")); v != "bob" || must(b.m.Get("", appID)).ActiveIn("A") {
		t.Fatal("half applied:", v)
	}
	want(t, b.get("A", appID), `"a"`)
	want(t, b.get("B", appID), `"old-b"`)
	if err := b.m.RenameWorld("A", "C"); err != nil {
		t.Fatal(err)
	}
	want(t, b.get("C", appID), `"a"`)
	if v := must(b.m.SettingFor("C", appID, "name")); v != "bob" {
		t.Fatal(v)
	}
}

func TestStalePlansDoNotCommit(t *testing.T) {
	b, dir, l1, _ := standard(t)
	b.install(Request{ID: libID}, Approval{})
	narrow := b.release(pkgSpec{id: appID, version: "1.0.1", needs: "~1.0"})
	b.repo(dir, 2, nil, false, l1, narrow, b.release(pkgSpec{version: "1.1.0"}))
	pending := must(b.m.PrepareUpdate(ctx, "", libID))
	b.install(Request{ID: appID}, Approval{}) // another process
	if _, err := pending.Commit(Approval{}); !errors.Is(err, ErrStale) {
		t.Fatal("committed a plan that breaks a dependant:", err)
	}
	// A lock that is not met denies, however it came about.
	b.m.update(func(d *disk) error { d.Installed[recordKey("", appID)].Requires[0].Range = "^9"; return nil })
	if l := must(b.m.Load("", appID)); l.RunsCode {
		t.Fatal("runs with an unmet lock")
	}

	b, dir, rel := versions(t, "", "1.0.0", "2.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.repo(dir, 2, nil, false, rel...)
	pending = must(b.m.PrepareUpdate(ctx, "", appID))
	b.m.Pin("", appID, true)
	if _, err := pending.Commit(Approval{}); !errors.Is(err, ErrStale) {
		t.Fatal("updated a pinned package:", err)
	}
}

func TestReplacingKeepsDataTheDestinationHas(t *testing.T) {
	for _, used := range []bool{false, true} {
		b := newBench(t)
		b.add("main", b.repo("", 1, nil, false, b.release(pkgSpec{id: "dev/waypointmu/old", version: "1.0.0"})), SourceConfig{})
		src := t.TempDir()
		os.WriteFile(filepath.Join(src, "main.lua"), []byte("x"), 0o600)
		old := must(b.m.AddHost(HostPackage{Format: FormatWPK, Name: "old", Version: "0.9", Dir: src, Lang: "lua", Entry: "main.lua"}))
		b.set("w", old.ID, "years")
		b.install(Request{ID: "dev/waypointmu/old"}, Approval{})
		if used {
			b.set("w", "dev/waypointmu/old", "new")
		} else {
			must(b.m.Storage("w", "dev/waypointmu/old")) // opened once, nothing written
		}
		if err := b.m.Replace(old.ID, "dev/waypointmu/old"); err != nil {
			t.Fatal(err)
		}
		if !used {
			want(t, b.get("w", "dev/waypointmu/old"), `"years"`)
			continue
		}
		want(t, b.get("w", "dev/waypointmu/old"), `"new"`)
		if kept := must(os.ReadFile(b.m.path("data", "w", idDir(old.ID), "storage.json"))); !strings.Contains(string(kept), "years") {
			t.Fatal("the old data is gone")
		}
	}
}

func TestRemovedPackageCannotWriteItsDataBack(t *testing.T) {
	b, _, _ := versions(t, "", "1.0.0")
	b.install(Request{ID: appID}, Approval{})
	s := must(b.m.Storage("w", appID))
	must(b.m.Uninstall("", appID, RemoveOptions{}))
	if err := s.Set("k", json.RawMessage(`1`)); err == nil {
		t.Fatal("a removed package wrote storage")
	}
}

func TestStateUnknownMembersAndNullRecords(t *testing.T) {
	b, _, _ := versions(t, "", "1.0.0")
	b.install(Request{ID: appID}, Approval{})
	f := b.m.path("state.json")
	good := string(must(os.ReadFile(f)))
	// Members a newer client sharing the folder wrote.
	changed := strings.Replace(good, `"format": 1,`, `"format": 1, "future_trust": {"x":1},`, 1)
	changed = strings.Replace(changed, `"explicit": true`, `"future_choice": 7, "explicit": true`, 1)
	os.WriteFile(f, []byte(changed), 0o600)
	if err := b.m.Pin("", appID, true); err != nil {
		t.Fatal(err)
	}
	now := string(must(os.ReadFile(f)))
	if !strings.Contains(now, "future_trust") || !strings.Contains(now, "future_choice") {
		t.Fatal("unknown members were dropped")
	}
	os.WriteFile(f, []byte(`{"format":1,"installed":{"x":null},"grants":{"y":null}}`), 0o600)
	if _, err := b.m.List(); err != nil {
		t.Fatal(err)
	}
}

func TestWorldNamedGlobal(t *testing.T) {
	if worldDir("_global") == worldDir("") {
		t.Fatal("a world can reach client-wide data")
	}
}
