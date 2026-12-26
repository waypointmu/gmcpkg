package gmcpkg

import (
	"strings"
	"testing"
)

func TestLibraryLinesSideBySide(t *testing.T) {
	b, dir, l1, a1 := standard(t)
	b.install(Request{ID: appID}, Approval{})
	l2 := b.release(pkgSpec{version: "2.0.0"})
	two := b.release(pkgSpec{id: "dev/waypointmu/two", version: "1.0.0", needs: "^2.0"})
	b.repo(dir, 2, nil, false, l1, a1, l2, two)
	// Nothing needs a second line yet, so an update does not bring one.
	if err := b.update(libID); err != nil {
		t.Fatal(err)
	}
	want(t, b.ids(), libID+"@1.0.0 "+appID+"@1.0.0")
	b.install(Request{ID: "dev/waypointmu/two"}, Approval{})
	get := func(id string) string {
		l := must(b.m.Load("", id))
		if !l.RunsCode {
			t.Fatal(id, l.Why)
		}
		return l.Libraries[0].Version + " " + string(must(readLocal(l.Libraries[0].Dir+"/"+l.Libraries[0].Module, 100)))
	}
	want(t, get(appID), "1.0.0 return '1.0.0'\n")
	want(t, get("dev/waypointmu/two"), "2.0.0 return '2.0.0'\n")
	// Scripts: a bare name gets the default line, "@1" asks.
	if v := must(b.m.Require("w", "cairn", "lua")).Version; v != "2.0.0" {
		t.Fatal(v)
	}
	if v := must(b.m.Require("w", "cairn@1", "lua")).Version; v != "1.0.0" {
		t.Fatal(v)
	}
	if err := b.m.SetDefaultLine("cairn", "1"); err != nil {
		t.Fatal(err)
	}
	if v := must(b.m.Require("w", "cairn", "lua")).Version; v != "1.0.0" {
		t.Fatal(v)
	}
	if n := len(must(b.m.LibraryLines("w"))); n != 2 {
		t.Fatal(n)
	}
	// An update within a line replaces that line only.
	b.repo(dir, 3, nil, false, l1, a1, l2, two, b.release(pkgSpec{version: "1.1.0"}))
	if err := b.update(libID); err != nil {
		t.Fatal(err)
	}
	want(t, get(appID), "1.1.0 return '1.1.0'\n")
	want(t, get("dev/waypointmu/two"), "2.0.0 return '2.0.0'\n")
	// A line something uses cannot be removed; once nothing does, it goes.
	if err := b.m.RemoveVersion("", libID, "1.1.0", RemoveOptions{}); err == nil {
		t.Fatal("removed a line in use")
	}
	must(b.m.Uninstall("", "dev/waypointmu/two", RemoveOptions{}))
	want(t, b.ids(), libID+"@1.1.0 "+appID+"@1.0.0")
}

func TestOnePackageNeverLoadsTwoLines(t *testing.T) {
	b, dir, l1, a1 := standard(t)
	l2 := b.release(pkgSpec{version: "2.0.0"})
	both := b.release(pkgSpec{id: "dev/waypointmu/both", version: "1.0.0", needs: "^2.0", extra: `,"requires":[{"id":"` + appID + `","version":"^1.0"}]`})
	b.install(Request{ID: appID}, Approval{})
	b.repo(dir, 2, nil, false, l1, a1, l2, both)
	_, err := b.m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/both"})
	if err == nil || !strings.Contains(err.Error(), "two versions") {
		t.Fatal(err)
	}
}
