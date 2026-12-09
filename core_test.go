package gmcpkg

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCoreLibraries(t *testing.T) {
	b := newBench(t)
	b.cfg.Core = []CoreLibrary{{ID: libID, Line: "1"}}
	b.reopen()
	ship := func(archive []byte) string {
		p := filepath.Join(t.TempDir(), "core.mudcpk")
		os.WriteFile(p, archive, 0o600)
		return p
	}
	l1, l2, l3 := b.release(pkgSpec{version: "1.0.0"}), b.release(pkgSpec{version: "1.1.0"}), b.release(pkgSpec{version: "1.2.0"})
	old := ship(l1)
	// Seeding works with no source at all.
	if got := must(b.m.Seed(ctx, []string{old})); len(got) != 1 || got[0].Version != "1.0.0" {
		t.Fatal(got)
	}
	if got := must(b.m.Seed(ctx, []string{old})); len(got) != 0 {
		t.Fatal("seeded again:", got)
	}
	// It stays, whatever depends on it comes and goes.
	if _, err := b.m.Uninstall("", libID, RemoveOptions{}); !errors.Is(err, ErrCore) {
		t.Fatal(err)
	}
	if err := b.m.Disable("", libID, "user"); !errors.Is(err, ErrCore) {
		t.Fatal(err)
	}
	// Any package and a loose script may use it.
	app := b.release(pkgSpec{id: appID, version: "1.0.0"})
	dir := b.repo("", 1, nil, false, app, l1, l2)
	b.add("main", dir, SourceConfig{})
	b.install(Request{ID: appID}, Approval{})
	if l := must(b.m.Load("", appID)); len(l.Libraries) != 1 || l.Libraries[0].Name != "cairn" {
		t.Fatalf("%+v", l.Libraries)
	}
	version := func() string { return must(b.m.Require("w", "cairn", "lua")).Version }
	want(t, version(), "1.0.0")
	// The package manager updates it, and a failure goes back.
	ups, _, err := b.m.Updates(ctx)
	if err != nil || len(ups) != 1 || ups[0].To != "1.1.0" {
		t.Fatalf("%+v %v", ups, err)
	}
	if err := b.update(libID); err != nil {
		t.Fatal(err)
	}
	want(t, version(), "1.1.0")
	// An older installer never downgrades.
	must(b.m.Seed(ctx, []string{old}))
	want(t, version(), "1.1.0")
	if r := must(b.m.Fallback(libID)); r.Version != "1.0.0" {
		t.Fatal(r.Version)
	}
	// With no previous version left, it is the shipped one.
	b.repo(dir, 2, nil, false, app, l1, l2, l3)
	if err := b.update(libID); err != nil {
		t.Fatal(err)
	}
	want(t, version(), "1.2.0")
	b.m.update(func(d *disk) error { d.Installed[recordKey("", libID)].Previous = nil; return nil })
	if r := must(b.m.Fallback(libID)); r.Version != "1.0.0" {
		t.Fatal(r.Version)
	}
	want(t, version(), "1.0.0")
	// A newer installer upgrades.
	must(b.m.Seed(ctx, []string{ship(b.release(pkgSpec{version: "1.3.0"}))}))
	want(t, version(), "1.3.0")
	// Only what is certified is seeded.
	stranger := must(NewKey())
	forged := must(Pack(pkgSpec{id: libID, version: "9.0.0"}.lib(t), stranger, nil, t0))
	if _, err := b.m.Seed(ctx, []string{ship(forged)}); err == nil {
		t.Fatal("seeded an uncertified release")
	}
}

// A host may ship any package, not only a core library: Seed installs it with no source, it may be
// removed, and it updates from the certified source like one installed from there.
func TestShippedPackage(t *testing.T) {
	b := newBench(t)
	b.cfg.Shipped = []string{appID}
	b.reopen()
	ship := func(archive []byte) string {
		p := filepath.Join(t.TempDir(), "shipped.mudcpk")
		os.WriteFile(p, archive, 0o600)
		return p
	}
	v1, v2 := b.release(pkgSpec{id: appID, version: "1.0.0"}), b.release(pkgSpec{id: appID, version: "1.1.0"})
	if got := must(b.m.Seed(ctx, []string{ship(v1)})); len(got) != 1 || got[0].Version != "1.0.0" {
		t.Fatal(got)
	}
	b.add("main", b.repo("", 1, nil, false, v1, v2), SourceConfig{})
	ups, _, err := b.m.Updates(ctx)
	if err != nil || len(ups) != 1 || ups[0].To != "1.1.0" {
		t.Fatalf("%+v %v", ups, err)
	}
	// a package the host did not name is not seeded
	other := b.release(pkgSpec{id: libID, version: "1.0.0"})
	if _, err := b.m.Seed(ctx, []string{ship(other)}); err == nil {
		t.Fatal("seeded a package the host does not ship")
	}
}
