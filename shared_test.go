package gmcpkg

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// a library for another platform than the bench's ("mudlet"): a package a different program uses
func (b *bench) otherPlatform(version string) []byte {
	b.t.Helper()
	return b.pack(b.t, source(b.t, `{"format":1,"id":"dev/waypointmu/gui-only","kind":"library","version":"`+version+`","title":"gui",
		"targets":[{"platform":"other-client","versions":">=0.0.0","sandbox":"enforced"}],
		"provides":[{"id":"guilib","lang":"lua","version":"`+version+`","module":"lib/g.lua"}]}`, map[string]string{"lib/g.lua": "return 1\n"}))
}

func TestSharedLayer(t *testing.T) {
	b := newBench(t)
	layer := t.TempDir()
	b.cfg.Shared = []SharedLayer{{Name: "system", Dir: layer}}
	b.reopen()

	// the administrator's step: nothing but the signed files and the root
	e1 := must(b.m.PublishShared(layer, "cairn-lua", b.release(pkgSpec{version: "1.0.0"})))
	must(b.m.PublishShared(layer, "gui-only", b.otherPlatform("1.0.0")))
	if e1.Dir != "pkgs/cairn-lua/1.0.0" || e1.Trust != Sole || e1.Signer == "" {
		t.Fatalf("%+v", e1)
	}
	for _, f := range []string{"packages.json", "pkgs/cairn-lua/1.0.0/lib/cairn.lua", "pkgs/cairn-lua/1.0.0/mudpackage.json"} {
		if st, err := os.Stat(filepath.Join(layer, f)); err != nil || st.Mode().Perm()&0o044 != 0o044 {
			t.Fatalf("%s: %v %v", f, st, err)
		}
	}
	idx := must(ReadShared(layer))
	if len(idx.Packages) != 2 {
		t.Fatalf("%+v", idx)
	}
	// only a certified release goes in
	stranger := must(NewKey())
	forged := must(Pack(pkgSpec{id: libID, version: "9.0.0"}.lib(t), stranger, nil, t0))
	if _, err := b.m.PublishShared(layer, "x", forged); err == nil {
		t.Fatal("published an uncertified release")
	}

	// this account adopts what is for its platform and passes the rest over without a word
	got := must(b.m.AdoptShared(ctx))
	if len(got) != 1 || got[0].ID != libID || got[0].Shared != "system" || got[0].Dir != "" {
		t.Fatalf("%+v", got)
	}
	if again := must(b.m.AdoptShared(ctx)); len(again) != 0 {
		t.Fatal("adopted twice:", again)
	}
	want(t, b.ids(), libID+"@1.0.0")

	// it is loaded where it is: nothing was copied into the account's folder
	l := must(b.m.Load("", libID))
	if !l.RunsCode || !strings.HasPrefix(l.Dir, layer) {
		t.Fatalf("%+v", l)
	}
	if _, err := os.Stat(filepath.Join(b.cfg.Dir, "store")); err == nil {
		if ents, _ := os.ReadDir(filepath.Join(b.cfg.Dir, "store")); len(ents) > 0 {
			t.Fatal("copied into the account's store")
		}
	}

	// the account's choices are its own, and survive a new version
	must0(t, b.m.Disable("", libID, "user"))
	must(b.m.PublishShared(layer, "cairn-lua", b.release(pkgSpec{version: "1.1.0"})))
	if up := must(b.m.AdoptShared(ctx)); len(up) != 1 || up[0].Version != "1.1.0" || !up[0].Disabled {
		t.Fatalf("%+v", up)
	}

	// it belongs to whoever put it there
	if _, err := b.m.Uninstall("", libID, RemoveOptions{}); !errors.Is(err, ErrShared) {
		t.Fatal(err)
	}
	if err := b.m.Repair("", libID); !errors.Is(err, ErrShared) {
		t.Fatal(err)
	}
	if _, err := b.m.PrepareUpdate(ctx, "", libID); !errors.Is(err, ErrShared) {
		t.Fatal(err)
	}

	// per platform: off here does not touch the other program
	rec := must(b.m.Get("", libID))
	if !b.m.ForThisHost(rec) {
		t.Fatal("not for this host")
	}
	must0(t, b.m.SetPlatformOff("", libID, "mudlet", true))
	if b.m.ForThisHost(must(b.m.Get("", libID))) {
		t.Fatal("switched off on this platform but still for this host")
	}
	must0(t, b.m.SetPlatformOff("", libID, "mudlet", false))

	// the other program sees only its own, from the same folder and the same index
	other := b.cfg
	other.Dir, other.Platform, other.Version, other.Accepts = t.TempDir(), "other-client", "1.0.0", []string{"library"}
	om := must(OpenManager(other))
	if got := must(om.AdoptShared(ctx)); len(got) != 1 || got[0].ID != "dev/waypointmu/gui-only" {
		t.Fatalf("%+v", got)
	}

	// a file the administrator added does no harm; a changed one is caught
	must0(t, os.WriteFile(filepath.Join(layer, "pkgs/cairn-lua/1.1.0/NOTES"), []byte("x"), 0o644))
	if l := must(b.m.Load("", libID)); l.Why == "" || l.Why != "disabled" {
		t.Fatalf("an extra file: %+v", l)
	}
	must0(t, b.m.Enable("", libID))
	if l := must(b.m.Load("", libID)); !l.RunsCode {
		t.Fatalf("an extra file broke it: %+v", l)
	}
	must0(t, os.WriteFile(filepath.Join(layer, "pkgs/cairn-lua/1.1.0/lib/cairn.lua"), []byte("return 'evil'\n"), 0o644))
	if _, err := b.m.Load("", libID); err == nil {
		t.Fatal("a changed file loaded")
	}

	// an entry that is gone takes its record with it
	must0(t, os.Remove(filepath.Join(layer, "packages.json")))
	must(b.m.AdoptShared(ctx))
	want(t, b.ids(), "")
}

func must0(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPublishInstalledAndUpdate(t *testing.T) {
	b, _, _, _ := standard(t)
	b.install(Request{ID: libID}, Approval{})
	layer := t.TempDir()
	e := must(b.m.PublishInstalled(layer, "cairn-lua", "", libID))
	if e.Trust != Sole || e.Origin == "" || len(e.Files) != 1 || e.Files[0].ModTime == 0 || e.Files[0].SHA256 == "" {
		t.Fatalf("%+v", e)
	}
	if got := must(ReadShared(layer)); len(got.Packages) != 1 || got.Packages[0].Dir != "pkgs/cairn-lua/1.0.0" {
		t.Fatalf("%+v", got)
	}
	// the index changes as a whole, and a failed change writes nothing
	if err := UpdateShared(layer, func(i *SharedIndex) error { i.Packages = nil; return errors.New("no") }); err == nil {
		t.Fatal("kept a failed change")
	}
	if got := must(ReadShared(layer)); len(got.Packages) != 1 {
		t.Fatalf("%+v", got)
	}
	must0(t, UpdateShared(layer, func(i *SharedIndex) error { i.Packages = nil; return nil }))
	if got := must(ReadShared(layer)); len(got.Packages) != 0 {
		t.Fatalf("%+v", got)
	}
}

// A package the host cannot take does not keep the rest out.
func TestAdoptSharedSkipsWhatItCannotTake(t *testing.T) {
	b := newBench(t)
	layer := t.TempDir()
	b.cfg.Shared = []SharedLayer{{Name: "system", Dir: layer}}
	b.reopen()
	// an app that needs a library nobody installed, and a library that is fine
	must(b.m.PublishShared(layer, "vitals", b.release(pkgSpec{id: appID, version: "1.0.0", needs: "^9.0"})))
	must(b.m.PublishShared(layer, "other", b.otherPlatform("1.0.0")))
	must(b.m.PublishShared(layer, "cairn-lua", b.release(pkgSpec{version: "1.0.0"})))
	got, err := b.m.AdoptShared(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, r := range got {
		found[r.ID] = true
	}
	if !found[libID] || found["dev/waypointmu/gui-only"] {
		t.Fatalf("%+v", found)
	}
}
