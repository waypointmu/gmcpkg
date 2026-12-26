package gmcpkg

import (
	"os"
	"strings"
	"testing"

	"github.com/waypointmu/gmcpkg/gmcpplus"
)

const packID = "dev/waypointmu/ship-art"

var drawingJSON = `{"format":1,"source":"a.svg","source_sha256":"` + strings.Repeat("0", 64) + `","viewBox":[0,0,1,1],"layers":[{"id":"hull","box":[0,0,1,1]}]}`

func artPack(t *testing.T, id, version string, files map[string]string) string {
	if files == nil {
		files = map[string]string{"scout.mudart": drawingJSON, "unknown.mudart": drawingJSON, "LICENSE": "x", "pics/A.PNG": "p"}
	}
	return source(t, `{"format":1,"id":"`+id+`","kind":"library","version":"`+version+`","title":"Ships",
		"attributes":{"role":"art"}}`, files)
}

func screens(extra string) pkgSpec {
	return pkgSpec{id: appID, version: "1.0.0", extra: extra}
}

func TestArtLibraryHoldsNoCode(t *testing.T) {
	b := newBench(t)
	b.pack(t, artPack(t, packID, "1.0.0", nil))
	for _, name := range []string{"main.lua", "x.js", "x.svg", "x.so", "x.exe", "x.mudart.lua", "mudart", "license", "a.tf", "x.html"} {
		dir := artPack(t, packID, "1.0.0", map[string]string{name: "x"})
		if _, err := Build(dir, BuildOptions{}); err == nil {
			t.Errorf("%s was packed", name)
		}
		// A host refuses it too, whoever wrote the archive.
		mb := must(Canonical(must(Parse([]byte(`{"format":1,"id":"` + packID + `","kind":"library","version":"1.0.0","title":"S",
			"attributes":{"role":"art"},"files":[{"path":"` + name + `","size":1,"sha256":"` + Hash([]byte("x")) + `"}]}`)))))
		if _, err := assemble(map[string][]byte{rules.ManifestFile: mb, name: []byte("x")}); err == nil || !strings.Contains(err.Error(), "art library") {
			t.Errorf("%s was opened", name)
		}
		if r := must(CheckSource(dir, BuildOptions{})); len(r.Errors) == 0 {
			t.Errorf("%s passed the check", name)
		}
	}
	for _, extra := range []string{
		`"entries":[{"lang":"lua","file":"a.json","priority":1}]`,
		`"permissions":[{"name":"net","reason":"x"}]`,
		`"provides":[{"id":"ships","lang":"lua","version":"1.0.0","module":"a.json"}]`,
		`"abi":{"name":"a","version":1}`,
	} {
		dir := source(t, `{"format":1,"id":"`+packID+`","kind":"library","version":"1.0.0","title":"S","attributes":{"role":"art"},`+extra+`}`,
			map[string]string{"a.json": "{}"})
		if r := must(CheckSource(dir, BuildOptions{})); len(r.Errors) == 0 {
			t.Errorf("%s passed", extra)
		}
	}
	// A library of another role is a library as before.
	dir := source(t, `{"format":1,"id":"`+packID+`","kind":"library","version":"1.0.0","title":"S"}`, map[string]string{"a.mudart": drawingJSON})
	if r := must(CheckSource(dir, BuildOptions{})); len(r.Errors) == 0 {
		t.Error("a code library without provides passed")
	}
}

func TestOptionalArtDependency(t *testing.T) {
	b := newBench(t)
	need := `,"requires":[{"id":"` + packID + `","version":"^1.0","optional":true}]`
	app := b.release(screens(need))
	dir := b.repo("", 1, nil, false, app)
	b.add("main", dir, SourceConfig{})

	p := must(b.m.PrepareInstall(ctx, Request{ID: appID}))
	if !strings.Contains(strings.Join(p.Plan.Warnings, " "), packID) {
		t.Error("the unmet requirement is not reported:", p.Plan.Warnings)
	}
	must(p.Commit(Approval{}))
	want(t, b.ids(), appID+"@1.0.0")

	b.repo(dir, 2, nil, false, app, b.pack(t, artPack(t, packID, "1.0.0", nil)))
	must(b.m.Uninstall("", appID, RemoveOptions{}))
	b.install(Request{ID: appID}, Approval{})
	want(t, b.ids(), packID+"@1.0.0 "+appID+"@1.0.0") // sorted by id
	l := must(b.m.Load("", appID))
	if !l.RunsCode {
		t.Error("a pack lowered the trust:", l.Why)
	}
}

// Ranges that cannot be met together leave an optional requirement unmet (7.2, rule 8).
func TestOptionalConflictDoesNotRefuse(t *testing.T) {
	b := newBench(t)
	one := b.pack(t, artPack(t, packID, "1.2.0", nil))
	old := b.release(pkgSpec{id: appID, version: "1.0.0",
		extra: `,"requires":[{"id":"` + packID + `","version":"~1.2","optional":true}]`})
	dir := b.repo("", 1, nil, false, one, old)
	b.add("main", dir, SourceConfig{})
	b.install(Request{ID: appID}, Approval{})

	newer := b.pack(t, artPack(t, packID, "1.3.0", nil))
	other := b.release(pkgSpec{id: "dev/waypointmu/radar", version: "1.0.0",
		extra: `,"requires":[{"id":"` + packID + `","version":"~1.3","optional":true}]`})
	b.repo(dir, 2, nil, false, one, old, newer, other)
	b.install(Request{ID: "dev/waypointmu/radar"}, Approval{})
	want(t, b.ids(), "dev/waypointmu/radar@1.0.0 "+packID+"@1.2.0 "+appID+"@1.0.0")
	// An update of the pack stays within what its optional users accept.
	if err := b.update(packID); err == nil {
		t.Error("an update left an optional user without its pictures")
	}
	want(t, must(b.m.Get("", packID)).Version, "1.2.0")
}

func TestHostFindsPackArtAndSkinsReplaceIt(t *testing.T) {
	b := newBench(t)
	b.cfg.Accepts = []string{"*"}
	b.reopen()
	pack := b.pack(t, artPack(t, packID, "1.0.0", map[string]string{"scout.mudart": drawingJSON, "hauler.mudart": drawingJSON,
		"unknown.mudart": drawingJSON, "station.mudart": drawingJSON, "pics/a.png": "p"}))
	skin := func(id, name string) []byte {
		return b.pack(t, source(t, `{"format":1,"id":"`+id+`","kind":"skin","version":"1.0.0","title":"Skin"}`,
			map[string]string{"art-packs/" + packID + "/" + name: drawingJSON, "art-packs/" + packID + "/station.mudart": drawingJSON}))
	}
	app := b.release(pkgSpec{id: appID, version: "1.0.0",
		extra: `,"profiles":{"gmcp-plus":{"file":"gmcp.xml"}},"requires":[{"id":"` + packID + `","version":"^1.0","optional":true}]`,
		files: map[string]string{"gmcp.xml": `<gmcp><art-pack alias="ships" id="` + packID + `"/></gmcp>`, "art/own.mudart": drawingJSON}})
	dir := b.repo("", 1, nil, false, app, skin("dev/waypointmu/red", "scout.mudart"), skin("dev/waypointmu/blue", "hauler.mudart"))
	b.add("main", dir, SourceConfig{})
	b.install(Request{ID: appID}, Approval{})
	for _, id := range []string{"dev/waypointmu/red", "dev/waypointmu/blue"} {
		b.install(Request{ID: id}, Approval{})
	}

	// Without the pack: unavailable, and the file of the package still works.
	a := must(b.m.Art("", appID))
	if len(a.Unavailable) != 1 || a.Unavailable[0] != packID || len(a.Aliases) != 1 {
		t.Fatal("aliases:", a.Aliases, a.Unavailable)
	}
	scout := must(gmcpplus.ParseArtRef("@ships/scout.mudart", false))
	own := gmcpplus.ArtRef{File: "art/own.mudart"}
	f, ok, reports := a.Draw(&scout, &own, nil, nil, nil)
	if !ok || f.Package != appID || len(reports) != 1 || reports[0] != (ArtReport{gmcpplus.ArtMissing, "@ships/scout.mudart"}) {
		t.Fatal(f, ok, reports)
	}

	// The pack arrives later and is found.
	b.repo(dir, 2, nil, false, app, pack, skin("dev/waypointmu/red", "scout.mudart"), skin("dev/waypointmu/blue", "hauler.mudart"))
	b.install(Request{ID: packID}, Approval{})
	a = must(b.m.Art("", appID))
	red, blue := must(b.m.ArtSkin("", "dev/waypointmu/red")), must(b.m.ArtSkin("", "dev/waypointmu/blue"))
	from := func(name string, look, place *ArtSkin) string {
		t.Helper()
		f, err := a.Find("@ships/"+name+".mudart", look, place)
		if err != nil {
			t.Fatal(err)
		}
		if got := must(f.Read()); string(got) != drawingJSON {
			t.Fatal("read", string(got))
		}
		if _, err := os.Stat(f.File()); err != nil {
			t.Fatal(err)
		}
		return f.Package
	}
	want(t, from("scout", nil, nil), packID)
	want(t, from("scout", nil, red), "dev/waypointmu/red")
	want(t, from("scout", blue, red), "dev/waypointmu/red") // the look lacks it: the place theme
	want(t, from("hauler", blue, red), "dev/waypointmu/blue")
	want(t, from("station", blue, red), "dev/waypointmu/blue") // both have it: the player's look
	want(t, from("unknown", blue, red), packID)

	f = must(a.Find("@ships/scout.mudart", nil, nil))
	if _, err := f.Beside("pics/a.png"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"../mudpackage.json", "/etc/passwd", "pics/../../x", "PICS/a.png"} {
		if _, err := f.Beside(bad); err == nil {
			t.Error("beside", bad)
		}
	}
	for _, bad := range []string{"@ships/../mudpackage.json", "@ships/../../x.mudart", "@ships/..%2f.mudart", "@ships//etc/x.mudart",
		"@ships/Scout.mudart", "@ships/SCOUT.mudart", "@sneak/scout.mudart", "@nobody/scout.mudart", "../" + appID + "/art/own.mudart",
		"/etc/passwd", "art/../art/own.mudart", "@ships/art-packs/x.mudart", ""} {
		if f, err := a.Find(bad, blue, red); err == nil {
			t.Errorf("%q found %s", bad, f.File())
		}
	}
	chosen := must(gmcpplus.ParseArtRef("@ships/{@Char.Status:v}.mudart", false))
	fallback := must(gmcpplus.ParseArtRef("@ships/unknown.mudart", false))
	f, ok, reports = a.Draw(&chosen, &fallback, func(gmcpplus.Value) (string, bool) { return "../secret", true }, nil, nil)
	if !ok || f.Path != "unknown.mudart" || len(reports) != 1 || reports[0] != (ArtReport{gmcpplus.ArtNameRefused, "@ships/{@Char.Status:v}.mudart"}) {
		t.Fatal(f, ok, reports)
	}
	if _, err := b.m.ArtSkin("", appID); err == nil {
		t.Error("a package is not a skin")
	}
}
