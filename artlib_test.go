package gmcpkg

import (
	"strings"
	"testing"
)

const packID = "waypointmu/ship-art"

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
	other := b.release(pkgSpec{id: "waypointmu/radar", version: "1.0.0",
		extra: `,"requires":[{"id":"` + packID + `","version":"~1.3","optional":true}]`})
	b.repo(dir, 2, nil, false, one, old, newer, other)
	b.install(Request{ID: "waypointmu/radar"}, Approval{})
	want(t, b.ids(), "waypointmu/radar@1.0.0 "+packID+"@1.2.0 "+appID+"@1.0.0")
	// An update of the pack stays within what its optional users accept.
	if err := b.update(packID); err == nil {
		t.Error("an update left an optional user without its pictures")
	}
	want(t, must(b.m.Get("", packID)).Version, "1.2.0")
}
