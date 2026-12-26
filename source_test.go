package gmcpkg

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCheckSourceReportsByField(t *testing.T) {
	long := strings.Repeat("é", rules.Limits.Title+1)
	dir := source(t, `{"format":1,"id":"dev/a/b","kind":"world","version":"1.0.0","title":"`+long+`","extra":1,
		"targets":[{"platform":"mudlet","versions":">=4","sandbox":"maybe","oops":true}],
		"permissions":[{"name":"notify","reason":""}],
		"entries":[{"lang":"lua","file":"gone.lua","priority":0,"libraries":[{"id":"dev/a/lib","version":"^1"}]}]}`,
		map[string]string{"main.lua": "x"})
	r := must(CheckSource(dir, BuildOptions{}))
	var fields []string
	for _, e := range r.Errors {
		fields = append(fields, e.Field)
	}
	for _, want := range []string{"title", "extra", "targets[0].sandbox", "targets[0].oops", "permissions[0].reason",
		"entries[0].file", "entries[0].priority", "entries[0].libraries[0].id"} {
		if !slices.Contains(fields, want) {
			t.Errorf("no error for %s in %v", want, r.Errors)
		}
	}
	if _, err := Build(dir, BuildOptions{}); err == nil {
		t.Fatal("built an invalid source")
	}
	if e := CheckManifest([]byte(`{"format":1,"id":"dev/a/b","kind":"doc","version":"1.0.0","title":"ok"}`)); len(e) != 0 {
		t.Fatal(e)
	}
	// The limit is in characters, however many bytes they take.
	if e := CheckManifest([]byte(`{"format":1,"id":"dev/a/b","kind":"doc","version":"1.0.0","title":"` + long[:2*rules.Limits.Title] + `"}`)); len(e) != 0 {
		t.Fatal(e)
	}
}

func TestWhatShips(t *testing.T) {
	files := map[string]string{"main.lua": "x", "README.md": "r", "tools/build.py": "p", "source/a.ts": "t",
		"node_modules/x/index.js": "n", "docs/README.md": "kept", "data/table.py": "kept", "secret.key": "k",
		"notes.txt": "n", ".gmcpkgignore": "# mine\nnotes.txt\n!/README.md\n"}
	manifest := `{"format":1,"id":"dev/a/b","kind":"world","version":"1.0.0","title":"t",
		"targets":[{"platform":"any","versions":"*"}],"entries":[{"lang":"lua","file":"main.lua","priority":1}]}`
	dir := source(t, manifest, files)
	paths := func(o BuildOptions) string {
		var out []string
		for _, f := range must(Open(must(Build(dir, o)))).Manifest.Files {
			out = append(out, f.Path)
		}
		return strings.Join(out, " ")
	}
	if got := paths(BuildOptions{}); got != "README.md data/table.py docs/README.md main.lua" {
		t.Fatal(got)
	}
	if got := paths(BuildOptions{Ignore: []string{"data/", "docs/*"}}); got != "README.md main.lua" {
		t.Fatal(got)
	}
	if got := paths(BuildOptions{NoDefaults: true}); !strings.Contains(got, "tools/build.py") || strings.Contains(got, "notes.txt") {
		t.Fatal(got)
	}
	// A default folder the manifest points into ships.
	src := source(t, strings.Replace(manifest, `"file":"main.lua"`, `"file":"src/main.lua"`, 1),
		map[string]string{"src/main.lua": "x", "src/helper.lua": "y"})
	if n := len(must(Open(must(Build(src, BuildOptions{})))).Files); n != 2 {
		t.Fatal(n)
	}
	// An unsigned build runs only in developer mode.
	b := newBench(t)
	path := b.t.TempDir() + "/u.mudcpk"
	os.WriteFile(path, must(Build(dir, BuildOptions{})), 0o600)
	p := must(b.m.PrepareFiles(ctx, FileRequest{Paths: []string{path}}))
	if c := p.Plan.Changes[0]; c.Trust != DataOnly || c.CanTrustFile {
		t.Fatalf("%+v", c)
	}
}

func TestSpecSourceFixtures(t *testing.T) {
	valid, err := os.ReadFile("../gmcpkg-std/tests/valid/source-manifest.package.json")
	if err != nil {
		t.Skip("spec checkout not beside this repository")
	}
	if e := CheckManifest(valid); len(e) != 0 {
		t.Fatal(e)
	}
}

// A Mudlet package file is carried like any other file, under an entry of lang "mpackage".
func TestCarriedMpackage(t *testing.T) {
	manifest := `{"format":1,"id":"dev/a/healer","kind":"world","version":"1.2.0","title":"Healer",
		"targets":[{"platform":"mudlet","versions":">=4.17","sandbox":"none"}],
		"entries":[{"lang":"mpackage","file":"healer.mpackage","priority":1}]}`
	big := strings.Repeat("x", rules.Limits.Script+1) // not a script module: no script limit
	for i := range 2 {
		m := manifest
		if i == 1 {
			m = strings.Replace(manifest, `"platform":"mudlet"`, `"platform":"qmud"`, 1)
		}
		files := map[string]string{"healer.mpackage": "PK anything"}
		if i == 0 {
			files["extra.mpackage"] = big
		}
		r := must(CheckSource(source(t, m, files), BuildOptions{}))
		if i == 0 && slices.ContainsFunc(r.Errors, func(e FieldError) bool { return strings.Contains(e.Message, "script") }) {
			t.Fatalf("%+v", r.Errors)
		}
		if i == 1 && !slices.ContainsFunc(r.Errors, func(e FieldError) bool { return strings.Contains(e.Message, "needs a mudlet target") }) {
			t.Fatalf("%+v", r.Errors)
		}
	}
	p := must(Open(must(Build(source(t, manifest, map[string]string{"healer.mpackage": "PK anything"}), BuildOptions{}))))
	if p.Manifest.Entries[0].Lang != LangMpackage || string(p.Files["healer.mpackage"]) != "PK anything" {
		t.Fatalf("%+v", p.Manifest)
	}
	for _, kind := range []string{`"world","scope":"global"`, `"extension","scope":"world"`} {
		e := CheckManifest([]byte(`{"format":1,"id":"dev/a/b","version":"1.0.0","title":"t","targets":[{"platform":"mudlet","versions":"*"}],"kind":` + kind + `}`))
		if len(e) == 0 {
			t.Fatal("accepted", kind)
		}
	}
}

func TestDocumentPacksAndAttributes(t *testing.T) {
	b := newBench(t)
	b.cfg.Accepts = []string{"*"}
	b.reopen()
	dir := source(t, `{"format":1,"id":"dev/waypointmu/help","kind":"doc","version":"1.0.0","title":"Help",
		"attributes":{"role":"manual","audience":["player"],"categories":["start"],"icon":"art/i.png","waypointmu-client":{"menu":"Help"}}}`,
		map[string]string{"art/i.png": "p", "docs/packages.md": "---\ntitle: Packages\ntopics: [package manager, wpk]\nsection: Lua\norder: 70\n---\ntext\n",
			"docs/other.md": "# Other things\n"})
	packed := b.pack(t, dir)
	index := string(must(Open(packed)).Files["docs.json"])
	for _, want := range []string{`"name": "packages"`, `"title": "Packages"`, `"package manager"`, `"order": 70`, `"title": "Other things"`} {
		if !strings.Contains(index, want) {
			t.Errorf("docs.json lacks %s:\n%s", want, index)
		}
	}
	b.add("main", b.repo("", 1, nil, false, packed), SourceConfig{})
	for f, n := range map[Filter]int{{Role: "client-help"}: 1, {Role: "manual"}: 0, {Audience: "player", Category: "start"}: 1, {Role: "theme"}: 0, {Audience: "staff"}: 0, {Kind: "doc"}: 1} {
		got, _, err := b.m.Find(ctx, f)
		if err != nil || len(got) != n {
			t.Errorf("%+v found %d, %v", f, len(got), err)
		}
	}
	for field, attrs := range map[string]string{"attributes.icon": `{"icon":"../x"}`, "attributes.audience": `{"audience":["root"]}`, "attributes.documents": `{"documents":[{"id":"nope"}]}`,
		"attributes": `{"x":"` + strings.Repeat("y", 17000) + `"}`} {
		e := CheckManifest([]byte(`{"format":1,"id":"dev/a/b","kind":"skin","version":"1.0.0","title":"t","files":[],"attributes":` + attrs + `}`))
		if !slices.ContainsFunc(e, func(f FieldError) bool { return f.Field == field }) {
			t.Error(field, e)
		}
	}
}

func TestOpenAsProject(t *testing.T) {
	b := newBench(t)
	files := map[string]string{"main.lua": "x", "README.md": "shipped on purpose", "src/helper.lua": "y",
		".gmcpkgignore": "!/README*\n!/src/\n"}
	orig := b.pack(t, source(t, `{"format":1,"id":"dev/waypointmu/tool","kind":"world","version":"1.0.0","title":"t",
		"targets":[{"platform":"qmud","versions":"*"}],"entries":[{"lang":"lua","file":"main.lua","priority":1}]}`, files))
	dir := filepath.Join(t.TempDir(), "project")
	b.add("main", b.repo("", 1, nil, false, orig), SourceConfig{})
	// Not for this platform, so not installable, but it can be opened.
	if _, err := b.m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/tool"}); err == nil {
		t.Fatal("installable")
	}
	if all, _, err := b.m.Browse(ctx, Filter{}); err != nil || len(all) != 1 || all[0].Fits {
		t.Fatal(all, err)
	}
	p, err := b.m.OpenProject(ctx, ProjectRequest{Dir: dir, ID: "dev/waypointmu/tool", Source: "main"})
	if err != nil || p.Signature.Status != "valid" || !p.Signature.SoleSigned || p.Manifest != must(Open(orig)).SHA {
		t.Fatalf("%+v %v", p, err)
	}
	if b.ids() != "" {
		t.Fatal("opening installed something")
	}
	if _, err := os.Stat(filepath.Join(dir, "signatures")); err == nil {
		t.Fatal("signatures were carried over")
	}
	again := must(Open(must(Build(dir, BuildOptions{}))))
	if again.SHA != p.Manifest || len(again.Records) != 0 {
		t.Fatalf("repacked: %+v", again.Manifest.Files)
	}
	_, err = Unpack(orig, dir, "x", nil)
	refused(t, err, "not empty")
	_, err = Unpack([]byte("junk"), filepath.Join(t.TempDir(), "j"), "x", nil)
	if err == nil {
		t.Fatal("junk opened")
	}
	z := must(ToTarZstd(orig))
	if got := must(Unpack(z, filepath.Join(t.TempDir(), "z"), "z", nil)); got.Signature.Status != "valid" || got.Signature.SoleSigned {
		t.Fatalf("%+v", got.Signature)
	}
}
