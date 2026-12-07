package gmcpkg

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestCheckSourceReportsByField(t *testing.T) {
	long := strings.Repeat("é", 121)
	dir := source(t, `{"format":1,"id":"a/b","kind":"package","version":"1.0.0","title":"`+long+`","extra":1,
		"targets":[{"platform":"mudlet","versions":">=4","sandbox":"maybe","oops":true}],
		"permissions":[{"name":"notify","reason":""}],
		"entries":[{"lang":"lua","file":"gone.lua","priority":0,"libraries":[{"id":"a/lib","version":"^1"}]}]}`,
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
	if e := CheckManifest([]byte(`{"format":1,"id":"a/b","kind":"help","version":"1.0.0","title":"ok"}`)); len(e) != 0 {
		t.Fatal(e)
	}
	// 120 characters is allowed however many bytes they take.
	if e := CheckManifest([]byte(`{"format":1,"id":"a/b","kind":"help","version":"1.0.0","title":"` + long[:240] + `"}`)); len(e) != 0 {
		t.Fatal(e)
	}
}

func TestWhatShips(t *testing.T) {
	files := map[string]string{"main.lua": "x", "README.md": "r", "tools/build.py": "p", "source/a.ts": "t",
		"node_modules/x/index.js": "n", "docs/README.md": "kept", "data/table.py": "kept", "secret.key": "k",
		"notes.txt": "n", ".gmcpkgignore": "# mine\nnotes.txt\n!/README.md\n"}
	manifest := `{"format":1,"id":"a/b","kind":"package","version":"1.0.0","title":"t",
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
