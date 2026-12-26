package gmcpkg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuiltInMeets(t *testing.T) {
	built := []Provide{{ID: "cairn", Lang: "lua", Version: "0.9.9"}}
	for _, c := range []struct {
		n    Need
		lang string
		want bool
	}{
		{Need{ID: "cairn", Version: "^0.9"}, "lua", true},
		{Need{ID: "cairn", Version: ">=0.9.9"}, "lua", true},
		{Need{ID: "cairn", Version: "^1.0"}, "lua", false},
		{Need{ID: "cairn", Version: "^0.9"}, "js", false},
		{Need{ID: "other", Version: "*"}, "lua", false},
		{Need{ID: "cairn", Version: "*", Features: []Feature{{Name: "panels", Version: 1}}}, "lua", false},
	} {
		if got := builtInMeets(built, c.n, c.lang); got != c.want {
			t.Errorf("%+v %s: %v", c.n, c.lang, got)
		}
	}
}

func TestCheckWarnsOfABundledCairn(t *testing.T) {
	for file, want := range map[string]bool{"cairn/init.lua": true, "scripts/cairn.js": true, "lib/cairn/core.lua": true,
		"main_cairn.lua": false, "cairn/notes.txt": false} {
		dir := t.TempDir()
		for name, body := range map[string]string{"mudpackage.json": `{"format":1,"id":"dev/test/own","kind":"world","version":"1.0.0","title":"Own",
			"targets":[{"platform":"waypointmu-engine","versions":"*","sandbox":"enforced"}],
			"entries":[{"lang":"lua","file":"main.lua","priority":1}]}`, "main.lua": "return {}", file: "return {}"} {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r, err := CheckSource(dir, BuildOptions{})
		if err != nil || len(r.Errors) > 0 {
			t.Fatal(file, err, r.Errors)
		}
		got := false
		for _, w := range r.Warnings {
			got = got || w.Code == "bundled_cairn"
		}
		if got != want {
			t.Errorf("%s: warned %v: %+v", file, got, r.Warnings)
		}
	}
}
