package gmcpkg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenWipesRecordsWithoutAKind(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("state.json", `{"format":1,"installed":{"\u0000owner/pack":{"id":"owner/pack"},"\u0000c/owner/pack":{"id":"c/owner/pack"}}}`)
	write("store/owner/pack/1/f", "old")
	write("store/c+owner/pack/1/f", "new")
	write("data/owner/kept", "data")
	if _, err := OpenManager(Config{Dir: dir, Platform: "test", Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if strings.Contains(string(b), `"owner/pack"`) || !strings.Contains(string(b), "c/owner/pack") {
		t.Fatalf("state: %s", b)
	}
	if !strings.Contains(string(b), `"upgraded": 1`) {
		t.Fatalf("not marked as upgraded: %s", b)
	}
	if !strings.Contains(string(b), `"test": "1.0.0"`) {
		t.Fatalf("no saving version: %s", b)
	}
	for name, want := range map[string]bool{"store/owner": false, "store/c+owner/pack/1/f": true, "data/owner/kept": true} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); (err == nil) != want {
			t.Errorf("%s: there is %v, want %v", name, err == nil, want)
		}
	}
}

func TestRecordsWithoutAKindAreDropped(t *testing.T) {
	d, err := parseState([]byte(`{"format":1,"installed":{"\u0000owner/pack":{"id":"owner/pack"},"\u0000c/owner/pack":{"id":"c/owner/pack"},"\u0000_wpk/map":{"id":"_wpk/map"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Installed) != 2 || d.Installed["\x00c/owner/pack"] == nil {
		t.Fatalf("state kept %v", d.Installed)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SharedIndexFile), []byte(`{"format":1,"packages":[{"id":"owner/pack"},{"id":"c/owner/pack"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	idx, err := ReadShared(dir)
	if err != nil || len(idx.Packages) != 1 || idx.Packages[0].ID != "c/owner/pack" {
		t.Fatalf("index: %v %v", idx.Packages, err)
	}
}

func TestTheUpgradeRunsOnce(t *testing.T) {
	d, err := parseState([]byte(`{"format":1,"upgraded":1,"installed":{"\\u0000owner/pack":{"id":"owner/pack"}}}`))
	if err != nil || d.upgrading || len(d.Installed) != 1 {
		t.Fatalf("upgraded folder was looked over again: %v %v", d.Installed, err)
	}
}
