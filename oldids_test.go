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
	if _, err := OpenManager(Config{Dir: dir, Platform: "test", Version: "1.0.0", AppVersion: "0.4.7-beta.1"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if strings.Contains(string(b), `"owner/pack"`) || !strings.Contains(string(b), "c/owner/pack") {
		t.Fatalf("state: %s", b)
	}
	if !strings.Contains(string(b), `"app_version": "0.4.7.1"`) {
		t.Fatalf("not marked with the version: %s", b)
	}
	for name, want := range map[string]bool{"store/owner": false, "store/c+owner/pack/1/f": true, "data/owner/kept": true} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); (err == nil) != want {
			t.Errorf("%s: there is %v, want %v", name, err == nil, want)
		}
	}
}

func TestRecordsWithoutAKindAreDropped(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SharedIndexFile), []byte(`{"format":1,"packages":[{"id":"owner/pack"},{"id":"c/owner/pack"},{"id":"_wpk/map"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	idx, err := ReadShared(dir)
	if err != nil || len(idx.Packages) != 2 || idx.Packages[0].ID != "c/owner/pack" {
		t.Fatalf("index: %v %v", idx.Packages, err)
	}
}

func TestTheUpgradeRunsOnce(t *testing.T) {
	for _, c := range []struct {
		recorded, app string
		wiped         bool
	}{
		{"", "0.4.7-beta.1", true},
		{"0.4.6.6", "0.4.7-beta.1", true},
		{"0.4.7.1", "0.4.7-beta.2", false},
		{"0.5.0.0", "0.4.7-beta.1", false},
		{"", "", false}, // a tool: it leaves the folder to the client
	} {
		dir := t.TempDir()
		state := `{"format":1,"app_version":"` + c.recorded + `","installed":{"\\u0000owner/pack":{"id":"owner/pack"}}}`
		if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(state), 0o600); err != nil {
			t.Fatal(err)
		}
		m, err := OpenManager(Config{Dir: dir, Platform: "test", Version: "1.0.0", AppVersion: c.app})
		if err != nil {
			t.Fatal(err)
		}
		if m.Upgraded() != c.wiped {
			t.Errorf("recorded %q, client %q: upgraded %v, want %v", c.recorded, c.app, m.Upgraded(), c.wiped)
		}
	}
}
