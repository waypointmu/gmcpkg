package gmcpkg

import (
	"os"
	"path/filepath"
	"testing"
)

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
