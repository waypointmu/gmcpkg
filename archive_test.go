package gmcpkg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestArchiveFixtures(t *testing.T) {
	dir := "../gmcpkg-std/tests/archives"
	if _, err := os.Stat(dir); err != nil {
		t.Skip("spec checkout not beside this repository")
	}
	for _, kind := range []string{"valid", "invalid"} {
		files, _ := filepath.Glob(filepath.Join(dir, kind, "*.mudcpk"))
		if len(files) == 0 {
			t.Fatal("no fixtures", kind)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			pk, err := Open(b)
			if err == nil {
				err = CheckAuthoring(pk.Raw)
			}
			if kind == "valid" && err != nil {
				t.Errorf("%s refused: %v", filepath.Base(f), err)
			}
			if kind == "invalid" && err == nil {
				t.Errorf("%s ACCEPTED", filepath.Base(f))
			}
		}
	}
}
