package gmcpkg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExcludedAgreesWithTheIgnoreFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, IgnoreFile), []byte("jobs/\n*.py\nmodels/proto/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := Excluded(dir, nil, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rel  string
		dir  bool
		want bool
	}{
		{IgnoreFile, false, true}, {"jobs", true, true}, {"models/a.py", false, true}, {"models/proto", true, true},
		{"README.md", false, true}, {"signatures", true, true}, {"models/a.mud3de", false, false}, {"art/x.mudart", false, false},
	} {
		if got := out(c.rel, c.dir); got != c.want {
			t.Errorf("%s: excluded %v, want %v", c.rel, got, c.want)
		}
	}
}
