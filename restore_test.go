package gmcpkg

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRestoreState(t *testing.T) {
	b, _, _ := versions(t, "", "1.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.m.Pin("", appID, true)
	for _, damage := range []string{"", `{"format":1,`, "null"} {
		os.WriteFile(b.m.path("state.json"), []byte(damage), 0o600)
		if _, err := OpenManager(b.cfg); err == nil {
			t.Fatal("opened damaged state", damage)
		}
		if err := RestoreState(b.cfg.Dir); err != nil {
			t.Fatal(err)
		}
		b.reopen()
		must(b.m.Get("", appID))
	}
}

func TestRollbackLossIsNamed(t *testing.T) {
	b, dir, rel := versions(t, "", "1.0.0", "2.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.set("A", appID, "a1")
	b.repo(dir, 2, nil, false, rel...)
	if err := b.update(appID); err != nil {
		t.Fatal(err)
	}
	if lost := must(b.m.RollbackLoss("", appID)); len(lost) != 0 {
		t.Fatal(lost)
	}
	b.set("A", appID, "a2")
	if lost := must(b.m.RollbackLoss("A", appID)); len(lost) != 1 || lost[0] != "A" {
		t.Fatal(lost)
	}
}

func TestOldTemporaryFilesAreSwept(t *testing.T) {
	b := newBench(t)
	f := filepath.Join(b.cfg.Dir, ".tmp-123")
	os.WriteFile(f, nil, 0o600)
	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(f, old, old)
	b.reopen()
	if _, err := os.Stat(f); err == nil {
		t.Fatal("not swept")
	}
}
