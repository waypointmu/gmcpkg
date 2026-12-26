package gmcpkg

import (
	"encoding/json"
	"testing"
)

func TestDeveloperModeNeverRunsAConvertedPackageUnchecked(t *testing.T) {
	e := newA(t)
	m := e.mgr()
	m.SetDeveloper(true)
	s := spec{id: "cv/mudlet/thing-01234567", ver: "1.0.0"}
	p, err := m.PrepareFiles(ctx, FileRequest{Unverified: true, Paths: []string{e.file(e.unsigned(s))}})
	refusedPlan(t, p, err)
	if _, err := m.PrepareFolder(ctx, e.folder(s), "", true); err == nil {
		t.Error("a folder stood in for a converter's signature")
	}
	c := &Client{Developer: true}
	if path, err := c.Verify(must(Open(e.unsigned(s))), &Source{unverified: true}); err == nil {
		t.Error("from an unverified repository it runs as", path)
	}
}

// What the root blocked only the root lifts, also after a client has put it away and read it back.
func TestOnlyTheRootLiftsARootBlock(t *testing.T) {
	root := Block{Source: SourceMudlet, SourceSHA: "ab", Action: ActionBlock, Time: "2027-01-01T00:00:00Z", Root: true}
	b, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	var kept Block
	if err := json.Unmarshal(b, &kept); err != nil {
		t.Fatal(err)
	}
	bs := Blocks{}
	bs.Add(kept)
	bs.Add(Block{Source: SourceMudlet, SourceSHA: "ab", Action: ActionUnblock, Time: "2027-01-02T00:00:00Z", KeyID: "community"})
	if _, blocked := bs.Blocked(SourceMudlet, "ab"); !blocked {
		t.Error("a community lifted the root's block")
	}
	bs.Add(Block{Source: SourceMudlet, SourceSHA: "ab", Action: ActionUnblock, Time: "2027-01-03T00:00:00Z", Root: true})
	if _, blocked := bs.Blocked(SourceMudlet, "ab"); blocked {
		t.Error("the root could not lift its own block")
	}
}
