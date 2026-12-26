package gmcpkg

import (
	"encoding/json"
	"io/fs"
	"os"
	"slices"
	"testing"
	"time"
)

func TestDocsIndexKeepsRealPages(t *testing.T) {
	page := "---\ntitle: T\n---\ntext\n"
	payload := map[string][]byte{
		"README.md": []byte("# About this source\n"), "LICENSE.md": []byte("---\nnot closed\n"),
		"NOTICE.md":         []byte("\xef\xbb\xbf---\r\ntitle: Notices\r\n---\r\n"),
		"topics/license.md": []byte(page), "topics/readme.md": []byte("# Reading\n"), "topics/notice.md": []byte(page),
	}
	if err := addDocsIndex(Object{"kind": "doc", "title": "H"}, payload); err != nil {
		t.Fatal(err)
	}
	var index struct{ Pages []docPage }
	if err := json.Unmarshal(payload["docs.json"], &index); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range index.Pages {
		got = append(got, p.File)
	}
	slices.Sort(got)
	want := []string{"NOTICE.md", "topics/license.md", "topics/notice.md", "topics/readme.md"}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestSequencePerRepository(t *testing.T) {
	s := newSolo(t)
	key := must(NewKey())
	ap := must(Pack(app(t, "dev/someone/vitals"), key, nil, t0))
	publish := func(id string, seq int) fs.FS {
		dir := t.TempDir()
		if err := BuildRepo(dir, RepoOptions{ID: id, Name: id, Role: "independent", Namespaces: []string{"dev/someone/*"},
			Sequence: seq, Now: t0, Expires: t0.AddDate(1, 0, 0), Signer: key}, [][]byte{ap}); err != nil {
			t.Fatal(err)
		}
		return os.DirFS(dir)
	}
	add := func(c *Client, id string, seq int) error {
		_, err := c.AddRepo(id, publish(id, seq), AddOptions{Fingerprint: key.ID()})
		return err
	}
	c := s.client(t0.Add(time.Hour))
	for _, err := range []error{add(c, "dev/someone/a", 50), add(c, "dev/someone/b", 3)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	refused(t, add(c, "dev/someone/a", 49), "rollback")
	refused(t, add(c, "dev/someone/b", 2), "rollback")

	// State saved when only the key was recorded still holds every repository of that key.
	old := s.client(t0.Add(time.Hour))
	old.State.Sequences[key.ID()] = 10
	refused(t, add(old, "dev/someone/a", 9), "rollback")
	if err := add(old, "dev/someone/a", 12); err != nil {
		t.Fatal(err)
	}
	refused(t, add(old, "dev/someone/a", 11), "rollback")
	refused(t, add(old, "dev/someone/b", 9), "rollback")
}

func TestRepublishKeepsTimesAndReleases(t *testing.T) {
	s := newSolo(t)
	dir := t.TempDir()
	one := s.pack(t, library(t, "dev/waypointmu/cairn-lua", "1.0.0"))
	two := s.pack(t, library(t, "dev/waypointmu/cairn-lua", "1.1.0"))
	changed := s.pack(t, source(t, `{"format":1,"id":"dev/waypointmu/cairn-lua","kind":"library","version":"1.0.0","title":"changed",
		"targets":[{"platform":"mudlet","versions":">=4.17"}],
		"provides":[{"id":"cairn","lang":"lua","version":"1.0.0","module":"lib/cairn.lua"}]}`,
		map[string]string{"lib/cairn.lua": "return {}\n"}))
	o := RepoOptions{ID: "dev/waypointmu/main", Name: "Main", Role: "registry", Namespaces: []string{"dev/waypointmu/*"},
		Sequence: 1, Now: t0, Expires: t0.AddDate(1, 0, 0), Signer: s.everyday, Cert: s.cert, Roots: []Object{s.root}}
	build := func(at time.Time, archives ...[]byte) error {
		o.Now = at
		o.Sequence++
		return BuildRepo(dir, o, archives)
	}
	times := func() []string {
		l := must(published(dir, "dev/waypointmu/cairn-lua"))
		return []string{l["1.0.0"].Published, l["1.1.0"].Published}
	}
	later := t0.Add(48 * time.Hour)
	for _, err := range []error{build(t0, one), build(later, one, two)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := times(); !slices.Equal(got, []string{stamp(t0), stamp(later)}) {
		t.Fatal(got)
	}
	before := must(os.ReadFile(dir + "/repo.json"))
	refused(t, build(later, two, changed), "different manifest")
	if string(must(os.ReadFile(dir+"/repo.json"))) != string(before) || len(must(os.ReadDir(dir+"/blob"))) != 2 {
		t.Fatal("a refused publish wrote something")
	}
	o.Replace = true
	if err := build(later, changed, two); err != nil {
		t.Fatal(err)
	}
	if got := times(); !slices.Equal(got, []string{stamp(later), stamp(later)}) {
		t.Fatal(got)
	}
}
