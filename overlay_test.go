package gmcpkg

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOverlay(t *testing.T) {
	b := newBench(t)
	files := source(t, "{}", map[string]string{"a.txt": "shared", "d/b.txt": "b", "d/c.txt": "c"})
	r := must(b.m.AddHost(HostPackage{Format: "other", Name: "My Mapper", Version: "1.0", Dir: files}))
	if !strings.HasPrefix(r.ID, "_other/my-mapper-") {
		t.Fatal(r.ID)
	}
	one, two := must(b.m.Overlay("one", r.ID)), must(b.m.Overlay("two", r.ID))
	read := func(o *Overlay, name string) string {
		s, err := fs.ReadFile(o, name)
		if err != nil {
			return "-"
		}
		return string(s)
	}
	list := func(o *Overlay, dir string) string {
		var out []string
		for _, e := range must(o.ReadDir(dir)) {
			out = append(out, e.Name())
		}
		return strings.Join(out, " ")
	}
	if err := one.WriteFile("a.txt", []byte("mine")); err != nil {
		t.Fatal(err)
	}
	if err := one.RemoveAll("d/b.txt"); err != nil {
		t.Fatal(err)
	}
	one.WriteFile("d/new.txt", []byte("n"))
	if read(one, "a.txt")+read(two, "a.txt") != "mineshared" || read(one, "d/b.txt") != "-" || read(two, "d/b.txt") != "b" {
		t.Fatal(read(one, "a.txt"), read(two, "a.txt"))
	}
	if got := list(one, "d"); got != "c.txt new.txt" {
		t.Fatal(got)
	}
	one.RemoveAll("d")
	if err := one.Mkdir("d"); err != nil || list(one, "d") != "" || list(two, "d") != "b.txt c.txt" {
		t.Fatal(err, list(one, "d"))
	}
	p := must(two.WritePath("d/c.txt"))
	if readTest(filepath.Dir(p), "c.txt") != "c" {
		t.Fatal("not copied up")
	}
	for _, bad := range []string{"../x", "/etc/passwd", ".wh.a.txt", "d/.wh..wh..opq"} {
		if err := one.WriteFile(bad, nil); err == nil {
			t.Error("wrote", bad)
		}
	}
	// A link planted in the world's data cannot lead outside it.
	os.Symlink(t.TempDir(), filepath.Join(one.Upper, "out"))
	if err := one.WriteFile("out/x", []byte("x")); err == nil {
		t.Fatal("escaped through a link")
	}
	// The installed files were never touched, and reset gives them back.
	if !must(b.m.Load("one", r.ID)).RunsCode {
		t.Fatal("installed files changed")
	}
	if err := b.m.ResetData("one", r.ID); err != nil {
		t.Fatal(err)
	}
	one = must(b.m.Overlay("one", r.ID))
	if read(one, "a.txt") != "shared" {
		t.Fatal(read(one, "a.txt"))
	}
	// A new version may start clean, and going back brings the old data.
	one.WriteFile("kept.txt", []byte("k"))
	must(b.m.AddHost(HostPackage{Format: "other", Name: "My Mapper", Version: "2.0", ResetData: true,
		Dir: source(t, "{}", map[string]string{"a.txt": "v2"})}))
	one = must(b.m.Overlay("one", r.ID))
	if read(one, "kept.txt") != "-" || read(one, "a.txt") != "v2" {
		t.Fatal("not reset")
	}
	must(b.m.Revert("", r.ID, false))
	linked := must(b.m.AddHost(HostPackage{Format: "other", Name: "single", Link: filepath.Join(files, "a.txt")}))
	_, err := b.m.Overlay("one", linked.ID)
	refused(t, err, "no folder")
	yes := true
	for _, name := range []string{"fs:write:/p", "notify", "worlds:all", "process"} {
		if err := b.m.SetGrant("", r.ID, "one", name, &yes); err != nil {
			t.Fatal(err)
		}
	}
	if must(b.m.Allowed("one", r.ID, "worlds:all")) || must(b.m.Allowed("one", r.ID, "process")) || !must(b.m.Allowed("one", r.ID, "fs:read:/p/x")) {
		t.Fatal("a package in a world reached the client")
	}
	// An unsigned update asks again, but keeps the folders given.
	must(b.m.AddHost(HostPackage{Format: "other", Name: "My Mapper", Version: "3.0", SHA256: "abc", Dir: source(t, "{}", map[string]string{"a.txt": "v3"})}))
	if must(b.m.Allowed("one", r.ID, "notify")) || !must(b.m.Allowed("one", r.ID, "fs:write:/p")) {
		t.Fatal("grants across an update")
	}
	must(b.m.Revert("", r.ID, false))
	one = must(b.m.Overlay("one", r.ID))
	if read(one, "kept.txt")+read(one, "a.txt") != "kshared" {
		t.Fatal(read(one, "kept.txt"), read(one, "a.txt"))
	}
}

func TestCovering(t *testing.T) {
	const p = "waypointmu-engine/"
	for _, c := range []struct {
		have, want string
		old, ok    bool
	}{
		{p + "gmcp:Char", p + "gmcp:Char.Vitals", false, true},
		{p + "gmcp:Char.Vitals", p + "gmcp:Char", false, false},
		{p + "gmcp:supports", p + "gmcp:supports.x", false, false},
		{p + "fs:write:/a", p + "fs:read:/a/b", false, true},
		{p + "fs:read:/a", p + "fs:write:/a", false, false},
		{p + "session:connect:a.example", p + "session:connect:a.example.evil", false, false},
		{p + "clipboard:write", p + "clipboard:read", false, false},
		{p + "gmcp:Char", "other/gmcp:Char.Vitals", false, false},
		{"fs:read:/a", "fs:read:/a/b", false, true},
		{"fs:read:/a", "fs:read:/ab", false, false},
		{"fs:read:/a", "fs:read:/a/../b", false, false},
		{"fs:write:/a", "fs:read:/a", false, false},
		{"fs:write:/a", "fs:read:/a", true, true},
		{"net:*.example.org", "net:a.example.org", false, true},
		{"net:example.org", "net:a.example.org", false, false},
	} {
		if covers(c.have, c.want, c.old) != c.ok {
			t.Errorf("covers(%q, %q, %v)", c.have, c.want, c.old)
		}
	}
	if allow, ok := answer(map[string]bool{p + "gmcp:A": true, p + "gmcp:A.B": false}, p+"gmcp:A.B.C", false); allow || !ok {
		t.Error("a refusal inside a yes must win")
	}
}
