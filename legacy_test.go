package gmcpkg

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// tarZstd builds an archive the way the earlier tools did: the manifest first.
func tarZstd(first string, files map[string]string) []byte {
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	add := func(n string) {
		w.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg, Format: tar.FormatPAX})
		w.Write([]byte(files[n]))
	}
	add(first)
	for _, n := range sortedKeys(files) {
		if n != first {
			add(n)
		}
	}
	w.Close()
	return must(zstd.NewWriter(nil)).EncodeAll(raw.Bytes(), nil)
}

// oldWPK is a .wpk as wpmupkg wrote it.
func oldWPK(name, version string, extra map[string]any) []byte {
	script := "-- " + version + "\n"
	man := map[string]any{"id": name, "version": version, "kind": "world-package", "lang": "lua", "entry": "init.lua",
		"title": "Old map", "files": []map[string]any{{"path": "init.lua", "size": len(script), "sha256": Hash([]byte(script))}}}
	for k, v := range extra {
		man[k] = v
	}
	return tarZstd("manifest.json", map[string]string{"manifest.json": string(must(json.Marshal(man))), "init.lua": script})
}

type oldRegistry struct {
	mu    sync.Mutex
	files map[string][]byte
	priv  ed25519.PrivateKey
	key   LegacyKey
	srv   *httptest.Server
}

func newOldRegistry(t *testing.T) *oldRegistry {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &oldRegistry{files: map[string][]byte{}, priv: priv, key: LegacyKey{ID: "test-key", Ed25519: base64.StdEncoding.EncodeToString(pub)}}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if b, ok := r.files[q.URL.Path]; ok {
			w.Write(b)
		} else {
			http.NotFound(w, q)
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *oldRegistry) sign(path string, v any) {
	b := must(json.Marshal(v))
	r.files[path] = b
	r.files[path+".sig"] = must(json.Marshal(map[string]string{"alg": "ed25519", "key": r.key.ID,
		"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(r.priv, b))}))
}

// publish lists one package with the given releases (version to archive).
func (r *oldRegistry) publish(name, kind string, yanked []string, releases map[string][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var list []map[string]any
	for _, v := range sortedKeys(releases) {
		path := "/" + name + "-" + v + ".wpk"
		r.files[path] = releases[v]
		list = append(list, map[string]any{"version": v, "url": r.srv.URL + path, "sha256": Hash(releases[v]), "size": len(releases[v])})
	}
	r.sign("/"+name+".json", map[string]any{"id": name, "releases": list})
	r.sign("/manifest.json", map[string]any{"schema": 1, "packages": []map[string]any{{"id": name, "title": "Old map", "kind": kind,
		"keys": []LegacyKey{r.key}, "source": map[string]string{"manifest": r.srv.URL + "/" + name + ".json"}, "yanked": yanked}}})
}

func TestLegacyReleases(t *testing.T) {
	b := newBench(t)
	reg := newOldRegistry(t)
	one := oldWPK("generic-map", "1.0.0", map[string]any{
		"permissions": []string{"session:send", "gmcp:Room"},
		"settings":    []map[string]any{{"key": "size", "type": "int", "default": 3, "min": 1, "max": 9}}})
	reg.publish("generic-map", "world-package", nil, map[string][]byte{"1.0.0": one})
	b.cfg.HTTP = HTTPOptions{Client: reg.srv.Client()}
	b.cfg.Legacy = &LegacyRegistry{URL: reg.srv.URL + "/manifest.json", Keys: []LegacyKey{reg.key}}
	b.reopen()
	id := HostID(FormatWPK, "generic-map")

	p := must(b.m.PrepareLegacy(ctx, LegacyRequest{Name: "generic-map", World: "nexus"}))
	if c := p.Plan.Changes[0]; c.ID != id || c.Trust != HostRules || c.Signer != "test-key" || len(c.Permissions) != 2 ||
		c.Permissions[0].Name != "send" || c.Permissions[1].Name != "waypointmu-engine/gmcp:Room" {
		t.Fatalf("%+v", c)
	}
	must(p.Commit(Approval{}))
	l := must(b.m.Load("nexus", id))
	if !l.RunsCode || l.Record.Entry.File != "init.lua" || !l.Record.ActiveIn("nexus") || l.Record.ActiveIn("other") {
		t.Fatalf("%+v", l)
	}
	if got := must(b.m.SettingFor("nexus", id, "size")); got != int64(3) {
		t.Fatalf("%#v", got)
	}
	if err := b.m.SetSetting("nexus", id, "size", "5"); err != nil {
		t.Fatal(err)
	}
	// A parent grant covers a sub-package.
	yes := true
	if err := b.m.SetGrant("", id, "nexus", "waypointmu-engine/gmcp:Room", &yes); err != nil {
		t.Fatal(err)
	}
	if !must(b.m.Allowed("nexus", id, "waypointmu-engine/gmcp:Room.Info")) || must(b.m.Allowed("nexus", id, "waypointmu-engine/gmcp:Roomy")) {
		t.Fatal("covering")
	}

	// A file is accepted only if it is the registry's current release.
	two := oldWPK("generic-map", "2.0.0", nil)
	file := filepath.Join(t.TempDir(), "generic-map.wpk")
	os.WriteFile(file, two, 0o600)
	p = must(b.m.PrepareFiles(ctx, FileRequest{Paths: []string{file}}))
	if c := p.Plan.Changes[0]; c.Action != ActionRefused || !strings.Contains(c.Error, "signed release") {
		t.Fatalf("%+v", c)
	}
	reg.publish("generic-map", "world-package", nil, map[string][]byte{"1.0.0": one, "2.0.0": two})
	ups, warnings, err := b.m.Updates(ctx)
	if err != nil || len(warnings) != 0 || len(ups) != 1 || ups[0].To != "2.0.0" {
		t.Fatal(ups, warnings, err)
	}
	must(must(b.m.PrepareUpdate(ctx, "", id)).Commit(Approval{}))
	if r := must(b.m.Get("", id)); r.Version != "2.0.0" || r.Previous == nil || !r.ActiveIn("nexus") {
		t.Fatalf("%+v", r)
	}
	// The previous version is kept, so going back works, offline.
	reg.srv.Close()
	back := must(b.m.Revert("", id, false))
	if back.Version != "1.0.0" || !must(b.m.Load("nexus", id)).RunsCode {
		t.Fatalf("%+v", back)
	}
	// A changed file stops the package.
	l = must(b.m.Load("nexus", id))
	os.WriteFile(filepath.Join(l.Dir, "init.lua"), []byte("evil"), 0o600)
	_, err = b.m.Load("nexus", id)
	refused(t, err, "broken")
}

func TestLegacyRefusals(t *testing.T) {
	b := newBench(t)
	reg := newOldRegistry(t)
	other := newOldRegistry(t)
	good := oldWPK("generic-map", "1.0.0", nil)
	reg.publish("generic-map", "world-package", nil, map[string][]byte{"1.0.0": good})
	b.cfg.HTTP = HTTPOptions{Client: reg.srv.Client()}
	b.cfg.Legacy = &LegacyRegistry{URL: reg.srv.URL + "/manifest.json", Keys: []LegacyKey{other.key}}
	b.reopen()
	_, err := b.m.PrepareLegacy(ctx, LegacyRequest{Name: "generic-map"})
	refused(t, err, "does not verify")
	b.cfg.Legacy.Keys = []LegacyKey{reg.key}
	b.reopen()
	for _, bad := range []struct {
		archive []byte
		about   string
	}{
		{oldWPK("generic-map", "1.0.0", map[string]any{"permissions": []string{"worlds:all"}}), "world package may not"},
		{tarZstd("manifest.json", map[string]string{"manifest.json": `{"id":"generic-map","version":"1.0.0","kind":"world-package"}`, "sneaky.lua": "x"}), "does not list"},
		{tarZstd("manifest.json", map[string]string{"manifest.json": `{}`, "../out": "x"}), "bad or repeated"},
	} {
		reg.publish("generic-map", "world-package", nil, map[string][]byte{"1.0.0": bad.archive})
		_, err := b.m.PrepareLegacy(ctx, LegacyRequest{Name: "generic-map"})
		refused(t, err, bad.about)
	}
	reg.publish("generic-map", "world-package", []string{"1.0.0"}, map[string][]byte{"1.0.0": good})
	_, err = b.m.PrepareLegacy(ctx, LegacyRequest{Name: "generic-map"})
	refused(t, err, "no release fits")

	// package.xml, as .gnpk
	gnpk := tarZstd("package.xml", map[string]string{"package.xml": `<package id="hud" version="1.0.0" format="1">
		<title>HUD</title><entries><entry lang="js" file="scripts/a.js" priority="1"/><entry lang="lua" file="scripts/a.lua" priority="2"/></entries>
		<subscribe pkg="Room.Info"/><permission name="notify" reason="to tell you"/></package>`, "scripts/a.js": "x", "scripts/a.lua": "y"})
	reg.publish("hud", "world-package", nil, map[string][]byte{"1.0.0": gnpk})
	must(must(b.m.PrepareLegacy(ctx, LegacyRequest{Name: "hud"})).Commit(Approval{Grant: map[string][]string{HostID(FormatWPK, "hud"): {"notify"}}}))
	r := must(b.m.Get("", HostID(FormatGNPK, "hud")))
	if r.Entry.File != "scripts/a.lua" || r.Foreign.Format != FormatGNPK || !slices.Equal(r.Foreign.Subscribe, []string{"Room.Info"}) ||
		!must(b.m.Allowed("w", r.ID, "notify")) {
		t.Fatalf("%+v", r)
	}
	// A kind the client installs itself is handed over as bytes.
	reg.publish("mapper", "mpackage", nil, map[string][]byte{"1.0.0": []byte("PK something")})
	_, err = b.m.PrepareLegacy(ctx, LegacyRequest{Name: "mapper"})
	refused(t, err, "installs itself")
	rel, data, err := b.m.LegacyFetch(ctx, "mapper")
	if err != nil || rel.Signer != "test-key" || string(data) != "PK something" {
		t.Fatal(rel, err)
	}
}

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
