package gmcpkg

import (
	"archive/zip"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportAndImport(t *testing.T) {
	b := newBench(t)
	extra := `,"settings":[{"key":"name","type":"string","perWorld":true},{"key":"password","type":"string","secret":true,"perWorld":true}],"permissions":[{"name":"send","reason":"r"}]`
	app := b.release(pkgSpec{id: appID, version: "1.0.0", needs: "^1.0", extra: extra})
	lib := b.release(pkgSpec{version: "1.0.0"})
	dir := b.repo("", 1, nil, false, app, lib)
	b.add("main", dir, SourceConfig{})
	b.install(Request{ID: appID, Pin: true}, Approval{Grant: map[string][]string{appID: {"send"}}})
	b.set("w", appID, "months")
	b.m.SetSetting("w", appID, "name", "bob")
	b.m.SetSetting("w", appID, "password", "hunter2")
	off := false
	b.m.Activate("", appID, "x", Activation{Active: &off})

	file := filepath.Join(t.TempDir(), "all.zip")
	must(b.m.Export(file, ExportOptions{Data: true}))
	z := must(zip.OpenReader(file))
	defer z.Close()
	for _, f := range z.File {
		r := must(f.Open())
		text := string(must(io.ReadAll(r)))
		r.Close()
		for _, secret := range []string{"hunter2", `"send": true`, b.everyday.ID(), "trust_code", "fingerprint"} {
			if strings.Contains(text, secret) {
				t.Fatal("the export holds", secret)
			}
		}
	}

	to := &bench{solo: b.solo, t: t, now: b.now, cfg: b.cfg}
	to.cfg.Dir = t.TempDir()
	to.reopen()
	in := must(to.m.PrepareImport(ctx, file))
	if len(in.Plan.Sources) != 1 || len(in.Plan.Packages) != 2 || to.ids() != "" {
		t.Fatalf("%+v", in.Plan)
	}
	report := must(in.Commit(ctx, Approval{}))
	if len(report.Installed) != 2 || len(report.Missing) != 0 {
		t.Fatalf("%+v", report)
	}
	r := must(to.m.Get("", appID))
	if !r.Pinned || r.ActiveIn("x") || !r.ActiveIn("w") || must(to.m.Get("", libID)).Explicit {
		t.Fatalf("%+v", r)
	}
	want(t, to.get("w", appID), `"months"`)
	if v := must(to.m.SettingFor("w", appID, "name")); v != "bob" {
		t.Fatal(v)
	}
	if v := must(to.m.SettingFor("w", appID, "password")); v != "" {
		t.Fatal("the secret came along")
	}
	if must(to.m.Allowed("w", appID, "send")) {
		t.Fatal("a grant came along")
	}

	// A version no source has is listed, never replaced by another.
	to.cfg.Dir = t.TempDir()
	to.reopen()
	b.repo(dir, 2, nil, false, b.release(pkgSpec{id: appID, version: "2.0.0"}), lib)
	report = must(must(to.m.PrepareImport(ctx, file)).Commit(ctx, Approval{}))
	if len(report.Missing) != 1 || report.Missing[0].ID != appID || strings.Contains(to.ids(), appID) {
		t.Fatalf("%+v %s", report, to.ids())
	}
}

func TestExportInTheAPIIsOptIn(t *testing.T) {
	b := newBench(t)
	res := string(NewAPI(b.m).Call(ctx, "export", []byte(`{"location":"/nowhere"}`)))
	if !strings.Contains(res, "unknown method") {
		t.Fatal(res)
	}
}
