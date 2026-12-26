package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One developer publishes and installs with the commands alone, with throwaway keys.
func TestCommandLine(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "throwaway passphrase")
	t.Setenv("GMCPKG_DATA", "")
	t.Setenv("GMCPKG_ROOT", "")
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	ok := func(args ...string) {
		t.Helper()
		if err := run(args); err != nil {
			t.Fatal(args, err)
		}
	}
	os.MkdirAll(at("src"), 0o755)
	os.WriteFile(at("src/main.lua"), []byte("return {}\n"), 0o644)
	os.WriteFile(at("src/mudpackage.json"), []byte(`{"format":1,"id":"dev/me/hud","kind":"world","version":"1.0.0","title":"HUD",
		"targets":[{"platform":"waypointmu-engine","versions":"*"}],"permissions":[{"name":"notify","reason":"Alerts"}],
		"entries":[{"lang":"lua","file":"main.lua","priority":1}],"settings":[{"key":"size","type":"int","max":9}]}`), 0o644)
	ok("keygen", "-out", at("root.key"))
	ok("keygen", "-out", at("day.key"))
	ok("root", "-key", at("root.key"), "-namespaces", "dev/me/*", "-out", at("root.json"))
	ok("certify", "-key", at("root.key"), "-root", at("root.json"), "-subject", at("day.key"), "-namespaces", "dev/me/*", "-out", at("cert.json"))
	ok("certify", "-key", at("root.key"), "-root", at("root.json"), "-role", "repository", "-subject", at("day.key"), "-namespaces", "dev/me/*", "-out", at("repocert.json"))
	ok("check", at("src"))
	ok("pack", "-key", at("day.key"), "-cert", at("cert.json"), "-dir", at("src"), "-out", at("hud.mudcpk"))
	ok("repo", "-key", at("day.key"), "-cert", at("repocert.json"), "-root", at("root.json"), "-id", "dev/me/main",
		"-namespaces", "dev/me/*", "-sequence", "1", "-wpkz", "-out", at("repo"), at("hud.mudcpk"))
	giveList(t, at("root.key"), at("root.json"), at("repo"))
	ok("open", "-out", at("project"), "-root", at("root.json"), at("hud.mudcpk"))
	ok("--version")

	pm := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := manage(args[0], append(args[1:], "-data", at("data"), "-root", at("root.json")), &out)
		return out.String(), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := pm(args...)
		if err != nil {
			t.Fatal(args, err, out)
		}
		return out
	}
	if out := must("source", "add", "main", at("repo")); !strings.Contains(out, "Nothing was changed") {
		t.Fatal(out)
	}
	must("source", "add", "main", at("repo"), "-yes")
	if out := must("install", "dev/me/hud"); !strings.Contains(out, "asks for notify") || !strings.Contains(out, "Nothing was changed") {
		t.Fatal(out)
	}
	if _, err := pm("install", "dev/me/hud", "-yes"); err == nil {
		t.Fatal("ran with full access without -run")
	}
	must("install", "dev/me/hud", "-yes", "-run", "-grant", "all")
	must("settings", "dev/me/hud", "size", "4", "-world", "w")
	if _, err := pm("settings", "dev/me/hud", "size", "40", "-world", "w"); err == nil {
		t.Fatal("out of range")
	}
	var res struct {
		OK     bool
		Result []struct{ ID, Version, Trust string }
	}
	if err := json.Unmarshal([]byte(must("list", "-json")), &res); err != nil || !res.OK || len(res.Result) != 1 || res.Result[0].Trust != "sole-signed" {
		t.Fatal(err, res)
	}
	must("disable", "dev/me/hud")
	must("enable", "dev/me/hud")
	must("search", "hud", "-json")
	must("updates")
	must("remove", "dev/me/hud")
	if out, err := pm("info", "dev/me/hud", "-json"); err == nil || !strings.Contains(out, `"ok":false`) {
		t.Fatal(out, err)
	}
}
