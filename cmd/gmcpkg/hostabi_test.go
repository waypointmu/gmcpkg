package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/waypointmu/gmcpkg"
)

func provides(t *testing.T, args ...string) (gmcpkg.HostProfile, error) {
	t.Helper()
	var out bytes.Buffer
	if err := manage("provides", append(args, "-data", t.TempDir(), "-json"), &out); err != nil {
		return gmcpkg.HostProfile{}, err
	}
	var res struct {
		OK     bool               `json:"ok"`
		Result gmcpkg.HostProfile `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || !res.OK {
		t.Fatal(args, err, out.String())
	}
	return res.Result, nil
}

func TestProvidesReportsTheProfileAndWhereItCameFrom(t *testing.T) {
	t.Setenv("GMCPKG_DATA", "")
	t.Setenv("GMCPKG_ROOT", "")
	t.Setenv("GMCPKG_HOST", "")
	dir := t.TempDir()
	file := filepath.Join(dir, "host.json")
	os.WriteFile(file, []byte(`{"platform":"mudlet","version":"4.19.0","languages":["lua"],"abi":{"cairn":18},
		"pinned":{"client":"v1","libraries":[{"id":"c/waypointmu/cairn-js","version":"0.9.10"}]}}`), 0o644)
	for _, c := range []struct {
		name string
		args []string
		abi  int
		from string // of abi
		plat string
	}{
		{"builtin client", []string{"-platform", "waypointmu-client"}, 18, "builtin", "waypointmu-client"},
		{"default platform is the engine", nil, 18, "builtin", "waypointmu-engine"},
		{"no profile", []string{"-platform", "mudlet"}, 0, "default", "mudlet"},
		{"flag only", []string{"-platform", "mudlet", "-abi", "cairn=18"}, 18, "flag", "mudlet"},
		{"flag over builtin", []string{"-platform", "waypointmu-client", "-abi", "cairn=19"}, 19, "builtin+flag", "waypointmu-client"},
		{"none", []string{"-platform", "waypointmu-client", "-abi", "none"}, 0, "flag", "waypointmu-client"},
		{"file", []string{"-host", file}, 18, "file", "mudlet"},
		{"flag platform over file", []string{"-host", file, "-platform", "waypointmu-client"}, 18, "file", "waypointmu-client"},
		{"flag abi over file", []string{"-host", file, "-abi", "cairn=19"}, 19, "file+flag", "mudlet"},
	} {
		p, err := provides(t, c.args...)
		if err != nil {
			t.Fatal(c.name, err)
		}
		if p.ABI["cairn"] != c.abi || p.From["abi"] != c.from || p.Platform != c.plat {
			t.Errorf("%s: %+v", c.name, p)
		}
	}
	// the file's values and where they came from
	p, _ := provides(t, "-host", file, "-lang", "js")
	if p.Version != "4.19.0" || p.From["version"] != "file" || p.Languages[0] != "js" || p.From["languages"] != "flag" ||
		p.From["platform"] != "file" || p.Pinned == nil || p.From["pinned"] != "file" || p.Pinned.Libraries[0].ID != "c/waypointmu/cairn-js" {
		t.Errorf("%+v", p)
	}
	// $GMCPKG_HOST does what -host does
	t.Setenv("GMCPKG_HOST", file)
	if p, _ := provides(t); p.Platform != "mudlet" || p.ABI["cairn"] != 18 {
		t.Errorf("env: %+v", p)
	}
}

// What provides prints loads again and gives the same profile.
func TestProvidesRoundTrips(t *testing.T) {
	t.Setenv("GMCPKG_HOST", "")
	first, err := provides(t, "-platform", "waypointmu-client", "-lang", "lua,js,tf", "-contained", "lua,js", "-features", "gmcp")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	manage("provides", []string{"-platform", "waypointmu-client", "-lang", "lua,js,tf", "-contained", "lua,js", "-features", "gmcp", "-data", t.TempDir(), "-json"}, &out)
	saved := filepath.Join(t.TempDir(), "saved.json")
	os.WriteFile(saved, out.Bytes(), 0o644)
	second, err := provides(t, "-host", saved)
	if err != nil {
		t.Fatal(err)
	}
	first.From, second.From = nil, nil
	if !reflect.DeepEqual(first, second) {
		t.Errorf("\nfirst  %+v\nsecond %+v", first, second)
	}
}

func TestBadHostProfileIsRefused(t *testing.T) {
	t.Setenv("GMCPKG_HOST", "")
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"platform":"mudlet","abis":{"cairn":18}}`), 0o644)
	var out bytes.Buffer
	if err := manage("provides", []string{"-data", t.TempDir(), "-host", bad}, &out); err == nil {
		t.Error("a profile with an unknown member was accepted")
	}
	if err := manage("provides", []string{"-data", t.TempDir(), "-host", bad + "x"}, &out); err == nil {
		t.Error("a missing profile was accepted")
	}
	if err := manage("provides", []string{"-data", t.TempDir(), "-abi", "cairn"}, &out); err == nil {
		t.Error("a bad -abi was accepted")
	}
}
