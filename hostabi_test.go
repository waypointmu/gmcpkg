package gmcpkg

import (
	"errors"
	"strings"
	"testing"
)

// A library built for host interface cairn 18 (as cairn-js is) serves only a host that
// declares it; the refusal names how to declare it.
func TestLibraryNeedingAHostABI(t *testing.T) {
	for _, c := range []struct {
		name string
		abi  map[string]int
		ok   bool
	}{
		{"declared", map[string]int{"cairn": 18}, true},
		{"platform profile", PlatformABI(EnginePlatform), true},
		{"none", nil, false},
		{"another version", map[string]int{"cairn": 17}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t)
			b.cfg.ABI = c.abi
			b.reopen()
			lib := b.release(pkgSpec{id: "dev/waypointmu/cairn-lua", version: "1.0.0", extra: `,"abi":{"name":"cairn","version":18}`})
			app := b.release(pkgSpec{id: appID, version: "1.0.0", needs: "^1.0"})
			b.add("main", b.repo("", 1, nil, false, lib, app), SourceConfig{})
			p, err := b.m.PrepareInstall(ctx, Request{ID: appID})
			if c.ok {
				if err != nil {
					t.Fatal(err)
				}
				got := ""
				for _, ch := range p.Plan.Changes {
					got += ch.ID + " "
				}
				if !strings.Contains(got, "dev/waypointmu/cairn-lua") || !strings.Contains(got, appID) {
					t.Fatalf("plan lacks the library or the app: %s", got)
				}
				return
			}
			if err == nil {
				t.Fatal("installed without the host interface")
			}
			var ce *codeError
			if !errors.As(err, &ce) || ce.code != "abi_mismatch" {
				t.Errorf("code: %v", err)
			}
			for _, want := range []string{"cairn 18", "-abi cairn=18", "-platform waypointmu-client", "provides"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q missing from %v", want, err)
				}
			}
		})
	}
}

func TestHostABIProfileAndParse(t *testing.T) {
	for _, p := range []string{"waypointmu-engine", "waypointmu-client"} {
		if PlatformABI(p)["cairn"] != 18 {
			t.Errorf("%s: %v", p, PlatformABI(p))
		}
	}
	if len(PlatformABI("mudlet")) != 0 {
		t.Error("a platform nobody declared provides interfaces")
	}
	PlatformABI("waypointmu-client")["cairn"] = 1 // a copy
	if PlatformABI("waypointmu-client")["cairn"] != 18 {
		t.Error("the profile can be changed by a caller")
	}
	got, err := ParseABI("cairn=18, other=2")
	if err != nil || got["cairn"] != 18 || got["other"] != 2 {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"cairn", "cairn=x", "=3", "cairn=-1"} {
		if _, err := ParseABI(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHostProfileFile(t *testing.T) {
	good := `{"platform":"mudlet","version":"4.19.0","languages":["lua"],"abi":{"cairn":18},
		"pinned":{"client":"v1","libraries":[{"id":"c/waypointmu/cairn-js","version":"0.9.10"}]}}`
	p, err := ParseProfile([]byte(good))
	if err != nil || p.ABI["cairn"] != 18 || p.Pinned.Libraries[0].Version != "0.9.10" || p.Platform != "mudlet" {
		t.Fatal(p, err)
	}
	for name, bad := range map[string]string{
		"unknown member": `{"platform":"x","abis":{}}`,
		"bad version":    `{"version":"4.19"}`,
		"range pinned":   `{"pinned":{"libraries":[{"id":"waypointmu/a","version":"^1.0.0"}]}}`,
		"bad id":         `{"pinned":{"libraries":[{"id":"a","version":"1.0.0"}]}}`,
		"pinned twice":   `{"pinned":{"libraries":[{"id":"w/a","version":"1.0.0"},{"id":"w/a","version":"1.0.1"}]}}`,
		"bad platform":   `{"platform":"Mud Let"}`,
		"negative abi":   `{"abi":{"cairn":-1}}`,
		"two values":     `{} {}`,
		"not json":       `platform=mudlet`,
	} {
		if _, err := ParseProfile([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// the envelope `provides -json` prints loads as the profile, and "from" is ignored
	p2, err := ParseProfile([]byte(`{"ok":true,"result":{"platform":"mudlet","abi":{"cairn":18},"from":{"abi":"file"}}}`))
	if err != nil || p2.ABI["cairn"] != 18 || p2.From != nil {
		t.Fatal(p2, err)
	}
	for _, name := range []string{"waypointmu-client", "waypointmu-engine"} {
		b, ok := BuiltinProfile(name)
		if !ok || b.Platform != name || b.ABI["cairn"] != 18 {
			t.Errorf("%s: %+v", name, b)
		}
	}
	if _, ok := BuiltinProfile("mudlet"); ok {
		t.Error("a profile nobody wrote")
	}
}
