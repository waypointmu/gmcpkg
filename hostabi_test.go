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
			lib := b.release(pkgSpec{id: "waypointmu/cairn-lua", version: "1.0.0", extra: `,"abi":{"name":"cairn","version":18}`})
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
				if !strings.Contains(got, "waypointmu/cairn-lua") || !strings.Contains(got, appID) {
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
