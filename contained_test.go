package gmcpkg

import "testing"

// A library that also supports a client without a sandbox (cairn for Lua names Mudlet so) is
// still contained in a host that has one and takes that client's packages through a layer.
func TestContainedByTheHostsOwnTarget(t *testing.T) {
	m := &Manager{cfg: Config{Platform: "waypointmu-client", Version: "1.0.0", Contained: []string{"lua"},
		Layers: map[string]string{EnginePlatform: "1.0.0", "mudlet": "5.0.0"}}}
	tg := func(platform, sandbox string) Target { return Target{Platform: platform, Versions: "*", Sandbox: sandbox} }
	for _, c := range []struct {
		name    string
		targets []Target
		want    bool
	}{
		{"own enforced, layer none", []Target{tg(EnginePlatform, "enforced"), tg("mudlet", "none")}, true},
		{"layer none alone", []Target{tg("mudlet", "none")}, false},
		{"own says nothing, layer none", []Target{tg(EnginePlatform, ""), tg("mudlet", "none")}, false},
		{"own none, layer enforced", []Target{tg("waypointmu-client", "none"), tg("mudlet", "enforced")}, false},
		{"one own target none", []Target{tg(EnginePlatform, "enforced"), tg("waypointmu-client", "none")}, false},
		{"any none", []Target{tg("any", "none"), tg(EnginePlatform, "enforced")}, true},
		{"sole, nothing enforced", []Target{tg(EnginePlatform, "")}, false},
	} {
		if got := m.contained(Manifest{Targets: c.targets}, "lua", Sole); got != c.want {
			t.Errorf("%s: contained %v", c.name, got)
		}
	}
}
