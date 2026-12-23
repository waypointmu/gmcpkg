package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestHostCommandReportsTheInterfaces(t *testing.T) {
	t.Setenv("GMCPKG_DATA", "")
	t.Setenv("GMCPKG_ROOT", "")
	for _, c := range []struct {
		args []string
		abi  int
		from string
	}{
		{[]string{"-platform", "waypointmu-client"}, 18, "platform"},
		{nil, 18, "platform"}, // the default platform is the engine
		{[]string{"-platform", "mudlet"}, 0, "none"},
		{[]string{"-platform", "mudlet", "-abi", "cairn=18"}, 18, "flag"},
		{[]string{"-platform", "waypointmu-client", "-abi", "cairn=19"}, 19, "platform+flag"},
		{[]string{"-platform", "waypointmu-client", "-abi", "none"}, 0, "flag"},
	} {
		var out bytes.Buffer
		if err := manage("provides", append(c.args, "-data", t.TempDir(), "-json"), &out); err != nil {
			t.Fatal(c.args, err)
		}
		var res struct {
			OK     bool `json:"ok"`
			Result struct {
				Platform string         `json:"platform"`
				ABI      map[string]int `json:"abi"`
				From     string         `json:"abi_from"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out.Bytes(), &res); err != nil || !res.OK {
			t.Fatal(c.args, err, out.String())
		}
		if res.Result.ABI["cairn"] != c.abi || res.Result.From != c.from {
			t.Errorf("%v: %+v", c.args, res.Result)
		}
	}
	var out bytes.Buffer
	if err := manage("provides", []string{"-data", t.TempDir(), "-abi", "cairn"}, &out); err == nil {
		t.Error("a bad -abi was accepted")
	}
}
