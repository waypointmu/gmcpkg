package gmcpkg

import (
	"slices"
	"testing"
)

func TestCompiledArtLeavesItsSourceBehind(t *testing.T) {
	dir := source(t, `{"format":1,"id":"dev/waypointmu/art","kind":"skin","version":"1.0.0","title":"Art"}`,
		map[string]string{"art/bridge.svg": "<svg/>", "art/bridge.mudart": "{}", "art/logo.svg": "<svg/>"})
	got := must(walkSource(dir, BuildOptions{}))
	if _, ok := got.payload["art/bridge.svg"]; ok {
		t.Error("the source of compiled art shipped")
	}
	for _, name := range []string{"art/bridge.mudart", "art/logo.svg"} {
		if _, ok := got.payload[name]; !ok {
			t.Error("missing", name)
		}
	}
	if !slices.Contains(got.excluded, "art/bridge.svg") {
		t.Error("the exclusion is not reported")
	}
	all := must(walkSource(dir, BuildOptions{NoDefaults: true}))
	if _, ok := all.payload["art/bridge.svg"]; !ok {
		t.Error("with no defaults everything ships")
	}
}
