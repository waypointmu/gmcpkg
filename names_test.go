package gmcpkg

import "testing"

// The publisher is the first two parts of an id: two developers, or a game and a developer of one name, are never one.
func TestPublisherIsTwoParts(t *testing.T) {
	for _, pair := range [][2]string{{"dev/alice/map", "dev/bob/map"}, {"dev/alice/map", "mu/alice/map"}, {"c/alice/map", "srv/alice/map"}} {
		if publisherName(pair[0]) == publisherName(pair[1]) || idDir(pair[0]) == idDir(pair[1]) || inScope([]string{publisherName(pair[0]) + "/*"}, pair[1]) {
			t.Error("one publisher", pair)
		}
	}
	if publisherName("dev/alice/map") != publisherName("dev/alice/hud") {
		t.Error("two publishers for one owner")
	}
	for _, bad := range []string{"alice/map", "dev/*", "dev/alice", "dev/alice/tools/map", "app/alice/map", "dev/*/map", "dev/alice/ma*"} {
		if goodPattern(bad) || idRe.MatchString(bad) {
			t.Error("accepted", bad)
		}
	}
}
