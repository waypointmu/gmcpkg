package gmcpkg

import (
	"encoding/json"
	"testing"
	"time"
)

// A root version accepted earlier and read back from state.json must still verify.
func TestSavedRootSurvivesReload(t *testing.T) {
	holder := must(NewKey())
	v1 := must(NewBootstrapRoot(holder, []string{"dev/waypointmu/*"}, t0, t0.AddDate(1, 0, 0)))
	v2 := must(NextRoot(v1, holder, holder, []string{"dev/waypointmu/*"}, t0.Add(time.Hour), t0.AddDate(2, 0, 0)))
	b, err := json.Marshal(v2)
	if err != nil {
		t.Fatal(err)
	}
	var reread Object // plain decoding, as state.json is read
	if err := json.Unmarshal(b, &reread); err != nil {
		t.Fatal(err)
	}
	m := &Manager{cfg: Config{Roots: []Object{v1}}}
	c, err := m.chain(&disk{Roots: []Object{reread}})
	if err != nil {
		t.Fatal(err)
	}
	if c.latest.Version != 2 {
		t.Fatal("renewed root was not used: version", c.latest.Version)
	}
}
