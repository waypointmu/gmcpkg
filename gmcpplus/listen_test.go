package gmcpplus

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestListen(t *testing.T) {
	g, _, err := CompileGMCP([]byte(`<gmcp format="1"><listen name="Space.Event.*"/><listen name="Room.AddPlayer"/></gmcp>`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.Listen, []string{"Space.Event.*", "Room.AddPlayer"}) {
		t.Fatalf("listen: %v", g.Listen)
	}
	b, err := Marshal(g)
	if err != nil || !strings.Contains(string(b), `"listen"`) {
		t.Fatalf("compiled: %s %v", b, err)
	}
	for name, want := range map[string]bool{
		"Space.Event.Hit": true, "space.event.hit": true, "Space.Event.*": true, "Space.Event.Ship.*": true,
		"Room.AddPlayer": true, "Space.Event": false, "Space.*": false, "Room.AddPlayer.*": false, "Room.Info": false, "*": false,
	} {
		if Listened(g.Listen, name) != want {
			t.Errorf("Listened(%q) = %v", name, !want)
		}
	}
	for name, want := range map[string]bool{
		"Char.*": true, "Corey.Event.A": true, "Core": false, "core.ping": false, "Char.Login": false,
		"Char.Login.*": false, "GNext.*": false, "*": false, "A..B": false, "A.*.B": false, "": false,
	} {
		if ValidListen(name) != want {
			t.Errorf("ValidListen(%q) = %v", name, !want)
		}
	}
}

func TestListenChecks(t *testing.T) {
	r, err := Compile(fstest.MapFS{
		"gmcp.xml": {Data: []byte(`<gmcp format="1">
<listen name="Space.Event.*"/>
<listen name="Core.Ping"/>
<views><view name="v"><layout file="l.xml"/></view></views></gmcp>`)},
		"l.xml": {Data: []byte(`<layout format="1" id="a" version="1"><screen id="s" textport="none"><vbox/>
<animate ref="e" effect="pulse" on="gmcp:Space.Event.Hit|gmcp:Space.Event.*" for="300"/>
<animate ref="e" effect="pulse" on="gmcp:Crew.Event.Hurt" for="300"/>
<animate ref="e" effect="pulse" on="event:hit" for="300"/></screen></layout>`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, i := range r.Issues {
		if !i.Warning {
			got = append(got, i.Code)
		}
	}
	if !slices.Equal(got, []string{"bad_listen", "not_listened", "unknown_trigger"}) {
		t.Errorf("issues: %v", r.Issues)
	}
}
