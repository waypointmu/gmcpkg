// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import (
	"strings"
	"testing"
)

const earthLike = `{"mud3de":1,"kind":"planet","name":"t","size_m":12742000,"planet":{"seed":7,"tilt":18,
"terrain":{"freq":1.7,"oct":6,"sea":0.5,"relief":0.8},"water":["#0a2350","#2f78c0"],
"land":[[0,"#3f7a3a"],[1,"#d8d4c8"]],"ice":{"lat":0.8,"soft":0.1,"noise":0.2},
"clouds":{"cover":0.45,"freq":2.6},"atmo":{"color":"#7fb4ff","thick":0.09,"scatter":0.7},
"rings":{"in":1.4,"out":2.2,"shadow":0.5,"colors":[[0,"#c8b898",0.8],[1,"#a09070",0.4]]}}}`

func TestParsePlanet(t *testing.T) {
	d, err := Parse([]byte(earthLike))
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != "planet" || d.Body == nil || d.Body.Star {
		t.Fatalf("%+v", d)
	}
	b := d.Body
	if b.Table[RowHead][1] != 7 || b.Table[RowTerrain][1] != 6 || b.Table[RowLandA][0] != 2 || b.Table[RowRing][3] != 1 || b.Table[RowIce][3] != 1 {
		t.Errorf("table: %v %v %v", b.Table[RowHead], b.Table[RowTerrain], b.Table[RowLandA])
	}
	if b.Quad < 2.2 {
		t.Errorf("the picture must reach the ring: quad %g", b.Quad)
	}
	if _, err := d.Tessellate(2); err == nil || !strings.HasPrefix(err.Error(), "mud3de:") {
		t.Errorf("a planet has no polygons: %v", err)
	}
}

func TestParseStar(t *testing.T) {
	d, err := Parse([]byte(`{"mud3de":1,"kind":"star","name":"s","size_m":1e9,"star":{"core":"#fff6d0","edge":"#ffb84a","corona":{"size":0.7,"k":2}}}`))
	if err != nil || !d.Body.Star || d.Body.Table[RowStarCore][0] < 0.9 {
		t.Fatalf("%v %+v", err, d)
	}
}

func TestParseBodyErrors(t *testing.T) {
	for _, c := range []struct{ doc, want string }{
		{`{"mud3de":1,"kind":"planet","name":"t"}`, "no \"planet\" recipe"},
		{`{"mud3de":1,"kind":"moon","name":"t","parts":[["hull","a","a","x",{}]]}`, "the kinds are"},
		{`{"mud3de":1,"kind":"planet","name":"t","planet":{"terrain":{"oct":12}}}`, "terrain octaves"},
		{`{"mud3de":1,"kind":"planet","name":"t","planet":{"land":[[0.5,"#000000"],[0.2,"#ffffff"]]}}`, "in order"},
		{`{"mud3de":1,"kind":"planet","name":"t","planet":{"rings":{"in":1.4,"out":1.2,"colors":[[0,"#ffffff",1]]}}}`, "rings run from"},
		{`{"mud3de":1,"kind":"star","name":"t","star":{"core":"#fff"}}`, "colour"},
	} {
		_, err := Parse([]byte(c.doc))
		if err == nil || !strings.HasPrefix(err.Error(), "mud3de:") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", c.doc, c.want, err)
		}
	}
}

func TestBodyTexture(t *testing.T) {
	d, err := Parse([]byte(`{"mud3de":1,"kind":"planet","name":"t","planet":{"texture":{"albedo":"t.albedo.webp","height":"t.height.webp"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	b := d.Body
	if b.Maps.Albedo != "t.albedo.webp" || b.Maps.Clouds != "" || b.Table[RowTex] != [4]float32{1, 0, 0, 1} {
		t.Errorf("%+v %v", b.Maps, b.Table[RowTex])
	}
}
