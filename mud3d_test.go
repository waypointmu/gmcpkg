package gmcpkg

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/waypointmu/gmcpkg/m3b"
)

const modelManifest = `{"format":1,"id":"dev/waypointmu/ships","kind":"skin","version":"1.0.0","title":"Ships"}`

// A .mud3d (a model of the first formats) ships as it is, after being read; the old compiled-faces form is not written.
func TestModelsShipAsTheyAre(t *testing.T) {
	model, err := os.ReadFile("mud3d/testdata/box.mud3d")
	if err != nil {
		t.Fatal(err)
	}
	dir := source(t, modelManifest, map[string]string{"models/box.mud3d": string(model)})
	got := must(walkSource(dir, BuildOptions{}))
	if string(got.payload["models/box.mud3d"]) != string(model) {
		t.Error("the model did not ship as it is")
	}
	if _, ok := got.payload["models/box.m3b"]; ok {
		t.Error("a .m3b was made of a .mud3d")
	}
	_, err = Build(source(t, modelManifest, map[string]string{"bad.mud3d": `{"mud3d":2}`}), BuildOptions{})
	if err == nil || !strings.Contains(err.Error(), "mud3d:") {
		t.Errorf("a model that no client could read was packed: %v", err)
	}
}

func viewsJSON(t *testing.T, views ...string) string {
	t.Helper()
	var bv bakedViews
	bv.Alt = "a warbird"
	for _, v := range views {
		bv.Views = append(bv.Views, struct {
			ID        string  `json:"id"`
			File      string  `json:"file"`
			Heading   float64 `json:"heading"`
			Elevation float64 `json:"elevation"`
			Palette   string  `json:"palette"`
			Width     int     `json:"width"`
			Height    int     `json:"height"`
			Locked    bool    `json:"locked"`
		}{ID: v, File: v + ".mudart", Heading: 90, Width: 800, Height: 600})
	}
	return string(must(json.Marshal(bv)))
}

// A .mud3de with views baked beside it becomes one .m3b; one without ships as the recipe.
func TestModelsPackIntoM3B(t *testing.T) {
	recipe, err := os.ReadFile("mud3de/testdata/dderidex.mud3de")
	if err != nil {
		t.Fatal(err)
	}
	art := `{"format":1,"viewBox":[0,0,800,600],"layers":[{"id":"hull","svg":"<path d=\"M0 0L9 9Z\"/>"}]}`
	files := map[string]string{
		"models/dderidex.mud3de":              string(recipe),
		"models/dderidex.views/views.json":    viewsJSON(t, "side", "top"),
		"models/dderidex.views/side.mudart":   art,
		"models/dderidex.views/top.mudart":    art,
		"models/dderidex.views/thumbnail.png": "\x89PNG\r\n\x1a\nthumb",
		"models/plain.mud3de":                 string(recipe),
	}
	dir := source(t, modelManifest, files)
	got := must(walkSource(dir, BuildOptions{}))
	packed, ok := got.payload["models/dderidex.m3b"]
	if !ok {
		t.Fatalf("no .m3b: %v", slices.Collect(func(yield func(string) bool) {
			for k := range got.payload {
				if !yield(k) {
					return
				}
			}
		}))
	}
	f := must(m3b.Parse(packed))
	if err := f.Check(); err != nil || len(f.Views()) != 2 || f.Manifest.Alt != "a warbird" {
		t.Fatalf("%v %+v", err, f.Manifest)
	}
	if th, _ := f.Thumbnail(); len(th) == 0 {
		t.Error("no thumbnail")
	}
	for _, gone := range []string{"models/dderidex.mud3de", "models/dderidex.views/views.json", "models/dderidex.views/side.mudart", "models/dderidex.views/thumbnail.png"} {
		if _, ok := got.payload[gone]; ok || !slices.Contains(got.excluded, gone) {
			t.Errorf("%s: shipped beside the .m3b", gone)
		}
	}
	if string(got.payload["models/plain.mud3de"]) != string(recipe) {
		t.Error("a recipe with no views did not ship as it is")
	}
	// the packed archive holds the container byte for byte
	p := must(Open(must(Build(dir, BuildOptions{}))))
	if string(p.Files["models/dderidex.m3b"]) != string(packed) {
		t.Error("the archive changed the model")
	}
	// a view that is not there, a model that is not a model, and a damaged .m3b are refused
	for name, bad := range map[string]map[string]string{
		"missing view": {"a.mud3de": string(recipe), "a.views/views.json": viewsJSON(t, "side")},
		"not a model":  {"a.mud3de": `{"mud3de":1,"parts":[`},
		"bad .m3b":     {"a.m3b": "not a model"},
	} {
		_, err := Build(source(t, modelManifest, bad), BuildOptions{})
		if err == nil {
			t.Errorf("%s: packed", name)
		}
	}
	damaged := append([]byte(nil), packed...)
	damaged[len(damaged)-40] ^= 0x7f
	if _, err := Build(source(t, modelManifest, map[string]string{"a.m3b": string(damaged)}), BuildOptions{}); err == nil || !strings.Contains(err.Error(), "m3b:") {
		t.Errorf("a damaged .m3b was packed: %v", err)
	}
	if _, err := Build(source(t, modelManifest, map[string]string{"a.m3b": string(packed)}), BuildOptions{}); err != nil {
		t.Errorf("a good .m3b was refused: %v", err)
	}
}

// The mesh a solid gets is level 0 with normals by default; views.json can leave it out, change its level or drop the
// normals; a planet never gets one.
func TestPackMeshOptions(t *testing.T) {
	recipe, err := os.ReadFile("mud3de/testdata/dderidex.mud3de")
	if err != nil {
		t.Fatal(err)
	}
	art := `{"format":1,"viewBox":[0,0,800,600],"layers":[{"id":"hull","svg":"<path d=\"M0 0L9 9Z\"/>"}]}`
	pack := func(recipe []byte, opts map[string]any) *m3b.File {
		t.Helper()
		var bv bakedViews
		must(0, json.Unmarshal([]byte(viewsJSON(t, "side")), &bv))
		raw := must(json.Marshal(bv))
		m := map[string]any{}
		must(0, json.Unmarshal(raw, &m))
		for k, v := range opts {
			m[k] = v
		}
		files := map[string]string{
			"models/a.mud3de":            string(recipe),
			"models/a.views/views.json":  string(must(json.Marshal(m))),
			"models/a.views/side.mudart": art,
		}
		got := must(walkSource(source(t, modelManifest, files), BuildOptions{}))
		f := must(m3b.Parse(got.payload["models/a.m3b"]))
		if err := f.Check(); err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := pack(recipe, nil); len(f.Meshes()) != 1 || f.Meshes()[0].Mesh.Level != 0 || !f.Meshes()[0].Mesh.Normals {
		t.Errorf("by default: %+v", f.Meshes())
	}
	if f := pack(recipe, map[string]any{"noMesh": true}); len(f.Meshes()) != 0 {
		t.Errorf("noMesh: %d meshes", len(f.Meshes()))
	}
	if f := pack(recipe, map[string]any{"meshLevel": 2}); len(f.Meshes()) != 1 || f.Meshes()[0].Mesh.Level != 2 {
		t.Errorf("meshLevel 2: %+v", f.Meshes())
	}
	if f := pack(recipe, map[string]any{"noNormals": true}); len(f.Meshes()) != 1 || f.Meshes()[0].Mesh.Normals {
		t.Errorf("noNormals: %+v", f.Meshes())
	}
	planet := []byte(`{"mud3de":1,"kind":"planet","name":"t","size_m":12742000,"planet":{"seed":7,"tilt":18,
"terrain":{"freq":1.7,"oct":6,"sea":0.5,"relief":0.8},"water":["#0a2350","#2f78c0"],
"land":[[0,"#3f7a3a"],[1,"#d8d4c8"]],"ice":{"lat":0.8,"soft":0.1,"noise":0.2},
"clouds":{"cover":0.45,"freq":2.6},"atmo":{"color":"#7fb4ff","thick":0.09,"scatter":0.7}}}`)
	if f := pack(planet, nil); len(f.Meshes()) != 0 {
		t.Errorf("a planet got a mesh")
	}
	if f := pack(planet, map[string]any{"meshLevel": 1}); len(f.Meshes()) != 0 {
		t.Errorf("a planet with meshLevel got a mesh")
	}
	// a level out of range is refused, not clamped
	var bad = map[string]string{
		"a.mud3de": string(recipe), "a.views/views.json": `{"alt":"x","meshLevel":9,"views":[]}`,
	}
	if _, err := Build(source(t, modelManifest, bad), BuildOptions{}); err == nil {
		t.Error("meshLevel 9 was packed")
	}
}
