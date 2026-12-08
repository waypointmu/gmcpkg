package gmcpkg

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/waypointmu/gmcpkg/mud3d"
)

func TestModelsShipCompiled(t *testing.T) {
	model, err := os.ReadFile("mud3d/testdata/box.mud3d")
	if err != nil {
		t.Fatal(err)
	}
	compiled := must(mud3d.Convert(model))
	manifest := `{"format":1,"id":"waypointmu/ships","kind":"skin","version":"1.0.0","title":"Ships"}`
	dir := source(t, manifest, map[string]string{"models/box.mud3d": string(model),
		"models/box.m3b": "left over from an older source", "models/ready.m3b": string(compiled)})
	got := must(walkSource(dir, BuildOptions{}))
	if _, ok := got.payload["models/box.mud3d"]; ok || !slices.Contains(got.excluded, "models/box.mud3d") {
		t.Error("the source of a compiled model shipped")
	}
	for _, name := range []string{"models/box.m3b", "models/ready.m3b"} {
		if string(got.payload[name]) != string(compiled) {
			t.Errorf("%s: not the compiled model", name)
		}
	}
	// the packed archive holds the binary byte for byte
	p := must(Open(must(Build(dir, BuildOptions{}))))
	files := p.Files
	if string(files["models/box.m3b"]) != string(compiled) {
		t.Error("the archive changed the model")
	}
	all := must(walkSource(dir, BuildOptions{NoDefaults: true}))
	if _, ok := all.payload["models/box.mud3d"]; !ok {
		t.Error("with no defaults everything ships")
	}
	for name, body := range map[string]string{"bad.mud3d": `{"mud3d":2}`, "bad.m3b": "not a model"} {
		_, err := Build(source(t, manifest, map[string]string{name: body}), BuildOptions{})
		if err == nil || !strings.Contains(err.Error(), "mud3d:") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
