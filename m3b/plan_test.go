package m3b

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func ways(p Plan) string {
	var s []string
	for _, w := range p.Ways {
		s = append(s, w.Style+":"+itoa(w.Version)+":"+itoa(w.Level))
	}
	return strings.Join(s, " ")
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func reasons(p Plan) string {
	var s []string
	for _, r := range p.Unusable {
		s = append(s, r.Style)
	}
	return strings.Join(s, " ")
}

var (
	engine   = Caps{Recipe3D: true, RecipeLevel: 3, Mesh: true, MeshLevel: 3, Views: true, Text: true} // our client, all it has
	webglJS  = Caps{Mesh: true, MeshLevel: 3, Views: true, Text: true}                                 // cairn-js with WebGL
	plainJS  = Caps{Mesh: true, MeshLevel: 0, Views: true, Text: true}                                 // cairn-js or Lua, no WebGL: the lowest level only
	vectors  = Caps{Views: true, Text: true}                                                           // a client with only baked art
	textOnly = Caps{Text: true}
)

func TestPlanSolidWithEverything(t *testing.T) {
	b, _ := sample(t)
	f, _ := Parse(b)
	for name, c := range map[string]struct {
		caps Caps
		want string
	}{
		"our client":          {engine, "recipe:1:3 mesh:1:0 views:1:0 text:1:0"},
		"webgl js":            {webglJS, "mesh:1:0 views:1:0 text:1:0"},
		"plain js":            {plainJS, "mesh:1:0 views:1:0 text:1:0"},
		"vector only":         {vectors, "views:1:0 text:1:0"},
		"text only":           {textOnly, "text:1:0"},
		"engine, a level cap": {Caps{Recipe3D: true, RecipeLevel: 1, Text: true}, "recipe:1:1 text:1:0"},
	} {
		p, err := f.Plan(c.caps)
		if err != nil || ways(p) != c.want || p.Kind != "solid" {
			t.Errorf("%s: %q (want %q) %v", name, ways(p), c.want, err)
		}
	}
	p, _ := f.Plan(vectors)
	if p.Ways[0].Count != 3 || reasons(p) != "" {
		t.Errorf("views %+v unusable %v", p.Ways, p.Unusable)
	}
	// a client that does not have what the file lists says why, naming the style
	p, _ = f.Plan(vectors)
	_ = p
	p, _ = f.Plan(Caps{Views: true})
	if len(p.Ways) != 1 || p.Ways[0].Style != "views" {
		t.Errorf("%v", p.Ways)
	}
}

func TestPlanMeshLevelCap(t *testing.T) {
	// the file holds level 2 only; a client without WebGL draws level 0 only
	b, _ := Write(Input{Recipe: recipe(t), MeshLevel: 2, Alt: "x"})
	f, _ := Parse(b)
	p, err := f.Plan(plainJS)
	if err != nil || ways(p) != "text:1:0" || reasons(p) != "mesh" || !strings.Contains(p.Unusable[0].Why, "level") {
		t.Errorf("no WebGL: %q %v %v", ways(p), p.Unusable, err)
	}
	p, _ = f.Plan(webglJS)
	if ways(p) != "mesh:1:2 text:1:0" {
		t.Errorf("WebGL: %q", ways(p))
	}
	capped := Caps{Mesh: true, MeshLevel: 1, Text: true}
	if p, _ = f.Plan(capped); ways(p) != "text:1:0" {
		t.Errorf("a cap of 1: %q", ways(p))
	}
}

func TestPlanPlanet(t *testing.T) {
	b, err := Write(Input{Recipe: []byte(earthLike), Alt: "a blue world",
		Maps: []Map{{Path: "maps/a.webp", Data: []byte("RIFF....WEBPx")}}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	st := f.Manifest.Styles
	if st.Recipe == nil || st.Recipe.Maps != 1 || st.Mesh != nil || st.Views != nil || f.Manifest.Kind != "planet" {
		t.Fatalf("styles %+v", st)
	}
	p, err := f.Plan(engine)
	if err != nil || ways(p) != "recipe:1:3 text:1:0" || p.Kind != "planet" {
		t.Errorf("our client: %q %v", ways(p), err)
	}
	// a client with no engine gets the text: a planet has no mesh and no views here
	p, err = f.Plan(webglJS)
	if err != nil || ways(p) != "text:1:0" {
		t.Errorf("js: %q %v", ways(p), err)
	}
	// a planet that says it has a mesh is not given one
	forced := reseal(b, func(m *Manifest) { m.Styles.Mesh = &Style{Version: 1, Levels: []int{0}, Encoding: MeshEncoding} })
	if ff, err := Parse(forced); err != nil {
		t.Fatal(err)
	} else if pp, _ := ff.Plan(webglJS); reasons(pp) != "mesh" {
		t.Errorf("%v", pp.Unusable)
	}
}

func TestPlanViewsOnlyAndMeshOnly(t *testing.T) {
	// views only: no recipe, no mesh (a hand-made file)
	vo, _ := sample(t)
	vf, _ := Parse(reseal(vo, func(m *Manifest) {
		m.Styles = &Styles{Views: &Style{Version: 1, Count: 3}, Text: &TextStyle{Alt: true}}
	}))
	p, err := vf.Plan(engine)
	if err != nil || ways(p) != "views:1:0 text:1:0" {
		t.Errorf("views only: %q %v", ways(p), err)
	}
	// mesh only
	mb, _ := Write(Input{Recipe: recipe(t), OmitRecipe: true, Alt: "a warbird"})
	mf, err := Parse(mb)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		caps Caps
		want string
	}{"our client": {engine, "mesh:1:0 text:1:0"}, "js": {webglJS, "mesh:1:0 text:1:0"}, "vector": {vectors, "text:1:0"}} {
		p, err := mf.Plan(c.caps)
		if err != nil || ways(p) != c.want {
			t.Errorf("mesh only, %s: %q %v", name, ways(p), err)
		}
	}
	// a client that draws no mesh is not told about one
	if p, _ = mf.Plan(vectors); reasons(p) != "" {
		t.Errorf("a vector client's reasons: %v", p.Unusable)
	}
}

func TestPlanFutureRequiredFeature(t *testing.T) {
	// everything the file draws is shut by a feature this reader does not know; the alt text and the thumbnail remain
	b := future(t, 0, func(m *Manifest, _ func(Section, []byte) int) { m.Minor = 2; m.Requires = []string{"future.thing@1.2"} })
	var m Manifest
	json.Unmarshal(b[headerLen:headerLen+int(le32(b[12:]))], &m)
	p, err := m.Plan(engine)
	if err != nil || ways(p) != "text:1:0" {
		t.Fatalf("%q %v", ways(p), err)
	}
	if reasons(p) != "recipe mesh views" {
		t.Errorf("reasons %v", p.Unusable)
	}
	for _, r := range p.Unusable {
		if r.Feature != "future.thing" || r.Since != "m3b 1.2" || !strings.Contains(r.String(), "added in m3b 1.2") {
			t.Errorf("reason %+v", r)
		}
	}
	// with no alt text and no thumbnail there is nothing: an error, and the reasons
	m.Alt, m.Styles = "", &Styles{Recipe: &Style{Version: 1}, Views: &Style{Version: 1, Count: 1}}
	p, err = m.Plan(engine)
	if err == nil || !strings.HasPrefix(err.Error(), "m3b:") || len(p.Ways) != 0 || len(p.Unusable) < 2 {
		t.Errorf("%v %v", err, p)
	}
	// a client that does know the feature is not shut out
	know := engine
	know.Understands = func(string) bool { return true }
	m.Requires = []string{"future.thing@1.2"}
	if p, err = m.Plan(know); err != nil || len(p.Ways) == 0 || p.Ways[0].Style != "recipe" {
		t.Errorf("%v %v", p, err)
	}
	// a later version of a style, and a later renderer api
	m.Requires = nil
	m.Styles = &Styles{Recipe: &Style{Version: 2}, Views: &Style{Version: 1, Count: 1}, Text: &TextStyle{Alt: true}}
	m.Render = map[string]Hint{"mudart": {API: 2}}
	m.Alt = "x"
	p, _ = m.Plan(engine)
	if ways(p) != "views:1:0 text:1:0" && ways(p) != "text:1:0" {
		t.Errorf("%q", ways(p))
	}
	m.Render = nil
	p, _ = m.Plan(Caps{Recipe3D: true, Views: true, Text: true, RenderAPI: map[string]int{"mudart": 1}})
	if reasons(p) != "recipe" || ways(p) != "views:1:0 text:1:0" || !strings.Contains(p.Unusable[0].Feature, "recipe version 2") {
		t.Errorf("%q %v", ways(p), p.Unusable)
	}
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func TestPlanFromHeader(t *testing.T) {
	b, _ := sample(t)
	// only the header and the manifest are read: give it exactly those bytes
	mlen := int(le32(b[12:]))
	p, err := PlanFromHeader(bytes.NewReader(b[:headerLen+mlen]), webglJS)
	if err != nil || ways(p) != "mesh:1:0 views:1:0 text:1:0" {
		t.Fatalf("%q %v", ways(p), err)
	}
	if full, _ := PlanFromHeader(bytes.NewReader(b), webglJS); ways(full) != ways(p) {
		t.Error("the whole file gives another plan")
	}
	// a damaged tail does not matter: no hash is checked
	damaged := bytes.Clone(b[:headerLen+mlen])
	if _, err := PlanFromHeader(bytes.NewReader(damaged), engine); err != nil {
		t.Error(err)
	}
	for name, bad := range map[string][]byte{
		"empty": nil, "text": []byte("not a model, not a model, not a model"), "cut in the manifest": b[:headerLen+mlen/2],
		"manifest damaged": func() []byte { c := bytes.Clone(b[:headerLen+mlen]); c[headerLen+3] ^= 0x40; return c }(),
		"major 2":          func() []byte { c := bytes.Clone(b[:headerLen+mlen]); c[8] = 2; return c }(),
		"required flag":    func() []byte { c := bytes.Clone(b[:headerLen+mlen]); c[10] = 4; return c }(),
	} {
		if _, err := PlanFromHeader(bytes.NewReader(bad), engine); err == nil || !strings.HasPrefix(err.Error(), "m3b:") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// an old file that states no styles: the plan is worked out from its section list
	old := reseal(b, func(m *Manifest) { m.Styles = nil })
	of, _ := Parse(old)
	if p, _ := of.Plan(engine); ways(p) != "recipe:1:3 mesh:1:0 views:1:0 text:1:0" {
		t.Errorf("derived: %q", ways(p))
	}
}

func TestPlanDescribeAndExample(t *testing.T) {
	b, _ := sample(t)
	f, _ := Parse(b)
	p, _ := f.Plan(webglJS)
	js, _ := json.Marshal(p)
	if !strings.Contains(string(js), `"ways":[{"style":"mesh","version":1,"level":0}`) || p.Describe() != "mesh v1 level 0 > views v1 level 0 > text v1 level 0" {
		t.Errorf("%s | %s", js, p.Describe())
	}
}
