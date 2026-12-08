package gmcpplus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// specDiffers are cairn's vectors whose expectation SPEC.3 contradicts, with what we do
// instead. Everything else must match cairn exactly (after specForm).
var specDiffers = map[string]string{
	"e24-when-in":               "3.2.22: an <animate> inside a node or <art> is carried",
	"e16-skipped-at-node-level": "3.2.22: transition, state, animate, svg-part and hit are collected wherever the XML puts them",
}

// specForm rewrites cairn's expectation where the specification differs in a mechanical way:
// art names .mudart (3.2.2); an empty screen's root is [] (layout.schema.json).
func specForm(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			switch s, _ := e.(string); {
			case k == "art" && strings.HasSuffix(s, ".svg"):
				x[k] = strings.TrimSuffix(s, ".svg") + ".mudart"
			case k == "root" && e == nil:
				x[k] = []any{}
			default:
				x[k] = specForm(e)
			}
		}
	case []any:
		for i := range x {
			x[i] = specForm(x[i])
		}
	}
	return v
}

// dropDefHitExtras: cairn drops hover-fill and down-scale of a hit in a definition; 3.2.21 keeps them.
func dropDefHitExtras(v any) {
	m, _ := v.(map[string]any)
	defs, _ := m["defs"].([]any)
	for _, d := range defs {
		hits, _ := d.(map[string]any)["hits"].([]any)
		for _, h := range hits {
			delete(h.(map[string]any), "hoverFill")
			delete(h.(map[string]any), "downScale")
		}
	}
}

func roundTrip(t *testing.T, v any) any {
	t.Helper()
	b, err := Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCairnVectors(t *testing.T) {
	files, _ := filepath.Glob("testdata/cairn-xml/*.json")
	if len(files) < 40 {
		t.Fatal("vectors missing")
	}
	n := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Name, Kind, XML string
			Expect          any
		}
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(f, err)
		}
		if v.Kind == "loadSource" || specDiffers[v.Name] != "" {
			continue
		}
		n++
		var got any
		want := specForm(v.Expect)
		src, _ := func() (string, bool) {
			m, _ := v.Expect.(map[string]any)
			s, ok := m["source"].(string)
			return s, ok
		}()
		switch v.Kind {
		case "error":
			if _, err := CompileLayout([]byte(v.XML), ""); err == nil {
				t.Errorf("%s: expected an error", v.Name)
			}
			continue
		case "defs":
			d, err := CompileDefs([]byte(v.XML), src)
			if err != nil {
				t.Errorf("%s: %v", v.Name, err)
				continue
			}
			got = roundTrip(t, d)
			dropDefHitExtras(got)
		default:
			l, err := CompileLayout([]byte(v.XML), src)
			if err != nil {
				t.Errorf("%s: %v", v.Name, err)
				continue
			}
			got = roundTrip(t, l)
		}
		if !reflect.DeepEqual(got, want) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			t.Errorf("%s differs\n got %s\nwant %s", v.Name, g, w)
		}
	}
	if n < 35 {
		t.Fatalf("only %d vectors ran", n)
	}
}

func TestSpecAdditions(t *testing.T) {
	l, err := CompileLayout([]byte(`<layout format="1" id="a" version="1">
	  <art src="art/x.svg"><transition ref="m" on="show" ms="0" from="opacity:0,y:14" to="fill:@color.a" ease="cubic(0,0,1,1)"/></art>
	  <screen id="s"><vbox><state ref="b" on="hover" fill="#fff" scale="0.96"/><hit ref="h"><on event="click" sound="ui.select"/></hit></vbox>
	   <art-state name="damaged" when="{@C:x}" when-in="hurt crit"/><play animation="beacon" when="{fn:calling}"/>
	   <animate ref="e" effect="pulse" on="gmcp:Space.Event.Hit" for="300"/>
	   <label text="{@C:load|si:W|map:0 W=idle,*=busy}"/></screen></layout>`), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Transitions) != 1 || l.Transitions[0].MS == nil || *l.Transitions[0].MS != 0 || l.Transitions[0].From["opacity"] != 0.0 {
		t.Errorf("transition: %+v", l.Transitions)
	}
	if len(l.States) != 1 || l.States[0].Set["scale"] != 0.96 || len(l.Hits) != 1 || l.Hits[0].On[0].Sound != "ui.select" {
		t.Errorf("state or hit: %+v %+v", l.States, l.Hits)
	}
	if len(l.ArtStates) != 1 || len(l.Plays) != 1 || l.Animate[0].For != 300 || l.Art != "art/x.mudart" {
		t.Errorf("art states: %+v %+v %+v", l.ArtStates, l.Plays, l.Animate)
	}
	text := l.Screens[0].Root[len(l.Screens[0].Root)-1].Props["text"]
	if text.Kind != Bound || len(text.Filters) != 2 {
		t.Errorf("map filter: %+v", text)
	}
	d, err := CompileDefs([]byte(`<widget-defs><widget-def id="a.b"><art src="a.mudart"/><repeat ref="l" rows="{@prop:r}" step-x="3" step-y="24">
	  <part fill="{@row:state|map:ok=@color.ok,*=@color.warn}"/></repeat></widget-def></widget-defs>`), "")
	if err != nil {
		t.Fatal(err)
	}
	r := d.Defs[0].Repeats[0]
	if r.StepX != 3 || r.StepY != 24 || r.Parts[0].Attrs["fill"].Kind != RowRef || len(r.Parts[0].Attrs["fill"].Filters) != 1 {
		t.Errorf("repeat: %+v", r)
	}
}

func TestHostileXML(t *testing.T) {
	deep := strings.Repeat("<a>", 5000) + strings.Repeat("</a>", 5000)
	for name, text := range map[string]string{
		"doctype": `<!DOCTYPE layout [<!ENTITY a "aaaa">]><layout>&a;</layout>`,
		"entity":  `<layout>&nope;</layout>`,
		"deep":    "<layout>" + deep + "</layout>",
		"many":    "<layout>" + strings.Repeat("<a/>", 30000) + "</layout>",
		"two":     `<layout/><layout/>`,
		"large":   "<layout>" + strings.Repeat(" ", MaxFile) + "</layout>",
		"unended": `<layout><screen>`,
		"dup":     `<layout id="a" id="b"/>`,
	} {
		if _, err := CompileLayout([]byte(text), ""); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	var l Layout
	for name, text := range map[string]string{
		"not json": `{`,
		"deep":     `{"x":` + strings.Repeat("[", 100000) + strings.Repeat("]", 100000) + `}`,
		"kind":     `{"format":1,"kind":"gmcp"}`,
		"format":   `{"format":2,"kind":"layout"}`,
	} {
		if err := Decode([]byte(text), &l); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// a wrong type drops that member only
	if err := Decode([]byte(`{"format":1,"kind":"layout","id":5,"screens":[{"id":"s","root":[{"w":"label","props":{"text":7,"x":{"odd":1}}}]}]}`), &l); err != nil {
		t.Fatal(err)
	}
	if len(l.Screens) != 1 || l.Screens[0].Root[0].Props["x"].Kind != Literal {
		t.Errorf("lenient: %+v", l)
	}
}

func TestProjectAndCheck(t *testing.T) {
	files := fstest.MapFS{
		"gmcp.xml": {Data: []byte(`<gmcp format="1"><subscribe pkg="Char.Vitals"/><widgets file="widgets/catalogue.xml"/>
		  <routes><route kind="room" view="main" priority="2"/></routes>
		  <views><view name="main" reads="Char.Vitals"><layout file="layouts/a.layout.xml" requires="cell"/><layout file="layouts/a.layout.xml" requires=""/></view></views></gmcp>`)},
		"layouts/a.layout.xml":  {Data: []byte(`<layout id="a" version="1"><screen id="s"><textport/></screen></layout>`)},
		"widgets/catalogue.xml": {Data: []byte(`<widgets><widget id="hp" name="HP" default="true" places="room console:x" zone="top"><bar value="{@Char.Vitals:hp}"/></widget></widgets>`)},
	}
	r, err := Compile(files)
	if err != nil || r.Failed() {
		t.Fatal(err, r.Issues)
	}
	if got := strings.Join(r.Names(), " "); got != "gmcp.json layouts/a.layout.json widgets/catalogue.json" {
		t.Fatal(got)
	}
	if !strings.Contains(string(r.Files["gmcp.json"]), `"requires":[]`) {
		t.Error(string(r.Files["gmcp.json"]))
	}
	if !strings.Contains(string(r.Files["widgets/catalogue.json"]), `"styles":[{"id":"default"`) {
		t.Error(string(r.Files["widgets/catalogue.json"]))
	}
	// the compiled files read back, and are preferred over XML
	for name, b := range r.Files {
		files[name] = &fstest.MapFile{Data: b}
	}
	set, problems, err := Read(files, "gmcp.json")
	if err != nil || len(problems) > 0 || set.Catalogue == nil || len(set.Layouts) != 1 {
		t.Fatal(err, problems)
	}

	bad := fstest.MapFS{
		"gmcp.xml": {Data: []byte(`<gmcp><routes><route kind="room" view="nowhere"/></routes><views><view name="v"><layout file="l.xml"/><layout file="../../etc/passwd"/></view></views></gmcp>`)},
		"l.xml": {Data: []byte(`<layout id="a"><screen><textport/><button text="{@A:x|shout}"><on event="click" set="Char:x" to="1"/><on event="click" cmd="a.b" args="{nope"/><on event="click" show="gone"/></button>
		  <transition ref="b" id="p" after="q" ease="wobble" ms="9000" to="colour:1"/><transition ref="b" id="q" after="p"/></screen></layout>`)},
	}
	r, err = Compile(bad)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]bool{}
	for _, i := range r.Issues {
		codes[i.Code] = true
	}
	for _, want := range []string{"unknown_view", "unknown_filter", "set_package", "bad_args", "unknown_easing", "limit_exceeded", "unsupported_property", "transition_cycle", "missing_file"} {
		if !codes[want] {
			t.Errorf("no %s in %v", want, r.Issues)
		}
	}
}
