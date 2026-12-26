package gmcpplus

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const packDefs = `<widget-defs><widget-def id="example.contacts" fallback="list">
  <art src="@ships/{@prop:class|lower}.mudart" fallback="@ships/unknown.mudart"/>
  <prop name="rows"/>
  <repeat ref="contact" rows="{@prop:rows}" step-y="48">
    <part ref="icon" art="@ships/fleet/{@row:$key}.mudart" fallback="art/unknown.mudart"/>
  </repeat>
</widget-def></widget-defs>`

func TestCompilePackReferences(t *testing.T) {
	d, err := CompileDefs([]byte(packDefs), "defs.xml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"art":{"pack":"ships","file":{"tpl":[{"filters":["lower"],"prop":"class"},".mudart"]}}`,
		`"artFallback":{"pack":"ships","file":"unknown.mudart"}`,
		`"art":{"pack":"ships","file":{"tpl":["fleet/",{"row":"$key"},".mudart"]}}`,
		`"artFallback":"art/unknown.mudart"`,
		`"attrs":{}`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s in %s", want, b)
		}
	}
	var back Defs
	if err := Decode(b, &back); err != nil || !reflect.DeepEqual(d, &back) {
		t.Fatalf("%v: it does not read back: %+v", err, back)
	}
	def := back.Defs[0]
	if def.Art != "" || def.ArtPack.String() != "@ships/{@prop:class|lower}.mudart" {
		t.Error("the reference:", def.Art, def.ArtPack)
	}

	l, err := CompileLayout([]byte(`<layout id="a"><art src="@ships/{@Char.Status:vehicle}.mudart" fallback="art/u.svg"/><screen id="s"/></layout>`), "a.xml")
	if err != nil || l.ArtPack == nil || l.ArtFallback.File != "art/u.mudart" {
		t.Fatal(err, l)
	}
	b, _ = Marshal(l)
	var again Layout
	if err := Decode(b, &again); err != nil || !reflect.DeepEqual(l, &again) {
		t.Fatalf("%v: %s", err, b)
	}
	g, _, err := CompileGMCP([]byte(`<gmcp><art-pack alias="ships" id="dev/example/ship-art"/></gmcp>`))
	if err != nil || g.ArtPacks["ships"] != "dev/example/ship-art" {
		t.Fatal(err, g)
	}
}

func TestHostileValuesAreRefusedNotRepaired(t *testing.T) {
	r, err := ParseArtRef("@ships/class/{@row:class}.mudart", true)
	if err != nil {
		t.Fatal(err)
	}
	path := func(v string) (string, error) { return r.Path(func(Value) (string, bool) { return v, true }) }
	for _, v := range []string{"scout", "a.b-c_9", "."} {
		if got, err := path(v); err != nil || got != "@ships/class/"+v+".mudart" {
			t.Error(v, got, err)
		}
	}
	for _, v := range []string{"", "..", "a..b", "../x", "a/b", `a\b`, "/etc/passwd", "Scout", "scout ", " scout", "a\x00b", "a\n",
		"%2e%2e", "a:b", "@ships", "{x}", "é", "a*", strings.Repeat("a", 200), strings.Repeat("a", 100000)} {
		if got, err := path(v); !errors.Is(err, ErrArtName) || got != "" {
			t.Errorf("%q gave %q", v, got)
		}
	}
	if _, err := r.Path(func(Value) (string, bool) { return "scout", false }); err == nil {
		t.Error("a missing value was used")
	}
	// A compiled file written by hand is held to the same rules.
	for _, bad := range []string{
		`{"pack":"../x","file":"a.mudart"}`,
		`{"pack":"ships","file":"../a.mudart"}`,
		`{"pack":"ships","file":"/a.mudart"}`,
		`{"pack":"ships","file":"a/./b.mudart"}`,
		`{"pack":"ships","file":"a//b.mudart"}`,
		`{"pack":"ships","file":"a.lua"}`,
		`{"pack":"ships","file":{"tpl":["../",{"row":"c"},".mudart"]}}`,
		`{"pack":"ships","file":{"tpl":[{"row":"c"},"/x.mudart"]}}`,
		`{"pack":"ships","file":{"tpl":[{"fn":"name"},".mudart"]}}`,
		`{"pack":"ships","file":{"tpl":[{"row":"c"}]}}`,
		`{"pack":"ships","file":7}`,
		`"@ships/a.mudart"`,
		`7`,
	} {
		var x ArtRef
		if err := json.Unmarshal([]byte(bad), &x); err != nil {
			t.Error(bad, err)
		}
		if got, err := x.Path(func(Value) (string, bool) { return "a", true }); err == nil {
			t.Errorf("%s gave %q", bad, got)
		}
	}
	for _, bad := range []string{"@ships", "@Ships/a.mudart", "@ships/../a.mudart", "@ships/a/../b.mudart", "@ships//a.mudart",
		"@ships/a.svg", "@ships/{@row:c}", "@ships/{@row:c}/a.mudart", "@ships/{fn:name}.mudart", "@ships/{@row:c|nope}.mudart",
		"@ships/{x}.mudart", "@ships/a}.mudart", "@ships/{@row:c.mudart", `@ships/a\b.mudart`, "@ships/" + strings.Repeat("a", 200) + ".mudart",
		"art/{@row:c}.mudart"} {
		if r, err := ParseArtRef(bad, true); err == nil {
			t.Errorf("%q read as %+v", bad, r)
		}
	}
	if _, err := ParseArtRef("@ships/{@prop:x}.mudart", false); err == nil {
		t.Error("a layout has no properties")
	}
	for _, bad := range []string{"@ships/../a.mudart", "ships/a.mudart", "@/a.mudart", "@ships/"} {
		if _, _, ok := SplitArtPath(bad); ok {
			t.Error("split", bad)
		}
	}
}

func TestPublisherChecksOfPackArt(t *testing.T) {
	gmcp := `<gmcp><art-pack alias="ships" id="dev/example/ship-art"/><views><view name="v"><layout>
		<art src="@ships/scout.mudart" fallback="@ships/unknown.mudart"/><hit ref="hull"><on event="click" cmd="look"/></hit>
		<screen id="s" textport="none"/></layout></view></views></gmcp>`
	files := func(g, requires string) fstest.MapFS {
		return fstest.MapFS{"gmcp.xml": {Data: []byte(g)}, "mudpackage.json": {Data: []byte(`{"requires":[` + requires + `]}`)}}
	}
	need := `{"id":"dev/example/ship-art","version":"^1.0","optional":true}`
	pack := Packs{"dev/example/ship-art": fstest.MapFS{"scout.mudart": {Data: []byte(`{"layers":[{"id":"hull"}]}`)}, "unknown.mudart": {Data: []byte(`{}`)}}}
	codes := func(f fstest.MapFS, p Packs) string {
		t.Helper()
		r, err := CompileWith(f, p)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, i := range r.Issues {
			out = append(out, i.Code)
		}
		slices.Sort(out)
		return strings.Join(slices.Compact(out), " ")
	}
	expect := func(want, got string) {
		t.Helper()
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	expect("unknown_ref", codes(files(gmcp, need), pack)) // the fallback has no "hull"
	expect("art_names_unchecked", codes(files(gmcp, need), nil))
	expect("art_names_unchecked bad_art_pack", codes(files(gmcp, ""), nil))
	expect("art_names_unchecked bad_art_pack", codes(files(gmcp, `{"id":"dev/example/ship-art","version":"^1.0"}`), nil))
	expect("missing_art unknown_ref", codes(files(strings.Replace(gmcp, "scout", "gone", 1), need), pack))
	expect("unknown_art_pack unknown_ref", codes(files(strings.Replace(gmcp, "@ships/scout", "@other/scout", 1), need), pack))
	expect("bad_art_ref unknown_ref", codes(files(strings.Replace(gmcp, "@ships/scout", "@ships/../scout", 1), need), pack))
	noFallback := strings.Replace(gmcp, ` fallback="@ships/unknown.mudart"`, "", 1)
	expect("no_art_fallback", codes(files(noFallback, need), pack))
	expect("bad_art_ref", codes(files(strings.Replace(noFallback, "scout", "{@Char.Status:v}", 1), need), pack))
}
