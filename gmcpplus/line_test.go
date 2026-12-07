package gmcpplus

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"testing/fstest"
)

func TestIssueLines(t *testing.T) {
	layout := `<?xml version="1.0"?>
<layout id="a">
  <art src="a.mudart"/>
  <hit ref="gone"/>
  <screen id="s"><textport/>
    <button
        text="{@A:x|shout}">
      <on event="click" set="Char:x" to="1"/>
      <on event="click" cmd="a.b" args="{nope"/></button>
    <transition ref="b" ease="wobble"/>
  </screen>
</layout>`
	files := fstest.MapFS{
		"gmcp.xml": {Data: []byte("<gmcp>\r\n<routes>\r\n<route kind=\"room\" view=\"nowhere\"/>\r\n</routes>\r\n" +
			"<views><view name=\"v\">\r\n<layout file=\"l.xml\"/>\r\n<layout requires=\"cell\">\r\n<screen id=\"i\"/></layout>\r\n" +
			"<layout file=\"broken.xml\"/></view></views></gmcp>")},
		"l.xml":      {Data: []byte(layout)},
		"a.mudart":   {Data: []byte(`{"id":"root"}`)},
		"broken.xml": {Data: []byte("<layout>\n<screen>\n</layout>")},
	}
	r, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, i := range r.Issues {
		got = append(got, fmt.Sprintf("%s:%d:%s", i.File, i.Line, i.Code))
	}
	for _, want := range []string{
		"gmcp:3:unknown_view", "broken.xml:3:bad_file", "gmcp:v:8:textport",
		"l.json:4:unknown_ref", "l.json:6:unknown_filter", "l.json:8:set_package", "l.json:9:bad_args", "l.json:10:unknown_easing",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s in %v", want, got)
		}
	}

	// a root that fails is an error with a line
	_, err = Compile(fstest.MapFS{"gmcp.xml": {Data: []byte("<gmcp>\n\n<a x='1' x='2'/></gmcp>")}})
	if ErrorLine(err) != 3 {
		t.Error(ErrorLine(err), err)
	}

	// lines stay inside Compile: the exported compiler's result equals what is read back
	l, err := CompileLayout([]byte(layout), "l.xml")
	if err != nil {
		t.Fatal(err)
	}
	var back Layout
	if err := Decode(r.Files["l.json"], &back); err != nil {
		t.Fatal(err)
	}
	if l.line != 0 || l.artLine != 0 || !reflect.DeepEqual(l.Screens[0].pos, back.Screens[0].pos) || l.Screens[0].Root[1].On[0].line != 0 {
		t.Errorf("lines leaked: %+v", l)
	}
}
