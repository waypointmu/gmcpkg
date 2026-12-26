package gmcpkg

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const alsoManifest = `{"format":1,"id":"dev/waypointmu/vitals","kind":"world","version":"1.0.0","title":"Vitals",
	"targets":[{"platform":"mudlet","versions":">=4.17","sandbox":"enforced"}],
	"entries":[{"lang":"lua","file":"main.lua","priority":1,"requires":["entry-also"],"also":[{"lang":"js","file":"widgets/comms.js"}]}]}`

var alsoFiles = map[string]string{"main.lua": "return {}", "widgets/comms.js": "export function start() {}"}

func TestAlsoManifestChecks(t *testing.T) {
	for _, c := range []struct{ old, new, want string }{
		{"", "", ""},
		{`"requires":["entry-also"],`, "", "must require entry-also"},
		{`"widgets/comms.js"}`, `"widgets/gone.js"}`, "is not a file of the package"},
		{`"lang":"js"`, `"lang":"J S"`, "bad language name"},
		{`"lang":"js"`, `"lang":"lua"`, "one script per language"},
		{`"lang":"js"`, `"lang":"tf"`, "only for a client extension"},
		{`"lang":"js"`, `"lang":"mpackage"`, ""},
		{`"file":"widgets/comms.js"}`, `"file":"widgets/comms.js","priority":1}`, "unknown member"},
	} {
		dir := source(t, strings.Replace(alsoManifest, c.old, c.new, 1), alsoFiles)
		man := must(os.ReadFile(filepath.Join(dir, "mudpackage.json")))
		var got []string
		for _, f := range CheckManifest(man) {
			got = append(got, f.Field+": "+f.Message)
		}
		// a source manifest has no "files", so only a packed archive can miss one
		if strings.Contains(c.new, "gone") {
			if _, err := Build(dir, BuildOptions{}); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v", c.new, err)
			}
			continue
		}
		all := strings.Join(got, "; ")
		if c.new == `"lang":"mpackage"` {
			// the manifest has a mudlet target already, so naming mpackage is accepted: no host runs it as also
			c.want = ""
		}
		if c.want == "" && all != "" || c.want != "" && !strings.Contains(all, c.want) {
			t.Errorf("%s -> %s: got %q, want %q", c.old, c.new, all, c.want)
		}
	}
}

// A host runs an entry with also only when it has the feature and every language.
func TestAlsoEntrySelection(t *testing.T) {
	m := Manifest{Entries: []Entry{
		{Lang: "lua", File: "main.lua", Priority: 1, Requires: []string{FeatureEntryAlso}, Also: []Script{{Lang: "js", File: "w.js"}}},
		{Lang: "lua", File: "solo.lua", Priority: 2},
	}}
	for _, c := range []struct {
		langs, features []string
		want            string
	}{
		{[]string{"lua", "js"}, []string{FeatureEntryAlso}, "main.lua solo.lua"},
		{[]string{"lua", "js"}, []string{}, "solo.lua"},
		{[]string{"lua"}, []string{FeatureEntryAlso}, "solo.lua"},
	} {
		r := &resolver{langs: c.langs, features: c.features}
		var got []string
		for _, e := range r.entries(m) {
			got = append(got, e.File)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%v %v: got %v, want %s", c.langs, c.features, got, c.want)
		}
	}
}

// The also scripts are part of the installed record, and of the archive.
func TestAlsoInstalls(t *testing.T) {
	b := newBench(t)
	b.cfg.Languages, b.cfg.Features = []string{"lua", "js"}, []string{FeatureEntryAlso}
	b.cfg.Contained = []string{"lua", "js"}
	b.reopen()
	b.add("main", b.repo("", 1, nil, false, b.pack(t, source(t, alsoManifest, alsoFiles))), SourceConfig{})
	in := b.install(Request{ID: "dev/waypointmu/vitals"}, Approval{})
	if len(in) != 1 || in[0].Entry == nil || !slices.Equal(in[0].Entry.Also, []Script{{Lang: "js", File: "widgets/comms.js"}}) {
		t.Fatalf("installed: %+v", in)
	}
	b.reopen()
	if r := must(b.m.List()); len(r) != 1 || len(r[0].Entry.Also) != 1 {
		t.Fatalf("after reopening: %+v", r)
	}
}

// The entry is sandboxed only if every script of it is.
func TestAlsoScriptOutsideTheSandboxAsks(t *testing.T) {
	b := newBench(t)
	b.cfg.Languages, b.cfg.Features = []string{"lua", "js"}, []string{FeatureEntryAlso}
	b.cfg.Contained = []string{"lua"}
	b.reopen()
	b.add("main", b.repo("", 1, nil, false, b.pack(t, source(t, alsoManifest, alsoFiles))), SourceConfig{})
	p := must(b.m.PrepareInstall(ctx, Request{ID: "dev/waypointmu/vitals"}))
	if c := p.Plan.Changes[0]; c.Contained || !c.FullAccess || !c.NeedsRun {
		t.Fatalf("%+v", c)
	}
}
