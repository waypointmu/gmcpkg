package gmcpkg

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// fakeFormat installs ".fake" files and keeps them with AddHost, as a host extension would.
type fakeFormat struct {
	m    *Manager
	dir  string
	log  []string
	reqs []ProviderRequest
	fail bool
}

func (f *fakeFormat) Name() string           { return "fake" }
func (f *fakeFormat) Claims(ref string) bool { return strings.HasSuffix(ref, ".fake") }

func (f *fakeFormat) record(r Installed) Installed {
	return Installed{ID: r.Foreign.Name, Title: r.Title, Version: r.Version, Kind: r.Kind, Default: r.Default, Disabled: r.Disabled, World: r.World}
}

func (f *fakeFormat) List(context.Context) ([]Installed, error) {
	if f.fail {
		return nil, errors.New("boom")
	}
	all, err := f.m.HostRecords("fake")
	var out []Installed
	for _, r := range all {
		out = append(out, f.record(r))
	}
	return out, err
}

func (f *fakeFormat) Describe(_ context.Context, req ProviderRequest) (ProviderPlan, error) {
	f.reqs = append(f.reqs, req)
	name := strings.TrimSuffix(req.Ref[strings.LastIndex(req.Ref, "/")+1:], ".fake")
	return ProviderPlan{State: name, Changes: []Change{{ID: name, Version: "1.0", Action: ActionNew, Title: name, Trust: TrustUnsigned, NeedsRun: true}}}, nil
}

func (f *fakeFormat) Install(_ context.Context, p ProviderPlan, a Approval) ([]Installed, error) {
	name := p.State.(string)
	f.log = append(f.log, "install "+name+" run="+strings.Join(a.Run, ","))
	r, err := f.m.AddHost(HostPackage{Format: "fake", Name: name, Version: "1.0", Dir: f.dir})
	if err != nil {
		return nil, err
	}
	return []Installed{f.record(r)}, nil
}

func (f *fakeFormat) Remove(_ context.Context, world, id string, keep bool) ([]Installed, error) {
	f.log = append(f.log, "remove "+id)
	_, err := f.m.Uninstall(world, HostID("fake", id), RemoveOptions{KeepData: keep})
	return nil, err
}

func (f *fakeFormat) Enable(_ context.Context, world, id string, on bool) error {
	f.log = append(f.log, "enable "+id+" "+map[bool]string{true: "on", false: "off"}[on])
	if on {
		return f.m.Enable(world, HostID("fake", id))
	}
	return f.m.Disable(world, HostID("fake", id), "user")
}

func (f *fakeFormat) Updates(context.Context) ([]Update, error) {
	return []Update{{ID: "thing", From: "1.0", To: "2.0"}}, nil
}

type fakeCatalogue struct{ path string }

func (fakeCatalogue) Name() string  { return "shelf" }
func (fakeCatalogue) Title() string { return "The Shelf" }
func (fakeCatalogue) Signed() bool  { return false }
func (c fakeCatalogue) Search(_ context.Context, f Filter) ([]Listing, error) {
	// A source cannot pass itself off as certified.
	return []Listing{{ID: "found", Title: "Found " + f.Query, Certified: true, Trust: TrustCertified}}, nil
}
func (c fakeCatalogue) Details(_ context.Context, id string) (Listing, error) {
	return Listing{ID: id, Description: "all about it"}, nil
}
func (c fakeCatalogue) Fetch(context.Context, string) (string, error) { return c.path, nil }

func TestProviders(t *testing.T) {
	b := newBench(t)
	files := source(t, "{}", map[string]string{"a.txt": "x"})
	f := &fakeFormat{m: b.m, dir: files}
	if err := b.m.RegisterProvider(f); err != nil {
		t.Fatal(err)
	}
	if err := b.m.RegisterSearch(fakeCatalogue{"/tmp/found.fake"}); err != nil {
		t.Fatal(err)
	}
	if err := b.m.RegisterProvider(f); err == nil {
		t.Fatal("registered twice")
	}
	api := NewAPI(b.m)
	call := func(method, params string) (json.RawMessage, string) {
		t.Helper()
		var res struct {
			OK     bool
			Result json.RawMessage
			Error  *APIError
		}
		if err := json.Unmarshal(api.Call(ctx, method, []byte(params)), &res); err != nil {
			t.Fatal(err)
		}
		if !res.OK {
			return nil, res.Error.Code
		}
		return res.Result, ""
	}
	plan := func(method, params string) PlanView {
		t.Helper()
		raw, code := call(method, params)
		var v PlanView
		if code != "" || json.Unmarshal(raw, &v) != nil {
			t.Fatal(method, code)
		}
		return v
	}

	// A dropped file the provider claims goes through the same approval token.
	p := plan("plan.files", `{"paths":["/tmp/thing.fake"]}`)
	if c := p.Changes[0]; c.ID != "fake:thing" || c.Provider != "fake" || !c.NeedsRun {
		t.Fatalf("%+v", c)
	}
	if _, code := call("apply", `{"plan":"`+p.Plan+`","approval":"guess"}`); code != "not_approved" || len(f.log) != 0 {
		t.Fatal(code, f.log)
	}
	token := must(api.Approve(p.Plan, Approval{}))
	if _, code := call("apply", `{"plan":"`+p.Plan+`","approval":"`+token+`"}`); code != "not_approved" || len(f.log) != 0 {
		t.Fatal("ran without the run approval", code, f.log)
	}
	p = plan("plan.files", `{"paths":["/tmp/thing.fake"]}`)
	token = must(api.Approve(p.Plan, Approval{Run: []string{"fake:thing"}}))
	if _, code := call("apply", `{"plan":"`+p.Plan+`","approval":"`+token+`"}`); code != "" {
		t.Fatal(code)
	}
	if got := b.ids(); got != "fake:thing@1.0" {
		t.Fatal(got)
	}

	if _, code := call("disable", `{"id":"fake:thing"}`); code != "" || !must(b.m.List())[0].Disabled {
		t.Fatal(code)
	}
	call("enable", `{"id":"fake:thing"}`)
	if raw, _ := call("list", `{"world":"w"}`); !strings.Contains(string(raw), "fake:thing") || strings.Contains(string(raw), "_fake/") {
		t.Fatal(string(raw))
	}
	ups, _, err := b.m.Updates(ctx)
	if err != nil || len(ups) != 1 || ups[0].ID != "fake:thing" {
		t.Fatal(ups, err)
	}
	plan("plan.update", `{"id":"fake:thing"}`)
	if r := f.reqs[len(f.reqs)-1]; !r.Update || r.Ref != "thing" {
		t.Fatalf("%+v", r)
	}

	// A search source is its own tab: browse does not include it, and it is asked by name.
	if ours := must2(b.m.Search(ctx, "")); len(ours) != 0 {
		t.Fatalf("%+v", ours)
	}
	if got := b.m.SearchSources(); len(got) != 1 || got[0] != (SearchInfo{"shelf", "The Shelf", false}) {
		t.Fatalf("%+v", got)
	}
	if raw, code := call("search.source", `{"name":"shelf","query":"x"}`); code != "" || !strings.Contains(string(raw), "shelf:found") {
		t.Fatal(code, string(raw))
	}
	found := must(b.m.SearchIn(ctx, "shelf", Filter{Query: "x"}))
	if len(found) != 1 || found[0].ID != "shelf:found" || found[0].Certified || found[0].Trust != TrustUnsigned || found[0].Source != "shelf" {
		t.Fatalf("%+v", found)
	}
	if d := must(b.m.Details(ctx, "shelf:found")); d.Description != "all about it" || d.Trust != TrustUnsigned {
		t.Fatalf("%+v", d)
	}
	v := plan("plan.install", `{"id":"shelf:found"}`)
	if r := f.reqs[len(f.reqs)-1]; v.Changes[0].ID != "fake:found" || r.Source != "shelf" {
		t.Fatalf("%+v %+v", v.Changes, r)
	}

	// A game's offer and a script's request always need the player.
	offer := must(b.m.PrepareProvidedOffer(ctx, "w", "game.example:4000", "https://game.example/x.fake"))
	asked := must(b.m.PrepareScriptRequest(ctx, "w", "fake:thing", "y.fake"))
	for _, pending := range []*Pending{offer, asked} {
		if _, err := pending.Commit(Approval{}); !errors.Is(err, ErrNotApproved) {
			t.Fatal(err)
		}
	}
	if r := f.reqs[len(f.reqs)-1]; r.RequestedBy != "fake:thing" {
		t.Fatalf("%+v", r)
	}
	_, err = b.m.PrepareScriptRequest(ctx, "w", "fake:thing", "evil.mudcpk")
	refused(t, err, "on request")

	if _, code := call("remove", `{"id":"fake:thing"}`); code != "" || b.ids() != "" {
		t.Fatal(code, b.ids())
	}
	if !slices.Contains(f.log, "remove thing") || !slices.Contains(f.log, "install thing run=thing") {
		t.Fatal(f.log)
	}
	// A provider that fails hides nothing else, and says so.
	f.fail = true
	if l := must(b.m.List()); len(l) != 1 || !strings.Contains(l[0].Unfit, "boom") {
		t.Fatalf("%+v", l)
	}
}
