package gmcpkg

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNoListAsksForCertifiedCodeOnly(t *testing.T) {
	b := newBench(t)
	app := b.release(pkgSpec{id: appID, version: "1.0.0", needs: "^1.0"})
	lib := b.release(pkgSpec{version: "1.0.0"})
	c := b.client(t0.Add(time.Hour))
	p := must(Open(app))
	if path := must(c.Verify(p, nil)); path != Sole || !c.Standing(p).Ask || !c.Standing(p).ListMissing {
		t.Fatal(path, c.Standing(p))
	}
	// a repository the player added by hand is the player's yes
	if must(c.Verify(p, &Source{trusted: true, pin: "x"})); c.Standing(p).Ask {
		t.Fatal("asked for a repository the player trusts")
	}
	paths := []string{b.file(app), b.file(lib)}
	plan := must(b.m.PrepareFiles(ctx, FileRequest{Paths: paths}))
	if !slices.ContainsFunc(plan.Plan.Changes, func(ch Change) bool { return ch.NeedsRun }) {
		t.Fatalf("%+v", plan.Plan.Changes)
	}
	if !slices.ContainsFunc(plan.Plan.Warnings, func(w string) bool { return strings.Contains(w, "no trust list") }) {
		t.Fatal("no warning:", plan.Plan.Warnings)
	}
}

func (b *bench) file(data []byte) string {
	p := b.t.TempDir() + "/x.mudcpk"
	if err := os.WriteFile(p, data, 0o600); err != nil {
		b.t.Fatal(err)
	}
	return p
}

func TestTrustMemoryIsPerRoot(t *testing.T) {
	one, two := newBench(t), newBench(t)
	one.add("main", one.repo("", 7, nil, false), SourceConfig{})
	if s := must(one.m.TrustState()); !s.List.Accepted || s.List.Sequence != 7 || s.List.Expired || len(s.Roots) != 1 {
		t.Fatalf("%+v", s.List)
	}
	first := must(one.m.TrustState()).Root

	// the same data folder under another root starts clean, and takes a lower sequence
	cfg := one.cfg
	cfg.Roots = []Object{two.root}
	m := must(OpenManager(cfg))
	if s := must(m.TrustState()); s.List.Accepted || !s.List.Expired || s.List.Problem != "" || len(s.Remembered) != 1 {
		t.Fatalf("%+v", s)
	}
	two.m = m
	two.add("other", two.repo("", 2, nil, false), SourceConfig{})
	if s := must(m.TrustState()); s.List.Sequence != 2 || s.List.Expired || len(s.Remembered) != 2 {
		t.Fatalf("%+v", s)
	}
	// and the first root's floor is still there
	if s := must(one.m.TrustState()); s.List.Sequence != 7 || s.List.Expired {
		t.Fatalf("%+v", s.List)
	}
	if err := m.ForgetRoot(first); err != nil {
		t.Fatal(err)
	}
	if s := must(one.m.TrustState()); s.List.Accepted || len(s.Remembered) != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestBadSavedListIsAProblem(t *testing.T) {
	b := newBench(t)
	b.add("main", b.repo("", 3, nil, false), SourceConfig{})
	name := b.m.trustFile(must(b.m.TrustState()).Root)
	good := must(os.ReadFile(name))
	problem := func(damage error) {
		t.Helper()
		if damage != nil {
			t.Fatal(damage)
		}
		s := must(b.m.TrustState())
		if !s.List.Expired || s.List.Problem == "" || s.List.Sequence != 3 {
			t.Fatalf("%+v", s.List)
		}
		if c := must(b.m.Client()); c.listProblem() != s.List.Problem {
			t.Fatal(c.listProblem())
		}
	}
	problem(os.WriteFile(name, []byte("not a bundle"), 0o600))
	problem(os.Remove(name))
	if err := os.WriteFile(name, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if s := must(b.m.TrustState()); s.List.Expired || s.List.Problem != "" {
		t.Fatalf("%+v", s.List)
	}
}

func TestSavedListIsVerifiedOnce(t *testing.T) {
	b := newBench(t)
	b.add("main", b.repo("", 3, nil, false), SourceConfig{})
	must(b.m.Client())
	reads := b.m.trustReads
	for range 3 {
		if c := must(b.m.Client()); c.listProblem() != "" {
			t.Fatal(c.listProblem())
		}
	}
	if b.m.trustReads != reads {
		t.Fatal("verified again with nothing changed")
	}
	// past its expiry it is looked at again, and counts as expired
	b.now = t0.AddDate(0, 2, 0)
	if c := must(b.m.Client()); c.listProblem() == "" || b.m.trustReads == reads {
		t.Fatal("expiry did not count")
	}
	b.now = t0.Add(time.Hour)
	reads = b.m.trustReads
	b.add("again", b.repo("", 4, nil, false), SourceConfig{})
	must(b.m.Client())
	if b.m.trustReads == reads || must(b.m.TrustState()).List.Sequence != 4 {
		t.Fatal("a newer list was not picked up")
	}
}

func TestPlayerAcceptsAMovedName(t *testing.T) {
	b := newBench(t)
	first, second := must(NewKey()).ID(), must(NewKey()).ID()
	list := func(seq int, holder string) {
		t.Helper()
		names := []byte(`{"format":1,"sequence":1,"names":[{"namespace":"dev/quill/*","key_id":"` + holder + `"}]}`)
		c := must(b.m.Client())
		if err := c.LoadTrust(bundle(t, b.rootKey, b.root, seq, t0, nil, map[string][]byte{"names.json": names})); err != nil {
			t.Fatal(err)
		}
		if err := b.m.keep(&session{c: c, before: State{}}); err != nil {
			t.Fatal(err)
		}
	}
	list(1, first)
	list(2, second)
	moved := func() NameState { return must(b.m.TrustState()).Names[0] }
	if n := moved(); n.KeyID != second || n.MovedFrom != first {
		t.Fatalf("%+v", n)
	}
	if b.m.AcceptName("dev/quill/*", first) == nil {
		t.Fatal("accepted a holder that was not the one now")
	}
	if err := b.m.AcceptName("dev/quill/*", second); err != nil {
		t.Fatal(err)
	}
	if n := moved(); n.KeyID != second || n.MovedFrom != "" {
		t.Fatalf("%+v", n)
	}
}

func TestRevocationsArePerRoot(t *testing.T) {
	real, test := newSolo(t), newSolo(t)
	c := real.client(t0.Add(time.Hour))
	p := must(Open(real.pack(t, app(t, "dev/waypointmu/vitals"))))
	// under the test root, the real root's everyday key is revoked
	c.Chain = test.chain
	rev := must(Revoke(test.rootKey, real.everyday.ID(), "compromised", t0, false))
	if err := c.LoadTrust(bundle(t, test.rootKey, test.root, 1, t0, []Object{rev}, nil)); err != nil {
		t.Fatal(err)
	}
	if len(c.Revocations()) != 1 {
		t.Fatal(c.Revocations())
	}
	c.Chain = real.chain
	if len(c.Revocations()) != 0 {
		t.Fatal("a test root revoked a key under the real one")
	}
	if _, err := c.Verify(p, nil); err != nil {
		t.Fatal(err)
	}
}

// A stolen list key's names go with its floor once the root revokes it, and a merge of saved state does not bring
// either back.
func TestStolenListKeyMemoryIsDropped(t *testing.T) {
	honest := TrustFloor{Signer: "honest", Sequence: 2, Hash: "h", Names: map[string]string{"dev/quill/*": "author"}}
	poisoned := TrustFloor{Signer: "stolen", Sequence: 100, Hash: "s", Names: map[string]string{"dev/quill/*": "thief", "new/*": "thief"},
		Earlier: []TrustFloor{honest}}
	m := &TrustMemory{Names: map[string]string{"dev/quill/*": "thief", "new/*": "thief"}, NamesMoved: map[string]string{"dev/quill/*": "author"}}
	m.setFloor(poisoned)
	now := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	revs := Revocations{"stolen": {Target: "stolen", Reason: ReasonCompromised, Effective: stamp(now), StartKnown: true}}

	before := map[string]*TrustMemory{"r": m}
	after := map[string]*TrustMemory{"r": {Sequence: 3, Hash: "n", Signer: "honest", Revocations: revs}}
	state := &State{Anchors: map[string]*TrustMemory{"r": m.clone()}}
	mergeAnchors(state, before, after, now)
	if got := state.Anchors["r"]; got.Sequence != 3 || got.Signer != "honest" {
		t.Fatalf("the higher, stolen floor came back: %d by %s", got.Sequence, got.Signer)
	}

	got := m.clone()
	got.discard(revs, now)
	if got.Sequence != 2 || got.Signer != "honest" || got.Names["dev/quill/*"] != "author" || got.Names["new/*"] != "" || len(got.NamesMoved) != 0 {
		t.Fatalf("after dropping: %+v", got)
	}
	// only a root entry, and only for a compromised or distrusted key
	for _, revs := range []Revocations{
		{"stolen@someone": revs["stolen"]},
		{"stolen": {Target: "stolen", Reason: "rotated", Effective: stamp(now)}},
	} {
		kept := m.clone()
		kept.discard(revs, now)
		if kept.Sequence != 100 {
			t.Fatal("dropped on", revs)
		}
	}
}

// A passing scan lets code run but does not answer for the player; a passing audit does.
func TestScanStillAsks(t *testing.T) {
	for _, c := range []struct {
		role, attests, kind, dir string
		path                     Path
		asks                     bool
	}{
		{RoleScanner, AttestScanned, SigScan, "scans/", Scanned, true},
		{RoleReviewer, AttestAudited, SigAudit, "audits/", Audited, false},
	} {
		b := newBench(t)
		key := must(NewKey())
		spec := pkgSpec{id: "dev/someone/vitals", version: "1.0.0"}
		app := must(PackFolder(spec.app(t), key, nil, t0, nil, BuildOptions{}))
		checker := must(NewKey())
		cert := must(Certify(b.rootKey, CertificateSpec{Role: c.role, Public: checker.Public(), RootVersion: 1, ValidFrom: t0,
			ValidUntil: t0.AddDate(0, 6, 0), Scope: Scope{Attestations: []string{c.attests}}}))
		record := must(NewReview(Review{Manifest: must(Open(app)).SHA, Verdict: VerdictPass, Languages: []string{"lua"}, Time: stamp(t0)}, []Object{cert}))
		if err := SignObject(checker, c.kind, record); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		trust := bundle(t, b.rootKey, b.root, 1, t0, nil, map[string][]byte{c.dir + must(Open(app)).SHA + "." + checker.ID() + ".json": must(Canonical(record))})
		if err := BuildRepo(dir, RepoOptions{ID: "dev/waypointmu/main", Name: "Main", Role: "registry", Namespaces: []string{"dev/waypointmu/*"},
			Sequence: 1, Now: t0, Expires: t0.AddDate(1, 0, 0), Signer: b.everyday, Cert: b.repoCert, Roots: []Object{b.root}, Trust: trust},
			[][]byte{b.release(pkgSpec{version: "1.0.0"})}); err != nil {
			t.Fatal(err)
		}
		b.add("main", dir, SourceConfig{})
		plan := must(b.m.PrepareFiles(ctx, FileRequest{Paths: []string{b.file(app)}}))
		ch := plan.Plan.Changes[0]
		if ch.Trust != c.path || ch.NeedsRun != c.asks || !ch.Contained {
			t.Fatalf("%s: %+v %v", c.attests, ch, plan.Plan.Warnings)
		}
		if c.asks {
			if _, err := plan.Commit(Approval{}); err == nil {
				t.Fatal("installed without the player's yes")
			}
		}
	}
}
