package gmcpkg

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every condition under which a passing scan answers for the player, and each one missing.
func TestScanAnswersOnlyForTheConnectedGamesOwn(t *testing.T) {
	world := Manifest{ID: "c/example/hud", Kind: "world"}
	here := Arrival{World: "w", FromGame: true}
	with := func(names ...string) Manifest {
		m := world
		for _, n := range names {
			m.Permissions = append(m.Permissions, Permission{Name: n})
		}
		return m
	}
	for _, c := range []struct {
		name string
		path Path
		m    Manifest
		a    Arrival
		asks bool
	}{
		{"all hold", Scanned, world, here, false},
		{"what a world package has anyway, declared", Scanned, with("lines", "send"), here, false},
		{"not from the connected game", Scanned, world, Arrival{World: "w"}, true},
		{"not for one world", Scanned, world, Arrival{FromGame: true}, true},
		{"a library", Scanned, Manifest{ID: "c/example/lib", Kind: "library"}, here, true},
		{"an extension", Scanned, Manifest{ID: "c/example/ext", Kind: "extension"}, here, true},
		{"input", Scanned, with("input"), here, true},
		{"the network", Scanned, with("net:example.org"), here, true},
		{"media", Scanned, with("send", "media"), here, true},
		{"a platform's own", Scanned, with("waypointmu-client/session:connect:x"), here, true},
		{"the scan found more than is declared", Scanned, world, Arrival{World: "w", FromGame: true, Found: []string{"send", "input"}}, true},
		{"converted", Scanned, Manifest{ID: "cv/mudlet/x-01234567", Kind: "world"}, here, true},
		{"no scan, only a certificate", Approved, world, here, true},
		{"audited as before", Audited, with("input"), Arrival{}, false},
		{"sole-signed as before", Sole, world, Arrival{}, false},
		{"a repository the player trusts, as before", Trusted, world, Arrival{}, false},
	} {
		if got := c.path.Asks(c.m, c.a); got != c.asks {
			t.Errorf("%s: asks %v, want %v", c.name, got, c.asks)
		}
	}
	// a converted package has no world-package shortcut, whoever delivers it
	if !impliedByGame("game:h:1", "c/example/hud", "world", "send") || impliedByGame("game:h:1", "cv/mudlet/x-01234567", "world", "send") ||
		impliedByGame("game:h:1", "cv/mudlet/x-01234567", "world", "lines") {
		t.Error("implied permissions")
	}
}

// built is a world package with the given permissions, signed by key or, with a certificate, by a converter.
func built(t *testing.T, id string, perms string) []byte {
	t.Helper()
	dir := t.TempDir()
	manifest := `{"format":1,"id":"` + id + `","kind":"world","version":"1.0.0","title":"T","publisher":{"name":"Orig Author"},` +
		`"permissions":[` + perms + `],"targets":[{"platform":"mudlet","versions":">=4.0.0","sandbox":"enforced"}],` +
		`"entries":[{"lang":"lua","file":"main.lua","priority":1}]}`
	for name, body := range map[string]string{"mudpackage.json": manifest, "main.lua": "return {}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return must(PackFolder(dir, must(NewKey()), nil, t0, nil, BuildOptions{}))
}

// publish adds a repository whose trust list holds the records.
func (b *bench) publish(records map[string][]byte) { b.t.Helper(); b.publishSeq(1, records) }

func (b *bench) publishSeq(seq int, records map[string][]byte) {
	b.t.Helper()
	dir := b.t.TempDir()
	trust := bundle(b.t, b.rootKey, b.root, seq, t0.Add(time.Duration(seq)*time.Minute), nil, records)
	if err := BuildRepo(dir, RepoOptions{ID: "dev/waypointmu/main", Name: "Main", Role: "registry", Namespaces: []string{"dev/waypointmu/*"},
		Sequence: seq, Now: t0, Expires: t0.AddDate(1, 0, 0), Signer: b.everyday, Cert: b.repoCert, Roots: []Object{b.root}, Trust: trust},
		[][]byte{b.release(pkgSpec{version: "1.0.0"})}); err != nil {
		b.t.Fatal(err)
	}
	b.add("main", dir, SourceConfig{})
}

// without copies an archive leaving one entry out.
func without(t *testing.T, archive []byte, name string) []byte {
	t.Helper()
	z := must(zip.NewReader(bytes.NewReader(archive), int64(len(archive))))
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range z.File {
		if f.Name != name {
			if err := w.Copy(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	w.Close()
	return out.Bytes()
}

func (b *bench) certify(role string, scope Scope) (Key, Object) {
	k := must(NewKey())
	return k, must(Certify(b.rootKey, CertificateSpec{Role: role, Public: k.Public(), RootVersion: 1, ValidFrom: t0, ValidUntil: t0.AddDate(0, 3, 0), Scope: scope}))
}

const game = "mud.example:4201"

func offerOf(t *testing.T, archive []byte) []Offer {
	p := must(Open(archive))
	return []Offer{{ID: p.Manifest.ID, Version: p.Manifest.Version, Manifest: p.SHA, Data: archive}}
}

func TestOfferedScannedPackage(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	scanner, cert := b.certify(RoleScanner, Scope{Attestations: []string{AttestScanned}})
	plain := built(t, "dev/someone/hud", "")
	loud := built(t, "dev/someone/loud", `{"name":"media","reason":"beeps"}`)
	records := map[string][]byte{}
	for _, a := range [][]byte{plain, loud} {
		p := must(Open(a))
		r := must(NewReview(Review{Manifest: p.SHA, Verdict: VerdictPass, Languages: []string{"lua"}, Time: stamp(t0)}, []Object{cert}))
		if err := SignObject(scanner, SigScan, r); err != nil {
			t.Fatal(err)
		}
		records["scans/"+p.SHA+"."+scanner.ID()+".json"] = must(Canonical(r))
	}
	b.publish(records)

	relayed := must(b.m.PrepareOffersVia(ctx, "w", game, true, offerOf(t, plain))).Plan.Changes[0]
	if !relayed.NeedsRun || relayed.ScanAnswers {
		t.Fatalf("through a relay: %+v", relayed)
	}
	asks := must(b.m.PrepareOffers(ctx, "w", game, offerOf(t, loud))).Plan.Changes[0]
	if !asks.NeedsRun || asks.ScanAnswers || asks.Scan != ScanPassed {
		t.Fatalf("media: %+v", asks)
	}
	unscanned := must(b.m.PrepareOffers(ctx, "w", game, offerOf(t, built(t, "dev/someone/other", "")))).Plan.Changes[0]
	if unscanned.ScanAnswers || unscanned.Scan != ScanNone {
		t.Fatalf("unscanned: %+v", unscanned)
	}
	pending := must(b.m.PrepareOffers(ctx, "w", game, offerOf(t, plain)))
	ch := pending.Plan.Changes[0]
	if ch.NeedsRun || !ch.ScanAnswers || ch.Scan != ScanPassed || ch.Signer == "" || len(ch.Permissions) != 0 {
		t.Fatalf("scanned: %+v %v", ch, pending.Plan.Warnings)
	}
	if _, err := pending.Commit(Approval{}); err != nil {
		t.Fatal(err)
	}
	if l, err := b.m.Load("w", "dev/someone/hud"); err != nil || !l.RunsCode {
		t.Fatal(l.Why, err)
	}
	// part II, section 3: a game's own world package reads and sends without declaring it, and nothing else
	for name, want := range map[string]bool{"lines": true, "send": true, "input": false, "media": false} {
		if got, err := b.m.Allowed("w", "dev/someone/hud", name); err != nil || got != want {
			t.Fatal(name, got, err)
		}
	}
}

// A converted package from the connected game is asked about with everything it does, and blocking its original
// stops it installed and offered.
func TestOfferedConvertedPackage(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	converter, ccert := b.certify(RoleConverter, Scope{Namespaces: []string{"cv/mudlet/*"}, Rights: []string{RightPublish}})
	sha := strings.Repeat("ab", 32)
	perms := `{"name":"lines","reason":"triggers"},{"name":"send","reason":"aliases"}`
	full := built(t, ConvertedID(SourceMudlet, "Helper", sha), perms)
	// strip the throwaway signature: the converter's own goes on
	unsignedPkg := without(t, full, "signatures/author.json")
	signed := must(AddSignature(unsignedPkg, converter, ccert, nil, t0))
	p := must(Open(signed))
	rec := Conversion{Source: SourceMudlet, SourceSHA: sha, Manifest: p.SHA, Permissions: p.Manifest.Permissions,
		Unconverted: []Unconverted{{What: "a sound trigger"}}, Time: stamp(t0)}
	rec.Converter.Name, rec.Converter.Version = "pkgconvert", "1.0"
	o := must(NewConversion(rec, []Object{ccert}))
	if err := SignObject(converter, SigConversion, o); err != nil {
		t.Fatal(err)
	}
	signed = must(AddRecord(signed, "conversion", o))

	community, comcert := b.certify(RoleIntermediate, Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: []string{RightIssue, RightApproveGames, RightBlock}})
	web := must(NewKey())
	webcert := must(Certify(community, CertificateSpec{Role: RoleWeb, Public: web.Public(), IssuerPath: []Object{comcert},
		ValidFrom: t0, ValidUntil: t0.AddDate(0, 2, 0), Scope: Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: []string{RightIssue, RightBlock}}}))
	block := func(k Key, path []Object, action string, at time.Time) Object {
		o := must(NewBlock(Block{Source: SourceMudlet, SourceSHA: sha, Action: action, Reason: "stolen", Time: stamp(at)}, path))
		if err := SignObject(k, SigBlock, o); err != nil {
			t.Fatal(err)
		}
		return o
	}

	// who may
	now := t0.Add(2 * time.Hour)
	chain := b.chain
	for name, o := range map[string]Object{
		"community": block(community, []Object{comcert}, ActionBlock, t0),
		"web key":   block(web, []Object{webcert, comcert}, ActionBlock, t0),
	} {
		if _, err := VerifyBlock(chain, nil, o, now); err != nil {
			t.Fatal(name, err)
		}
	}
	byRoot := must(NewBlock(Block{Source: SourceMudlet, SourceSHA: sha, Action: ActionBlock, Time: stamp(t0)}, nil))
	if err := AddRootSignature(b.rootKey, byRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBlock(chain, nil, byRoot, now); err != nil {
		t.Fatal("root", err)
	}
	other, otherCert := b.certify(RoleIntermediate, Scope{Namespaces: []string{"c/other/*"}, Rights: []string{RightIssue}})
	staff := must(NewKey())
	staffCert := must(Certify(community, CertificateSpec{Role: RoleStaff, Public: staff.Public(), IssuerPath: []Object{comcert},
		ValidFrom: t0, ValidUntil: t0.AddDate(0, 2, 0), Scope: Scope{Rights: []string{RightApproveGames}}}))
	for name, o := range map[string]Object{
		"another community": block(other, []Object{otherCert}, ActionBlock, t0),
		"staff":             block(staff, []Object{staffCert, comcert}, ActionBlock, t0),
		"a converter":       block(converter, []Object{ccert}, ActionBlock, t0),
		"a stranger":        block(must(NewKey()), nil, ActionBlock, t0),
	} {
		if _, err := VerifyBlock(chain, nil, o, now); err == nil {
			t.Fatal(name, "could block")
		}
	}

	name := func(o Object) string { return must(BlockFileName(o)) }
	b.publish(nil)
	pending := must(b.m.PrepareOffers(ctx, "w", game, offerOf(t, signed)))
	ch := pending.Plan.Changes[0]
	if !ch.NeedsRun || ch.ScanAnswers || len(ch.Permissions) != 2 || ch.Converted == nil || ch.Converted.SourceSHA != sha ||
		ch.Converted.Author != "Orig Author" || len(ch.Converted.Unconverted) != 1 {
		t.Fatalf("%+v %+v %v", ch, ch.Converted, pending.Plan.Warnings)
	}
	if _, err := pending.Commit(Approval{}); err == nil {
		t.Fatal("installed unasked")
	}
	pending = must(b.m.PrepareOffers(ctx, "w", game, offerOf(t, signed)))
	if _, err := pending.Commit(Approval{Run: []string{ch.ID}}); err != nil {
		t.Fatal(err)
	}

	// blocked: the client that sees the record stops running and installing it
	o = block(community, []Object{comcert}, ActionBlock, t0.Add(time.Minute))
	b2 := newBench(t)
	b2.solo, b2.cfg = b.solo, b.cfg
	b2.reopen()
	if err := b2.m.RemoveSource("main"); err != nil {
		t.Fatal(err)
	}
	b2.publishSeq(2, map[string][]byte{name(o): must(Canonical(o))})
	if l, err := b2.m.Load("w", ch.ID); err != nil || l.RunsCode || !strings.Contains(l.Why, "blocked") {
		t.Fatal("still runs:", l.Why, err)
	}
	if again := must(b2.m.PrepareOffers(ctx, "w2", game, offerOf(t, signed))).Plan.Changes[0]; again.Action != ActionRefused {
		t.Fatalf("%+v", again)
	}

	// and lifting it
	lifted := block(community, []Object{comcert}, ActionUnblock, t0.Add(2*time.Minute))
	if err := b2.m.RemoveSource("main"); err != nil {
		t.Fatal(err)
	}
	// a later list that simply leaves the block out does not lift it
	b2.publishSeq(3, nil)
	if l, err := b2.m.Load("w", ch.ID); err != nil || l.RunsCode {
		t.Fatal("dropped from the list and runs again", err)
	}
	if err := b2.m.RemoveSource("main"); err != nil {
		t.Fatal(err)
	}
	b2.publishSeq(4, map[string][]byte{name(lifted): must(Canonical(lifted))})
	if l, err := b2.m.Load("w", ch.ID); err != nil || !l.RunsCode {
		t.Fatal("still blocked:", l.Why, err)
	}
}

// A converted package is never the game's own.
func TestConvertedPackageIsNotImpliedByGame(t *testing.T) {
	for id, want := range map[string]bool{"waypointmu/hud": true, "converted/hud": false, "cv/mudlet/hud-0123abcd": false} {
		for _, name := range []string{"lines", "send"} {
			if got := impliedByGame("game:game.example:4000", id, "world", name); got != want {
				t.Error(id, name, got)
			}
		}
	}
}
