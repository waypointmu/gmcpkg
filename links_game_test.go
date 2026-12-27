package gmcpkg

import (
	"testing"
	"time"
)

// A game's packages under a name the trust list gives to the game's key are vouched for only at
// that game's address, so the link test has to verify them against where they came from, and like a load it keeps a
// release the player runs after the game's certificate expires.
func TestGameApprovedPackagesLink(t *testing.T) {
	const address = "mud.example:4201"
	ns, community := []string{"mu/typhon/*"}, []string{"c/waypointmu/*"}
	b := newBench(t)
	// real time: the install check of a game's release reads the machine's clock
	start := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	b.root, b.now = must(NewBootstrapRoot(b.rootKey, []string{"dev/waypointmu/*"}, start, start.AddDate(1, 0, 0))), start.Add(time.Hour)
	// the chain that certifies the game, and the game's own key
	midKey, staffKey, game, originStaff, author := must(NewKey()), must(NewKey()), must(NewKey()), must(NewKey()), must(NewKey())
	until := t0.AddDate(0, 5, 0)
	names := []byte(`{"format":1,"sequence":1,"names":[{"namespace":"mu/typhon/*","key_id":"` + game.ID() + `"}]}`)
	b.cfg.Roots, b.cfg.Accepts = []Object{b.root}, []string{"world"}
	b.reopen()
	approve := []string{RightIssue, RightApproveGames}
	mid := must(Certify(b.rootKey, CertificateSpec{Role: RoleIntermediate, Public: midKey.Public(), RootVersion: 1, ValidFrom: start, ValidUntil: until,
		Scope: Scope{Namespaces: community, Rights: approve, Origins: []string{address}}}))
	staff := must(under(midKey, []Object{mid}, RoleStaff, staffKey.Public(), Scope{Namespaces: community, Rights: approve[1:], Origins: []string{address}}, start, until))
	approval := must(Certify(staffKey, CertificateSpec{Role: RoleGame, Public: game.Public(), IssuerPath: []Object{staff, mid},
		ValidFrom: start, ValidUntil: start.AddDate(0, 1, 0), Trust: &TrustSet{Names: map[string]string{"mu/typhon/*": game.ID()}},
		Scope: Scope{Namespaces: ns, Rights: []string{RightPublish}, Origins: []string{address}}}))
	// the list carries the names and every path a staff key signed
	files := map[string][]byte{"names.json": names}
	for _, path := range [][]Object{{staff, mid}, {approval, staff, mid}} {
		files["certs/"+must(CanonicalHash(path[0]))+".json"] = must(Canonical(Object{"path": objectList(path)}))
	}
	trust := bundle(t, b.rootKey, b.root, 1, start.Add(30*time.Minute), nil, files)
	// the list arrives with a repository, as it does for a player
	repo, devNames := t.TempDir(), []string{"dev/waypointmu/*"}
	if err := BuildRepo(repo, RepoOptions{ID: "dev/waypointmu/main", Name: "Main", Role: "registry", Namespaces: devNames,
		Sequence: 1, Now: start, Expires: start.AddDate(1, 0, 0), Signer: b.everyday,
		Cert:  must(CertifyRepository(b.rootKey, 1, b.everyday.Public(), devNames, start, start.AddDate(1, 0, 0))),
		Roots: []Object{b.root}, Trust: trust}, nil); err != nil {
		t.Fatal(err)
	}
	b.add("main", repo, SourceConfig{})
	originRoot := must(NewOriginRoot(game, start, start.AddDate(0, 11, 0), nil))
	originCert := must(CertifyOriginStaff(game, originRoot, originStaff.Public(),
		OriginScope{Origins: []string{address}, Namespaces: ns, Kinds: []string{"world"}}, false, start, until))
	offer := func(dir string) Offer {
		signed := must(Pack(dir, author, nil, start))
		vouched := must(VouchPackage(signed, originStaff, originCert, originRoot, nil, start))
		return offerOf(t, must(VouchCertificate(vouched, []Object{approval, staff, mid})))[0]
	}
	base := offer(pkgSpec{id: "mu/typhon/core", version: "1.0.0"}.app(t))
	look := offer(pkgSpec{id: "mu/typhon/look", version: "1.0.0", extra: `,"requires":[{"id":"mu/typhon/core","version":"^1.0"}]`}.app(t))

	origin := must(GameOrigin("mud.example", 4201))
	p := must(b.m.PrepareOffers(ctx, "mud", origin, []Offer{base, look}))
	for _, c := range p.Plan.Changes {
		if c.Action == ActionRefused {
			t.Fatalf("refused: %s %s", c.ID, c.Error)
		}
	}
	if len(p.Plan.Warnings) != 0 {
		t.Error("the plan warns:", p.Plan.Warnings)
	}
	must(p.Commit(Approval{Run: []string{"mu/typhon/core", "mu/typhon/look"}}))
	want := func(when string) {
		t.Helper()
		links := must(b.m.Links("mud", "mu/typhon/look"))
		if len(links) != 1 || !links[0].Linked || links[0].Warning != "" {
			t.Fatalf("%s: %+v", when, links)
		}
	}
	want("installed")
	b.now = start.AddDate(0, 2, 0)
	want("after the game certificate expired")
}
