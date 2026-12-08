package gmcpkg

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// face is a code-free dependent; base is what it requires.
func face(t *testing.T, id, requires string) string {
	return source(t, `{"format":1,"id":"`+id+`","kind":"skin","version":"1.0.0","title":"Face",
		"targets":[{"platform":"mudlet","versions":">=4.17"}],"requires":[`+requires+`]}`,
		map[string]string{"face.txt": "x\n"})
}

func baseOf(t *testing.T, id, version string) string {
	return pkgSpec{id: id, version: version, extra: `,
		"permissions":[{"name":"send","reason":"to act"}],
		"settings":[{"key":"token","type":"string","label":"Token","secret":true}]`}.app(t)
}

const needBase = `{"id":"game/basic","version":"^1.0"}`

type linkBench struct{ *bench }

func newLinkBench(t *testing.T) linkBench {
	b := newBench(t)
	b.cfg.Accepts = []string{"world", "skin", "library"}
	b.reopen()
	return linkBench{b}
}

func (b linkBench) open(a Approval, releases ...[]byte) *Pending {
	b.t.Helper()
	var paths []string
	for _, data := range releases {
		p := filepath.Join(b.t.TempDir(), "x.mudcpk")
		os.WriteFile(p, data, 0o600)
		paths = append(paths, p)
	}
	p := must(b.m.PrepareFiles(ctx, FileRequest{Paths: paths}))
	for _, c := range p.Plan.Changes {
		if c.Action == ActionRefused {
			b.t.Fatalf("refused: %s %s", c.ID, c.Error)
		}
	}
	must(p.Commit(a))
	return p
}

func (b linkBench) link(world, id string) Link {
	b.t.Helper()
	links := must(b.m.Links(world, id))
	if len(links) != 1 {
		b.t.Fatalf("links of %s: %+v", id, links)
	}
	return links[0]
}

func (b linkBench) want(id string, why LinkReason) {
	b.t.Helper()
	l := b.link("", id)
	if l.Reason != why || l.Linked != (why == "") || (l.Warning == "") != (why == "" || why == LinkOtherNamespace) {
		b.t.Fatalf("%s: want %q, got %+v", id, why, l)
	}
}

func TestLinkedBySameKey(t *testing.T) {
	b := newLinkBench(t)
	k := must(NewKey())
	p := b.open(Approval{Grant: map[string][]string{"game/basic": {"send"}}},
		must(Pack(baseOf(t, "game/basic", "1.0.0"), k, nil, t0)),
		must(Pack(face(t, "game/red", needBase), k, nil, t0)))
	if len(p.Plan.Warnings) != 0 {
		t.Fatal(p.Plan.Warnings)
	}
	b.want("game/red", "")
	l := must(b.m.Load("", "game/red"))
	if len(l.Links) != 1 || !l.Links[0].Linked || l.RunsCode && l.Record.Entry != nil {
		t.Fatalf("%+v", l)
	}

	// Nothing the manager keeps crosses the link.
	if !must(b.m.Allowed("", "game/basic", "send")) || must(b.m.Allowed("", "game/red", "send")) {
		t.Fatal("a permission crossed the link")
	}
	if err := b.m.SetSetting("mud", "game/basic", "token", "hunter2"); err != nil {
		t.Fatal(err)
	}
	if v, err := b.m.SettingFor("mud", "game/red", "token"); err == nil && v != nil {
		t.Fatal("a secret crossed the link:", v)
	}
	if must(b.m.Storage("", "game/red")).Dir == must(b.m.Storage("", "game/basic")).Dir {
		t.Fatal("storage is shared")
	}
	for _, g := range must(b.m.Grants()) {
		if g.ID == "game/red" {
			t.Fatalf("a grant was made for the dependent: %+v", g)
		}
	}

	// Checked again each time.
	off := false
	if err := b.m.Activate("", "game/basic", "mud", Activation{Active: &off}); err != nil {
		t.Fatal(err)
	}
	if l := b.link("mud", "game/red"); l.Reason != LinkInactive {
		t.Fatal(l)
	}
	b.want("game/red", "")
	b.m.Disable("", "game/red", "user")
	b.want("game/red", LinkInactive)
	b.m.Enable("", "game/red")
	b.want("game/red", "")
	rec := must(b.m.Get("", "game/basic"))
	os.WriteFile(filepath.Join(b.cfg.Dir, rec.Dir, "files", "main.lua"), []byte("changed"), 0o644)
	b.want("game/red", LinkBroken)
}

func TestSameNameOtherKeyDoesNotLink(t *testing.T) {
	b := newLinkBench(t)
	owner, other := must(NewKey()), must(NewKey())
	b.open(Approval{}, must(Pack(baseOf(t, "game/basic", "1.0.0"), owner, nil, t0)))
	p := b.open(Approval{}, must(Pack(face(t, "game/evil", needBase), other, nil, t0)))
	if !slices.ContainsFunc(p.Plan.Warnings, func(w string) bool { return strings.Contains(w, "same publisher") }) {
		t.Fatal("the player was not told:", p.Plan.Warnings)
	}
	b.want("game/evil", LinkOtherPublisher)

	// A hand-over made by the stranger's key to the owner's proves nothing about the owner,
	// even carried by the stranger.
	claim := map[string]Object{"rotation": must(Rotate(other, owner.Public(), t0))}
	b.open(Approval{}, must(PackWith(face(t, "game/evil2", needBase), other, nil, t0, claim)))
	b.want("game/evil2", LinkOtherPublisher)

	// Nor does a record naming the stranger that the owner did not sign.
	forged := must(Rotate(other, must(NewKey()).Public(), t0))
	forged["public_key"], forged["key_id"] = owner.Public(), owner.ID()
	b.open(Approval{}, must(PackWith(face(t, "game/evil3", needBase), other, nil, t0, map[string]Object{"rotation": forged})))
	b.want("game/evil3", LinkOtherPublisher)

	// Unsigned has no publisher, and developer mode does not join it to a signed package.
	unsigned := must(Build(face(t, "game/plain", needBase), BuildOptions{}))
	b.open(Approval{}, unsigned)
	b.want("game/plain", LinkUnsigned)
	b.m.SetDeveloper(true)
	b.want("game/plain", LinkUnsigned)

	// Another namespace never links, whoever signs, and draws no warning.
	b.open(Approval{}, must(Pack(face(t, "else/red", needBase), owner, nil, t0)))
	b.want("else/red", LinkOtherNamespace)
}

func TestLinkAcrossAKeyRotation(t *testing.T) {
	old, next := must(NewKey()), must(NewKey())
	rot := map[string]Object{"rotation": must(Rotate(old, next.Public(), t0))}
	for name, c := range map[string]struct{ base, face []byte }{
		"the base moved first": {must(PackWith(baseOf(t, "game/basic", "1.0.0"), next, nil, t0, rot)), must(Pack(face(t, "game/red", needBase), old, nil, t0))},
		"the face moved first": {must(Pack(baseOf(t, "game/basic", "1.0.0"), old, nil, t0)), must(PackWith(face(t, "game/red", needBase), next, nil, t0, rot))},
	} {
		t.Run(name, func(t *testing.T) {
			b := newLinkBench(t)
			b.open(Approval{}, c.base, c.face)
			b.want("game/red", "")
		})
	}
	t.Run("without the record", func(t *testing.T) {
		b := newLinkBench(t)
		b.open(Approval{}, must(Pack(baseOf(t, "game/basic", "1.0.0"), next, nil, t0)), must(Pack(face(t, "game/red", needBase), old, nil, t0)))
		b.want("game/red", LinkOtherPublisher)
	})
}

func TestLinkInACertifiedNamespace(t *testing.T) {
	b := newLinkBench(t)
	second := must(NewKey())
	cert := must(CertifySole(b.rootKey, 1, second.Public(), []string{"waypointmu/*"}, t0, t0.AddDate(1, 0, 0)))
	need := `{"id":"waypointmu/basic","version":"^1.0"}`
	// Two different keys, both allowed by the chain.
	b.open(Approval{}, b.pack(t, baseOf(t, "waypointmu/basic", "1.0.0")),
		must(Pack(face(t, "waypointmu/red", need), second, cert, t0)))
	b.want("waypointmu/red", "")

	// A key the root revokes stops linking.
	b.add("main", b.repo("", 2, []Object{must(Revoke(b.rootKey, second.ID(), "compromised", t0, false))}, false), SourceConfig{})
	must2 := must(b.m.Links("", "waypointmu/red"))
	if must2[0].Reason != LinkBadSignature {
		t.Fatal(must2)
	}

	// In a certified namespace the same author key without a certificate is not enough.
	k := must(NewKey())
	mine := publisher{id: "waypointmu/a", key: k.ID()}
	if why := samePublisher(mine, mine, true, nil, t0); why != LinkNotCertified {
		t.Fatal(why)
	}
}

func TestLinkVersionAndMissing(t *testing.T) {
	b := newLinkBench(t)
	k := must(NewKey())
	b.open(Approval{}, must(Pack(face(t, "game/red", `{"id":"game/basic","version":"^2.0","optional":true}`), k, nil, t0)))
	b.want("game/red", LinkMissing)
	b.open(Approval{}, must(Pack(baseOf(t, "game/basic", "1.0.0"), k, nil, t0)))
	b.want("game/red", LinkVersion)
	b.open(Approval{}, must(Pack(baseOf(t, "game/basic", "2.1.0"), k, nil, t0)))
	b.want("game/red", "")
}

func TestOwnUnsignedWorkLinksInDeveloperMode(t *testing.T) {
	b := newLinkBench(t)
	b.m.SetDeveloper(true)
	folder := func(dir, world string, linked bool) {
		t.Helper()
		must(must(b.m.PrepareFolder(ctx, dir, world, linked)).Commit(Approval{Run: []string{"game/basic"}}))
	}
	// A linked folder for one, a copied unsigned file for the other.
	folder(baseOf(t, "game/basic", "1.0.0"), "", true)
	b.open(Approval{}, must(Build(face(t, "game/red", needBase), BuildOptions{})))
	b.want("game/red", "")
	folder(face(t, "game/blue", needBase), "", false)
	b.want("game/blue", "")

	// A signed package and unsigned work are not one publisher's.
	b.open(Approval{}, must(Pack(face(t, "game/signed", needBase), must(NewKey()), nil, t0)))
	b.want("game/signed", LinkUnsigned)

	b.m.SetDeveloper(false)
	b.want("game/red", LinkUnsigned)
	b.m.SetDeveloper(true)
	b.want("game/red", "")

	// What a game delivers never links, in developer mode and trusted or not.
	origin := must(GameOrigin("game.example.org", 4000))
	b.m.TrustGame(origin, true)
	offer := func(dir string) Offer {
		data := must(Build(dir, BuildOptions{}))
		p := must(Open(data))
		return Offer{ID: p.Manifest.ID, Version: p.Manifest.Version, Manifest: p.SHA, Size: len(data), Data: data}
	}
	p := must(b.m.PrepareOffers(ctx, "mud", origin, []Offer{offer(baseOf(t, "far/basic", "1.0.0")),
		offer(face(t, "far/red", `{"id":"far/basic","version":"^1.0"}`))}))
	must(p.Commit(Approval{Run: []string{"far/basic"}}))
	if l := b.link("mud", "far/red"); l.Reason != LinkUnsigned {
		t.Fatalf("a game's unsigned packages linked: %+v", l)
	}
	// Nor does a game's face over the player's own base.
	p = must(b.m.PrepareOffers(ctx, "mud", origin, []Offer{offer(face(t, "game/green", `{"id":"game/basic","version":"^1.0","optional":true}`))}))
	must(p.Commit(Approval{}))
	if l := b.link("mud", "game/green"); l.Reason != LinkUnsigned {
		t.Fatalf("a game's unsigned face linked to the player's work: %+v", l)
	}
}

func TestPublisherIsWarnedOfUnlinkedPairs(t *testing.T) {
	s := newSolo(t)
	owner, other := must(NewKey()), must(NewKey())
	released := filepath.Join(t.TempDir(), "basic.mudcpk")
	os.WriteFile(released, must(Pack(baseOf(t, "game/basic", "1.0.0"), owner, nil, t0)), 0o600)
	codes := func(requires string, with []string, k *Key, rot Object) string {
		t.Helper()
		o := BuildOptions{LinkWith: with}
		if k != nil {
			o.Signing = &Signing{Public: k.Public(), Rotation: rot, Chain: s.chain, Now: t0}
		}
		r, err := CheckSource(face(t, "game/red", requires), o)
		if err != nil || len(r.Errors) > 0 {
			t.Fatal(err, r.Errors)
		}
		var out []string
		for _, w := range r.Warnings {
			out = append(out, w.Code)
		}
		return strings.Join(out, " ")
	}
	given := []string{released}
	for want, got := range map[string]string{
		"":                     codes(needBase, given, &owner, nil),
		"link_other_publisher": codes(needBase, given, &other, nil),
		"link_unchecked":       codes(needBase, nil, &owner, nil),
		"link_version":         codes(`{"id":"game/basic","version":"^2.0"}`, given, &owner, nil),
	} {
		if got != want {
			t.Errorf("want %q, got %q", want, got)
		}
	}
	if got := codes(needBase, given, &other, must(Rotate(owner, other.Public(), t0))); got != "" {
		t.Error("rotated:", got)
	}
	if got := codes(`{"id":"else/basic","version":"^1.0"}`, nil, &owner, nil); got != "" {
		t.Error("another namespace:", got)
	}
}
