package gmcpkg

// The test vectors of the trust contract, section 7: testdata/trust2. Another implementation reads cases.json, runs
// each case against the same files and must reach the same result. Write them again with
// go test -run TestTrustVectors -update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "write testdata/trust2 again")

const vectorDir = "testdata/trust2"

type vectorFile struct {
	Format int          `json:"format"`
	Root   string       `json:"root"`
	Cases  []vectorCase `json:"cases"`
}

// vectorCase is one check. Expect is "ok" or a CertificateReason.
type vectorCase struct {
	Name   string `json:"name"`
	Check  string `json:"check"` // path, tool (may the key sign the tool release id), list, request, login, client, repo, roots or conversion
	Expect string `json:"expect"`
	Now    string `json:"now"`
	File   string `json:"file"` // the path, the trust bundle, the request or the login body

	// path
	Trust     string   `json:"trust,omitempty"` // the bundle whose names, revocations and first_seen apply
	Public    string   `json:"public_key,omitempty"`
	ID        string   `json:"id,omitempty"`
	Kind      string   `json:"kind,omitempty"`
	Platforms []string `json:"platforms,omitempty"`
	Origin    string   `json:"origin,omitempty"`
	SignedAt  string   `json:"signed_at,omitempty"`
	Release   bool     `json:"release,omitempty"`
	Installed bool     `json:"installed,omitempty"`
	Notarized string   `json:"notarized,omitempty"`
	Lapsed    bool     `json:"lapsed,omitempty"`  // with ok: run only after the usual prompt
	Present   bool     `json:"present,omitempty"` // the release is installed now

	// list: bundles accepted after Previous and before File, in order, each over what the ones before left (at Now)
	Then []string `json:"then,omitempty"`

	// list and client: the bundle accepted before this one, and when (default: the vectors' time)
	Previous    string `json:"previous,omitempty"`
	PreviousNow string `json:"previous_now,omitempty"`
	// client: after Previous, start again with only what was remembered, the list itself not to hand
	Forgotten bool `json:"list_lost,omitempty"`

	// repo: File is a repository folder; Trust is loaded first. Pin is what its releases and author keys are kept
	// under.
	Pin string `json:"pin,omitempty"`
	// roots: File holds two chains, "a" and "b"; Same says whether what is remembered under one serves the other.
	Same bool `json:"same,omitempty"`

	// client: a client that has accepted Previous and then Trust (either may be none) opens the package File with no
	// source. PackagePath is the path offered to a new install, Ask whether even a path that runs unasked must ask.
	PackagePath string `json:"package_path,omitempty"`
	// Question: with the code sandboxed, running it still needs the player's yes.
	Question bool `json:"question,omitempty"`
	Ask      bool `json:"ask,omitempty"`

	// login
	Server string `json:"server,omitempty"`
	Code   string `json:"code,omitempty"`
}

// vectorKey is a test key, the same every time. None of them means anything outside these files.
func vectorKey(name string) Key {
	seed := sha256.Sum256([]byte("gmcpkg trust2 test " + name))
	return Key{priv: ed25519.NewKeyFromSeed(seed[:])}
}

var vectorNow = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)

type vectorMaker struct {
	t     *testing.T
	files map[string][]byte // under testdata/trust2
	cases []vectorCase
	root  Object
}

func (v *vectorMaker) json(name string, o any) string {
	v.t.Helper()
	v.files[name] = append(must(Canonical(o)), '\n')
	return name
}

func (v *vectorMaker) path(name string, p ...Object) string {
	return v.json("cases/"+name+".json", Object{"path": objectList(p)})
}

func (v *vectorMaker) add(c vectorCase) {
	if c.Now == "" {
		c.Now = stamp(vectorNow)
	}
	if c.Check == "client" && c.Expect == "ok" {
		c.Question = c.Ask || c.PackagePath == string(Approved) || c.PackagePath == string(Scanned)
	}
	v.cases = append(v.cases, c)
}

// cert issues a certificate as the library does.
func (v *vectorMaker) cert(issuer string, above []Object, spec CertificateSpec, subject string) Object {
	v.t.Helper()
	spec.Public, spec.IssuerPath = vectorKey(subject).Public(), above
	if above == nil {
		spec.RootVersion = 1
	}
	o, err := Certify(vectorKey(issuer), spec)
	if err != nil {
		v.t.Fatalf("%s for %s: %v", issuer, subject, err)
	}
	return o
}

// raw signs a certificate by hand, past what Certify allows.
func (v *vectorMaker) raw(issuer, subject, role string, from, until time.Time, scope Scope) Object {
	v.t.Helper()
	by, k := vectorKey(issuer), vectorKey(subject)
	c := Certificate{Format: CertificateFormat, KeyID: k.ID(), Public: k.Public(), Role: role, Scope: scope,
		IssuedAt: stamp(from), ValidFrom: stamp(from), ValidUntil: stamp(until), Issuer: by.ID(), RootVersion: 1}
	if issuer == "root" {
		c.Issuer = "root"
	}
	o := must(object(c))
	if err := by.signMany(SigCertificate, o); err != nil {
		v.t.Fatal(err)
	}
	return o
}

// bundle signs a list over records and keeps it under name. It returns the tree it packed.
func (v *vectorMaker) bundle(name string, records map[string][]byte, listCert Object, previous Object, after int, at time.Time) map[string][]byte {
	v.t.Helper()
	return v.bundleBy("list", name, records, listCert, previous, after, at)
}

func (v *vectorMaker) bundleBy(signer, name string, records map[string][]byte, listCert Object, previous Object, after int, at time.Time) map[string][]byte {
	v.t.Helper()
	files := maps.Clone(records)
	list := must(object(must(newTrustList(files, previous, after, at, 0))))
	k := vectorKey(signer)
	sig := must(NewListSignature(list, []Object{listCert}, k.Public(), must(Sign(k, SigTrustList, list))))
	files["list.json"], files["list.sig.json"] = must(Canonical(list)), must(Canonical(sig))
	v.files[name] = must(PackTrust(files))
	return files
}

func certRecord(files map[string][]byte, p ...Object) {
	files[must(CertificateFileName(p[0]))] = must(CertificateFile(p))
}

func makeVectors(t *testing.T) (map[string][]byte, []vectorCase) {
	v := &vectorMaker{t: t, files: map[string][]byte{}}
	day := func(y, m, d int) time.Time { return time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC) }
	from, issued := day(2027, 1, 1), day(2027, 1, 1)
	at := stamp(vectorNow)

	for _, name := range []string{"root", "intermediate", "staff", "device", "author", "author2", "game", "sole", "sole-live", "sole-old", "sole-taken", "distrusted",
		"delegate", "agent", "author-root", "list-short", "scanner-short", "root-next", "root-test", "list", "notary", "scanner", "repository", "other", "sole-retired", "releaser", "list-stolen", "web", "converter", "web-live", "web-mid", "author-web"} {
		k := vectorKey(name)
		v.json("keys/"+name+".json", Object{"seed": EncodeSignature(k.priv.Seed()), "public_key": k.Public(), "key_id": k.ID()})
	}
	v.root = must(NewBootstrapRoot(vectorKey("root"), []string{"c/waypointmu/*", "dev/reserved/*"}, day(2026, 1, 1), day(2030, 1, 1)))
	v.json("root/1.json", v.root)

	names := &TrustSet{Names: map[string]string{"dev/quill/*": vectorKey("author").ID(), "mu/arcadia/*": vectorKey("game").ID()}}
	spec := func(role string, until time.Time, scope Scope) CertificateSpec {
		return CertificateSpec{Role: role, Scope: scope, IssuedAt: issued, ValidFrom: from, ValidUntil: until, Trust: names}
	}
	approve := []string{RightIssue, RightApproveGames, RightApproveAuthors}
	approveOnly := approve[1:]

	mid := v.cert("root", nil, spec(RoleIntermediate, day(2028, 6, 1), Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: append(approve, RightSignRepo, RightSignRelease),
		Attestations: []string{AttestSole}, Origins: []string{"game.example:1701", "play.example:4201"}}), "intermediate")
	staff := v.cert("intermediate", []Object{mid}, spec(RoleStaff, day(2027, 6, 1), Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: approveOnly,
		Origins: []string{"game.example:1701"}}), "staff")
	device := v.cert("staff", []Object{staff, mid}, spec(RoleDevice, day(2027, 4, 1), Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: []string{RightApproveAuthors},
		Origins: []string{"game.example:1701"}}), "device")
	author := v.cert("staff", []Object{staff, mid}, spec(RoleAuthor, day(2027, 5, 1), Scope{Namespaces: []string{"dev/quill/*"}, Rights: []string{RightPublish}}), "author")
	author2 := v.cert("device", []Object{device, staff, mid}, spec(RoleAuthor, day(2027, 3, 1), Scope{Namespaces: []string{"c/waypointmu/map"}, Rights: []string{RightPublish}}), "author2")
	game := v.cert("staff", []Object{staff, mid}, spec(RoleGame, day(2027, 5, 1), Scope{Namespaces: []string{"mu/arcadia/*"}, Rights: []string{RightPublish},
		Origins: []string{"game.example:1701"}}), "game")
	sole := v.cert("root", nil, spec(RoleSole, day(2027, 12, 1), soleScope("dev/waypointmu/*")), "sole")
	soleOld := v.cert("root", nil, spec(RoleSole, day(2027, 1, 20), soleScope("dev/waypointmu/*")), "sole-old")
	distrusted := v.cert("root", nil, spec(RoleSole, day(2027, 12, 1), soleScope("dev/waypointmu/*")), "distrusted")
	soleLive := v.cert("root", nil, spec(RoleSole, day(2027, 12, 1), soleScope("dev/waypointmu/*")), "sole-live")
	listCert := v.cert("root", nil, spec(RoleList, day(2027, 12, 1), Scope{Rights: []string{RightSignList}}), "list")
	notary := v.cert("root", nil, spec(RoleNotary, day(2027, 12, 1), Scope{Attestations: []string{AttestNotarized}}), "notary")
	scanner := v.cert("root", nil, spec(RoleScanner, day(2027, 12, 1), Scope{Attestations: []string{AttestScanned}}), "scanner")
	repository := v.cert("root", nil, spec(RoleRepository, day(2027, 12, 1), Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: []string{RightSignRepo}}), "repository")
	soleRetired := v.cert("root", nil, spec(RoleSole, day(2027, 12, 1), soleScope("dev/waypointmu/*")), "sole-retired")
	releaser := v.cert("root", nil, spec(RoleSole, day(2027, 12, 1), Scope{Namespaces: []string{"dev/waypointmu/*"}, Rights: []string{RightSignRelease},
		Attestations: []string{AttestSole}}), "releaser")
	stolen := v.cert("root", nil, spec(RoleList, day(2027, 12, 1), Scope{Rights: []string{RightSignList}}), "list-stolen")
	agent := Scope{Namespaces: []string{"dev/quill/*"}, Rights: []string{RightPublish}}
	delegate := v.cert("author", []Object{author, staff, mid}, spec(RoleDelegate, day(2027, 3, 1), agent), "delegate")
	releaseAgent := v.cert("root", nil, spec(RoleDelegate, day(2027, 3, 1), Scope{Namespaces: []string{"dev/waypointmu/*"}, Rights: []string{RightSignRelease, RightSignRepo}}), "agent")

	// the repository's trust/ tree
	tree := map[string][]byte{}
	for _, p := range [][]Object{{mid}, {staff, mid}, {device, staff, mid}, {author, staff, mid}, {author2, device, staff, mid}, {game, staff, mid},
		{sole}, {soleLive}, {soleOld}, {distrusted}, {notary}, {scanner}, {repository}, {delegate, author, staff, mid}, {releaseAgent}, {soleRetired}, {releaser}} {
		certRecord(tree, p...)
	}
	entries := func(objects ...Object) []any { return objectList(objects) }
	compromised := must(Revoke(vectorKey("root"), vectorKey("sole").ID(), "compromised", day(2027, 1, 25), true))
	distrust := must(Revoke(vectorKey("root"), vectorKey("distrusted").ID(), ReasonDistrusted, day(2027, 1, 25), true))
	retired := must(Revoke(vectorKey("root"), vectorKey("sole-retired").ID(), "retired", day(2027, 1, 25), true))
	tree["revocations.json"] = must(Canonical(Object{"format": json.Number("1"), "sequence": json.Number("1"), "generated_at": at, "entries": entries(compromised, distrust, retired)}))
	var nl []any
	for _, ns := range sortedKeys(names.Names) {
		nl = append(nl, Object{"namespace": ns, "key_id": names.Names[ns]})
	}
	tree["names.json"] = must(Canonical(Object{"format": json.Number("1"), "sequence": json.Number("1"), "names": nl}))
	manifest := strings.Repeat("ab", 32)
	n := must(NewNotarization(Notarization{Manifest: manifest, ID: "dev/quill/map", Version: "1.0.0", AuthorKey: vectorKey("author").ID(),
		Checked: []string{"signature", "certificate"}, Time: at}, []Object{notary}))
	if err := vectorKey("notary").signMany(SigNotarization, n); err != nil {
		t.Fatal(err)
	}
	tree["notary/"+manifest+".json"] = must(Canonical(n))
	r := must(NewReview(Review{Manifest: manifest, Verdict: VerdictPass, Languages: []string{"lua"}, Time: at}, []Object{scanner}))
	if err := vectorKey("scanner").signMany(SigScan, r); err != nil {
		t.Fatal(err)
	}
	tree["scans/"+manifest+"."+vectorKey("scanner").ID()+".json"] = must(Canonical(r))

	full := v.bundle("repo/trust.tar.zst", tree, listCert, nil, 1, vectorNow)
	for name, b := range full {
		v.files["repo/trust/"+name] = b
	}
	const trust = "repo/trust.tar.zst"

	// accepted
	q := func(name, leaf, id string, p ...Object) vectorCase {
		return vectorCase{Name: name, Check: "path", Expect: "ok", Trust: trust, File: v.path(name, p...), Public: vectorKey(leaf).Public(), ID: id}
	}
	with := func(c vectorCase, f func(*vectorCase)) { f(&c); v.add(c) }
	expect := func(e string) func(*vectorCase) { return func(c *vectorCase) { c.Expect = e } }
	v.add(q("sole-signer", "sole-live", "dev/waypointmu/map", soleLive))
	with(q("sole-signer-expired-release-not-notarized", "sole-old", "dev/waypointmu/map", soleOld), func(c *vectorCase) {
		c.SignedAt, c.Release, c.Lapsed = stamp(day(2027, 1, 10)), true, true
	})
	with(q("sole-signer-expired-release-notarized", "sole-old", "dev/waypointmu/map", soleOld), func(c *vectorCase) {
		c.SignedAt, c.Release, c.Notarized = stamp(day(2027, 1, 10)), true, stamp(day(2027, 1, 11))
	})
	v.add(q("intermediate", "intermediate", "", mid))
	v.add(q("author-under-staff", "author", "dev/quill/map", author, staff, mid))
	v.add(q("chain-of-four", "author2", "c/waypointmu/map", author2, device, staff, mid))
	v.add(q("delegate-of-author", "delegate", "dev/quill/map", delegate, author, staff, mid))
	v.add(q("delegate-under-root", "agent", "dev/waypointmu/tool", releaseAgent))
	with(q("game-at-its-address", "game", "mu/arcadia/map", game, staff, mid), func(c *vectorCase) { c.Origin = "game.example:1701" })

	// refused
	v.clock(q("expired", "sole-old", "dev/waypointmu/map", soleOld), "expired", nil)
	with(q("revoked", "sole", "dev/waypointmu/map", sole), expect("revoked"))
	with(q("revoked-release-notarized-before", "sole", "dev/waypointmu/map", sole), func(c *vectorCase) {
		c.SignedAt, c.Release, c.Notarized = stamp(day(2027, 1, 10)), true, stamp(day(2027, 1, 11))
	})
	with(q("revoked-release-installed-not-notarized", "sole", "dev/waypointmu/map", sole), func(c *vectorCase) {
		c.SignedAt, c.Release, c.Installed, c.Present, c.Expect = stamp(day(2027, 1, 10)), true, true, true, "revoked"
	})
	with(q("distrusted-release-notarized-before", "distrusted", "dev/waypointmu/map", distrusted), func(c *vectorCase) {
		c.SignedAt, c.Release, c.Notarized, c.Expect = stamp(day(2027, 1, 10)), true, stamp(day(2027, 1, 11)), "revoked"
	})
	with(q("game-wrong-port", "game", "mu/arcadia/map", game, staff, mid), func(c *vectorCase) {
		c.Origin, c.Expect = "game.example:1702", "wrong_origin"
	})
	with(q("over-claim", "other", "dev/elsewhere/map", v.raw("intermediate", "other", RoleSole, from, day(2027, 6, 1), soleScope("dev/elsewhere/*")), mid), expect("scope"))
	with(q("reserved-name", "other", "dev/reserved/map", v.raw("intermediate", "other", RoleSole, from, day(2027, 6, 1), soleScope("dev/reserved/*")), mid), expect("reserved"))
	with(q("taken-name", "sole-taken", "dev/quill/map", v.raw("root", "sole-taken", RoleSole, from, day(2027, 6, 1), soleScope("dev/quill/*"))), expect("name_taken"))
	with(q("empty-namespaces-grant-nothing", "other", "dev/waypointmu/map", v.raw("root", "other", RoleSole, from, day(2027, 6, 1), Scope{Attestations: []string{AttestSole}})), expect("scope"))
	with(q("fifth-certificate", "other", "c/waypointmu/map", v.raw("author2", "other", RoleSole, from, day(2027, 3, 1), soleScope("c/waypointmu/*")), author2, device, staff, mid), expect("too_deep"))
	extra := maps.Clone(sole)
	extra["note"] = "added"
	with(q("unknown-member", "sole", "dev/waypointmu/map", extra), expect("unknown_member"))
	unlisted := v.raw("staff", "other", RoleAuthor, from, day(2027, 5, 1), Scope{Namespaces: []string{"c/waypointmu/map"}, Rights: []string{RightPublish}})
	with(q("staff-signed-not-listed", "other", "c/waypointmu/map", unlisted, staff, mid), expect("unlisted"))
	with(q("delegate-wider-than-its-signer", "delegate", "c/waypointmu/map",
		v.raw("author", "delegate", RoleDelegate, from, day(2027, 3, 1), Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: []string{RightPublish}}), author, staff, mid), expect("reserved"))
	with(q("delegate-signing-releases-under-an-author", "delegate", "dev/quill/map",
		v.raw("author", "delegate", RoleDelegate, from, day(2027, 3, 1), Scope{Namespaces: []string{"dev/quill/*"}, Rights: []string{RightSignRelease}}), author, staff, mid), expect("scope"))
	with(q("delegate-too-long", "delegate", "dev/quill/map", v.raw("author", "delegate", RoleDelegate, from, day(2027, 4, 30), agent), author, staff, mid), expect("dates"))
	with(q("delegate-certifies", "other", "dev/quill/map", v.raw("delegate", "other", RoleDelegate, from, day(2027, 2, 20), agent), delegate, author, staff, mid), expect("issuer"))

	// only a compromised or distrusted key reaches what is installed
	held := func(name, leaf string, cert Object, installed, notarized bool, expect string) {
		with(q(name, leaf, "dev/waypointmu/map", cert), func(c *vectorCase) {
			c.SignedAt, c.Release, c.Installed, c.Present, c.Expect = stamp(day(2027, 1, 10)), true, installed, installed, expect
			if notarized {
				c.Notarized = stamp(day(2027, 1, 11))
			}
		})
	}
	held("retired-release-installed", "sole-retired", soleRetired, true, false, "ok")
	held("retired-release-new-install", "sole-retired", soleRetired, false, false, "revoked")
	held("retired-release-new-install-notarized-before", "sole-retired", soleRetired, false, true, "ok")
	held("distrusted-release-installed", "distrusted", distrusted, true, true, "revoked")
	with(q("retired-signing", "sole-retired", "dev/waypointmu/map", soleRetired), expect("revoked"))

	// a delegate never carries sole, whoever grants it
	soleAgent := Scope{Namespaces: []string{"dev/waypointmu/*"}, Rights: []string{RightPublish}, Attestations: []string{AttestSole}}
	with(q("delegate-under-root-with-sole", "agent", "dev/waypointmu/tool",
		v.raw("root", "agent", RoleDelegate, from, day(2027, 3, 1), soleAgent)), expect("scope"))
	with(q("delegate-under-a-community-with-sole", "agent", "c/waypointmu/tool",
		v.raw("intermediate", "agent", RoleDelegate, from, day(2027, 3, 1),
			Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: []string{RightPublish}, Attestations: []string{AttestSole}}), mid), expect("scope"))

	// who may sign a tool release: sign-release, for a sole signer as for a delegate
	tool := func(name, leaf, expect string, p ...Object) {
		with(q(name, leaf, "dev/waypointmu/tool", p...), func(c *vectorCase) { c.Check, c.Expect = "tool", expect })
	}
	tool("tool-sole-signer", "releaser", "ok", releaser)
	tool("tool-sole-signer-without-sign-release", "sole-live", "scope", soleLive)
	tool("tool-delegate", "agent", "ok", releaseAgent)
	communityReleaser := v.cert("intermediate", []Object{mid}, spec(RoleSole, day(2027, 12, 1), Scope{Namespaces: []string{"c/waypointmu/*"},
		Rights: []string{RightSignRelease}, Attestations: []string{AttestSole}}), "releaser")
	with(q("tool-community-release-key", "releaser", "c/waypointmu/tool", communityReleaser, mid), func(c *vectorCase) { c.Check = "tool" })

	// names: <kind>/<owner>/<package>, and who may hold which kind
	owner := v.cert("root", nil, spec(RoleSole, day(2027, 12, 1), soleScope("dev/alice/*")), "other")
	v.add(q("name-own-publisher", "other", "dev/alice/map", owner))
	with(q("name-other-owner-is-another-publisher", "other", "dev/bob/map", owner), expect("namespace"))
	with(q("name-other-kind-is-another-publisher", "other", "mu/alice/map", owner), expect("namespace"))
	serverMakers := v.cert("root", nil, spec(RoleIntermediate, day(2028, 6, 1), Scope{Namespaces: []string{"srv/cobramush/*"}, Rights: approve}), "other")
	v.add(q("name-server-community", "other", "", serverMakers))
	maintainer := v.cert("staff", []Object{staff, mid}, spec(RoleAuthor, day(2027, 5, 1), Scope{Namespaces: []string{"c/waypointmu/map"}, Rights: []string{RightPublish}}), "other")
	listed := maps.Clone(tree)
	certRecord(listed, maintainer, staff, mid)
	v.bundle("cases/maintainer-list.tar.zst", listed, listCert, nil, 1, vectorNow)
	with(q("name-author-one-community-id", "other", "c/waypointmu/map", maintainer, staff, mid), func(c *vectorCase) { c.Trust = "cases/maintainer-list.tar.zst" })

	refusedName := func(name, issuer, role string, scope Scope, above ...Object) {
		cert := v.raw(issuer, "other", role, from, day(2027, 3, 1), scope)
		id := strings.Replace(scope.Namespaces[0], "*", "map", 1)
		with(q(name, "other", id, append([]Object{cert}, above...)...), expect("scope"))
	}
	community := func(ns string) Scope { return Scope{Namespaces: []string{ns}, Rights: approve} }
	publishing := func(ns string) Scope { return Scope{Namespaces: []string{ns}, Rights: []string{RightPublish}} }
	gameAt := func(ns string) Scope {
		return Scope{Namespaces: []string{ns}, Rights: []string{RightPublish}, Origins: []string{"game.example:1701"}}
	}
	refusedName("name-community-holds-a-game-name", "root", RoleIntermediate, community("mu/trekgame/*"))
	refusedName("name-community-holds-a-developer-name", "root", RoleIntermediate, community("dev/alice/*"))
	refusedName("name-game-outside-mu", "staff", RoleGame, gameAt("dev/arcadia/*"), staff, mid)
	refusedName("name-game-holds-a-client-name", "staff", RoleGame, gameAt("c/waypointmu/*"), staff, mid)
	refusedName("name-author-holds-a-game-name", "staff", RoleAuthor, publishing("mu/arcadia/map"), staff, mid)
	refusedName("name-author-wildcard-in-a-community", "staff", RoleAuthor, publishing("c/waypointmu/*"), staff, mid)
	refusedName("name-author-id-of-another-community", "staff", RoleAuthor, publishing("c/other/map"), staff, mid)
	refusedName("name-root-signer-holds-a-client-name", "root", RoleSole, soleScope("c/waypointmu/*"))
	refusedName("name-root-signer-holds-a-server-name", "root", RoleSole, soleScope("srv/cobramush/*"))
	refusedName("name-signer-under-another-community", "intermediate", RoleSole, soleScope("srv/cobramush/*"), mid)
	refusedName("name-game-as-sole-signer", "root", RoleSole, soleScope("mu/alice/*"))
	refusedName("name-two-parts", "root", RoleSole, soleScope("alice/*"))
	refusedName("name-unknown-kind", "root", RoleSole, soleScope("app/alice/*"))
	refusedName("name-wildcard-owner", "root", RoleSole, soleScope("dev/*"))
	refusedName("name-four-parts", "root", RoleSole, soleScope("dev/alice/tools/*"))

	// a staff certificate that ended before what it signed was first listed
	early := v.cert("intermediate", []Object{mid}, spec(RoleStaff, day(2027, 1, 15), Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: approveOnly}), "staff")
	late := v.cert("staff", []Object{early, mid}, spec(RoleAuthor, day(2027, 5, 1), Scope{Namespaces: []string{"c/waypointmu/map"}, Rights: []string{RightPublish}}), "other")
	backdated := map[string][]byte{}
	certRecord(backdated, late, early, mid)
	v.bundle("cases/backdated.tar.zst", backdated, listCert, nil, 1, vectorNow)
	with(q("backdated-record", "other", "c/waypointmu/map", late, early, mid), func(c *vectorCase) {
		c.Trust, c.Expect = "cases/backdated.tar.zst", "backdated"
	})

	// web keys (section 11): a community's short-lived key; what it signed outlives it, if the list saw it in time
	webScope := Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: approve}
	web := v.cert("intermediate", []Object{mid}, spec(RoleWeb, day(2027, 3, 1), webScope), "web")
	webStaff := v.cert("web", []Object{web, mid}, spec(RoleStaff, day(2027, 6, 1), Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: approveOnly}), "staff")
	webAuthor := v.cert("web", []Object{web, mid}, spec(RoleAuthor, day(2027, 5, 1), Scope{Namespaces: []string{"c/waypointmu/map"}, Rights: []string{RightPublish}}), "other")
	webTree := maps.Clone(tree)
	certRecord(webTree, web, mid)
	certRecord(webTree, webStaff, web, mid)
	certRecord(webTree, webAuthor, web, mid)
	v.bundle("cases/web-list.tar.zst", webTree, listCert, nil, 1, vectorNow)
	v.bundle("cases/web-backdated.tar.zst", webTree, listCert, nil, 1, day(2027, 3, 15))
	webRevoked := func(name, reason string, at time.Time, known bool) string {
		out := maps.Clone(webTree)
		r := must(RevokeUnder(vectorKey("intermediate"), []Object{mid}, vectorKey("web").ID(), reason, at, known))
		out["revoked/"+must(CanonicalHash(r))+".json"] = must(Canonical(r))
		v.bundle("cases/"+name+".tar.zst", out, listCert, nil, 1, vectorNow)
		return "cases/" + name + ".tar.zst"
	}
	byWeb := func(name, leaf, list, expect string, now time.Time, p ...Object) {
		with(q(name, leaf, "c/waypointmu/map", p...), func(c *vectorCase) { c.Trust, c.Expect, c.Now = list, expect, stamp(now) })
	}
	const webList = "cases/web-list.tar.zst"
	byWeb("web-key", "web", webList, "ok", vectorNow, web, mid)
	byWeb("web-key-ended", "web", webList, "expired", day(2027, 4, 1), web, mid)
	byWeb("web-signed-staff-after-the-web-key-ended", "staff", webList, "ok", day(2027, 4, 1), webStaff, web, mid)
	byWeb("web-signed-author-after-the-web-key-ended", "other", webList, "ok", day(2027, 4, 1), webAuthor, web, mid)
	byWeb("web-signed-not-listed", "other", trust, "unlisted", vectorNow, webAuthor, web, mid)
	byWeb("web-signed-first-seen-after-the-web-key-ended", "other", "cases/web-backdated.tar.zst", "backdated", day(2027, 4, 1), webAuthor, web, mid)
	byWeb("web-signed-before-the-web-key-was-stolen", "other", webRevoked("web-stolen-later", ReasonCompromised, day(2027, 2, 2), true), "ok", day(2027, 2, 3), webAuthor, web, mid)
	byWeb("web-key-stolen-time-unknown", "other", webRevoked("web-stolen", ReasonCompromised, day(2027, 2, 1), false), "revoked", vectorNow, webAuthor, web, mid)
	byWeb("web-key-retired", "web", webRevoked("web-retired", ReasonRetired, day(2027, 1, 20), true), "revoked", vectorNow, web, mid)
	refusedWeb := func(name, leaf, expect string, p ...Object) { byWeb(name, leaf, webList, expect, vectorNow, p...) }
	refusedWeb("web-key-from-the-root", "web", "issuer", v.raw("root", "web", RoleWeb, from, day(2027, 3, 1), webScope))
	refusedWeb("web-key-certifies-a-web-key", "other", "issuer", v.raw("web", "other", RoleWeb, from, day(2027, 2, 20), webScope), web, mid)
	refusedWeb("web-key-certifies-a-delegate", "other", "issuer", v.raw("web", "other", RoleDelegate, from, day(2027, 2, 20), agent), web, mid)
	refusedWeb("web-key-too-long", "web", "dates", v.raw("intermediate", "web", RoleWeb, from, day(2027, 4, 30), webScope), mid)
	refusedWeb("web-key-signs-after-it-ended", "other", "dates", v.raw("web", "other", RoleAuthor, day(2027, 3, 2), day(2027, 5, 1),
		Scope{Namespaces: []string{"c/waypointmu/map"}, Rights: []string{RightPublish}}), web, mid)
	refusedWeb("web-key-makes-a-sole-signer-without-the-attestation", "other", "issuer", v.raw("web", "other", RoleSole, from, day(2027, 6, 1),
		Scope{Namespaces: []string{"c/waypointmu/map"}, Rights: []string{RightPublish}, Attestations: []string{AttestSole}}), web, mid)

	// lists
	l := func(name, file, previous, expect, now string) {
		v.add(vectorCase{Name: name, Check: "list", File: file, Previous: previous, Expect: expect, Now: now})
	}
	l("list", trust, "", "ok", "")
	l("list-expired", trust, "", "list_expired", stamp(vectorNow.AddDate(0, 2, 0)))
	v.bundle("cases/older-list.tar.zst", tree, listCert, nil, 0, vectorNow.Add(-time.Hour))
	l("older-list", "cases/older-list.tar.zst", trust, "list_older", "")
	// the same records, listed again as if never listed before: first_seen moves
	v.bundle("cases/rewritten-list.tar.zst", tree, listCert, nil, 2, vectorNow.Add(time.Hour))
	l("list-rewrites-first-seen", "cases/rewritten-list.tar.zst", trust, "list_history", stamp(vectorNow.Add(2*time.Hour)))
	v.bundle("cases/next-list.tar.zst", tree, listCert, must(Parse(full["list.json"])), 0, vectorNow.Add(time.Hour))
	l("next-list", "cases/next-list.tar.zst", trust, "ok", stamp(vectorNow.Add(2*time.Hour)))

	// a list key that was stolen, and then revoked: what its lists set no longer holds the honest list back
	after := func(h int) time.Time { return vectorNow.Add(time.Duration(h) * time.Hour) }
	previous := must(Parse(full["list.json"]))
	v.bundleBy("list-stolen", "cases/stolen-list.tar.zst", tree, stolen, previous, 99, after(1))
	revokedTree := func(reason string) map[string][]byte {
		out := maps.Clone(tree)
		out["revocations.json"] = must(Canonical(Object{"format": json.Number("1"), "sequence": json.Number("2"), "generated_at": stamp(after(2)),
			"entries": entries(compromised, distrust, retired, must(Revoke(vectorKey("root"), vectorKey("list-stolen").ID(), reason, after(2), true)))}))
		return out
	}
	gone := revokedTree(ReasonCompromised)
	v.bundle("cases/recovery-list.tar.zst", gone, listCert, previous, 0, after(3))
	v.bundle("cases/recovery-list-below-honest.tar.zst", gone, listCert, nil, 0, after(3))
	v.bundle("cases/recovery-list-dated-before.tar.zst", gone, listCert, previous, 0, vectorNow.Add(90*time.Minute))
	v.bundle("cases/unrevoked-list.tar.zst", tree, listCert, previous, 0, after(3))
	v.bundle("cases/rotated-list.tar.zst", revokedTree("rotated"), listCert, previous, 0, after(3))
	stolenThen := func(name, first, file, expect string, then ...string) {
		v.add(vectorCase{Name: name, Check: "list", File: "cases/" + file + ".tar.zst", Previous: first, Then: then, Expect: expect, Now: stamp(after(4)),
			PreviousNow: stamp(after(2))})
	}
	const bad = "cases/stolen-list.tar.zst"
	stolenThen("list-behind-a-stolen-key", trust, "unrevoked-list", "list_older", bad)
	stolenThen("list-after-the-stolen-key-is-revoked", trust, "recovery-list", "ok", bad)
	stolenThen("list-after-only-the-stolen-key", bad, "recovery-list", "ok")
	stolenThen("list-after-revocation-below-the-honest-floor", trust, "recovery-list-below-honest", "list_older", bad)
	stolenThen("list-after-revocation-dated-before-it", bad, "recovery-list-dated-before", "list_older")
	stolenThen("list-behind-a-rotated-key", trust, "rotated-list", "list_older", bad)

	// a reason outside the five: the entry is not accepted, and the list that carries it is refused
	odd := Object{"target": vectorKey("sole-live").ID(), "target_type": "certificate", "reason": "lost", "effective_time": at,
		"start_known": true, "authorizer": "root"}
	if err := vectorKey("root").signMany(SigRevocation, odd); err != nil {
		t.Fatal(err)
	}
	strange := maps.Clone(tree)
	strange["revocations.json"] = must(Canonical(Object{"format": json.Number("1"), "sequence": json.Number("2"), "generated_at": at, "entries": entries(odd)}))
	v.bundle("cases/unknown-reason-list.tar.zst", strange, listCert, nil, 1, vectorNow)
	l("list-with-an-unknown-revocation-reason", "cases/unknown-reason-list.tar.zst", "", "list_invalid", "")

	// requests
	req := func(name, expect, now string, change func(Object)) {
		k := vectorKey("other")
		o := must(NewRequest(CertRequest{Kind: RoleAuthor, Public: k.Public(), Namespaces: []string{"dev/other/*"}, Community: "test-harbour"}, vectorNow))
		o["nonce"] = "000102030405060708090a0b0c0d0e0f"
		delete(o, "sigs")
		if err := k.signMany(SigRequest, o); err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(o)
		}
		v.add(vectorCase{Name: name, Check: "request", File: v.json("cases/"+name+".json", o), Expect: expect, Now: now})
	}
	req("request", "ok", "", nil)
	{
		k := vectorKey("web")
		o := must(NewRequest(CertRequest{Kind: RoleWeb, Public: k.Public(), Community: "test-harbour", Nonce: "000102030405060708090a0b0c0d0e0f"}, vectorNow))
		delete(o, "sigs")
		if err := k.signMany(SigRequest, o); err != nil {
			t.Fatal(err)
		}
		v.add(vectorCase{Name: "request-web-key", Check: "request", File: v.json("cases/request-web-key.json", o), Expect: "ok"})
	}
	req("request-expired", "expired", stamp(vectorNow.AddDate(0, 3, 0)), nil)
	req("request-altered", "bad_signature", "", func(o Object) { o["community"] = "another" })

	names2 := func(name, kind string, namespaces []string, expect string) {
		k := vectorKey("other")
		origins := []string{}
		if kind == RoleGame {
			origins = []string{"game.example:1701"}
		}
		o := must(NewRequest(CertRequest{Kind: RoleAuthor, Public: k.Public(), Namespaces: []string{"dev/other/*"}, Community: "test-harbour"}, vectorNow))
		var list []any
		for _, n := range namespaces {
			list = append(list, n)
		}
		var at []any = []any{}
		for _, n := range origins {
			at = append(at, n)
		}
		o["kind"], o["namespaces"], o["origins"], o["nonce"] = kind, list, at, "000102030405060708090a0b0c0d0e0f"
		delete(o, "sigs")
		if err := k.signMany(SigRequest, o); err != nil {
			t.Fatal(err)
		}
		v.add(vectorCase{Name: name, Check: "request", File: v.json("cases/"+name+".json", o), Expect: expect})
	}
	names2("request-game-name", RoleGame, []string{"mu/arcadia/*"}, "ok")
	names2("request-author-one-community-id", RoleAuthor, []string{"c/waypointmu/map"}, "ok")
	names2("request-server-community", RoleIntermediate, []string{"srv/cobramush/*"}, "ok")
	names2("request-game-outside-mu", RoleGame, []string{"dev/arcadia/*"}, "malformed")
	names2("request-author-game-name", RoleAuthor, []string{"mu/arcadia/*"}, "malformed")
	names2("request-author-community-wildcard", RoleAuthor, []string{"c/waypointmu/*"}, "malformed")
	names2("request-community-developer-name", RoleIntermediate, []string{"dev/alice/*"}, "malformed")
	names2("request-converter", RoleConverter, []string{"cv/mudlet/*"}, "ok")
	names2("request-converter-other-names", RoleConverter, []string{"dev/alice/*"}, "malformed")
	names2("request-two-part-name", RoleAuthor, []string{"alice/*"}, "malformed")

	// what a client does with a package, with and without a list
	rootAuthor := v.cert("root", nil, spec(RoleAuthor, day(2027, 5, 1), Scope{Namespaces: []string{"dev/rootling/*"}, Rights: []string{RightPublish}}), "author-root")
	pkg := func(name, id, signer string, cert Object, above ...Object) string {
		data, err := PackFolder(app(t, id), vectorKey(signer), cert, from, nil, BuildOptions{Parents: above})
		if err != nil {
			t.Fatal(err)
		}
		v.files["cases/"+name+".mudcpk"] = data
		return "cases/" + name + ".mudcpk"
	}
	solePkg := pkg("sole-package", "dev/waypointmu/map", "sole-live", soleLive)
	authorPkg := pkg("author-package", "dev/rootling/map", "author-root", rootAuthor)
	staffPkg := pkg("staff-author-package", "c/waypointmu/map", "author2", author2, device, staff, mid)
	exceptionPkg := pkg("name-exception-package", "dev/quill/map", "author", author, staff, mid)
	client := func(name, file, list, path string, ask bool, now time.Time) {
		v.add(vectorCase{Name: name, Check: "client", File: file, Trust: list, Expect: "ok", PackagePath: path, Ask: ask, Now: stamp(now)})
	}
	later := vectorNow.AddDate(0, 2, 0)
	client("client-sole-with-list", solePkg, trust, string(Sole), false, vectorNow)
	client("client-sole-no-list", solePkg, "", string(Sole), true, vectorNow)
	client("client-sole-expired-list", solePkg, trust, string(Sole), true, later)
	client("client-approved-with-list", authorPkg, trust, string(Approved), false, vectorNow)
	client("client-approved-no-list", authorPkg, "", string(DataOnly), true, vectorNow)
	client("client-approved-expired-list", authorPkg, trust, string(DataOnly), true, later)
	v.add(vectorCase{Name: "client-staff-signed-no-list", Check: "client", File: staffPkg, Expect: "unlisted"})
	// a name outside the approver's own needs a names file to show it is free
	v.add(vectorCase{Name: "client-name-exception-no-list", Check: "client", File: exceptionPkg, Expect: "scope"})
	// the name dev/quill/* moves from the author to another key
	moved := maps.Clone(tree)
	moved["names.json"] = must(Canonical(Object{"format": json.Number("1"), "sequence": json.Number("2"), "names": []any{
		Object{"namespace": "dev/quill/*", "key_id": vectorKey("author2").ID()}}}))
	v.bundle("cases/moved-list.tar.zst", moved, listCert, must(Parse(full["list.json"])), 0, vectorNow.Add(time.Hour))
	movedPkg := pkg("moved-name-package", "dev/quill/map", "author2", nil)
	v.add(vectorCase{Name: "client-name-moved", Check: "client", File: movedPkg, Previous: trust, Trust: "cases/moved-list.tar.zst",
		Expect: "ok", PackagePath: string(DataOnly), Ask: true, Now: stamp(vectorNow.Add(2 * time.Hour))})

	// a list key that has ended cannot sign a new list, however it dates it; what was accepted while it was good stays
	listShort := v.cert("root", nil, spec(RoleList, day(2027, 1, 20), Scope{Rights: []string{RightSignList}}), "list-short")
	bundleBy := func(name, key string, cert Object, records map[string][]byte, seq int, at time.Time) {
		files := maps.Clone(records)
		list := must(object(must(newTrustList(files, nil, seq-1, at, 0))))
		k := vectorKey(key)
		sig := must(NewListSignature(list, []Object{cert}, k.Public(), must(Sign(k, SigTrustList, list))))
		files["list.json"], files["list.sig.json"] = must(Canonical(list)), must(Canonical(sig))
		v.files[name] = must(PackTrust(files))
	}
	ended := "cases/ended-list-key.tar.zst"
	bundleBy(ended, "list-short", listShort, map[string][]byte{}, 1000, day(2027, 1, 19))
	l("list-signed-by-an-ended-key", ended, "", "expired", stamp(day(2027, 1, 25)))
	v.add(vectorCase{Name: "list-accepted-before-its-key-ended", Check: "list", File: ended, Previous: ended,
		PreviousNow: stamp(day(2027, 1, 19)), Expect: "ok", Now: stamp(day(2027, 1, 25))})

	// what a client does with a repository
	repo := func(name, id string, namespaces []string, cert Object, expect, pin string) {
		dir := t.TempDir()
		err := BuildRepo(dir, RepoOptions{ID: id, Name: "Test", Role: "registry", Namespaces: namespaces, Sequence: 1,
			Now: from, Expires: day(2028, 1, 1), Signer: vectorKey("repository"), Cert: cert}, nil)
		if err != nil {
			t.Fatal(name, ": ", err)
		}
		err = fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				v.files["cases/"+name+"/"+p] = must(os.ReadFile(filepath.Join(dir, p)))
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		v.add(vectorCase{Name: name, Check: "repo", File: "cases/" + name, Trust: trust, Expect: expect, Pin: pin})
	}
	repoID := vectorKey("repository").ID()
	repo("repo-certified", "c/waypointmu/main", []string{"c/waypointmu/*"}, repository, "ok", "repo:c/waypointmu/main")
	repo("repo-id-outside-its-names", "dev/victim/main", []string{"c/waypointmu/*"}, repository, "ok", repoID)
	oneName := v.cert("root", nil, spec(RoleRepository, day(2027, 12, 1), Scope{Namespaces: []string{"c/waypointmu/x"}, Rights: []string{RightSignRepo}}), "repository")
	repo("repo-wider-than-its-certificate", "c/waypointmu/main", []string{"c/waypointmu/*"}, oneName, "namespace", "")

	// scans and audits, and the notary's records, count only when first listed while their signer was good
	scannerShort := v.cert("root", nil, spec(RoleScanner, day(2027, 1, 20), Scope{Attestations: []string{AttestScanned}}), "scanner-short")
	authorSHA := must(Open(v.files[authorPkg])).SHA
	scanned := func(name, key string, cert Object, path string) {
		r := must(NewReview(Review{Manifest: authorSHA, Verdict: VerdictPass, Languages: []string{"lua"}, Time: stamp(day(2027, 1, 10))}, []Object{cert}))
		if err := vectorKey(key).signMany(SigScan, r); err != nil {
			t.Fatal(err)
		}
		records := maps.Clone(tree)
		records["scans/"+authorSHA+"."+vectorKey(key).ID()+".json"] = must(Canonical(r))
		v.bundle("cases/"+name+".tar.zst", records, listCert, nil, 1, vectorNow)
		client("client-"+name, authorPkg, "cases/"+name+".tar.zst", path, false, vectorNow)
	}
	scanned("scan-listed-while-signer-good", "scanner", scanner, string(Scanned))
	reviewer := v.cert("root", nil, spec(RoleReviewer, day(2027, 12, 1), Scope{Attestations: []string{AttestAudited}}), "other")
	audit := must(NewReview(Review{Manifest: authorSHA, Verdict: VerdictPass, Languages: []string{"lua"}, Time: stamp(day(2027, 1, 10))}, []Object{reviewer}))
	if err := vectorKey("other").signMany(SigAudit, audit); err != nil {
		t.Fatal(err)
	}
	audited := maps.Clone(tree)
	audited["audits/"+authorSHA+"."+vectorKey("other").ID()+".json"] = must(Canonical(audit))
	v.bundle("cases/audit-listed.tar.zst", audited, listCert, nil, 1, vectorNow)
	client("client-audit-listed", authorPkg, "cases/audit-listed.tar.zst", string(Audited), false, vectorNow)
	scanned("scan-listed-after-signer-ended", "scanner-short", scannerShort, string(Approved))

	// with the list lost, the names once seen held are still held
	lost := func(name, file, expect string) {
		v.add(vectorCase{Name: name, Check: "client", File: file, Previous: trust, Forgotten: true, Expect: expect})
	}
	lost("client-list-lost-name-still-held", pkg("squatter-package", "dev/quill/map", "other", nil), "name_taken")
	lost("client-list-lost-no-name-exception", exceptionPkg, "scope")

	// which root chains are the same root
	next := must(NextRoot(v.root, vectorKey("root"), vectorKey("root-next"), []string{"c/waypointmu/*", "dev/reserved/*"}, day(2027, 1, 1), day(2031, 1, 1)))
	test := must(object(Root{Format: rootFormat, Version: 1, Bootstrap: true, Threshold: 1,
		Keys:      []rootKey{{ID: vectorKey("root-test").ID(), Public: vectorKey("root-test").Public()}, {ID: vectorKey("root").ID(), Public: vectorKey("root").Public()}},
		ValidFrom: stamp(day(2026, 1, 1)), Expires: stamp(day(2030, 1, 1)), Reserved: []string{"c/waypointmu/*"}}))
	if err := vectorKey("root-test").signMany("root", test); err != nil {
		t.Fatal(err)
	}
	same := func(name string, a, b []Object, same bool) {
		v.add(vectorCase{Name: name, Check: "roots", File: v.json("cases/"+name+".json", Object{"a": objectList(a), "b": objectList(b)}), Expect: "ok", Same: same})
	}
	same("roots-renewed", []Object{v.root}, []Object{v.root, next}, true)
	same("roots-sharing-only-a-key", []Object{v.root}, []Object{test}, false)

	// converted packages (document XIX)
	cvNames := []string{"cv/mudforge/*", "cv/mudlet/*"}
	converter := v.cert("root", nil, spec(RoleConverter, day(2027, 12, 1), Scope{Namespaces: cvNames, Rights: []string{RightPublish}}), "converter")
	sourceSHA := strings.Repeat("cd", 32)
	cvID := ConvertedID(SourceMudlet, "Map Helper!", sourceSHA)
	v.add(q("converter", "converter", cvID, converter))
	with(q("converter-outside-cv", "other", "dev/elsewhere/map", v.raw("root", "other", RoleConverter, from, day(2027, 6, 1),
		Scope{Namespaces: []string{"dev/elsewhere/*"}, Rights: []string{RightPublish}})), expect("scope"))
	with(q("sole-signer-claims-cv-names", "other", cvID, v.raw("root", "other", RoleSole, from, day(2027, 6, 1), soleScope("cv/mudlet/*"))), expect("scope"))
	with(q("community-certifies-a-converter", "other", cvID, v.raw("intermediate", "other", RoleConverter, from, day(2027, 6, 1),
		Scope{Namespaces: cvNames, Rights: []string{RightPublish}}), mid), expect("issuer"))
	converted := pkg("converted-package", cvID, "converter", converter)
	client("client-converted-with-list", converted, trust, string(Approved), true, vectorNow)
	client("client-converted-no-list", converted, "", string(DataOnly), true, vectorNow)
	refusedCV := func(name, file, expect string) {
		v.add(vectorCase{Name: name, Check: "client", File: file, Trust: trust, Expect: expect})
	}
	refusedCV("client-converted-without-certificate", pkg("converted-unsigned-name", cvID, "other", nil), "namespace")

	record := Conversion{Source: SourceMudlet, SourceSHA: sourceSHA, Manifest: must(Open(v.files[converted])).SHA,
		Permissions: []Permission{}, Unconverted: []Unconverted{{What: "a timer"}}, Time: at}
	record.Converter.Name, record.Converter.Version = "example", "1.0.0"
	conversion := func(name, expect, key string, cert Object, change func(Object)) {
		o := must(NewConversion(record, []Object{cert}))
		if err := vectorKey(key).signMany(SigConversion, o); err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(o)
		}
		v.add(vectorCase{Name: name, Check: "conversion", File: v.json("cases/"+name+".json", o), Trust: trust, Expect: expect})
	}
	conversion("conversion", "ok", "converter", converter, nil)
	conversion("conversion-signed-by-a-scanner", "wrong_role", "scanner", scanner, nil)
	conversion("conversion-changed-after-signing", "bad_signature", "converter", converter, func(o Object) { o["source_sha256"] = strings.Repeat("ef", 32) })

	// blocking the original of a converted package (document XIX)
	operator := v.cert("root", nil, spec(RoleIntermediate, day(2027, 6, 1), Scope{Namespaces: []string{"c/operator/*"},
		Rights: []string{RightIssue, RightApproveGames, RightBlock}}), "operator")
	blockOf := func(key, action string, when time.Time, path ...Object) (string, []byte) {
		o := must(NewBlock(Block{Source: SourceMudlet, SourceSHA: sourceSHA, Action: action, Reason: "stolen", Time: stamp(when)}, path))
		if err := SignObject(vectorKey(key), SigBlock, o); err != nil {
			t.Fatal(err)
		}
		return must(BlockFileName(o)), must(Canonical(o))
	}
	blocked := func(name, expect string, records ...[]byte) {
		files := maps.Clone(tree)
		for _, b := range records {
			files[must(BlockFileName(must(Parse(b))))] = b
		}
		list := "cases/" + name + ".tar.zst"
		v.bundle(list, files, listCert, nil, 1, vectorNow)
		c := vectorCase{Name: name, Check: "client", File: converted, Trust: list, Expect: expect}
		switch expect {
		case "ok":
			c.PackagePath, c.Ask = string(Approved), true
		}
		v.add(c)
	}
	_, stop := blockOf("operator", ActionBlock, vectorNow.Add(-2*time.Hour), operator)
	_, lift := blockOf("operator", ActionUnblock, vectorNow.Add(-time.Hour), operator)
	_, byIntermediate := blockOf("intermediate", ActionBlock, vectorNow.Add(-time.Hour), mid)
	blocked("client-converted-blocked", "revoked", stop)
	blocked("client-converted-block-lifted", "ok", stop, lift)
	// a record that does not verify counts for nothing; it does not take the list with it
	blocked("client-converted-block-without-the-right", "ok", byIntermediate)

	// a web key's word counts only where the list saw it while that key was good
	webOf := func(key string, until time.Time) Object {
		return v.cert("operator", []Object{operator}, spec(RoleWeb, until, Scope{Namespaces: []string{"c/operator/*"}, Rights: []string{RightIssue, RightBlock}}), key)
	}
	webEnded, webLive := webOf("web", day(2027, 1, 15)), webOf("web-live", day(2027, 3, 1))
	_, earlyStop := blockOf("operator", ActionBlock, day(2027, 1, 5), operator)
	_, endedStop := blockOf("web", ActionBlock, day(2027, 1, 10), webEnded, operator)
	_, endedLift := blockOf("web", ActionUnblock, day(2027, 1, 10), webEnded, operator)
	_, afterItsEnd := blockOf("web", ActionBlock, day(2027, 1, 20), webEnded, operator)
	_, liveLift := blockOf("web-live", ActionUnblock, day(2027, 1, 10), webLive, operator)
	blocked("client-converted-block-by-an-ended-web-key", "ok", endedStop)
	blocked("client-converted-unblock-by-an-ended-web-key", "revoked", earlyStop, endedLift)
	blocked("client-converted-unblock-by-a-web-key", "ok", earlyStop, liveLift)
	blocked("client-converted-block-outside-its-signers-time", "revoked", stop, afterItsEnd)
	webGone := must(NewRevocation(vectorKey("web-live").ID(), "retired", day(2027, 1, 20), true, []Object{operator}))
	if err := vectorKey("operator").signMany(SigRevocation, webGone); err != nil {
		t.Fatal(err)
	}
	tree["revoked/"+must(CanonicalHash(webGone))+".json"] = must(Canonical(webGone))
	blocked("client-converted-unblock-by-a-revoked-web-key", "revoked", earlyStop, liveLift)
	delete(tree, "revoked/"+must(CanonicalHash(webGone))+".json")

	// only the root lifts what the root blocked
	rootBlock := func(action string, when time.Time) []byte {
		o := must(NewBlock(Block{Source: SourceMudlet, SourceSHA: sourceSHA, Action: action, Reason: "law", Time: stamp(when)}, nil))
		if err := AddRootSignature(vectorKey("root"), o); err != nil {
			t.Fatal(err)
		}
		return must(Canonical(o))
	}
	rootStop := rootBlock(ActionBlock, vectorNow.Add(-3*time.Hour))
	blocked("client-converted-root-block-not-lifted-by-a-community", "revoked", rootStop, lift)
	blocked("client-converted-root-block-lifted-by-the-root", "ok", rootStop, rootBlock(ActionUnblock, vectorNow.Add(-2*time.Hour)))

	// the same for a revocation a web key signs
	webMid := v.cert("intermediate", []Object{mid}, spec(RoleWeb, day(2027, 1, 15), Scope{Namespaces: []string{"c/waypointmu/*"}, Rights: slices.Clone(approve)}), "web-mid")
	webMadeAuthor := v.cert("web-mid", []Object{webMid, mid}, spec(RoleAuthor, day(2027, 5, 1), Scope{Namespaces: []string{"c/waypointmu/webmade"}, Rights: []string{RightPublish}}), "author-web")
	webRevokes := must(NewRevocation(vectorKey("author-web").ID(), ReasonDistrusted, day(2027, 1, 2), true, []Object{webMid, mid}))
	if err := vectorKey("web-mid").signMany(SigRevocation, webRevokes); err != nil {
		t.Fatal(err)
	}
	withoutRevocation := maps.Clone(tree)
	certRecord(withoutRevocation, webMadeAuthor, webMid, mid)
	withRevocation := maps.Clone(withoutRevocation)
	withRevocation["revoked/"+must(CanonicalHash(webRevokes))+".json"] = must(Canonical(webRevokes))
	// each list after the first keeps the first_seen of what the one before it held
	listSeen := func(name string, records map[string][]byte, previous map[string][]byte, at time.Time) map[string][]byte {
		var was Object
		if previous != nil {
			was = must(Parse(previous["list.json"]))
		}
		return v.bundle("cases/"+name+".tar.zst", records, listCert, was, 0, at)
	}
	listSeen("web-revocation-kept", withRevocation, listSeen("web-revocation-first", withRevocation, nil, day(2027, 1, 10)), vectorNow)
	listSeen("web-revocation-late", withRevocation, listSeen("web-before-revocation", withoutRevocation, nil, day(2027, 1, 10)), vectorNow)
	webCase := func(name, list, expect string) {
		v.add(vectorCase{Name: name, Check: "path", Expect: expect, Trust: "cases/" + list + ".tar.zst", File: v.path(name, webMadeAuthor, webMid, mid),
			Public: vectorKey("author-web").Public(), ID: "c/waypointmu/webmade"})
	}
	webCase("revocation-by-a-web-key-listed-in-time", "web-revocation-kept", "revoked")
	webCase("revocation-by-an-ended-web-key", "web-revocation-late", "ok")

	// signing in
	const server, code = "https://packages.example", "K7QJ-2M4X"
	login := v.json("cases/login.json", must(SignLogin(vectorKey("delegate"), server, code)))
	in := func(name, expect, server, code string) {
		v.add(vectorCase{Name: name, Check: "login", File: login, Expect: expect, Server: server, Code: code})
	}
	in("login", "ok", server, code)
	in("login-for-another-server", "bad_signature", "https://elsewhere.example", code)
	in("login-with-another-code", "bad_signature", server, "AAAA-AAAA")

	return v.files, v.cases
}

// clock adds a case judged at a time after the certificate has ended.
func (v *vectorMaker) clock(c vectorCase, expect string, f func(*vectorCase)) {
	c.Expect, c.Now = expect, stamp(vectorNow.AddDate(0, 0, 1))
	if f != nil {
		f(&c)
	}
	v.add(c)
}

// runVector is what an implementation does with one case.
func runVector(chain *Chain, c vectorCase) (string, bool, error) {
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(vectorDir, path.Clean(name))) }
	now, err := parseTime(c.Now)
	if err != nil {
		return "", false, err
	}
	var raw []byte
	if c.Check != "repo" {
		raw, err = read(c.File)
	}
	if err != nil {
		return "", false, err
	}
	result := func(err error) (string, bool, error) {
		if err == nil {
			return "ok", false, nil
		}
		if r := ReasonOf(err); r != "" {
			return string(r), false, nil
		}
		return "", false, err
	}
	// open reads a bundle as a client that has accepted floor, with the revocations it carries
	open := func(name string, at time.Time, floor TrustFloor) (*TrustSet, error) {
		b, err := read(name)
		if err != nil {
			return nil, err
		}
		return OpenTrust(chain, nil, b, at, floor)
	}
	switch c.Check {
	case "tool":
		set, err := open(c.Trust, now, TrustFloor{})
		if err != nil {
			return "", false, err
		}
		o, err := Parse(raw)
		if err != nil {
			return "", false, err
		}
		return result(CheckReleaseSigner(chain, set.Revocations, paths(o), c.Public, c.ID, now, now))
	case "conversion":
		set, err := open(c.Trust, now, TrustFloor{})
		if err != nil {
			return "", false, err
		}
		o, err := Parse(raw)
		if err != nil {
			return "", false, err
		}
		_, err = VerifyConversion(chain, set.Revocations, o, now)
		return result(err)
	case "path":
		set, err := open(c.Trust, now, TrustFloor{})
		if err != nil {
			return "", false, err
		}
		o, err := Parse(raw)
		if err != nil {
			return "", false, err
		}
		q := PathCheck{Public: c.Public, ID: c.ID, Kind: c.Kind, Platforms: c.Platforms, Origin: c.Origin, Now: now,
			Release: c.Release, Installed: c.Installed, Present: c.Present, Trust: set, Revocations: set.Revocations}
		if c.SignedAt != "" {
			q.SignedAt, _ = parseTime(c.SignedAt)
		}
		if c.Notarized != "" {
			q.Notarized, _ = parseTime(c.Notarized)
		}
		res, err := VerifyPath(chain, paths(o), q)
		got, _, err := result(err)
		return got, res.Lapsed, err
	case "list":
		var floor TrustFloor
		if c.Previous != "" {
			at := vectorNow
			if c.PreviousNow != "" {
				at, _ = parseTime(c.PreviousNow)
			}
			before, err := open(c.Previous, at, TrustFloor{})
			if err != nil {
				return "", false, err
			}
			floor = before.Floor()
		}
		for _, name := range c.Then {
			next, err := open(name, now, floor)
			if err != nil {
				return "", false, err
			}
			floor = next.Floor()
		}
		set, err := open(c.File, now, floor)
		if err == nil && set.Expired(now) {
			return "list_expired", false, nil
		}
		return result(err)
	case "client":
		cl := NewClient(chain, "mudlet", "4.17.0")
		cl.Now = func() time.Time { return now }
		for _, name := range []string{c.Previous, c.Trust} {
			if name == "" {
				continue
			}
			b, err := read(name)
			if err != nil {
				return "", false, err
			}
			if err := cl.LoadTrust(b); err != nil {
				return "", false, err
			}
		}
		if c.Forgotten {
			again := NewClient(chain, "mudlet", "4.17.0")
			again.Now, again.State = cl.Now, cl.State
			cl = again
		}
		p, err := Open(raw)
		if err != nil {
			return "", false, err
		}
		got, err := cl.Verify(p, nil)
		if err != nil {
			return result(err)
		}
		if c.Forgotten {
			return "ok", false, nil
		}
		if got = cl.offerPath(p, got); string(got) != c.PackagePath || cl.Standing(p).Ask != c.Ask || (cl.Standing(p).Ask || got.Asks(p.Manifest, Arrival{})) != c.Question {
			return fmt.Sprintf("path %q, ask %v", got, cl.Standing(p).Ask), false, nil
		}
		return "ok", false, nil
	case "repo":
		cl := NewClient(chain, "mudlet", "4.17.0")
		cl.Now = func() time.Time { return now }
		b, err := read(c.Trust)
		if err != nil {
			return "", false, err
		}
		if err := cl.LoadTrust(b); err != nil {
			return "", false, err
		}
		s, err := cl.AddRepo("r", os.DirFS(filepath.Join(vectorDir, c.File)), AddOptions{})
		if err != nil {
			return result(err)
		}
		if s.pin != c.Pin {
			return "pin " + s.pin, false, nil
		}
		return "ok", false, nil
	case "roots":
		o, err := Parse(raw)
		if err != nil {
			return "", false, err
		}
		var chains []*Chain
		for _, name := range []string{"a", "b"} {
			var objs []Object
			for _, e := range o[name].([]any) {
				objs = append(objs, e.(Object))
			}
			made, err := VerifyChain(objs[0], objs[1:]...)
			if err != nil {
				return "", false, err
			}
			chains = append(chains, made)
		}
		// what is remembered under a, seen from b
		a := NewClient(chains[0], "mudlet", "4.17.0")
		a.memory()
		if _, m := memoryOf(&a.State, chains[1]); (m != nil) != c.Same {
			return fmt.Sprintf("same %v", m != nil), false, nil
		}
		return "ok", false, nil
	case "request":
		o, err := Parse(raw)
		if err != nil {
			return "", false, err
		}
		_, err = VerifyRequest(o, now)
		return result(err)
	case "login":
		o, err := Parse(raw)
		if err != nil {
			return "", false, err
		}
		_, err = VerifyLogin(chain, o, c.Server, c.Code)
		return result(err)
	}
	return "", false, os.ErrInvalid
}

func TestTrustVectors(t *testing.T) {
	files, cases := makeVectors(t)
	if *update {
		if err := os.RemoveAll(vectorDir); err != nil {
			t.Fatal(err)
		}
		files["cases.json"] = append(must(json.MarshalIndent(vectorFile{Format: 1, Root: "root/1.json", Cases: cases}, "", "  ")), '\n')
		for name, b := range files {
			p := filepath.Join(vectorDir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	var index vectorFile
	if err := json.Unmarshal(must(os.ReadFile(filepath.Join(vectorDir, "cases.json"))), &index); err != nil {
		t.Fatal(err)
	}
	// what is on disk is what this code makes (the packed bundles may differ by compressor, not by content)
	if len(index.Cases) != len(cases) {
		t.Fatalf("cases.json holds %d cases, the code makes %d: run with -update", len(index.Cases), len(cases))
	}
	for name, b := range files {
		if strings.HasSuffix(name, ".json") && name != "cases.json" {
			if on, err := os.ReadFile(filepath.Join(vectorDir, filepath.FromSlash(name))); err != nil || string(on) != string(b) {
				t.Errorf("%s is stale: run with -update", name)
			}
		}
	}
	chain := must(VerifyChain(must(Parse(must(os.ReadFile(filepath.Join(vectorDir, index.Root)))))))
	for _, c := range index.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got, lapsed, err := runVector(chain, c)
			if err != nil || got != c.Expect || lapsed != c.Lapsed {
				t.Errorf("got %q (lapsed %v, %v), want %q (lapsed %v)", got, lapsed, err, c.Expect, c.Lapsed)
			}
		})
	}
}
