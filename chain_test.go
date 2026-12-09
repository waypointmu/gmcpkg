package gmcpkg

import (
	"encoding/json"
	"testing"
	"time"
)

// Intermediates (document 05 sections 3 and 5.1): the root certifies a platform, the platform certifies signers
// inside its own scope, and the path travels with each signature.

type tree struct {
	root, mid, leaf, other Key
	rootObj                Object
	midCert, leafCert      Object
	chain                  *Chain
}

func newTree(t *testing.T) tree {
	t.Helper()
	tr := tree{root: must(NewKey()), mid: must(NewKey()), leaf: must(NewKey()), other: must(NewKey())}
	tr.rootObj = must(NewBootstrapRoot(tr.root, []string{"cobramush/*", "trekgame/*", "othergame/*"}, t0, t0.AddDate(1, 0, 0)))
	tr.chain = must(VerifyChain(tr.rootObj))
	// the cobramush platform: it may issue sole signers inside its own namespace and its games'
	tr.midCert = must(CertifyIntermediate(tr.root, 1, tr.mid.Public(), Scope{Namespaces: []string{"cobramush/*", "trekgame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 6, 0)))
	tr.leafCert = must(CertifyUnder(tr.mid, []Object{tr.midCert}, "sole-signer", tr.leaf.Public(), Scope{Namespaces: []string{"trekgame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 3, 0)))
	return tr
}

func (tr tree) signed(t *testing.T, id string) *Package {
	t.Helper()
	b, err := PackFolder(app(t, id), tr.leaf, tr.leafCert, t0, nil, BuildOptions{Parents: []Object{tr.midCert}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Open(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (tr tree) client(at time.Time) *Client {
	c := NewClient(tr.chain, "mudlet", "4.17.0")
	c.Now = func() time.Time { return at }
	return c
}

func TestChainThroughAnIntermediate(t *testing.T) {
	tr := newTree(t)
	p := tr.signed(t, "trekgame/vitals")
	path, err := tr.client(t0.AddDate(0, 0, 1)).Verify(p, nil)
	if err != nil || path != Sole {
		t.Fatalf("a signer under an intermediate must verify as sole-signed: %v %v", path, err)
	}
}

func TestChainRefusesWhatTheIntermediateMayNotIssue(t *testing.T) {
	tr := newTree(t)
	// the platform may not give a signer a namespace it does not hold
	if _, err := CertifyUnder(tr.mid, []Object{tr.midCert}, "sole-signer", tr.leaf.Public(), Scope{Namespaces: []string{"waypointmu/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 1, 0)); err == nil {
		t.Fatal("scope may only narrow")
	}
	// nor outlive its own certificate
	if _, err := CertifyUnder(tr.mid, []Object{tr.midCert}, "sole-signer", tr.leaf.Public(), Scope{Namespaces: []string{"trekgame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 9, 0)); err == nil {
		t.Fatal("a certificate must end by its issuer's")
	}
	// a sole signer issues nothing
	if _, err := CertifyUnder(tr.leaf, []Object{tr.leafCert, tr.midCert}, "sole-signer", tr.other.Public(), Scope{Namespaces: []string{"trekgame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 1, 0)); err == nil {
		t.Fatal("a sole signer cannot issue")
	}
	// a verifier refuses a widened certificate even if someone forges the signing step
	wide := must(object(Certificate{Format: 1, KeyID: tr.leaf.ID(), Public: tr.leaf.Public(), Role: "sole-signer", Scope: Scope{Namespaces: []string{"waypointmu/*"}, Attestations: []string{"sole"}},
		ValidFrom: stamp(t0), ValidUntil: stamp(t0.AddDate(0, 1, 0)), Issuer: tr.mid.ID()}))
	if err := tr.mid.signMany("certificate", wide); err != nil {
		t.Fatal(err)
	}
	err := CheckPath(tr.chain, nil, []Object{wide, tr.midCert}, tr.leaf.Public(), "waypointmu/x", t0.AddDate(0, 0, 1))
	if ce, ok := err.(*CertificateError); !ok || ce.Reason != CertScope {
		t.Fatalf("a widened certificate must be refused for scope: %v", err)
	}
	// a certificate signed by somebody other than its issuer
	forged := must(object(Certificate{Format: 1, KeyID: tr.leaf.ID(), Public: tr.leaf.Public(), Role: "sole-signer", Scope: Scope{Namespaces: []string{"trekgame/*"}, Attestations: []string{"sole"}},
		ValidFrom: stamp(t0), ValidUntil: stamp(t0.AddDate(0, 1, 0)), Issuer: tr.mid.ID()}))
	if err := tr.other.signMany("certificate", forged); err != nil {
		t.Fatal(err)
	}
	if err := CheckPath(tr.chain, nil, []Object{forged, tr.midCert}, tr.leaf.Public(), "trekgame/x", t0.AddDate(0, 0, 1)); err == nil {
		t.Fatal("a certificate its issuer did not sign must be refused")
	}
}

func TestChainDepthIsCapped(t *testing.T) {
	tr := newTree(t)
	// root -> mid -> mid2 -> mid3 is one deeper than the cap allows
	mid2 := must(NewKey())
	c2 := must(CertifyUnder(tr.mid, []Object{tr.midCert}, "intermediate", mid2.Public(), Scope{Namespaces: []string{"trekgame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 3, 0)))
	mid3 := must(NewKey())
	if _, err := CertifyUnder(mid2, []Object{c2, tr.midCert}, "intermediate", mid3.Public(), Scope{Namespaces: []string{"trekgame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 2, 0)); err == nil {
		t.Fatal("the path may be three certificates deep and no more")
	}
	// but a sole signer at the bottom of three is fine
	leaf := must(NewKey())
	lc := must(CertifyUnder(mid2, []Object{c2, tr.midCert}, "sole-signer", leaf.Public(), Scope{Namespaces: []string{"trekgame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 2, 0)))
	if err := CheckPath(tr.chain, nil, []Object{lc, c2, tr.midCert}, leaf.Public(), "trekgame/x", t0.AddDate(0, 0, 1)); err != nil {
		t.Fatal(err)
	}
}

func TestChainFailsWhenAnyCertificateExpires(t *testing.T) {
	tr := newTree(t)
	p := tr.signed(t, "trekgame/vitals")
	// the leaf ends at +3 months, the intermediate at +6: past the leaf, the signature no longer serves
	if _, err := tr.client(t0.AddDate(0, 4, 0)).Verify(p, nil); err == nil {
		t.Fatal("an expired signer must not verify without a listing")
	}
}

func TestRevokingTheIntermediateReachesEverythingBelow(t *testing.T) {
	tr := newTree(t)
	p := tr.signed(t, "trekgame/vitals")
	c := tr.client(t0.AddDate(0, 0, 1))
	rev := must(Revoke(tr.root, tr.mid.ID(), "compromised", t0, false))
	if err := c.State.Revocations.Add(tr.chain, rev); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(p, nil); err == nil {
		t.Fatal("a revoked intermediate takes its signers with it")
	}
}

func TestAnIssuerRevokesOnlyBelowItself(t *testing.T) {
	tr := newTree(t)
	p := tr.signed(t, "trekgame/vitals")
	c := tr.client(t0.AddDate(0, 0, 1))
	// a second platform with its own signer
	mid2, leaf2 := must(NewKey()), must(NewKey())
	mc2 := must(CertifyIntermediate(tr.root, 1, mid2.Public(), Scope{Namespaces: []string{"othergame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 6, 0)))
	lc2 := must(CertifyUnder(mid2, []Object{mc2}, "sole-signer", leaf2.Public(), Scope{Namespaces: []string{"othergame/*"}, Attestations: []string{"sole"}}, t0, t0.AddDate(0, 3, 0)))
	// mid2 tries to revoke the first platform's signer: accepted as an entry, but it does not apply
	bad := must(RevokeUnder(mid2, []Object{mc2}, tr.leaf.ID(), "compromised", t0, false))
	if err := c.State.Revocations.Add(tr.chain, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(p, nil); err != nil {
		t.Fatalf("an unrelated intermediate must not revoke another's signer: %v", err)
	}
	// the right issuer does
	good := must(RevokeUnder(tr.mid, []Object{tr.midCert}, tr.leaf.ID(), "compromised", t0, false))
	if err := c.State.Revocations.Add(tr.chain, good); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(p, nil); err == nil {
		t.Fatal("the issuer's own revocation must apply")
	}
	// and the other platform's signer is untouched
	if err := CheckPath(tr.chain, c.State.Revocations, []Object{lc2, mc2}, leaf2.Public(), "othergame/x", t0.AddDate(0, 0, 1)); err != nil {
		t.Fatalf("siblings are not affected: %v", err)
	}
	// an entry whose issuer path does not verify is refused outright
	forged := must(RevokeUnder(tr.other, []Object{tr.midCert}, tr.leaf.ID(), "compromised", t0, false))
	if err := (Revocations{}).Add(tr.chain, forged); err == nil {
		t.Fatal("a revocation by a key that is not the intermediate must be refused")
	}
}

// A revocation list reaches verification: a signer below a revoked intermediate is no longer sole-signed.
func TestVerifyHonoursRevocationFiles(t *testing.T) {
	tr := newTree(t)
	p := tr.signed(t, "trekgame/vitals")
	c := tr.client(t0.AddDate(0, 0, 1))
	rev := must(Revoke(tr.root, tr.mid.ID(), "retired", t0, false))
	list := must(Canonical(Object{"format": json.Number("1"), "sequence": json.Number("1"), "entries": []any{rev}}))
	if err := c.State.Revocations.AddRevocationFiles(tr.chain, [][]byte{list}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(p, nil); err == nil {
		t.Fatal("verification must honour the revocation list")
	}
}
