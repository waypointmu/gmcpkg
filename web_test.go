package gmcpkg

import (
	"testing"
	"time"
)

// A web key (trust contract, section 11): what it may do, how long what it signed lasts, and how it is taken back.
func TestWebKey(t *testing.T) {
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	key := func() Key {
		k, err := NewKey()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey := key()
	root, err := NewBootstrapRoot(rootKey, []string{"c/waypointmu/*"}, now.Add(-day), now.AddDate(1, 0, 0).Add(700*day))
	if err != nil {
		t.Fatal(err)
	}
	chain, err := VerifyChain(root)
	if err != nil {
		t.Fatal(err)
	}
	certify := func(signer Key, above []Object, role string, sub Key, scope Scope, from time.Time, days int) (Object, []Object, error) {
		o, err := Certify(signer, CertificateSpec{Role: role, Public: sub.Public(), Scope: scope, IssuerPath: above, RootVersion: 1,
			ValidFrom: from, ValidUntil: from.Add(time.Duration(days) * day), Chain: chain})
		return o, append([]Object{o}, above...), err
	}
	must := func(_ Object, p []Object, err error) []Object {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	community, web, staff, dev, sole := key(), key(), key(), key(), key()
	ns := []string{"c/example/*"}
	approve := []string{RightApproveGames, RightApproveAuthors}
	cp := must(certify(rootKey, nil, RoleIntermediate, community, Scope{Namespaces: ns, Rights: append([]string{RightIssue, RightPublish}, approve...),
		Attestations: []string{AttestSole}}, now, 700))
	scope, err := WebScope(cp[0])
	if err != nil {
		t.Fatal(err)
	}
	wp := must(certify(community, cp, RoleWeb, web, scope, now, 90))

	refused := func(what string, reason CertificateReason, err error) {
		t.Helper()
		if ReasonOf(err) != reason {
			t.Errorf("%s: got %v, want %s", what, err, reason)
		}
	}
	// what it may never make
	for _, c := range []struct {
		role  string
		scope Scope
	}{
		{RoleWeb, scope},
		{RoleIntermediate, Scope{Namespaces: ns, Rights: []string{RightIssue}}},
		{RoleRepository, Scope{Namespaces: ns, Rights: []string{RightSignRepo}}},
		{RoleDelegate, Scope{Namespaces: ns, Rights: []string{RightPublish}}},
		{RoleList, Scope{Rights: []string{RightSignList}}},
	} {
		_, _, err := certify(web, wp, c.role, key(), c.scope, now, 30)
		refused("a web key certifying "+c.role, CertIssuer, err)
	}
	if _, _, err := certify(rootKey, nil, RoleWeb, key(), scope, now, 30); err == nil {
		t.Error("the root certified a web key")
	}
	_, _, err = certify(community, cp, RoleWeb, key(), scope, now, 91)
	refused("a web key of 91 days", CertDates, err)
	_, _, err = certify(community, cp, RoleWeb, key(), Scope{Namespaces: []string{"c/other/*"}, Rights: approve}, now, 30)
	refused("names outside the community", CertScope, err)
	_, _, err = certify(web, wp, RoleStaff, key(), Scope{Namespaces: []string{"c/other/*"}, Rights: approve}, now, 30)
	refused("staff outside the community", CertScope, err)

	// what it signed outlives it, and a path may be one longer
	sp := must(certify(web, wp, RoleStaff, staff, Scope{Namespaces: ns, Rights: approve}, now.Add(day), 180))
	dp := must(certify(staff, sp, RoleDevice, dev, Scope{Namespaces: ns, Rights: approve}, now.Add(2*day), 100))
	ap := must(certify(dev, dp, RoleAuthor, key(), Scope{Namespaces: []string{"c/example/lib"}, Rights: []string{RightPublish}}, now.Add(3*day), 90))
	solep := must(certify(web, wp, RoleSole, sole, Scope{Namespaces: []string{"c/example/tool"}, Rights: []string{RightPublish},
		Attestations: []string{AttestSole}}, now.Add(day), 300))

	listed := func(at time.Time, paths ...[]Object) *TrustSet {
		s := &TrustSet{seen: map[string]time.Time{}, Expires: now.AddDate(2, 0, 0)}
		for _, p := range paths {
			for _, c := range p {
				h, err := CanonicalHash(c)
				if err != nil {
					t.Fatal(err)
				}
				s.seen[h] = at
			}
		}
		return s
	}
	check := func(p []Object, set *TrustSet, at time.Time, revs Revocations) error {
		public, _ := p[0]["public_key"].(string)
		_, err := VerifyPath(chain, p, PathCheck{Public: public, Trust: set, Now: at, Revocations: revs})
		return err
	}
	later := now.Add(200 * day)
	soon := now.Add(5 * day)
	seenInTime := listed(soon, solep, sp)
	if err := check(solep, seenInTime, later, nil); err != nil {
		t.Errorf("a sole signer after its web key ended: %v", err)
	}
	if err := check(sp, listed(soon, sp), now.Add(100*day), nil); err != nil {
		t.Errorf("staff after the web key ended: %v", err)
	}
	if err := check(ap, listed(soon, ap), now.Add(50*day), nil); err != nil {
		t.Errorf("a path of six: %v", err)
	}
	refused("the web key itself, ended", CertExpired, check(wp, nil, later, nil))
	refused("not listed", CertUnlisted, check(solep, listed(now), later, nil))
	// backdated: a stolen web key signs after it ended and says it was earlier; the list saw it too late
	refused("first seen after the web key ended", CertBackdated, check(solep, listed(now.Add(100*day), solep), later, nil))
	_, _, err = certify(web, wp, RoleStaff, key(), Scope{Namespaces: ns, Rights: approve}, now.Add(91*day), 30)
	refused("signed after expiry", CertDates, err)

	// the community takes the web key back without the root
	revoke := func(by Key, path []Object, target, reason string, at time.Time, known bool) Revocations {
		t.Helper()
		o, err := RevokeUnder(by, path, target, reason, at, known)
		if err != nil {
			t.Fatal(err)
		}
		rs := Revocations{}
		if err := rs.Add(chain, o); err != nil {
			t.Fatal(err)
		}
		return rs
	}
	refused("revoked web key", CertRevoked, check(wp, nil, now.Add(20*day), revoke(community, cp, web.ID(), ReasonRetired, now.Add(10*day), true)))
	if err := check(solep, seenInTime, later, revoke(community, cp, web.ID(), ReasonCompromised, now.Add(10*day), true)); err != nil {
		t.Errorf("signed before the theft: %v", err)
	}
	refused("stolen, time unknown", CertRevoked, check(solep, seenInTime, later, revoke(community, cp, web.ID(), ReasonCompromised, now, false)))
	refused("signed after the theft", CertRevoked, check(solep, seenInTime, later, revoke(community, cp, web.ID(), ReasonCompromised, now.Add(2*day), true)))
	refused("revoked by the web key", CertRevoked, check(solep, seenInTime, later, revoke(web, wp, sole.ID(), ReasonRetired, now.Add(3*day), true)))

	// it is asked for like a computer's key
	if _, err := NewRequest(CertRequest{Kind: RoleWeb, Public: web.Public()}, now); err != nil {
		t.Errorf("a web key request: %v", err)
	}
}
