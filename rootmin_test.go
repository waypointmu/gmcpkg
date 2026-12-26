package gmcpkg

import (
	"testing"
	"time"
)

func TestRootRaisesTheMinimumCertificateVersion(t *testing.T) {
	e := newA(t)
	next := must(NewKey())
	r2 := must(NextRootWith(e.r1, e.root, next, []string{"dev/waypointmu/*"}, nowA, nowA.AddDate(1, 0, 0),
		RootOptions{MinCertificateRootVersion: 2, RevocationsURL: "https://example.org/revocations.json"}))
	r3 := must(NextRoot(r2, next, next, []string{"dev/waypointmu/*"}, nowA, nowA.AddDate(1, 0, 0)))
	ch := must(VerifyChain(e.r1, r2, r3))
	if ch.latest.RevURL == "" || ch.minCert() != 2 {
		t.Fatal("a renewal dropped the optional members")
	}
	// Back-dated within the old root's window, as a thief of the old key would.
	cert := forged(e, e.root, 1, nowA.AddDate(0, -1, 0), nowA.AddDate(0, 6, 0))
	p := must(Open(e.signed(spec{id: "dev/waypointmu/evil", ver: "1.0.0"}, e.evil, cert)))
	c := NewClient(ch, "waypointmu-engine", "1.0.0")
	c.Now = func() time.Time { return nowA }
	if path, err := c.Verify(p, nil); err == nil {
		t.Fatal("accepted:", path)
	}
}
