package gmcpkg

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOriginLocalWildcard(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	from := now.Add(-time.Minute)
	origin, _ := NewKey()
	staff, _ := NewKey()
	author, _ := NewKey()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"typhon/data","version":"1.0.0","kind":"world","title":"D","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	signed, err := Pack(dir, author, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	root, err := NewOriginRoot(origin, now.Add(-time.Hour), now.AddDate(0, 11, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := func(o ...string) OriginScope {
		return OriginScope{Origins: o, Namespaces: []string{"typhon/*"}, Kinds: []string{"world"}}
	}
	certify := func(loopback bool, o ...string) (Object, error) {
		return CertifyOriginStaff(origin, root, staff.Public(), scope(o...), loopback, from, now.AddDate(0, 5, 0))
	}

	// what cannot be created
	if _, err := certify(false, "localhost:*"); err == nil {
		t.Error("the wildcard was accepted without the loopback flag")
	}
	for _, bad := range [][]string{
		{"localhost:*", "game.example:1701"}, {"game.example:1701", "localhost:*"}, {"localhost:*", "10.0.0.1:1701"},
		{"localhost:*", "a.localhost:1701"}, {"127.0.0.1:*"}, {"[::1]:*"}, {"game.example:*"}, {"*:1701"}, {"*:*"},
		{"*.localhost:*"}, {"localhost:1-9"}, {"localhost:24*"},
	} {
		if _, err := certify(true, bad...); err == nil {
			t.Error("certified", bad)
		}
	}

	// the certificate is short
	cert, err := certify(true, "localhost:*", "127.0.0.1:24401")
	if err != nil {
		t.Fatal(err)
	}
	var c originStaff
	if err := decode(cert, &c); err != nil || c.ValidUntil != stamp(from.AddDate(0, 0, 90)) {
		t.Fatal("not cut to 90 days:", c.ValidUntil, err)
	}

	pkg := func(b []byte) *Package {
		p, err := Open(b)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	bound, err := VouchPackage(signed, staff, cert, root, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	p := pkg(bound)
	for _, h := range []string{"localhost", "LOCALHOST.", "127.0.0.1", "127.9.8.7", "::1", "[::1]"} {
		for _, port := range []int{1, 24401, 65535} {
			res, err := VerifyOrigin(p, OriginCheck{Host: h, Port: port, Now: now})
			if err != nil || !res.Test {
				t.Fatal(h, port, res, err)
			}
		}
	}
	for _, h := range []string{"game.example", "a.localhost", "localhost.example.org", "10.0.0.1", "192.168.1.2", "0.0.0.0", "::", "128.0.0.1"} {
		if _, err := VerifyOrigin(p, OriginCheck{Host: h, Port: 24401, Now: now}); err == nil {
			t.Error("accepted", h)
		}
	}
	if _, err := VerifyOrigin(p, OriginCheck{Host: "localhost", Port: 1, Now: now.AddDate(0, 0, 91)}); err == nil {
		t.Error("accepted after 90 days")
	}

	// narrowing a vouch: this computer only, and still a test key
	one, err := VouchPackage(signed, staff, cert, root, []string{"localhost:5"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyOrigin(pkg(one), OriginCheck{Host: "localhost", Port: 5, Now: now}); err != nil || !res.Test {
		t.Fatal(res, err)
	}
	if _, err := VerifyOrigin(pkg(one), OriginCheck{Host: "localhost", Port: 6, Now: now}); err == nil {
		t.Error("a narrowed vouch served another port")
	}
	if _, err := VouchPackage(signed, staff, cert, root, []string{"game.example:1"}, now); err == nil {
		t.Error("a test key vouched a game address")
	}
	plain, err := certify(true, "localhost:24401")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VouchPackage(signed, staff, plain, root, []string{"localhost:*"}, now); err == nil {
		t.Error("vouched the wildcard with a certificate that lacks it")
	}

	// certificates the library would not make, signed by hand, are refused by the host
	forge := func(until time.Time, o ...string) []byte {
		sc := scope(o...)
		sc.Attestations = []string{OriginAttestation}
		fc, err := object(originStaff{Record: "origin-staff", Format: 1, KeyID: staff.ID(), Public: staff.Public(), Scope: sc,
			ValidFrom: stamp(from), ValidUntil: stamp(until), Issuer: origin.ID()})
		if err != nil {
			t.Fatal(err)
		}
		if err := origin.signOne("origin-staff", fc); err != nil {
			t.Fatal(err)
		}
		d := originDelegation{Record: "origin", Format: 1, Scheme: "ed25519", Manifest: p.SHA, Subject: author.ID(), Scope: sc, SignedAt: stamp(now), ValidUntil: stamp(until)}
		d.Proof.Method, d.Proof.CheckedAt = OriginProof, stamp(now)
		rec, err := object(d)
		if err != nil {
			t.Fatal(err)
		}
		rec["staff"], rec["origin"] = fc, root
		if err := staff.signOne("origin", rec); err != nil {
			t.Fatal(err)
		}
		b, err := addRecord(signed, "origin", rec)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	here := OriginCheck{Host: "localhost", Port: 24401, Now: now}
	if _, err := VerifyOrigin(pkg(forge(now.AddDate(0, 0, 30), "localhost:*")), here); err != nil {
		t.Fatal("the forging helper itself is wrong:", err)
	}
	for _, h := range []string{"localhost", "game.example"} {
		if _, err := VerifyOrigin(pkg(forge(now.AddDate(0, 0, 30), "game.example:24401", "localhost:*")), OriginCheck{Host: h, Port: 24401, Now: now}); err == nil {
			t.Error("accepted a mixed certificate at", h)
		}
	}
	if _, err := VerifyOrigin(pkg(forge(now.AddDate(0, 5, 0), "localhost:*")), here); err == nil {
		t.Error("accepted a five-month test certificate")
	}
}
