package gmcpkg

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOriginBinding(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	origin, _ := NewKey()
	staff, _ := NewKey()
	author, _ := NewKey()
	other, _ := NewKey()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"mu/typhon/data","version":"1.0.0","kind":"world","title":"D","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	signed, err := Pack(dir, author, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	root, err := NewOriginRoot(origin, now.Add(-time.Hour), now.AddDate(0, 11, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := OriginScope{Origins: []string{"Game.Example.:1701", "game.example:1791", "localhost:24401"}, Namespaces: []string{"mu/typhon/*"}, Kinds: []string{"world"}}
	if _, err := CertifyOriginStaff(origin, root, staff.Public(), scope, false, now, now.AddDate(0, 5, 0)); err == nil {
		t.Fatal("loopback was accepted without asking for it")
	}
	cert, err := CertifyOriginStaff(origin, root, staff.Public(), scope, true, now.Add(-time.Minute), now.AddDate(0, 5, 0))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := VouchPackage(signed, staff, cert, root, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	pkg := func(b []byte) *Package {
		p, err := Open(b)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := pkg(bound)
	if _, _, err := VerifyAuthor(p); err != nil {
		t.Fatal(err)
	}
	at := OriginCheck{Host: "GAME.example", Port: 1791, Now: now}
	res, err := VerifyOrigin(p, at)
	if err != nil || !res.FirstContact || res.OriginKey != origin.ID() || res.Origin != "game.example:1791" {
		t.Fatal(res, err)
	}
	pinned := at
	pinned.Pinned = origin.ID()
	if res, err := VerifyOrigin(p, pinned); err != nil || res.FirstContact {
		t.Fatal(res, err)
	}
	if _, err := VerifyOrigin(pkg(signed), at); !errors.Is(err, ErrNotVouched) {
		t.Fatal(err)
	}
	for name, c := range map[string]OriginCheck{
		"another port":          {Host: "game.example", Port: 1702, Now: now},
		"another host":          {Host: "evil.example", Port: 1701, Now: now},
		"an address for a name": {Host: "127.0.0.1", Port: 24401, Now: now},
		"expired":               {Host: "game.example", Port: 1701, Now: now.AddDate(0, 7, 0)},
		"not yet valid":         {Host: "game.example", Port: 1701, Now: now.Add(-48 * time.Hour)},
		"another pinned key":    {Host: "game.example", Port: 1701, Now: now, Pinned: other.ID()},
	} {
		if _, err := VerifyOrigin(p, c); err == nil {
			t.Error("accepted:", name)
		}
	}
	// revocation: only the game's own key counts
	for _, target := range []string{staff.ID(), author.ID()} {
		rv, err := RevokeOrigin(origin, target, "compromised", now, true)
		if err != nil {
			t.Fatal(err)
		}
		c := at
		c.Revocations = []Object{rv}
		if _, err := VerifyOrigin(p, c); err == nil {
			t.Error("accepted a revoked key")
		}
	}
	foreign, _ := RevokeOrigin(other, staff.ID(), "compromised", now, true)
	c := at
	c.Revocations = []Object{foreign}
	if _, err := VerifyOrigin(p, c); err != nil {
		t.Fatal("another key's revocation counted:", err)
	}
	// tampering with the record
	for name, change := range map[string]func(Object){
		"an added address": func(r Object) { r["scope"].(Object)["origins"] = []any{"evil.example:1701"} },
		"a later expiry":   func(r Object) { r["valid_until"] = stamp(now.AddDate(0, 5, 29)) },
		"another manifest": func(r Object) { r["manifest_sha256"] = Hash([]byte("x")) },
		"a wider staff":    func(r Object) { r["staff"].(Object)["scope"].(Object)["namespaces"] = []any{"gmcp/*"} },
	} {
		q := pkg(bound)
		change(q.Records["origin"])
		if _, err := VerifyOrigin(q, at); err == nil {
			t.Error("accepted:", name)
		}
	}
	// a record moved to the same files signed by another author
	theirs, err := Pack(dir, other, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := addRecord(theirs, "origin", p.Records["origin"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOrigin(pkg(moved), at); err == nil {
		t.Error("a vouch for one author served another")
	}
	if _, err := VouchPackage(signed, staff, cert, root, []string{"game.example:9999"}, now); err == nil {
		t.Error("vouched an address the staff key does not have")
	}
	if _, err := CertifyOriginStaff(origin, root, origin.Public(), scope, true, now, now.AddDate(0, 5, 0)); err == nil {
		t.Error("the origin key certified itself")
	}
	if _, err := CertifyOriginStaff(origin, root, staff.Public(), scope, true, now, now.AddDate(0, 8, 0)); err == nil {
		t.Error("eight months")
	}
	for _, bad := range []string{"*.example:1701", "game.example:17*", "game.example", "game.example:01701"} {
		if _, err := OriginPair(bad, true); err == nil {
			t.Error("accepted pair", bad)
		}
	}

	// rotation: a host that pinned the old key follows a record the old key signed
	next, _ := NewKey()
	nroot, err := NewOriginRoot(next, now.Add(-time.Hour), now.AddDate(1, 0, 0).Add(-2*time.Hour), &origin)
	if err != nil {
		t.Fatal(err)
	}
	ncert, err := CertifyOriginStaff(next, nroot, staff.Public(), scope, true, now.Add(-time.Minute), now.AddDate(0, 5, 0))
	if err != nil {
		t.Fatal(err)
	}
	rot, err := VouchPackage(signed, staff, ncert, nroot, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOrigin(pkg(rot), pinned); err != nil {
		t.Fatal("rotation not followed:", err)
	}
	unsigned, _ := NewOriginRoot(next, now.Add(-time.Hour), now.AddDate(0, 6, 0), nil)
	ucert, _ := CertifyOriginStaff(next, unsigned, staff.Public(), scope, true, now.Add(-time.Minute), now.AddDate(0, 5, 0))
	swapped, err := VouchPackage(signed, staff, ucert, unsigned, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOrigin(pkg(swapped), pinned); !errors.Is(err, ErrOriginKeyChanged) {
		t.Fatal("a swapped key was accepted:", err)
	}

	// the proof a game's owner puts on the connect screen (trust contract, section 6)
	nonce := "000102030405060708090a0b0c0d0e0f"
	line, err := OriginProofLine(origin, nonce, "game.example:1701")
	if err != nil {
		t.Fatal(err)
	}
	screen := "Welcome\r\n" + line + "\r\nconnect <name> <password>"
	if err := CheckOriginProof(screen, origin.Public(), nonce, "game.example:1701"); err != nil {
		t.Fatal(err)
	}
	if CheckOriginProof(screen, origin.Public(), nonce, "game.example:1791") == nil ||
		CheckOriginProof(screen, origin.Public(), "ff"+nonce[2:], "game.example:1701") == nil ||
		CheckOriginProof(screen, next.Public(), nonce, "game.example:1701") == nil {
		t.Error("a proof for another address, nonce or key was accepted")
	}
}
