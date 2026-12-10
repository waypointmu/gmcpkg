// SPDX-License-Identifier: GPL-3.0-or-later

package gmcpkg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// vouchedRelease packs a world package and binds it to the game origin for two addresses. The returned bytes are the
// vouched archive; the origin key is the game's.
func vouchedRelease(t *testing.T, now time.Time, origins []string) []byte {
	t.Helper()
	origin, _ := NewKey()
	staff, _ := NewKey()
	author, _ := NewKey()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"typhon/data","version":"1.0.0","kind":"world","title":"D","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644); err != nil {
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
	scope := OriginScope{Origins: origins, Namespaces: []string{"typhon/*"}, Kinds: []string{"world"}}
	cert, err := CertifyOriginStaff(origin, root, staff.Public(), scope, true, now.Add(-time.Minute), now.AddDate(0, 5, 0))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := VouchPackage(signed, staff, cert, root, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

func openBytes(t *testing.T, b []byte) *Package {
	t.Helper()
	p, err := Open(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The address the client connected to decides: the vouch for the right pair is accepted, and the same release at
// another address is refused and runs nothing.
func TestGameVouchAcceptsTheConnectedAddressOnly(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{"game.example:1791"}))

	text, err := checkGameVouch(p, "game.example:1791", now)
	if err != nil {
		t.Fatalf("the connected address is refused: %v", err)
	}
	if !strings.HasPrefix(text, "vouched by game:game.example:1791") {
		t.Fatalf("the player is not told who vouches: %q", text)
	}
	if _, err := checkGameVouch(p, "other.example:1791", now); err == nil {
		t.Fatal("a release vouched for another host was accepted")
	}
	if _, err := checkGameVouch(p, "game.example:1792", now); err == nil {
		t.Fatal("a release vouched for another port was accepted")
	}
}

// A vouch that has run out refuses the release, at its address.
func TestGameVouchRefusesWhatHasExpired(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{"game.example:1791"}))
	if _, err := checkGameVouch(p, "game.example:1791", now.AddDate(1, 0, 0)); err == nil {
		t.Fatal("an expired vouch was accepted")
	}
}

// A release that is not game-bound is not touched by the check.
func TestGameVouchLeavesUnboundReleasesAlone(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	author, _ := NewKey()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"typhon/plain","version":"1.0.0","kind":"world","title":"P","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	b, err := Pack(dir, author, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	text, err := checkGameVouch(openBytes(t, b), "game.example:1791", now)
	if err != nil || text != "" {
		t.Fatalf("an unbound release: %q, %v", text, err)
	}
}
