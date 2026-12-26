// SPDX-License-Identifier: GPL-3.0-or-later

package gmcpkg

import (
	"errors"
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
	return vouchedWith(t, now, origins, origin, nil)
}

// vouchedWith binds the release to a given origin key, and to a previous key when the root is a rotation.
func vouchedWith(t *testing.T, now time.Time, origins []string, origin Key, previous *Key) []byte {
	t.Helper()
	staff, _ := NewKey()
	author, _ := NewKey()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"mu/typhon/data","version":"1.0.0","kind":"world","title":"D","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	signed, err := Pack(dir, author, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	root, err := NewOriginRoot(origin, now.Add(-time.Hour), now.AddDate(0, 11, 0), previous)
	if err != nil {
		t.Fatal(err)
	}
	scope := OriginScope{Origins: origins, Namespaces: []string{"mu/typhon/*"}, Kinds: []string{"world"}}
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

	text, err := checkGameVouch(p, "game.example:1791", now, nil, false, nil)
	if err != nil {
		t.Fatalf("the connected address is refused: %v", err)
	}
	if !strings.HasPrefix(text, "vouched by game:game.example:1791") {
		t.Fatalf("the player is not told who vouches: %q", text)
	}
	if _, err := checkGameVouch(p, "other.example:1791", now, nil, false, nil); err == nil {
		t.Fatal("a release vouched for another host was accepted")
	}
	if _, err := checkGameVouch(p, "game.example:1792", now, nil, false, nil); err == nil {
		t.Fatal("a release vouched for another port was accepted")
	}
}

// A vouch that has run out refuses the release, at its address.
func TestGameVouchRefusesWhatHasExpired(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{"game.example:1791"}))
	if _, err := checkGameVouch(p, "game.example:1791", now.AddDate(1, 0, 0), nil, false, nil); err == nil {
		t.Fatal("an expired vouch was accepted")
	}
}

// A release that is not game-bound is not touched by the check.
func TestGameVouchLeavesUnboundReleasesAlone(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	author, _ := NewKey()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"mu/typhon/plain","version":"1.0.0","kind":"world","title":"P","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	b, err := Pack(dir, author, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	text, err := checkGameVouch(openBytes(t, b), "game.example:1791", now, nil, false, nil)
	if err != nil || text != "" {
		t.Fatalf("an unbound release: %q, %v", text, err)
	}
}

// memPins is an in-memory OriginPins for the tests.
type memPins struct {
	m   map[string]string
	set int
}

func (p *memPins) Pin(origin string) string { return p.m[origin] }
func (p *memPins) SetPin(origin, keyID string) error {
	if p.m == nil {
		p.m = map[string]string{}
	}
	p.m[origin] = keyID
	p.set++
	return nil
}

// First contact pins the origin key; the same key later passes; another key is refused; a rotation signed by the pinned
// key moves the pin to the new key.
func TestGameVouchPinsTheOriginKey(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	const addr = "game.example:1791"
	keyA, _ := NewKey()
	pa := openBytes(t, vouchedWith(t, now, []string{addr}, keyA, nil))
	pins := &memPins{}

	if _, err := checkGameVouch(pa, addr, now, pins, false, nil); err != nil {
		t.Fatalf("first contact refused: %v", err)
	}
	if pins.Pin(addr) != keyA.ID() {
		t.Fatalf("first contact did not pin the origin key: %q", pins.Pin(addr))
	}
	if _, err := checkGameVouch(pa, addr, now, pins, false, nil); err != nil {
		t.Fatalf("the pinned key refused: %v", err)
	}

	// another origin key, with no rotation from the pinned one: refused
	keyB, _ := NewKey()
	pb := openBytes(t, vouchedWith(t, now, []string{addr}, keyB, nil))
	if _, err := checkGameVouch(pb, addr, now, pins, false, nil); !errors.Is(err, ErrOriginKeyChanged) {
		t.Fatalf("a changed origin key was accepted: %v", err)
	}
	if pins.Pin(addr) != keyA.ID() {
		t.Fatal("a refused key moved the pin")
	}

	// a rotation signed by the pinned key: accepted, and the pin moves
	pr := openBytes(t, vouchedWith(t, now, []string{addr}, keyB, &keyA))
	if _, err := checkGameVouch(pr, addr, now, pins, false, nil); err != nil {
		t.Fatalf("a rotation from the pinned key refused: %v", err)
	}
	if pins.Pin(addr) != keyB.ID() {
		t.Fatalf("the rotation did not move the pin: %q", pins.Pin(addr))
	}
}

// A test certificate (localhost:*) is accepted on a loopback address, any port, and shown as a test key; the same
// release at a non-loopback address is refused.
func TestGameVouchTestKeyOnLoopbackOnly(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{LocalWildcard}))
	for _, addr := range []string{"localhost:24401", "127.0.0.1:1791", "[::1]:4201"} {
		text, err := checkGameVouch(p, addr, now, nil, false, nil)
		if err != nil {
			t.Fatalf("%s refused: %v", addr, err)
		}
		if !strings.Contains(text, OriginTestLabel) {
			t.Fatalf("%s is not shown as a test key: %q", addr, text)
		}
	}
	if _, err := checkGameVouch(p, "game.example:1791", now, nil, false, nil); err == nil {
		t.Fatal("a test certificate was accepted at a non-loopback address")
	}
}
// Through a relay the origin is the game's address as the relay recorded it. A release vouched for that address (by
// string, no DNS) is accepted; another host, another port, or an IP that the vouch names as a host are refused.
func TestGameVouchThroughRelayUsesTheRecordedAddress(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{"game.example:1791"}))
	if _, err := checkGameVouch(p, "game.example:1791", now, nil, true, nil); err != nil {
		t.Fatalf("the relay-recorded address refused: %v", err)
	}
	if _, err := checkGameVouch(p, "game.example:1792", now, nil, true, nil); err == nil {
		t.Fatal("another port through a relay was accepted (TLS port or otherwise)")
	}
	if _, err := checkGameVouch(p, "203.0.113.5:1791", now, nil, true, nil); err == nil {
		t.Fatal("an IP the vouch does not name was accepted: the comparison must be the string, not a DNS result")
	}
	if _, err := checkGameVouch(p, "other.example:1791", now, nil, true, nil); err == nil {
		t.Fatal("another host through a relay was accepted")
	}
}

// A release vouched for a loopback address (an explicit name) is refused through a relay: a loopback address the relay
// records is the relay's own machine, not this computer's.
func TestGameVouchRefusesLoopbackRecordedThroughRelay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{"localhost:1791"}))
	if _, err := checkGameVouch(p, "localhost:1791", now, nil, true, nil); err == nil {
		t.Fatal("a loopback address the relay records was accepted through the relay")
	}
	if _, err := checkGameVouch(p, "localhost:1791", now, nil, false, nil); err != nil {
		t.Fatalf("the same release on a direct connection refused: %v", err)
	}
}

// A test certificate (localhost:*) never verifies through a relay, whatever address the relay records: a loopback
// relay to a remote game must not satisfy localhost:*.
func TestGameVouchTestCertificateNeverThroughRelay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{LocalWildcard}))
	for _, rec := range []string{"localhost:24401", "game.example:24401", "127.0.0.1:1791"} {
		if _, err := checkGameVouch(p, rec, now, nil, true, nil); err == nil {
			t.Fatalf("a test certificate verified through a relay recording %s", rec)
		}
	}
	if _, err := checkGameVouch(p, "localhost:24401", now, nil, false, nil); err != nil {
		t.Fatalf("the test certificate refused on a direct loopback connection: %v", err)
	}
}

// The game cannot set the origin: a game's package claiming another address does not change the check, which uses
// only the address the caller gives (the relay's record, or the connection).
func TestGameVouchOriginIsOnlyTheCallersAddress(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{"game.example:1791"}))
	for _, claimed := range []string{"localhost:1791", "evil.example:1791"} {
		if _, err := checkGameVouch(p, claimed, now, nil, false, nil); err == nil {
			t.Fatalf("an address the release was not vouched for passed: %s", claimed)
		}
	}
}

// A relay that records no game address (an older relay) gives "" as the game's address: a game-bound release is refused
// with the reason to update the relay, and an unbound release still passes. It never falls back to the relay's address.
func TestOlderRelayWithoutAGameAddressRefusesBoundReleases(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	bound := openBytes(t, vouchedRelease(t, now, []string{"game.example:1791"}))
	if _, err := checkGameVouch(bound, "", now, nil, true, nil); err == nil || !strings.Contains(err.Error(), "update the relay") {
		t.Fatalf("a bound release through a relay with no game address: %v", err)
	}
	if _, err := checkGameVouch(bound, "localhost:24401", now, nil, true, nil); err == nil {
		t.Fatal("the relay's own address stood for the game")
	}
	author, _ := NewKey()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"mu/typhon/plain","version":"1.0.0","kind":"world","title":"P","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	b, err := Pack(dir, author, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkGameVouch(openBytes(t, b), "", now, nil, true, nil); err != nil {
		t.Fatalf("an unbound release refused through an older relay: %v", err)
	}
}
