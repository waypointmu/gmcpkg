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
	if err := os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"typhon/data","version":"1.0.0","kind":"world","title":"D","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644); err != nil {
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

	text, err := checkGameVouch(p, "game.example:1791", now, nil, false)
	if err != nil {
		t.Fatalf("the connected address is refused: %v", err)
	}
	if !strings.HasPrefix(text, "vouched by game:game.example:1791") {
		t.Fatalf("the player is not told who vouches: %q", text)
	}
	if _, err := checkGameVouch(p, "other.example:1791", now, nil, false); err == nil {
		t.Fatal("a release vouched for another host was accepted")
	}
	if _, err := checkGameVouch(p, "game.example:1792", now, nil, false); err == nil {
		t.Fatal("a release vouched for another port was accepted")
	}
}

// A vouch that has run out refuses the release, at its address.
func TestGameVouchRefusesWhatHasExpired(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{"game.example:1791"}))
	if _, err := checkGameVouch(p, "game.example:1791", now.AddDate(1, 0, 0), nil, false); err == nil {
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
	text, err := checkGameVouch(openBytes(t, b), "game.example:1791", now, nil, false)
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

	if _, err := checkGameVouch(pa, addr, now, pins, false); err != nil {
		t.Fatalf("first contact refused: %v", err)
	}
	if pins.Pin(addr) != keyA.ID() {
		t.Fatalf("first contact did not pin the origin key: %q", pins.Pin(addr))
	}
	if _, err := checkGameVouch(pa, addr, now, pins, false); err != nil {
		t.Fatalf("the pinned key refused: %v", err)
	}

	// another origin key, with no rotation from the pinned one: refused
	keyB, _ := NewKey()
	pb := openBytes(t, vouchedWith(t, now, []string{addr}, keyB, nil))
	if _, err := checkGameVouch(pb, addr, now, pins, false); !errors.Is(err, ErrOriginKeyChanged) {
		t.Fatalf("a changed origin key was accepted: %v", err)
	}
	if pins.Pin(addr) != keyA.ID() {
		t.Fatal("a refused key moved the pin")
	}

	// a rotation signed by the pinned key: accepted, and the pin moves
	pr := openBytes(t, vouchedWith(t, now, []string{addr}, keyB, &keyA))
	if _, err := checkGameVouch(pr, addr, now, pins, false); err != nil {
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
		text, err := checkGameVouch(p, addr, now, nil, false)
		if err != nil {
			t.Fatalf("%s refused: %v", addr, err)
		}
		if !strings.Contains(text, OriginTestLabel) {
			t.Fatalf("%s is not shown as a test key: %q", addr, text)
		}
	}
	if _, err := checkGameVouch(p, "game.example:1791", now, nil, false); err == nil {
		t.Fatal("a test certificate was accepted at a non-loopback address")
	}
}

// A loopback relay to a remote game must not satisfy localhost:*: through a relay a game-bound release is refused
// whatever address the relay itself has, and an unbound release still passes.
func TestGameVouchRefusesRelayedGameBoundReleases(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{LocalWildcard}))
	if _, err := checkGameVouch(p, "localhost:24401", now, nil, true); err == nil {
		t.Fatal("a loopback relay to a remote game satisfied localhost:*")
	}
	if _, err := checkGameVouch(p, "game.example:1791", now, nil, true); err == nil {
		t.Fatal("a game-bound release was accepted through a relay")
	}
	author, _ := NewKey()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "mudpackage.json"), []byte(`{"format":1,"id":"typhon/plain","version":"1.0.0","kind":"world","title":"P","license":"MIT","targets":[{"platform":"gnext","sandbox":"enforced","versions":">=1.0.0"}]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	b, err := Pack(dir, author, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkGameVouch(openBytes(t, b), "localhost:24401", now, nil, true); err != nil {
		t.Fatalf("an unbound release is refused through a relay: %v", err)
	}
}

// A game-bound release installed over a direct connection still runs there, and does not start on a relayed session of
// the same world (the start check asks checkGameVouch with relayed set).
func TestGameVouchStartedThroughARelayIsRefused(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := openBytes(t, vouchedRelease(t, now, []string{"game.example:1791"}))
	if _, err := checkGameVouch(p, "game.example:1791", now, nil, false); err != nil {
		t.Fatalf("the direct session refused it: %v", err)
	}
	if _, err := checkGameVouch(p, "game.example:1791", now, nil, true); err == nil {
		t.Fatal("a relayed session started a game-bound release")
	}
}
