// SPDX-License-Identifier: GPL-3.0-or-later

package gmcpkg

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// checkGameVouch is the install-time check of a game's release (L4). A release with no origin record is not game-bound
// and passes unchanged. A game-bound release must verify at the address the client connected to; anything else
// refuses it. The returned text is what the player is shown ("" when nothing is vouched).
func checkGameVouch(p *Package, origin string, now time.Time, pins OriginPins, relayed bool) (string, error) {
	if relayed {
		// Through a relay the address the client connected to is the relay's, not the game's: a loopback relay would
		// otherwise satisfy localhost:* for a remote game. The relay does not yet give the game's recorded address, so a
		// game-bound release is refused through one (fail closed).
		if _, bound := p.Records["origin"]; bound {
			return "", fmt.Errorf("not run through a relay: the relay does not give this game's address (a game-bound release needs a direct connection)")
		}
		return "", nil
	}
	host, portText, err := net.SplitHostPort(origin)
	if err != nil {
		return "", fmt.Errorf("no game address to check the vouch against: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return "", fmt.Errorf("no game port to check the vouch against: %w", err)
	}
	pinned := ""
	if pins != nil {
		pinned = pins.Pin(origin)
	}
	res, err := VerifyOrigin(p, OriginCheck{Host: host, Port: port, Pinned: pinned, Now: now})
	if err == ErrNotVouched {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("not run: %w", err)
	}
	// first contact pins the origin key; a rotation the pinned key signed moves the pin to the new key
	if pins != nil && res.OriginKey != pinned {
		if err := pins.SetPin(origin, res.OriginKey); err != nil {
			return "", fmt.Errorf("the game's origin key could not be pinned: %w", err)
		}
	}
	if res.Test {
		// a test certificate (localhost:*) is shown as one, for this computer only
		return "vouched by game:" + origin + ", " + OriginTestLabel, nil
	}
	if res.FirstContact {
		return "vouched by game:" + origin + " (first contact: the player's trust is asked before its code runs)", nil
	}
	return "vouched by game:" + origin, nil
}

// CheckVouch is the load-time check (L4, re-checked each time code is started): the installed release, read from its
// files, must still verify at the game address it was installed from. A release that did not come from a game passes.
// relayed says the session that starts it is a relay's: a game-bound release does not start through one, even when it
// was installed over a direct connection.
func (m *Manager) CheckVouch(world, id string, now time.Time, relayed bool) (string, error) {
	rec, err := m.Get(world, id)
	if err != nil {
		return "", err
	}
	origin, ok := strings.CutPrefix(rec.Origin, "game:")
	if !ok {
		return "", nil
	}
	pkg, _, err := m.stored(&rec)
	if err != nil {
		return "", err
	}
	return checkGameVouch(pkg, origin, now, m.cfg.Pins, relayed)
}

// OriginPins is the client's store of the origin key each game address was first seen with.
type OriginPins interface {
	// Pin is the key id pinned for a host:port, or "" when none is.
	Pin(origin string) string
	// SetPin records the key id for a host:port.
	SetPin(origin, keyID string) error
}
