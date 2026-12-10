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
func checkGameVouch(p *Package, origin string, now time.Time) (string, error) {
	host, portText, err := net.SplitHostPort(origin)
	if err != nil {
		return "", fmt.Errorf("no game address to check the vouch against: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return "", fmt.Errorf("no game port to check the vouch against: %w", err)
	}
	res, err := VerifyOrigin(p, OriginCheck{Host: host, Port: port, Now: now})
	if err == ErrNotVouched {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("not run: %w", err)
	}
	if res.FirstContact {
		return "vouched by game:" + origin + " (first contact: the player's trust is asked before its code runs)", nil
	}
	return "vouched by game:" + origin, nil
}

// CheckVouch is the load-time check (L4, re-checked each time code is started): the installed release, read from its
// files, must still verify at the game address it was installed from. A release that did not come from a game passes.
func (m *Manager) CheckVouch(world, id string, now time.Time) (string, error) {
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
	return checkGameVouch(pkg, origin, now)
}
