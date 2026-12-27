package gmcpkg

// What the trust list means for one client: what it has accepted, what it remembers, and what about a release calls
// for asking the player.

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Standing is what Verify found about a release beyond its path.
type Standing struct {
	// Ask: even a release that runs without asking otherwise needs the player's yes.
	Ask bool `json:"ask,omitempty"`
	// ListExpired: there is no usable list in date, and approvals no longer remove the trust question.
	ListExpired bool `json:"list_expired,omitempty"`
	// ListMissing: there is no usable list at all.
	ListMissing bool `json:"list_missing,omitempty"`
	// GameApproved: the game's certificate, current and checked against the address connected to, approves the release.
	GameApproved bool `json:"game_approved,omitempty"`
	// Certified: the author's own certificate, current, covers the key that signed it.
	Certified bool     `json:"certified,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

// Standing is what the last Verify of the release found.
func (c *Client) Standing(p *Package) Standing { return c.standing[p.SHA] }

// LoadTrust verifies a trust.tar.zst and makes it the one the client goes by, unless it is older than one already
// accepted for this root or rewrites it. Its revocations are remembered either way.
func (c *Client) LoadTrust(bundle []byte) error {
	_, m := memoryOf(&c.State, c.Chain)
	t, err := OpenTrust(c.Chain, c.Revocations(), bundle, c.Now(), m.floor())
	if err != nil {
		return err
	}
	c.adopt(t)
	return nil
}

// trustView is the list to judge by: nil with no root. A client with no list for its root, or one older than it has
// accepted, goes on as with an expired list that shows nothing.
func (c *Client) trustView() *TrustSet {
	if c.Chain == nil {
		return nil
	}
	_, m := memoryOf(&c.State, c.Chain)
	if t := c.Trust; t != nil && (c.trustRoot == "" || c.trustRoot == c.Chain.ID()) && (m == nil || t.Sequence >= m.Sequence && !t.dropped(m.Revocations)) {
		return t
	}
	// the names it has seen held still hold
	absent := &TrustSet{absent: true}
	if m != nil {
		absent.Names = m.Names
	}
	return absent
}

// listProblem says why the list cannot be gone by: "" when it can.
func (c *Client) listProblem() string {
	t := c.trustView()
	switch {
	case t == nil || !t.Expired(c.Now()):
		return ""
	case !t.absent:
		return "the trust list has expired"
	case c.problem != "":
		return c.problem
	}
	if _, m := memoryOf(&c.State, c.Chain); m != nil && m.Sequence > 0 {
		return "the trust list accepted before is not to hand"
	}
	return "no trust list has been accepted"
}

// judge is what the list and the client's memory say about a release, given the path it verified on.
func (c *Client) judge(p *Package, src *Source, path Path, s *Standing) {
	// Without a list in date nothing runs on a certificate alone. A repository or game the player added by hand is
	// the player's own yes.
	certificate := path == Sole || path == Scanned || path == Audited || path == Approved
	if why := c.listProblem(); why != "" && certificate && (src == nil || !src.trusted) {
		s.Ask, s.ListExpired, s.ListMissing = true, true, c.trustView().absent
		s.Warnings = append(s.Warnings, p.Manifest.ID+": "+why+": it does not run without asking")
	}
	if _, m := memoryOf(&c.State, c.Chain); m != nil {
		for _, ns := range sortedKeys(m.NamesMoved) {
			if inScope([]string{ns}, p.Manifest.ID) {
				s.Ask = true
				s.Warnings = append(s.Warnings, fmt.Sprintf("the name %s has moved from the key %s to %s", ns, m.NamesMoved[ns], m.Names[ns]))
			}
		}
	}
}

// offerPath is the path for a release about to be planned: approvals do not count without a list in date.
func (c *Client) offerPath(p *Package, path Path) Path {
	if path == Approved && c.standing[p.SHA].ListExpired {
		return DataOnly
	}
	return path
}

// certified checks a release's author record that carries a certificate path.
func (c *Client) certified(p *Package, src *Source, rec Object, public, keyID string) (PathResult, error) {
	signed, err := parseTime(fmt.Sprint(rec["signed_at"]))
	if err != nil {
		return PathResult{}, err
	}
	m := p.Manifest
	trust := c.trustView()
	var seen time.Time
	if trust != nil {
		if n, ok := trust.Notarized[p.SHA]; ok && n.AuthorKey == keyID && n.ID == m.ID {
			seen = n.FirstSeen
		}
	}
	origin := ""
	if src != nil {
		origin, _ = strings.CutPrefix(src.pin, "game:")
	}
	res, err := VerifyPath(c.Chain, paths(rec), PathCheck{Roles: []string{RoleSole, RoleAuthor, RoleDelegate, RoleConverter}, Public: public, ID: m.ID, Origin: origin,
		Kind: m.Kind, Platforms: platformsOf(m), SignedAt: signed, Now: c.Now(), Release: true, Installed: c.installed, Present: c.present,
		Notarized: seen, Revocations: c.Revocations(), Trust: trust})
	if err == nil {
		if leaf := res.Certificates[0]; leaf.Role == RoleDelegate && !slices.Contains(leaf.Scope.Rights, RightPublish) {
			err = certErr(CertScope, "the delegate may not publish packages")
		}
	}
	return res, err
}

// gameApproval checks the certificate a game's package carries (signatures/game.json) against the address the
// package came from. It counts only for a game's offer, and only for the key of the package's origin record.
func (c *Client) gameApproval(p *Package, src *Source) (approved, lapsed bool, err error) {
	rec, has := p.Records["game"]
	if !has || c.Chain == nil || src == nil {
		return false, false, nil
	}
	origin, fromGame := strings.CutPrefix(src.pin, "game:")
	if !fromGame {
		return false, false, nil
	}
	if err := only(rec, "path"); err != nil {
		return false, false, err
	}
	path := paths(rec)
	if len(path) == 0 {
		return false, false, certErr(CertMalformed, "an empty game certificate path")
	}
	host, portText, err := net.SplitHostPort(origin)
	if err != nil {
		return false, false, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return false, false, err
	}
	// the release must be vouched by the key the certificate is for
	v, err := VerifyOrigin(p, OriginCheck{Host: host, Port: port, Known: c.Revocations(), Now: c.Now(), Present: c.present})
	if err != nil {
		return false, false, fmt.Errorf("the game certificate goes with the game's own origin record: %w", err)
	}
	public, _ := path[0]["public_key"].(string)
	if _, id, err := ParsePublic(public); err != nil || id != v.OriginKey {
		return false, false, certErr(CertWrongKey, "the game certificate is not for this game's origin key")
	}
	signed, err := parseTime(fmt.Sprint(p.Records["origin"]["signed_at"]))
	if err != nil {
		return false, false, err
	}
	trust := c.trustView()
	var seen time.Time
	if trust != nil {
		if n, ok := trust.Notarized[p.SHA]; ok && n.ID == p.Manifest.ID && n.AuthorKey == signerOf(p) {
			seen = n.FirstSeen
		}
	}
	m := p.Manifest
	res, err := VerifyPath(c.Chain, path, PathCheck{Roles: []string{RoleGame}, Public: public, ID: m.ID, Kind: m.Kind,
		Platforms: platformsOf(m), Origin: origin, SignedAt: signed, Now: c.Now(), Release: true, Installed: c.installed, Present: c.present,
		Notarized: seen, Revocations: c.Revocations(), Trust: trust})
	if err != nil {
		return false, false, err
	}
	return !res.Lapsed, res.Lapsed, nil
}

// VouchCertificate attaches a game's certificate path to one of its packages.
func VouchCertificate(archive []byte, path []Object) ([]byte, error) {
	return addRecord(archive, "game", Object{"path": objectList(path)})
}

func platformsOf(m Manifest) (out []string) {
	for _, t := range m.Targets {
		out = append(out, t.Platform)
	}
	return out
}

// withdrawals marks the releases a repository's revocations.json takes back. It never revokes a key: that is done
// under trust/ only.
func (s *Source) withdrawals(list Object) {
	entries, _ := list["entries"].([]any)
	reasons := map[string]string{}
	for _, e := range entries {
		if o, ok := e.(Object); ok && o["target_type"] == "release" {
			target, _ := o["target"].(string)
			reasons[target], _ = o["reason"].(string)
		}
	}
	for _, releases := range s.releases {
		for i := range releases {
			if why, ok := reasons[releases[i].Manifest]; ok {
				releases[i].Yanked, releases[i].Reason = true, why
			}
		}
	}
}
