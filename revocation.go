package gmcpkg

// Revocation (trust contract, sections 4 and 8). The authorizer is the root or any certificate above the target in
// its path. A revoked key's certificate is refused from the effective time and what it signed before stands, unless
// the key was distrusted, or compromised with nobody knowing since when.

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The reasons a revocation may give; no other is made or accepted. Rotated, expired and retired keep what was signed
// earlier and stop nothing that is installed.
const (
	ReasonRotated     = "rotated"
	ReasonExpired     = "expired"
	ReasonRetired     = "retired"
	ReasonCompromised = "compromised"
	// ReasonDistrusted refuses everything below the certificate from the effective time, earlier signatures too.
	ReasonDistrusted = "distrusted"
)

func checkReason(reason string) error {
	switch reason {
	case ReasonRotated, ReasonExpired, ReasonRetired, ReasonCompromised, ReasonDistrusted:
		return nil
	}
	return fmt.Errorf("unknown revocation reason %q: want rotated, expired, retired, compromised or distrusted", reason)
}

// Revocation is one signed entry.
type Revocation struct {
	Target     string `json:"target"`
	TargetType string `json:"target_type"`
	Reason     string `json:"reason"`
	Effective  string `json:"effective_time"`
	StartKnown bool   `json:"start_known"`
	Authorizer string `json:"authorizer"`
}

// unknownStart reports that nothing the key ever signed can be relied on.
func (r Revocation) unknownStart() bool { return r.Reason == ReasonCompromised && !r.StartKnown }

// stopsInstalled reports a revocation that reaches releases already installed.
func (r Revocation) stopsInstalled() bool {
	return r.Reason == ReasonCompromised || r.Reason == ReasonDistrusted
}

// from is the effective time; an unreadable one is the beginning of time.
func (r Revocation) from() time.Time {
	t, err := parseTime(r.Effective)
	if err != nil {
		return time.Time{}
	}
	return t
}

// NewRevocation builds an unsigned revocation. authorizerPath is the authorizer's own certificate and each one above
// it; empty means the root. Sign it with SignObject(key, SigRevocation, o) or AttachSignature.
func NewRevocation(target, reason string, effective time.Time, startKnown bool, authorizerPath []Object) (Object, error) {
	if target == "" || reason == "" {
		return nil, errors.New("a revocation names a target key and a reason")
	}
	if err := checkReason(reason); err != nil {
		return nil, err
	}
	r := Revocation{Target: target, TargetType: "certificate", Reason: reason, Effective: stamp(effective),
		StartKnown: startKnown, Authorizer: "root"}
	if len(authorizerPath) > 0 {
		var c Certificate
		if err := decode(authorizerPath[0], &c); err != nil {
			return nil, err
		}
		r.Authorizer = c.KeyID
	}
	o, err := object(r)
	if err != nil {
		return nil, err
	}
	if len(authorizerPath) > 0 {
		o["authorizer_path"] = objectList(authorizerPath)
	}
	return o, nil
}

func objectList(path []Object) []any {
	out := make([]any, len(path))
	for i, p := range path {
		out[i] = p
	}
	return out
}

// Revoke has the root revoke a key.
func Revoke(root Key, target, reason string, effective time.Time, startKnown bool) (Object, error) {
	o, err := NewRevocation(target, reason, effective, startKnown, nil)
	if err != nil {
		return nil, err
	}
	return o, root.signMany(SigRevocation, o)
}

// RevokeUnder has a certified key revoke one below its own. The entry carries the issuer's path, so a host can check
// the issuer without a fetch.
func RevokeUnder(issuer Key, issuerPath []Object, target, reason string, effective time.Time, startKnown bool) (Object, error) {
	if len(issuerPath) == 0 {
		return nil, errors.New("the issuer's certificate path is needed")
	}
	o, err := NewRevocation(target, reason, effective, startKnown, issuerPath)
	if err != nil {
		return nil, err
	}
	return o, issuer.signMany(SigRevocation, o)
}

// Revocations is the set a host has verified. Entries are only ever added. The key is the target for the root's
// entries, target@authorizer for another certificate's, and origin:target@authorizer for a game's own.
type Revocations map[string]Revocation

// Add verifies an entry and remembers it. An entry by the root is checked against the root chain; one by a certified
// key carries that key's path, which is checked down to the root, and it only ever applies below that key. A game's
// origin revocation carries the origin key it is signed with.
func (rs Revocations) Add(c *Chain, o Object) error {
	var r Revocation
	if err := decode(o, &r); err != nil {
		return err
	}
	if err := checkReason(r.Reason); err != nil {
		return err
	}
	if o["record"] == "origin-revocation" {
		public, _ := o["authorizer_public_key"].(string)
		if _, id, err := ParsePublic(public); err != nil || id != r.Authorizer || r.Target == "" {
			return errors.New("a game's revocation carries the key that signed it")
		}
		if err := verifyOne("origin-revocation", o, public); err != nil {
			return err
		}
		rs.merge("origin:"+r.Target+"@"+r.Authorizer, r)
		return nil
	}
	if c == nil {
		return errors.New("no root is built in")
	}
	if r.Target == "" || r.TargetType != "certificate" {
		return errors.New("not a certificate revocation")
	}
	if r.Authorizer != "" && r.Authorizer != "root" {
		certs, err := signedPath(c, paths(Object{"path": o["authorizer_path"]}))
		if err != nil {
			return fmt.Errorf("the revocation's issuer: %w", err)
		}
		ic := certs[0]
		if ic.KeyID != r.Authorizer {
			return errors.New("the revocation is not by the key of the path it carries")
		}
		pk, _, err := ParsePublic(ic.Public)
		if err != nil {
			return err
		}
		if err := verifyThreshold(SigRevocation, o, map[string]ed25519.PublicKey{ic.KeyID: pk}, 1); err != nil {
			return err
		}
		rs.merge(r.Target+"@"+r.Authorizer, r)
		return nil
	}
	// An entry signed before a root rotation must still count on a new host, so any version of
	// the chain may have signed it. A revocation only ever takes trust away.
	err := errors.New("revocation is not signed by the root")
	for v := c.latest.Version; v > 0 && err != nil; v-- {
		root, ok := c.versions[v]
		if !ok {
			continue
		}
		keys, kerr := root.keyMap()
		if kerr != nil {
			return kerr
		}
		err = verifyThreshold(SigRevocation, o, keys, root.Threshold)
	}
	if err != nil {
		return err
	}
	rs.merge(r.Target, r)
	return nil
}

func (rs Revocations) merge(key string, r Revocation) {
	if old, ok := rs[key]; ok {
		r = combine(old, r)
	}
	rs[key] = r
}

// combine is the entry that takes away everything either of two does: a later entry never weakens an earlier one.
func combine(a, b Revocation) Revocation {
	out := a
	if b.Reason == ReasonDistrusted || b.Reason == ReasonCompromised && a.Reason != ReasonDistrusted {
		out.Reason = b.Reason
	}
	if b.from().Before(a.from()) {
		out.Effective = b.Effective
	}
	out.StartKnown = !a.unknownStart() && !b.unknownStart() && (a.StartKnown || b.StartKnown)
	return out
}

// lookup is what revokes a key, by the root or by one of the keys above it in its path.
func (rs Revocations) lookup(keyID string, ancestors []string) (out Revocation, found bool) {
	keys := []string{keyID}
	for _, a := range ancestors {
		keys = append(keys, keyID+"@"+a)
	}
	for _, k := range keys {
		if r, ok := rs[k]; ok {
			if found {
				r = combine(out, r)
			}
			out, found = r, true
		}
	}
	return out, found
}

// originRevoked refuses a game-bound release one of whose keys is revoked: by the game itself, by the root, or, where
// the trust list shows the game's certificate, by a key above it.
func originRevoked(p *Package, rs Revocations, t *TrustSet, present bool) error {
	rec, ok := p.Records["origin"]
	if !ok || len(rs) == 0 {
		return nil
	}
	member := func(o any, name string) string {
		m, _ := o.(Object)
		s, _ := m[name].(string)
		return s
	}
	game := member(rec["origin"], "key_id")
	author, _ := p.Records["author"]["key_id"].(string)
	keys := slices.DeleteFunc([]string{game, member(rec["staff"], "key_id"), author}, func(s string) bool { return s == "" })
	for _, k := range keys {
		r, found := rs["origin:"+k+"@"+game]
		// the author's own entry under the root is dated, and is judged with the author's signature
		if !found && k != author {
			r, found = rs[k]
		}
		if !found && k == game && t != nil {
			r, found = t.revokedAbove(k, rs)
		}
		if found && (!present || r.stopsInstalled()) {
			return certErr(CertRevoked, "a key of this game's vouch is revoked (%s)", r.Reason)
		}
	}
	return nil
}
