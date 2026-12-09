package gmcpkg

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type rootKey struct {
	ID     string `json:"key_id"`
	Public string `json:"public_key"`
	Status string `json:"status,omitempty"`
}

// Root is a root version (document 12, section 3).
type Root struct {
	Format    int       `json:"format"`
	Version   int       `json:"version"`
	Bootstrap bool      `json:"bootstrap"`
	Threshold int       `json:"threshold"`
	Keys      []rootKey `json:"keys"`
	ValidFrom string    `json:"valid_from"`
	Expires   string    `json:"expires"`
	Previous  string    `json:"previous_sha256,omitempty"`
	Reserved  []string  `json:"reserved_namespaces"`
	RevURL    string    `json:"revocations_url,omitempty"`
	// MinCert refuses certificates naming an earlier root version (document 12, section 4).
	MinCert int `json:"min_certificate_root_version,omitempty"`
}

// RootOptions are the members a root version may carry beyond its keys.
type RootOptions struct {
	RevocationsURL            string
	MinCertificateRootVersion int
}

func (r Root) keyMap() (map[string]ed25519.PublicKey, error) {
	m := map[string]ed25519.PublicKey{}
	for _, k := range r.Keys {
		if k.Status == "standby" {
			continue
		}
		pk, id, err := ParsePublic(k.Public)
		if err != nil || id != k.ID {
			return nil, errors.New("root key does not match its id")
		}
		m[id] = pk
	}
	return m, nil
}

// NewBootstrapRoot makes root version 1 with one holder (part V, section 15).
func NewBootstrapRoot(k Key, reserved []string, from, expires time.Time) (Object, error) {
	return NewBootstrapRootWith(k, reserved, from, expires, RootOptions{})
}

// NewBootstrapRootWith is NewBootstrapRoot with the optional members.
func NewBootstrapRootWith(k Key, reserved []string, from, expires time.Time, opt RootOptions) (Object, error) {
	if err := opt.check(1); err != nil {
		return nil, err
	}
	o, err := object(Root{Format: 1, Version: 1, Bootstrap: true, Threshold: 1,
		Keys:      []rootKey{{ID: k.ID(), Public: k.Public()}},
		ValidFrom: stamp(from), Expires: stamp(expires), Reserved: reserved,
		RevURL: opt.RevocationsURL, MinCert: opt.MinCertificateRootVersion})
	if err != nil {
		return nil, err
	}
	return o, k.signMany("root", o)
}

// NextRoot makes the following root version, signed by the current holder and the new one.
// Adding holders later is the same record with more keys and a higher threshold.
func NextRoot(prev Object, old, next Key, reserved []string, from, expires time.Time) (Object, error) {
	return NextRootWith(prev, old, next, reserved, from, expires, RootOptions{})
}

// NextRootWith is NextRoot with the optional members; an empty one is carried over from prev.
func NextRootWith(prev Object, old, next Key, reserved []string, from, expires time.Time, opt RootOptions) (Object, error) {
	var p Root
	if err := decode(prev, &p); err != nil {
		return nil, err
	}
	h, err := CanonicalHash(prev)
	if err != nil {
		return nil, err
	}
	if opt.RevocationsURL == "" {
		opt.RevocationsURL = p.RevURL
	}
	if opt.MinCertificateRootVersion == 0 {
		opt.MinCertificateRootVersion = p.MinCert
	}
	if err := opt.check(p.Version + 1); err != nil {
		return nil, err
	}
	o, err := object(Root{Format: 1, Version: p.Version + 1, Bootstrap: true, Threshold: 1,
		Keys:      []rootKey{{ID: next.ID(), Public: next.Public()}},
		ValidFrom: stamp(from), Expires: stamp(expires), Previous: h, Reserved: reserved,
		RevURL: opt.RevocationsURL, MinCert: opt.MinCertificateRootVersion})
	if err != nil {
		return nil, err
	}
	if err := old.signMany("root", o); err != nil {
		return nil, err
	}
	if next.ID() != old.ID() {
		if err := next.signMany("root", o); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func (o RootOptions) check(version int) error {
	if o.RevocationsURL != "" {
		if _, err := checkHTTPS(o.RevocationsURL); err != nil {
			return err
		}
	}
	if o.MinCertificateRootVersion < 0 || o.MinCertificateRootVersion > version {
		return errors.New("min_certificate_root_version cannot be later than this root version")
	}
	return nil
}

// Chain is a verified run of root versions starting at the one built into a host.
type Chain struct {
	versions map[int]Root
	latest   Root
}

// VerifyChain checks the built-in root and each later version in order.
func VerifyChain(builtIn Object, later ...Object) (*Chain, error) {
	c := &Chain{versions: map[int]Root{}}
	prev := builtIn
	for i, o := range append([]Object{builtIn}, later...) {
		var r Root
		if err := decode(o, &r); err != nil {
			return nil, err
		}
		if r.Format != 1 {
			return nil, errors.New("unknown root format")
		}
		keys, err := r.keyMap()
		if err != nil {
			return nil, err
		}
		if err := verifyThreshold("root", o, keys, r.Threshold); err != nil {
			return nil, err
		}
		if i > 0 {
			h, err := CanonicalHash(prev)
			if err != nil {
				return nil, err
			}
			if r.Version != c.latest.Version+1 || r.Previous != h {
				return nil, errors.New("root chain is broken")
			}
			oldKeys, err := c.latest.keyMap()
			if err != nil {
				return nil, err
			}
			if err := verifyThreshold("root", o, oldKeys, c.latest.Threshold); err != nil {
				return nil, fmt.Errorf("previous holders: %w", err)
			}
		}
		c.versions[r.Version], c.latest, prev = r, r, o
	}
	return c, nil
}

// minCert is the lowest root version a certificate may name. Once set by any version it is
// not lowered by a later one.
func (c *Chain) minCert() int {
	n := 0
	for _, r := range c.versions {
		n = max(n, r.MinCert)
	}
	return n
}

// Reserved reports whether an id belongs to a namespace an untrusted source may not use.
func (c *Chain) Reserved(id string) bool { return c != nil && inScope(c.latest.Reserved, id) }

// Scope is what a certificate allows.
type Scope struct {
	Namespaces   []string `json:"namespaces"`
	Attestations []string `json:"attestations"`
	Kinds        []string `json:"kinds,omitempty"`
}

// Certificate grants a key a scope (document 12, section 4).
type Certificate struct {
	Format      int    `json:"format"`
	KeyID       string `json:"key_id"`
	Public      string `json:"public_key"`
	Role        string `json:"role"`
	Scope       Scope  `json:"scope"`
	ValidFrom   string `json:"valid_from"`
	ValidUntil  string `json:"valid_until"`
	Issuer      string `json:"issuer"`
	RootVersion int    `json:"root_version,omitempty"`
}

// CertifySole has the root grant a key the right to publish alone (part V, section 4A).
func CertifySole(root Key, rootVersion int, subjectPublic string, namespaces []string, from, until time.Time) (Object, error) {
	_, id, err := ParsePublic(subjectPublic)
	if err != nil {
		return nil, err
	}
	if id == root.ID() {
		return nil, errors.New("the root key never signs releases; certify a separate everyday key")
	}
	if until.After(from.AddDate(1, 0, 0)) {
		return nil, errors.New("a sole-signer certificate lasts at most one year")
	}
	o, err := object(Certificate{Format: 1, KeyID: id, Public: subjectPublic, Role: "sole-signer",
		Scope:     Scope{Namespaces: namespaces, Attestations: []string{"sole"}},
		ValidFrom: stamp(from), ValidUntil: stamp(until), Issuer: "root", RootVersion: rootVersion})
	if err != nil {
		return nil, err
	}
	return o, root.signMany("certificate", o)
}

// inScope matches an id against "ns/*" or full-id patterns.
func inScope(patterns []string, id string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		if ns, ok := strings.CutSuffix(p, "/*"); ok {
			return strings.HasPrefix(id, ns+"/")
		}
		return p == id
	})
}

// Revocation is one signed entry (document 12, section 6).
type Revocation struct {
	Target     string `json:"target"`
	TargetType string `json:"target_type"`
	Reason     string `json:"reason"`
	Effective  string `json:"effective_time"`
	StartKnown bool   `json:"start_known"`
	Authorizer string `json:"authorizer"`
}

// Revoke has the root revoke a key.
func Revoke(root Key, target, reason string, effective time.Time, startKnown bool) (Object, error) {
	o, err := object(Revocation{Target: target, TargetType: "certificate", Reason: reason,
		Effective: stamp(effective), StartKnown: startKnown, Authorizer: "root"})
	if err != nil {
		return nil, err
	}
	return o, root.signMany("revocation", o)
}

// Revocations is the set a host has verified. Entries are only ever added.
type Revocations map[string]Revocation

// Add verifies an entry and remembers it. An entry by the root is checked against the root chain; one by an
// intermediate carries that intermediate's path, which is checked down to the root, and it only ever applies to
// certificates below that intermediate.
func (rs Revocations) Add(c *Chain, o Object) error {
	if c == nil {
		return errors.New("no root is built in")
	}
	var r Revocation
	if err := decode(o, &r); err != nil {
		return err
	}
	if r.Authorizer != "" && r.Authorizer != "root" {
		path := paths(Object{"path": o["authorizer_path"]})
		certs, err := walkChain(c, path)
		if err != nil {
			return fmt.Errorf("the revocation's issuer: %w", err)
		}
		ic := certs[0]
		if ic.KeyID != r.Authorizer || ic.Role != "intermediate" {
			return errors.New("the revocation is not by an intermediate's own key")
		}
		pk, _, err := ParsePublic(ic.Public)
		if err != nil {
			return err
		}
		if err := verifyThreshold("revocation", o, map[string]ed25519.PublicKey{ic.KeyID: pk}, 1); err != nil {
			return err
		}
		key := r.Target + "@" + r.Authorizer
		if old, ok := rs[key]; !ok || stronger(r, old) {
			rs[key] = r
		}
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
		err = verifyThreshold("revocation", o, keys, root.Threshold)
	}
	if err != nil {
		return err
	}
	if old, ok := rs[r.Target]; !ok || stronger(r, old) {
		rs[r.Target] = r
	}
	return nil
}

// stronger reports whether a takes away more than b: a later entry never weakens an earlier
// one, so "compromised" stays, and otherwise the earlier effective time wins.
func stronger(a, b Revocation) bool {
	x, y := a.Reason == "compromised", b.Reason == "compromised"
	if x != y {
		return x
	}
	return a.Effective < b.Effective
}

// CertificateReason says why a certificate does not serve.
type CertificateReason string

// The reasons in a CertificateError.
const (
	CertNoRoot          CertificateReason = "no_root"         // there is no root to check against
	CertMalformed       CertificateReason = "malformed"       // not a certificate this can read
	CertUnknownRoot     CertificateReason = "unknown_root"    // not from a root version that is accepted
	CertBadSignature    CertificateReason = "bad_signature"   // altered, or signed by another root
	CertWrongKey        CertificateReason = "wrong_key"       // it is for another key
	CertNotSoleSigner   CertificateReason = "not_sole_signer" // it grants something else
	CertNamespace       CertificateReason = "namespace"       // it does not cover the package id
	CertNotYetValid     CertificateReason = "not_yet_valid"
	CertExpired         CertificateReason = "expired"
	CertRevoked         CertificateReason = "revoked"
	CertNotIntermediate CertificateReason = "not_intermediate" // a certificate was issued by a key that is not an intermediate
	CertScope           CertificateReason = "scope"            // a certificate is wider than its issuer, or outlives it
)

// CertificateError is why CheckCertificate, or the verification of a sole-signed record,
// refused a certificate.
type CertificateError struct {
	Reason CertificateReason
	Err    error
}

func (e *CertificateError) Error() string { return e.Err.Error() }
func (e *CertificateError) Unwrap() error { return e.Err }

func certErr(r CertificateReason, format string, a ...any) error {
	return &CertificateError{r, fmt.Errorf(format, a...)}
}

// CheckCertificate reports whether cert lets the key public sole-sign the package id at now,
// by the same rules a client applies. public is Key.Public or KeyFileInfo.Public, so no
// passphrase is needed. revs may be nil. A refusal is a *CertificateError.
func CheckCertificate(chain *Chain, revs Revocations, cert Object, public, id string, now time.Time) error {
	now = now.UTC().Truncate(time.Second) // as packing records the time
	return verifySole(chain, revs, []Object{cert}, public, id, now, now, false)
}

// MaxChain is the most certificates in a path: an intermediate the root issued, and at most two certificates below it
// (document 05, section 5.1, rule 3).
const MaxChain = 3

// patternCovered says whether a namespace pattern (or id) is inside what a parent scope allows.
func patternCovered(p string, parent []string) bool {
	for _, q := range parent {
		if q == p {
			return true
		}
		if ns, ok := strings.CutSuffix(q, "/*"); ok && strings.HasPrefix(p, ns+"/") {
			return true
		}
	}
	return false
}

// scopeNarrows reports whether child is a subset of parent (document 05, section 5.1, rule 1).
func scopeNarrows(child, parent Scope) error {
	for _, ns := range child.Namespaces {
		if !patternCovered(ns, parent.Namespaces) {
			return fmt.Errorf("the scope %q is not inside the issuer's scope", ns)
		}
	}
	for _, a := range child.Attestations {
		if !slices.Contains(parent.Attestations, a) {
			return fmt.Errorf("the attestation %q is not one the issuer holds", a)
		}
	}
	if len(parent.Kinds) > 0 {
		if len(child.Kinds) == 0 {
			return errors.New("the issuer is limited to some kinds; the certificate must be too")
		}
		for _, k := range child.Kinds {
			if !slices.Contains(parent.Kinds, k) {
				return fmt.Errorf("the kind %q is not inside the issuer's kinds", k)
			}
		}
	}
	return nil
}

// lookup finds the revocation that applies to a certificate's key: the root's, or one by an issuer above it in the path.
func (rs Revocations) lookup(keyID string, ancestors []string) (Revocation, bool) {
	if r, ok := rs[keyID]; ok {
		return r, true
	}
	for _, a := range ancestors {
		if r, ok := rs[keyID+"@"+a]; ok {
			return r, true
		}
	}
	return Revocation{}, false
}

// walkChain checks the certificates of a path from the one the root issued down to the first: signatures, who issued
// what, roles, that scope only narrows, that each lies inside its issuer's validity, the depth cap and the one-year
// limit. It does not look at time or revocation. The returned certificates are in the order of path (own first).
func walkChain(c *Chain, path []Object) ([]Certificate, error) {
	if c == nil {
		return nil, certErr(CertNoRoot, "no root is built in")
	}
	if len(path) == 0 || len(path) > MaxChain {
		return nil, certErr(CertMalformed, "a certificate path holds 1 to %d certificates", MaxChain)
	}
	certs := make([]Certificate, len(path))
	for i, p := range path {
		if err := decode(p, &certs[i]); err != nil {
			return nil, &CertificateError{CertMalformed, err}
		}
	}
	top := len(certs) - 1
	rc := certs[top]
	root, ok := c.versions[rc.RootVersion]
	if rc.Issuer != "root" || !ok {
		return nil, certErr(CertUnknownRoot, "the certificate does not come from a known root version")
	}
	keys, err := root.keyMap()
	if err != nil {
		return nil, err
	}
	if err := verifyThreshold("certificate", path[top], keys, root.Threshold); err != nil {
		return nil, &CertificateError{CertBadSignature, err}
	}
	if rc.RootVersion < c.minCert() {
		return nil, certErr(CertUnknownRoot, "certificates of root version %d are no longer accepted", rc.RootVersion)
	}
	rootFrom, err1 := parseTime(root.ValidFrom)
	rootUntil, err2 := parseTime(root.Expires)
	if err := errors.Join(err1, err2); err != nil {
		return nil, &CertificateError{CertMalformed, err}
	}
	for i, cert := range certs {
		from, e1 := parseTime(cert.ValidFrom)
		until, e2 := parseTime(cert.ValidUntil)
		if err := errors.Join(e1, e2); err != nil {
			return nil, &CertificateError{CertMalformed, err}
		}
		if until.After(from.AddDate(1, 0, 0)) {
			return nil, certErr(CertMalformed, "a certificate lasts longer than one year")
		}
		if i == top {
			if from.Before(rootFrom) || from.After(rootUntil) {
				return nil, certErr(CertUnknownRoot, "the certificate was not issued while its root version was valid")
			}
			continue
		}
		parent := certs[i+1]
		if cert.Issuer != parent.KeyID {
			return nil, certErr(CertMalformed, "a certificate is not issued by the one above it")
		}
		if parent.Role != "intermediate" {
			return nil, certErr(CertNotIntermediate, "only an intermediate issues certificates")
		}
		pk, _, err := ParsePublic(parent.Public)
		if err != nil {
			return nil, &CertificateError{CertMalformed, err}
		}
		if err := verifyThreshold("certificate", path[i], map[string]ed25519.PublicKey{parent.KeyID: pk}, 1); err != nil {
			return nil, &CertificateError{CertBadSignature, err}
		}
		if err := scopeNarrows(cert.Scope, parent.Scope); err != nil {
			return nil, &CertificateError{CertScope, err}
		}
		pfrom, _ := parseTime(parent.ValidFrom)
		puntil, _ := parseTime(parent.ValidUntil)
		if from.Before(pfrom) || until.After(puntil) {
			return nil, certErr(CertScope, "a certificate must lie inside its issuer's validity")
		}
		if cert.Role == "intermediate" && len(certs)-i >= MaxChain {
			return nil, certErr(CertMalformed, "the path is too deep for another intermediate")
		}
	}
	return certs, nil
}

// verifySole checks that a certificate path makes public a sole signer for id at time now. The path runs from the
// signer's own certificate up to the one the root issued; a path of one is the usual case.
// listed says a currently valid repository vouches for the release, so an expired signer is
// still accepted (part V, section 4A).
func verifySole(c *Chain, revs Revocations, path []Object, public, id string, signedAt, now time.Time, listed bool) error {
	return verifyLeaf(c, revs, path, public, id, signedAt, now, listed, "sole-signer")
}

// verifyLeaf is verifySole for a leaf of either role: a sole signer, or an intermediate.
func verifyLeaf(c *Chain, revs Revocations, path []Object, public, id string, signedAt, now time.Time, listed bool, wantRole string) error {
	certs, err := walkChain(c, path)
	if err != nil {
		return err
	}
	leaf := certs[0]
	_, keyID, err := ParsePublic(public)
	if err != nil {
		return err
	}
	if leaf.Public != public || leaf.KeyID != keyID {
		return certErr(CertWrongKey, "signer is not a sole signer: the certificate is for another key")
	}
	if wantRole == "intermediate" {
		if leaf.Role != "intermediate" {
			return certErr(CertNotIntermediate, "the key is not an intermediate")
		}
	} else if leaf.Role != "sole-signer" || !slices.Contains(leaf.Scope.Attestations, "sole") {
		return certErr(CertNotSoleSigner, "signer is not a sole signer")
	}
	if !inScope(leaf.Scope.Namespaces, id) {
		return certErr(CertNamespace, "signer may not sign %s", id)
	}
	for i, cert := range certs {
		from, _ := parseTime(cert.ValidFrom)
		until, _ := parseTime(cert.ValidUntil)
		if i == 0 {
			if signedAt.Before(from) {
				return certErr(CertNotYetValid, "signed outside the certificate's validity: before %s", cert.ValidFrom)
			}
			if signedAt.After(until) {
				return certErr(CertExpired, "signed outside the certificate's validity: after %s", cert.ValidUntil)
			}
		}
		if now.Before(from) {
			return certErr(CertNotYetValid, "a certificate is not currently valid: starts %s", cert.ValidFrom)
		}
		if !listed && now.After(until) {
			return certErr(CertExpired, "a certificate is not currently valid: expired %s", cert.ValidUntil)
		}
		var above []string
		for _, a := range certs[i+1:] {
			above = append(above, a.KeyID)
		}
		if r, ok := revs.lookup(cert.KeyID, above); ok {
			at, err := parseTime(r.Effective)
			if err != nil || r.Reason == "compromised" || !signedAt.Before(at) {
				return certErr(CertRevoked, "a certificate in the path is revoked (%s)", r.Reason)
			}
		}
	}
	return nil
}

// CheckIntermediate reports whether path makes public a currently valid intermediate that may issue for id.
func CheckIntermediate(chain *Chain, revs Revocations, path []Object, public, id string, now time.Time) error {
	now = now.UTC().Truncate(time.Second)
	return verifyLeaf(chain, revs, path, public, id, now, now, false, "intermediate")
}

// CheckPath is CheckCertificate for a path: cert, then its issuers, up to the one the root issued.
func CheckPath(chain *Chain, revs Revocations, path []Object, public, id string, now time.Time) error {
	now = now.UTC().Truncate(time.Second)
	return verifySole(chain, revs, path, public, id, now, now, false)
}

// CertifyIntermediate has the root certify a key that may itself issue certificates inside scope (document 05,
// section 3). Include the attestation "sole" in the scope for an intermediate that may issue sole signers.
func CertifyIntermediate(root Key, rootVersion int, subjectPublic string, scope Scope, from, until time.Time) (Object, error) {
	if len(scope.Namespaces) == 0 {
		return nil, errors.New("an intermediate with no namespaces certifies nothing")
	}
	_, id, err := ParsePublic(subjectPublic)
	if err != nil {
		return nil, err
	}
	if id == root.ID() {
		return nil, errors.New("the root key never issues through itself; certify a separate key")
	}
	if until.After(from.AddDate(1, 0, 0)) || !until.After(from) {
		return nil, errors.New("a certificate lasts from 1 day to one year")
	}
	o, err := object(Certificate{Format: 1, KeyID: id, Public: subjectPublic, Role: "intermediate", Scope: scope,
		ValidFrom: stamp(from), ValidUntil: stamp(until), Issuer: "root", RootVersion: rootVersion})
	if err != nil {
		return nil, err
	}
	return o, root.signMany("certificate", o)
}

// CertifyUnder has an intermediate issue a certificate below its own. issuerPath is the intermediate's own path (its
// certificate first). role is "sole-signer" or "intermediate". The scope must lie inside the issuer's, and so must the
// validity.
func CertifyUnder(issuer Key, issuerPath []Object, role, subjectPublic string, scope Scope, from, until time.Time) (Object, error) {
	if len(issuerPath) == 0 {
		return nil, errors.New("the issuer's certificate path is needed")
	}
	var ic Certificate
	if err := decode(issuerPath[0], &ic); err != nil {
		return nil, err
	}
	if ic.KeyID != issuer.ID() || ic.Role != "intermediate" {
		return nil, errors.New("only an intermediate's own key can issue certificates")
	}
	if role != "sole-signer" && role != "intermediate" {
		return nil, errors.New("the role is sole-signer or intermediate")
	}
	if len(issuerPath)+1 > MaxChain || role == "intermediate" && len(issuerPath)+1 >= MaxChain {
		return nil, errors.New("the path is too deep for that")
	}
	if role == "sole-signer" && !slices.Contains(scope.Attestations, "sole") {
		return nil, errors.New("a sole-signer certificate carries the attestation \"sole\"")
	}
	if err := scopeNarrows(scope, ic.Scope); err != nil {
		return nil, err
	}
	pfrom, _ := parseTime(ic.ValidFrom)
	puntil, _ := parseTime(ic.ValidUntil)
	if from.Before(pfrom) || until.After(puntil) {
		return nil, fmt.Errorf("the certificate must end by %s, when the issuer's does", ic.ValidUntil)
	}
	if until.After(from.AddDate(1, 0, 0)) || !until.After(from) {
		return nil, errors.New("a certificate lasts from 1 day to one year")
	}
	_, id, err := ParsePublic(subjectPublic)
	if err != nil {
		return nil, err
	}
	if id == issuer.ID() {
		return nil, errors.New("a key does not certify itself")
	}
	o, err := object(Certificate{Format: 1, KeyID: id, Public: subjectPublic, Role: role, Scope: scope,
		ValidFrom: stamp(from), ValidUntil: stamp(until), Issuer: issuer.ID()})
	if err != nil {
		return nil, err
	}
	return o, issuer.signMany("certificate", o)
}

// RevokeUnder has an intermediate revoke a certificate below its own (document 05, section 7.7). The entry carries the
// issuer's path, so a host can check the issuer without a fetch.
func RevokeUnder(issuer Key, issuerPath []Object, target, reason string, effective time.Time, startKnown bool) (Object, error) {
	if len(issuerPath) == 0 {
		return nil, errors.New("the issuer's certificate path is needed")
	}
	path := make([]any, len(issuerPath))
	for i, p := range issuerPath {
		path[i] = p
	}
	o, err := object(Revocation{Target: target, TargetType: "certificate", Reason: reason,
		Effective: stamp(effective), StartKnown: startKnown, Authorizer: issuer.ID()})
	if err != nil {
		return nil, err
	}
	o["authorizer_path"] = path
	return o, issuer.signMany("revocation", o)
}
