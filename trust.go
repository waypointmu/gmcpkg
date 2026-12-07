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

// Add verifies an entry against the current root and remembers it.
func (rs Revocations) Add(c *Chain, o Object) error {
	if c == nil {
		return errors.New("no root is built in")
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
	var r Revocation
	if err := decode(o, &r); err != nil {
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
	CertNoRoot        CertificateReason = "no_root"         // there is no root to check against
	CertMalformed     CertificateReason = "malformed"       // not a certificate this can read
	CertUnknownRoot   CertificateReason = "unknown_root"    // not from a root version that is accepted
	CertBadSignature  CertificateReason = "bad_signature"   // altered, or signed by another root
	CertWrongKey      CertificateReason = "wrong_key"       // it is for another key
	CertNotSoleSigner CertificateReason = "not_sole_signer" // it grants something else
	CertNamespace     CertificateReason = "namespace"       // it does not cover the package id
	CertNotYetValid   CertificateReason = "not_yet_valid"
	CertExpired       CertificateReason = "expired"
	CertRevoked       CertificateReason = "revoked"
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

// verifySole checks that a certificate path makes public a sole signer for id at time now.
// listed says a currently valid repository vouches for the release, so an expired signer is
// still accepted (part V, section 4A).
func verifySole(c *Chain, revs Revocations, path []Object, public, id string, signedAt, now time.Time, listed bool) error {
	if c == nil {
		return certErr(CertNoRoot, "no root is built in")
	}
	if len(path) != 1 {
		return certErr(CertMalformed, "only a certificate issued directly by the root is supported")
	}
	var cert Certificate
	if err := decode(path[0], &cert); err != nil {
		return &CertificateError{CertMalformed, err}
	}
	root, ok := c.versions[cert.RootVersion]
	if cert.Issuer != "root" || !ok {
		return certErr(CertUnknownRoot, "certificate does not come from a known root version")
	}
	keys, err := root.keyMap()
	if err != nil {
		return err
	}
	if err := verifyThreshold("certificate", path[0], keys, root.Threshold); err != nil {
		return &CertificateError{CertBadSignature, err}
	}
	if cert.RootVersion < c.minCert() {
		return certErr(CertUnknownRoot, "certificates of root version %d are no longer accepted", cert.RootVersion)
	}
	_, keyID, err := ParsePublic(public)
	if err != nil {
		return err
	}
	if cert.Public != public || cert.KeyID != keyID {
		return certErr(CertWrongKey, "signer is not a sole signer: the certificate is for another key")
	}
	if cert.Role != "sole-signer" || !slices.Contains(cert.Scope.Attestations, "sole") {
		return certErr(CertNotSoleSigner, "signer is not a sole signer")
	}
	if !inScope(cert.Scope.Namespaces, id) {
		return certErr(CertNamespace, "signer may not sign %s", id)
	}
	from, err1 := parseTime(cert.ValidFrom)
	until, err2 := parseTime(cert.ValidUntil)
	rootFrom, err3 := parseTime(root.ValidFrom)
	rootUntil, err4 := parseTime(root.Expires)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return &CertificateError{CertMalformed, err}
	}
	if until.After(from.AddDate(1, 0, 0)) {
		return certErr(CertMalformed, "certificate lasts longer than one year")
	}
	if from.Before(rootFrom) || from.After(rootUntil) {
		return certErr(CertUnknownRoot, "certificate was not issued while its root version was valid")
	}
	if signedAt.Before(from) {
		return certErr(CertNotYetValid, "signed outside the certificate's validity: before %s", cert.ValidFrom)
	}
	if signedAt.After(until) {
		return certErr(CertExpired, "signed outside the certificate's validity: after %s", cert.ValidUntil)
	}
	if now.Before(from) {
		return certErr(CertNotYetValid, "certificate is not currently valid: starts %s", cert.ValidFrom)
	}
	if !listed && now.After(until) {
		return certErr(CertExpired, "certificate is not currently valid: expired %s", cert.ValidUntil)
	}
	if r, ok := revs[keyID]; ok {
		at, err := parseTime(r.Effective)
		if err != nil || r.Reason == "compromised" || !signedAt.Before(at) {
			return certErr(CertRevoked, "signer is revoked (%s)", r.Reason)
		}
	}
	return nil
}
