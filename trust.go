package gmcpkg

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"
)

type rootKey struct {
	ID     string `json:"key_id"`
	Public string `json:"public_key"`
	Status string `json:"status,omitempty"`
}

const rootFormat = 2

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
	if err := errors.Join(opt.check(1), checkReserved(reserved)); err != nil {
		return nil, err
	}
	o, err := object(Root{Format: rootFormat, Version: 1, Bootstrap: true, Threshold: 1,
		Keys:      []rootKey{{ID: k.ID(), Public: k.Public()}},
		ValidFrom: stamp(from), Expires: stamp(expires), Reserved: reserved,
		RevURL: opt.RevocationsURL, MinCert: opt.MinCertificateRootVersion})
	if err != nil {
		return nil, err
	}
	return o, k.signMany("root", o)
}

// NextRoot makes the following root version, signed by old and next. With old equal to next it is a renewal and every
// holder stays; otherwise next takes old's place and the other holders stay.
func NextRoot(prev Object, old, next Key, reserved []string, from, expires time.Time) (Object, error) {
	return NextRootWith(prev, old, next, reserved, from, expires, RootOptions{})
}

// NextRootWith is NextRoot with the optional members; an empty one is carried over from prev.
func NextRootWith(prev Object, old, next Key, reserved []string, from, expires time.Time, opt RootOptions) (Object, error) {
	var p Root
	if err := decode(prev, &p); err != nil {
		return nil, err
	}
	keys, signers := p.Keys, []Key{old}
	if next.ID() != old.ID() {
		signers = append(signers, next)
		added := rootKey{ID: next.ID(), Public: next.Public()}
		if i := p.holder(old.ID()); i < 0 {
			keys = []rootKey{added} // VerifyChain refuses it: old does not hold the root
		} else {
			keys = slices.DeleteFunc(slices.Clone(p.Keys), func(k rootKey) bool { return k.ID == next.ID() })
			keys[slices.IndexFunc(keys, func(k rootKey) bool { return k.ID == old.ID() })] = added
		}
	}
	return nextRoot(prev, p, keys, signers, reserved, from, expires, opt)
}

// AddRootHolder makes the next root version with one more holder, signed by a holder. Any one holder signs for the
// root alone (the threshold stays 1).
func AddRootHolder(prev Object, signer Key, newPublic string, from, expires time.Time, opt RootOptions) (Object, error) {
	p, err := heldBy(prev, signer)
	if err != nil {
		return nil, err
	}
	_, id, err := ParsePublic(newPublic)
	if err != nil {
		return nil, err
	}
	if p.holder(id) >= 0 || slices.ContainsFunc(p.Keys, func(k rootKey) bool { return k.ID == id }) {
		return nil, errors.New("that key is already a root holder")
	}
	keys := append(slices.Clone(p.Keys), rootKey{ID: id, Public: newPublic})
	return nextRoot(prev, p, keys, []Key{signer}, p.Reserved, from, expires, opt)
}

// RemoveRootHolder makes the next root version without the holder id, signed by a holder that stays. What the removed
// key signed under earlier versions still counts, and it can still sign under them until they expire unless
// MinCertificateRootVersion refuses them.
func RemoveRootHolder(prev Object, signer Key, id string, from, expires time.Time, opt RootOptions) (Object, error) {
	p, err := heldBy(prev, signer)
	if err != nil {
		return nil, err
	}
	i := p.holder(id)
	switch {
	case i < 0:
		return nil, errors.New("that key is not a root holder")
	case !slices.ContainsFunc(p.Keys, func(k rootKey) bool { return k.ID != id && k.Status != "standby" }):
		return nil, errors.New("the last root holder cannot be removed")
	case signer.ID() == id:
		return nil, errors.New("sign with a holder that stays")
	}
	keys := slices.Delete(slices.Clone(p.Keys), i, i+1)
	return nextRoot(prev, p, keys, []Key{signer}, p.Reserved, from, expires, opt)
}

// holder is the index of a holder that signs (not on standby), or -1.
func (r Root) holder(id string) int {
	return slices.IndexFunc(r.Keys, func(k rootKey) bool { return k.ID == id && k.Status != "standby" })
}

func heldBy(prev Object, signer Key) (Root, error) {
	var p Root
	if err := decode(prev, &p); err != nil {
		return p, err
	}
	if p.holder(signer.ID()) < 0 {
		return p, errors.New("this key is not a current root holder")
	}
	return p, nil
}

func nextRoot(prev Object, p Root, keys []rootKey, signers []Key, reserved []string, from, expires time.Time, opt RootOptions) (Object, error) {
	if p.Threshold > 1 {
		return nil, errors.New("a root that needs more than one signature cannot be made here")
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
	if err := errors.Join(opt.check(p.Version+1), checkReserved(reserved)); err != nil {
		return nil, err
	}
	o, err := object(Root{Format: rootFormat, Version: p.Version + 1, Bootstrap: true, Threshold: 1, Keys: keys,
		ValidFrom: stamp(from), Expires: stamp(expires), Previous: h, Reserved: reserved,
		RevURL: opt.RevocationsURL, MinCert: opt.MinCertificateRootVersion})
	if err != nil {
		return nil, err
	}
	for _, k := range signers {
		if err := k.signMany("root", o); err != nil {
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

func checkReserved(patterns []string) error {
	for _, p := range patterns {
		if !goodPattern(p) {
			return fmt.Errorf("bad reserved name %q", p)
		}
	}
	return nil
}

// Chain is a verified run of root versions starting at the one built into a host.
type Chain struct {
	versions map[int]Root
	latest   Root
	ids      []string // the canonical hash of each version, oldest first
}

// ID names the root this chain starts from; trust lists are remembered under it.
func (c *Chain) ID() string {
	if c == nil || len(c.ids) == 0 {
		return ""
	}
	return c.ids[0]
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
		if r.Format != rootFormat {
			return nil, errors.New("unknown root format")
		}
		if err := checkReserved(r.Reserved); err != nil {
			return nil, err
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
		h, err := CanonicalHash(o)
		if err != nil {
			return nil, err
		}
		c.ids = append(c.ids, h)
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
// IsRootKey reports whether a key is a root key of any version.
func (c *Chain) IsRootKey(id string) bool {
	if c == nil {
		return false
	}
	for _, root := range c.versions {
		if slices.ContainsFunc(root.Keys, func(k rootKey) bool { return k.ID == id }) {
			return true
		}
	}
	return false
}

// Reserved reports whether an id is in a reserved name.
func (c *Chain) Reserved(id string) bool { return c != nil && inScope(c.latest.Reserved, id) }
