package gmcpkg

// Game-bound releases (part V, sections 3, 4 L4 and 5; open decision 11): a game's origin key certifies a staff key for
// listed host:port pairs, and the staff key vouches one release of one author key at some of them, in
// signatures/origin.json. The record binds: a host that finds it refuses the release's code anywhere else. It does not
// by itself give code the right to run (L4 is L2 plus the delegation); the player's trust in the game still decides.

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// OriginAttestation is the one attestation an origin staff key may grant.
	OriginAttestation = "origin-vouched"
	// OriginProof is the proof of an origin: a challenge over the game's own connection, and the origin key pinned on
	// first use (open decision 11, the recommended baseline).
	OriginProof   = "challenge+pin"
	maxOriginList = 16
	challengeSkew = 5 * time.Minute
	// LocalWildcard is the one wildcard address: any port on this computer, for a test certificate.
	LocalWildcard = "localhost:*"
	// OriginTestLabel is what a host shows for a binding made by a test certificate.
	OriginTestLabel = "test key (this computer only)"
	// testStaffDays is the longest a certificate holding LocalWildcard lasts.
	testStaffDays = 90
)

// OriginScope is what a staff key may vouch.
type OriginScope struct {
	Origins      []string `json:"origins"` // host:port pairs, each checked on its own
	Namespaces   []string `json:"namespaces"`
	Kinds        []string `json:"kinds"`
	Attestations []string `json:"attestations"`
}

// OriginRoot is a game's origin key, self-signed, for at most a year.
type OriginRoot struct {
	Record     string `json:"record"` // "origin-root"
	Format     int    `json:"format"`
	KeyID      string `json:"key_id"`
	Public     string `json:"public_key"`
	ValidFrom  string `json:"valid_from"`
	ValidUntil string `json:"valid_until"`
	// Previous and PreviousPublic name the key this one replaces; "previous_sig" is its signature over this record.
	Previous       string `json:"previous,omitempty"`
	PreviousPublic string `json:"previous_public_key,omitempty"`
}

type originStaff struct {
	Record     string      `json:"record"` // "origin-staff"
	Format     int         `json:"format"`
	KeyID      string      `json:"key_id"`
	Public     string      `json:"public_key"`
	Scope      OriginScope `json:"scope"`
	ValidFrom  string      `json:"valid_from"`
	ValidUntil string      `json:"valid_until"`
	Issuer     string      `json:"issuer"`
}

type originDelegation struct {
	Record     string      `json:"record"` // "origin"
	Format     int         `json:"format"`
	Scheme     string      `json:"scheme"`
	Manifest   string      `json:"manifest_sha256"`
	Subject    string      `json:"subject_key_id"` // the release's author key
	Scope      OriginScope `json:"scope"`
	SignedAt   string      `json:"signed_at"`
	ValidUntil string      `json:"valid_until"`
	Proof      struct {
		Method    string `json:"method"`
		CheckedAt string `json:"checked_at"`
	} `json:"proof"`
}

// OriginPair puts one "host:port" into the form pairs are compared in. Wildcards and ranges are refused, except
// LocalWildcard. A loopback address is refused unless allowed.
func OriginPair(s string, loopback bool) (string, error) {
	if strings.ToLower(strings.TrimSpace(s)) == LocalWildcard {
		if !loopback {
			return "", fmt.Errorf("origin %q is this computer: allow loopback explicitly", s)
		}
		return LocalWildcard, nil
	}
	h, p, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return "", fmt.Errorf("origin %q: want host:port", s)
	}
	port, err := strconv.Atoi(p)
	if err != nil || strconv.Itoa(port) != p {
		return "", fmt.Errorf("origin %q: bad port", s)
	}
	if strings.ContainsAny(h, "*?[]") && net.ParseIP(h) == nil {
		return "", fmt.Errorf("origin %q: no wildcards or ranges", s)
	}
	o, err := GameOrigin(h, port)
	if err != nil {
		return "", err
	}
	name := strings.TrimSuffix(strings.ToLower(h), ".")
	ip := net.ParseIP(name)
	if !loopback && (name == "localhost" || strings.HasSuffix(name, ".localhost") || ip != nil && ip.IsLoopback()) {
		return "", fmt.Errorf("origin %q is this computer: allow loopback explicitly, or use developer mode", s)
	}
	return o, nil
}

func originPairs(list []string, loopback bool) ([]string, error) {
	if len(list) == 0 || len(list) > maxOriginList {
		return nil, fmt.Errorf("list 1 to %d host:port pairs", maxOriginList)
	}
	var out []string
	for _, s := range list {
		o, err := OriginPair(s, loopback)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	slices.Sort(out)
	return out, testScope(out)
}

// loopbackPair reports whether a pair, in compared form, is this computer's own: localhost, 127.0.0.0/8 or ::1. A name
// that merely resolves to this computer is not.
func loopbackPair(pair string) bool {
	h, _, err := net.SplitHostPort(pair)
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}

// IsTestScope reports whether the addresses make a test certificate: one that holds LocalWildcard.
func IsTestScope(origins []string) bool { return slices.Contains(origins, LocalWildcard) }

// testScope refuses LocalWildcard beside any address that is not this computer's.
func testScope(origins []string) error {
	if !IsTestScope(origins) {
		return nil
	}
	for _, o := range origins {
		if o != LocalWildcard && !loopbackPair(o) {
			return fmt.Errorf("%s makes a test certificate: it cannot also name %s", LocalWildcard, o)
		}
	}
	return nil
}

// OriginCovered reports whether a list of addresses names pair: the pair itself, or LocalWildcard for a pair of this
// computer. The pair is the one connected to (through a relay, the one the relay recorded).
func OriginCovered(origins []string, pair string) bool {
	return slices.Contains(origins, pair) || IsTestScope(origins) && loopbackPair(pair)
}

func narrowerOrigins(child, parent []string) bool {
	return len(child) > 0 && !slices.ContainsFunc(child, func(s string) bool { return !OriginCovered(parent, s) })
}

// NewOriginRoot makes a game's origin record. previous, when set, is the key being replaced: it signs the new record,
// so a host that pinned it can follow the change.
func NewOriginRoot(k Key, from, until time.Time, previous *Key) (Object, error) {
	if !until.After(from) || until.After(from.AddDate(1, 0, 0)) {
		return nil, errors.New("an origin key lasts at most one year")
	}
	r := OriginRoot{Record: "origin-root", Format: 1, KeyID: k.ID(), Public: k.Public(), ValidFrom: stamp(from), ValidUntil: stamp(until)}
	if previous != nil {
		r.Previous, r.PreviousPublic = previous.ID(), previous.Public()
	}
	o, err := object(r)
	if err != nil {
		return nil, err
	}
	if err := k.signOne("origin-root", o); err != nil {
		return nil, err
	}
	if previous != nil {
		if o["previous_sig"], err = previous.signature("origin-rotation", rotationBody(o)); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func rotationBody(o Object) Object {
	c := Object{}
	for k, v := range o {
		if k != "sig" && k != "previous_sig" {
			c[k] = v
		}
	}
	return c
}

// previous_sig is outside the root's own signature, so both signatures are over the same members.
func rootBody(o Object) Object {
	c := Object{"sig": o["sig"]}
	for k, v := range rotationBody(o) {
		c[k] = v
	}
	return c
}

func openOriginRoot(o Object, now time.Time) (OriginRoot, error) {
	var r OriginRoot
	if err := decode(o, &r); err != nil || r.Record != "origin-root" || r.Format != 1 {
		return r, errors.New("not an origin record")
	}
	_, id, err := ParsePublic(r.Public)
	if err != nil || id != r.KeyID {
		return r, errors.New("origin record: key id does not match its key")
	}
	if err := verifyOne("origin-root", rootBody(o), r.Public); err != nil {
		return r, err
	}
	return r, liveBetween("origin key", r.ValidFrom, r.ValidUntil, 366*24*time.Hour, now)
}

func liveBetween(what, from, until string, longest time.Duration, now time.Time) error {
	f, err := parseTime(from)
	if err != nil {
		return fmt.Errorf("%s: bad time", what)
	}
	u, err := parseTime(until)
	if err != nil || !u.After(f) {
		return fmt.Errorf("%s: bad time", what)
	}
	if u.Sub(f) > longest {
		return fmt.Errorf("%s is valid for longer than the standard allows", what)
	}
	if now.Before(f) {
		return fmt.Errorf("%s is not valid yet", what)
	}
	if !now.Before(u) {
		return fmt.Errorf("%s expired on %s", what, until)
	}
	return nil
}

// CertifyOriginStaff has the origin key certify a staff key, for at most six months and within the origin key's life.
func CertifyOriginStaff(origin Key, root Object, subjectPublic string, scope OriginScope, loopback bool, from, until time.Time) (Object, error) {
	r, err := openOriginRoot(root, from)
	if err != nil {
		return nil, err
	}
	if r.KeyID != origin.ID() {
		return nil, errors.New("the origin record is for another key")
	}
	_, id, err := ParsePublic(subjectPublic)
	if err != nil {
		return nil, err
	}
	if id == origin.ID() {
		return nil, errors.New("the origin key never vouches releases; certify a separate staff key")
	}
	if scope.Origins, err = originPairs(scope.Origins, loopback); err != nil {
		return nil, err
	}
	if len(scope.Namespaces) == 0 || len(scope.Kinds) == 0 {
		return nil, errors.New("name the namespaces and the package kinds")
	}
	for _, n := range scope.Namespaces {
		if n == "*" || n == "*/*" || !strings.Contains(n, "/") {
			return nil, fmt.Errorf("bad namespace pattern %q", n)
		}
	}
	if slices.Contains(scope.Kinds, "extension") {
		return nil, errors.New("a game never vouches an extension")
	}
	scope.Attestations = []string{OriginAttestation}
	if end, err := parseTime(r.ValidUntil); err != nil || until.After(end) {
		until = end
	}
	// a test certificate is cut to its shorter life, as every staff key is cut to the origin key's
	if IsTestScope(scope.Origins) {
		if short := from.AddDate(0, 0, testStaffDays); until.After(short) {
			until = short
		}
	}
	if !until.After(from) || until.After(from.AddDate(0, 6, 0)) {
		return nil, errors.New("a staff key lasts at most six months")
	}
	o, err := object(originStaff{Record: "origin-staff", Format: 1, KeyID: id, Public: subjectPublic, Scope: scope,
		ValidFrom: stamp(from), ValidUntil: stamp(until), Issuer: origin.ID()})
	if err != nil {
		return nil, err
	}
	return o, origin.signOne("origin-staff", o)
}

func narrower(child, parent []string) bool {
	return len(child) > 0 && !slices.ContainsFunc(child, func(s string) bool { return !slices.Contains(parent, s) })
}

// VouchPackage adds signatures/origin.json to a signed archive: the staff key vouches this release, by its author key,
// at the listed pairs (all the staff key's own when none are given). Nothing else in the archive changes.
func VouchPackage(archive []byte, staff Key, staffCert, root Object, origins []string, now time.Time) ([]byte, error) {
	p, err := Open(archive)
	if err != nil {
		return nil, err
	}
	_, author, err := VerifyAuthor(p)
	if err != nil {
		return nil, fmt.Errorf("sign the release before vouching it: %w", err)
	}
	var c originStaff
	if err := decode(staffCert, &c); err != nil || c.Record != "origin-staff" {
		return nil, errors.New("not a staff certificate")
	}
	if c.KeyID != staff.ID() {
		return nil, errors.New("the staff certificate is for another key")
	}
	r, err := openOriginRoot(root, now)
	if err != nil {
		return nil, err
	}
	if err := verifyOne("origin-staff", staffCert, r.Public); err != nil {
		return nil, err
	}
	if err := liveBetween("staff key", c.ValidFrom, c.ValidUntil, 186*24*time.Hour, now); err != nil {
		return nil, err
	}
	scope := c.Scope
	if len(origins) > 0 {
		// the pairs were admitted when the staff key was certified; here they only narrow
		if scope.Origins, err = originPairs(origins, true); err != nil {
			return nil, err
		}
		if !narrowerOrigins(scope.Origins, c.Scope.Origins) {
			return nil, errors.New("the staff key is not certified for every one of those addresses")
		}
	}
	if !inScope(c.Scope.Namespaces, p.Manifest.ID) {
		return nil, fmt.Errorf("the staff key may not vouch %s", p.Manifest.ID)
	}
	if !slices.Contains(c.Scope.Kinds, p.Manifest.Kind) {
		return nil, fmt.Errorf("the staff key may not vouch a %s package", p.Manifest.Kind)
	}
	d := originDelegation{Record: "origin", Format: 1, Scheme: "ed25519", Manifest: p.SHA, Subject: author, Scope: scope,
		SignedAt: stamp(now), ValidUntil: c.ValidUntil}
	d.Proof.Method, d.Proof.CheckedAt = OriginProof, stamp(now)
	o, err := object(d)
	if err != nil {
		return nil, err
	}
	o["staff"], o["origin"] = staffCert, root
	if err := staff.signOne("origin", o); err != nil {
		return nil, err
	}
	return addRecord(archive, "origin", o)
}

// addRecord rewrites an archive with one more record under signatures/, keeping the manifest's own bytes.
func addRecord(archive []byte, name string, rec Object) ([]byte, error) {
	p, err := Open(archive) // the strict rules have passed before anything is read below
	if err != nil {
		return nil, err
	}
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	var mb []byte
	for _, f := range z.File {
		if f.Name != rules.ManifestFile {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		mb, err = io.ReadAll(io.LimitReader(r, int64(rules.Limits.Manifest)+1))
		r.Close()
		if err != nil {
			return nil, err
		}
	}
	p.Records[name] = rec
	return writeArchive(mb, p.Files, p.Records)
}

// RevokeOrigin has the origin key revoke a staff key, an author key it vouched, or itself.
func RevokeOrigin(origin Key, target, reason string, effective time.Time, startKnown bool) (Object, error) {
	o, err := object(Revocation{Target: target, TargetType: "origin", Reason: reason,
		Effective: stamp(effective), StartKnown: startKnown, Authorizer: origin.ID()})
	if err != nil {
		return nil, err
	}
	o["record"] = "origin-revocation"
	return o, origin.signOne("origin-revocation", o)
}

// OriginCheck is where a host is and what it already knows.
type OriginCheck struct {
	Host string
	Port int // the pair the host connected to (through a relay, the one the relay recorded), never anything the game says
	// Pinned is the origin key id the player's host keeps for this pair; empty on first contact.
	Pinned      string
	Revocations []Object
	Now         time.Time
}

// OriginResult is a release's binding to the connected game.
type OriginResult struct {
	Origin    string // the pair
	OriginKey string // pin this for the pair once the player trusts the game
	StaffKey  string
	// FirstContact: nothing is pinned yet, so the player's trust must be asked before the key counts.
	FirstContact bool
	// Test: the certificate is a test certificate; the host shows OriginTestLabel.
	Test bool
}

var (
	// ErrNotVouched: the release carries no origin record.
	ErrNotVouched = errors.New("the release is not bound to a game")
	// ErrWrongOrigin: the release is bound to other addresses. Its code does not run here.
	ErrWrongOrigin = errors.New("the release is not for this game address")
	// ErrOriginKeyChanged: another key than the pinned one, with no rotation from it.
	ErrOriginKeyChanged = errors.New("this game's origin key changed")
)

// VerifyOrigin checks a release's origin record against the connected pair. Any error but ErrNotVouched means the
// release's code must not run, whatever else vouches for it. A nil error says the binding holds; it is not, alone, a
// right to run code.
func VerifyOrigin(p *Package, o OriginCheck) (res OriginResult, err error) {
	rec, ok := p.Records["origin"]
	if !ok {
		return res, ErrNotVouched
	}
	if res.Origin, err = GameOrigin(o.Host, o.Port); err != nil {
		return res, err
	}
	_, author, err := VerifyAuthor(p)
	if err != nil {
		return res, err
	}
	rootObj, _ := rec["origin"].(Object)
	staffObj, _ := rec["staff"].(Object)
	if rootObj == nil || staffObj == nil {
		return res, errors.New("origin record: no chain")
	}
	r, err := openOriginRoot(rootObj, o.Now)
	if err != nil {
		return res, err
	}
	var c originStaff
	if err := decode(staffObj, &c); err != nil || c.Record != "origin-staff" || c.Format != 1 || c.Issuer != r.KeyID {
		return res, errors.New("origin record: bad staff certificate")
	}
	if err := verifyOne("origin-staff", staffObj, r.Public); err != nil {
		return res, err
	}
	if _, id, err := ParsePublic(c.Public); err != nil || id != c.KeyID || c.KeyID == r.KeyID {
		return res, errors.New("origin record: bad staff key")
	}
	longest := 186 * 24 * time.Hour
	if IsTestScope(c.Scope.Origins) {
		longest = testStaffDays * 24 * time.Hour
		if err := testScope(c.Scope.Origins); err != nil {
			return res, err
		}
	}
	if err := liveBetween("staff key", c.ValidFrom, c.ValidUntil, longest, o.Now); err != nil {
		return res, err
	}
	var d originDelegation
	if err := decode(rec, &d); err != nil || d.Record != "origin" || d.Format != 1 || d.Scheme != "ed25519" {
		return res, errors.New("origin record: unknown format")
	}
	if err := verifyOne("origin", rec, c.Public); err != nil {
		return res, err
	}
	until, e1 := parseTime(d.ValidUntil)
	end, e2 := parseTime(c.ValidUntil)
	if e1 != nil || e2 != nil || until.After(end) || !o.Now.Before(until) {
		return res, errors.New("the game's vouch for this release has expired")
	}
	switch {
	case d.Manifest != p.SHA:
		return res, errors.New("the game vouched another manifest")
	case d.Subject != author:
		return res, errors.New("the game vouched another author's key")
	case d.Proof.Method != OriginProof:
		return res, errors.New("origin record: unknown proof method")
	case testScope(d.Scope.Origins) != nil || !narrowerOrigins(d.Scope.Origins, c.Scope.Origins) || !narrower(d.Scope.Namespaces, c.Scope.Namespaces) || !narrower(d.Scope.Kinds, c.Scope.Kinds):
		return res, errors.New("the vouch goes beyond the staff key's scope")
	case !slices.Contains(d.Scope.Attestations, OriginAttestation) || !slices.Contains(c.Scope.Attestations, OriginAttestation):
		return res, errors.New("the vouch does not attest the origin")
	case !inScope(d.Scope.Namespaces, p.Manifest.ID) || !slices.Contains(d.Scope.Kinds, p.Manifest.Kind) || p.Manifest.Kind == "extension":
		return res, fmt.Errorf("the vouch does not cover %s", p.Manifest.ID)
	case !OriginCovered(d.Scope.Origins, res.Origin):
		return res, ErrWrongOrigin
	}
	for _, rv := range o.Revocations {
		var v Revocation
		if err := decode(rv, &v); err != nil || rv["record"] != "origin-revocation" {
			return res, errors.New("bad origin revocation")
		}
		// a revocation counts only from this game's own key
		if v.Authorizer != r.KeyID || verifyOne("origin-revocation", rv, r.Public) != nil {
			continue
		}
		if v.Target == c.KeyID || v.Target == author || v.Target == r.KeyID {
			return res, fmt.Errorf("a key of this vouch is revoked (%s)", v.Reason)
		}
	}
	res.OriginKey, res.StaffKey, res.Test = r.KeyID, c.KeyID, IsTestScope(c.Scope.Origins)
	switch o.Pinned {
	case r.KeyID:
	case "":
		res.FirstContact = true
	default:
		sig, _ := rootObj["previous_sig"].(string)
		pk, id, err := ParsePublic(r.PreviousPublic)
		if err != nil || id != o.Pinned || r.Previous != o.Pinned || check("origin-rotation", rotationBody(rootObj), pk, sig) != nil {
			return res, ErrOriginKeyChanged
		}
	}
	return res, nil
}

// NewOriginNonce is the client's fresh value for a challenge.
func NewOriginNonce() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// AnswerOriginChallenge is the game's proof that the server holds its origin key: a signature over the client's nonce,
// the pair and the time.
func AnswerOriginChallenge(origin Key, nonce, host string, port int, now time.Time) (Object, error) {
	pair, err := GameOrigin(host, port)
	if err != nil {
		return nil, err
	}
	if b, err := base64.StdEncoding.DecodeString(nonce); err != nil || len(b) != 32 {
		return nil, errors.New("the nonce must be 32 bytes, base64")
	}
	o := Object{"record": "origin-answer", "nonce": nonce, "origin": pair, "time": stamp(now), "key_id": origin.ID()}
	return o, origin.signOne("origin-challenge", o)
}

// CheckOriginAnswer verifies the answer against the origin record of a release, for the pair the host connected to.
func CheckOriginAnswer(answer, root Object, nonce, host string, port int, now time.Time) error {
	r, err := openOriginRoot(root, now)
	if err != nil {
		return err
	}
	pair, err := GameOrigin(host, port)
	if err != nil {
		return err
	}
	if answer["record"] != "origin-answer" || answer["nonce"] != nonce || answer["origin"] != pair || answer["key_id"] != r.KeyID {
		return errors.New("the answer is not for this challenge")
	}
	s, _ := answer["time"].(string)
	t, err := parseTime(s)
	if err != nil || t.Sub(now) > challengeSkew || now.Sub(t) > challengeSkew {
		return errors.New("the answer is stale")
	}
	return verifyOne("origin-challenge", answer, r.Public)
}
