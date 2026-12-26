package gmcpkg

// Signing apart from building, and the records of the trust contract: requests, notarizations, scans, audits and the
// one-time login code. A server or a browser builds the unsigned object, has its bytes signed wherever the key is,
// attaches the signature and verifies.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// The signature domains, for SigningBytes.
const (
	SigCertificate  = "certificate"
	SigRevocation   = "revocation"
	SigRequest      = "request"
	SigNotarization = "notarization"
	SigScan         = "scan"
	SigAudit        = "audit"
	SigConversion   = "conversion"
	SigBlock        = "block"
	SigTrustList    = "list"
	SigOriginProof  = "origin-proof"
	SigLogin        = "login"
)

// SigningBytes are the exact bytes an ed25519 key signs for an object of the given kind.
func SigningBytes(kind string, o Object) ([]byte, error) { return signingInput(kind, o) }

// Sign is the base64 signature of an object, without changing it.
func Sign(k Key, kind string, o Object) (string, error) { return k.signature(kind, o) }

// SignObject adds k's signature to the object's "sigs".
func SignObject(k Key, kind string, o Object) error { return k.signMany(kind, o) }

// EncodeSignature is the form of raw signature bytes (as WebCrypto gives them) that AttachSignature takes.
func EncodeSignature(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

// AttachSignature checks a signature made elsewhere and adds it to the object's "sigs".
func AttachSignature(kind string, o Object, public, signature string) (Object, error) {
	pk, id, err := ParsePublic(public)
	if err != nil {
		return nil, err
	}
	if err := check(kind, o, pk, signature); err != nil {
		return nil, err
	}
	sigs, _ := o["sigs"].([]any)
	o["sigs"] = append(sigs, Object{"key_id": id, "sig": signature})
	return o, nil
}

// selfSigned checks that o carries a good signature by public and nothing odd beside it.
func selfSigned(kind string, o Object, public string) error {
	pk, id, err := ParsePublic(public)
	if err != nil {
		return err
	}
	if err := signatureList(o); err != nil {
		return err
	}
	if err := verifyThreshold(kind, o, map[string]ed25519.PublicKey{id: pk}, 1); err != nil {
		return &CertificateError{CertBadSignature, err}
	}
	return nil
}

// CertRequest asks to be certified, signed by the applicant's own key.
type CertRequest struct {
	Format     int      `json:"format"`
	Kind       string   `json:"kind"` // the role asked for
	Public     string   `json:"public_key"`
	Namespaces []string `json:"namespaces"`
	Origins    []string `json:"origins"`
	Community  string   `json:"community"`
	Nonce      string   `json:"nonce"` // also what the connect screen proofs are over
	Expires    string   `json:"expires"`
}

// MaxRequestLife is the longest a request stays good.
const MaxRequestLife = 31 * day

var (
	communityName = regexp.MustCompile(`^[a-z0-9._-]{0,64}$`)
	sha256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (r CertRequest) check() error {
	if r.Format != 1 || r.Kind != RoleDevice && r.Kind != RoleWeb && !slices.Contains(rootRoles, r.Kind) {
		return errors.New("unknown request format or kind")
	}
	if _, _, err := ParsePublic(r.Public); err != nil {
		return err
	}
	for _, n := range r.Namespaces {
		if !goodPattern(n) {
			return fmt.Errorf("bad namespace pattern %q", n)
		}
	}
	if err := checkNamespaces(r.Kind, r.Namespaces); err != nil {
		return err
	}
	for _, o := range r.Origins {
		if pair, err := OriginPair(o, o == LocalWildcard); err != nil || pair != o {
			return fmt.Errorf("bad origin %q", o)
		}
	}
	if (r.Kind == RoleGame || r.Kind == RoleAuthor) && len(r.Namespaces) == 0 || r.Kind == RoleGame && len(r.Origins) == 0 {
		return errors.New("a game asks for names and addresses, an author for names")
	}
	// no personal data: a community is a short machine name
	if !communityName.MatchString(r.Community) {
		return errors.New("a community is named with lower-case letters, digits, dot, dash and underscore")
	}
	if b, err := hex.DecodeString(r.Nonce); err != nil || len(b) < 16 || len(b) > 64 {
		return errors.New("the nonce is 16 to 64 bytes, hex")
	}
	return nil
}

// NewRequest builds the unsigned request. An empty Nonce is made; an empty Expires is two weeks from now.
func NewRequest(r CertRequest, now time.Time) (Object, error) {
	r.Format = 1
	if r.Nonce == "" {
		b := make([]byte, 16)
		rand.Read(b)
		r.Nonce = hex.EncodeToString(b)
	}
	if r.Expires == "" {
		r.Expires = stamp(now.Add(14 * day))
	}
	r.Namespaces = append([]string{}, r.Namespaces...)
	r.Origins = append([]string{}, r.Origins...)
	if err := r.check(); err != nil {
		return nil, err
	}
	return object(r)
}

// VerifyRequest checks a signed request.
func VerifyRequest(o Object, now time.Time) (CertRequest, error) {
	var r CertRequest
	if err := only(o, "format", "kind", "public_key", "namespaces", "origins", "community", "nonce", "expires", "sigs"); err != nil {
		return r, err
	}
	if err := decode(o, &r); err != nil {
		return r, &CertificateError{CertMalformed, err}
	}
	if err := r.check(); err != nil {
		return r, &CertificateError{CertMalformed, err}
	}
	until, err := parseTime(r.Expires)
	if err != nil || !now.Before(until) || until.Sub(now) > MaxRequestLife {
		return r, certErr(CertExpired, "the request has expired, or lasts too long")
	}
	return r, selfSigned(SigRequest, o, r.Public)
}

// recordSigner checks a record signed by a certified key, carried with its path, at the time the record states.
func recordSigner(c *Chain, revs Revocations, role, kind string, o Object, when string, now time.Time) (Certificate, error) {
	at, err := parseTime(when)
	if err != nil || at.After(now.Add(clockSkew)) {
		return Certificate{}, certErr(CertMalformed, "a %s has a bad time", kind)
	}
	path := paths(o)
	if len(path) == 0 {
		return Certificate{}, certErr(CertMalformed, "a %s carries its signer's certificate", kind)
	}
	public, _ := path[0]["public_key"].(string)
	// an old record stays good after its signer's certificate ends
	res, err := VerifyPath(c, path, PathCheck{Roles: []string{role}, Public: public, SignedAt: at, Now: at, Revocations: revs})
	if err != nil {
		return Certificate{}, err
	}
	cert := res.Certificates[0]
	if r, ok := revs.lookup(cert.KeyID, nil); ok && (r.unknownStart() || !at.Before(r.from()) || r.Reason == ReasonDistrusted && !now.Before(r.from())) {
		return cert, certErr(CertRevoked, "the signer's key is revoked (%s)", r.Reason)
	}
	return cert, selfSigned(kind, o, public)
}

// Notarization says a notary checked a release. It never removes the player's prompt.
type Notarization struct {
	Format    int      `json:"format"`
	Manifest  string   `json:"manifest_sha256"`
	ID        string   `json:"id"`
	Version   string   `json:"version"`
	AuthorKey string   `json:"author_key"`
	Checked   []string `json:"checked"`
	Time      string   `json:"time"`
	// FirstSeen is from the trust list, when the record was read from one.
	FirstSeen time.Time `json:"-"`
}

// NewNotarization builds the unsigned record; notaryPath is the notary's certificate path.
func NewNotarization(n Notarization, notaryPath []Object) (Object, error) {
	n.Format = 1
	if !sha256Hex.MatchString(n.Manifest) || n.ID == "" || n.Version == "" || n.AuthorKey == "" || len(n.Checked) == 0 {
		return nil, errors.New("a notarization names the manifest, package, version, author key and what was checked")
	}
	o, err := object(n)
	if err != nil {
		return nil, err
	}
	o["path"] = objectList(notaryPath)
	return o, nil
}

// VerifyNotarization checks a notary's signature, certificate and the record's time.
func VerifyNotarization(c *Chain, revs Revocations, o Object, now time.Time) (Notarization, error) {
	var n Notarization
	if err := only(o, "format", "manifest_sha256", "id", "version", "author_key", "checked", "time", "path", "sigs"); err != nil {
		return n, err
	}
	if err := decode(o, &n); err != nil {
		return n, &CertificateError{CertMalformed, err}
	}
	if n.Format != 1 || !sha256Hex.MatchString(n.Manifest) {
		return n, certErr(CertMalformed, "bad notarization")
	}
	_, err := recordSigner(c, revs, RoleNotary, SigNotarization, o, n.Time, now)
	return n, err
}

// Verdicts of a scan or an audit. Only a pass counts, and any other verdict on a release cancels the passes.
const (
	VerdictPass = "pass"
	VerdictFail = "fail"
)

// Review is a scan or an audit of one release.
type Review struct {
	Format      int        `json:"format"`
	Manifest    string     `json:"manifest_sha256"`
	Verdict     string     `json:"verdict"`
	Languages   []string   `json:"languages"`
	Permissions []string   `json:"permissions"`
	Findings    []string   `json:"findings"`
	InputFlow   *InputFlow `json:"input_flow,omitempty"`
	Time        string     `json:"time"`
	Attests     string     `json:"-"` // scanned or audited
	KeyID       string     `json:"-"` // the signer
}

// InputFlow is what a scan found a package does with what the player types. It is information for the question the
// player is asked, never a verdict.
type InputFlow struct {
	UsedFor   []string `json:"used_for"`
	LeavesBy  []string `json:"leaves_by"`
	Certainty string   `json:"certainty"` // FlowTraced or FlowUnknown
}

// How sure a scan is of an InputFlow. Traced: every handler was followed and LeavesBy is all of it. Unknown: it
// could not be told, and an empty LeavesBy says nothing.
const (
	FlowTraced  = "traced"
	FlowUnknown = "unknown"
)

// inputFlow is the scans' word taken together: unknown if any of them is, and every way out any of them names. Nil
// if none says.
func inputFlow(reviews []Review) *InputFlow {
	var out *InputFlow
	for _, r := range reviews {
		f := r.InputFlow
		if f == nil {
			continue
		}
		if out == nil {
			out = &InputFlow{Certainty: FlowTraced}
		}
		if f.Certainty != FlowTraced {
			out.Certainty = FlowUnknown
		}
		out.UsedFor = union(out.UsedFor, f.UsedFor)
		out.LeavesBy = union(out.LeavesBy, f.LeavesBy)
	}
	return out
}

func union(a, b []string) []string {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	return a
}

// NewReview builds the unsigned record; path is the scanner's or reviewer's certificate path. Sign it with SigScan
// or SigAudit.
func NewReview(r Review, path []Object) (Object, error) {
	r.Format = 1
	if !sha256Hex.MatchString(r.Manifest) || r.Verdict != VerdictPass && r.Verdict != VerdictFail {
		return nil, errors.New("a review names the manifest and the verdict pass or fail")
	}
	r.Languages, r.Permissions, r.Findings = append([]string{}, r.Languages...), append([]string{}, r.Permissions...), append([]string{}, r.Findings...)
	o, err := object(r)
	if err != nil {
		return nil, err
	}
	o["path"] = objectList(path)
	return o, nil
}

// VerifyReview checks a scan (attests AttestScanned) or an audit (AttestAudited).
func VerifyReview(c *Chain, revs Revocations, attests string, o Object, now time.Time) (Review, error) {
	var r Review
	if err := only(o, "format", "manifest_sha256", "verdict", "languages", "permissions", "findings", "input_flow", "time", "path", "sigs"); err != nil {
		return r, err
	}
	if err := decode(o, &r); err != nil {
		return r, &CertificateError{CertMalformed, err}
	}
	if r.Format != 1 || !sha256Hex.MatchString(r.Manifest) || r.Verdict != VerdictPass && r.Verdict != VerdictFail {
		return r, certErr(CertMalformed, "bad scan or audit")
	}
	role, kind := RoleScanner, SigScan
	if attests == AttestAudited {
		role, kind = RoleReviewer, SigAudit
	}
	cert, err := recordSigner(c, revs, role, kind, o, r.Time, now)
	r.Attests, r.KeyID = attests, cert.KeyID
	return r, err
}

// LoginBody is what signing in with a key signs (trust contract, section 10): the site's one-time code and its public
// base URL, so an answer is good nowhere else. SigningBytes(SigLogin, LoginBody(..)) are the bytes.
func LoginBody(server, code string) (Object, error) {
	if server == "" || code == "" || len(code) > 256 {
		return nil, errors.New("a login names the server and its one-time code")
	}
	return Object{"code": code, "server": server}, nil
}

// NewLoginRequest is the body of POST /api/v1/login/key, from a signature made elsewhere over LoginBody.
func NewLoginRequest(server, code, public, signature string) (Object, error) {
	body, err := LoginBody(server, code)
	if err != nil {
		return nil, err
	}
	if body, err = AttachSignature(SigLogin, body, public, signature); err != nil {
		return nil, err
	}
	return Object{"public_key": public, "code": code, "sigs": body["sigs"]}, nil
}

// SignLogin is NewLoginRequest signed with a key held here.
func SignLogin(k Key, server, code string) (Object, error) {
	body, err := LoginBody(server, code)
	if err != nil {
		return nil, err
	}
	sig, err := Sign(k, SigLogin, body)
	if err != nil {
		return nil, err
	}
	return NewLoginRequest(server, code, k.Public(), sig)
}

// VerifyLogin checks a login request for the code this server gave out and returns the key id. The server sees to it
// that a code is used once and in time. A root key never signs in; chain, when given, refuses one.
func VerifyLogin(chain *Chain, o Object, server, code string) (string, error) {
	if err := only(o, "public_key", "code", "sigs"); err != nil {
		return "", err
	}
	public, _ := o["public_key"].(string)
	_, id, err := ParsePublic(public)
	if err != nil {
		return "", err
	}
	body, err := LoginBody(server, code)
	if err != nil {
		return "", err
	}
	if o["code"] != code {
		return "", certErr(CertBadSignature, "the answer is for another code")
	}
	if chain.IsRootKey(id) {
		return "", certErr(CertWrongKey, "a root key is never used to sign in")
	}
	body["sigs"] = o["sigs"]
	return id, selfSigned(SigLogin, body, public)
}
