package gmcpkg

// The tool-release record: a signature over the SHA256SUMS of a release of the gmcpkg tool itself (document 12,
// section 8). It is its own record type, with its own signing input, so a signature made for a package or a
// repository can never be taken for one over a binary, and the other way round.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ToolRelease is what a verified tool-release record says.
type ToolRelease struct {
	ID         string   `json:"id"`
	Version    string   `json:"version"`
	Sequence   int      `json:"sequence"`
	Platforms  []string `json:"platforms"`
	SumsSHA256 string   `json:"sums_sha256"`
	KeyID      string   `json:"key_id"`
	SignedAt   string   `json:"signed_at"`
	CertUntil  string   `json:"certificate_valid_until"`
}

// Codes of a failed tool-release check, stable for scripts.
const (
	ToolBadRecord      = "bad_record"
	ToolBadSignature   = "bad_signature"
	ToolSumsMismatch   = "sums_mismatch"
	ToolWrongID        = "wrong_id"
	ToolRollback       = "rollback"
	ToolNotCertified   = "not_certified"
	ToolRevoked        = "revoked"
	ToolExpired        = "expired"
	ToolNeedRevocation = "revocations_required"
)

// ToolError carries one of the codes above.
type ToolError struct {
	Code string
	Err  error
}

func (e *ToolError) Error() string { return e.Err.Error() }
func (e *ToolError) Unwrap() error { return e.Err }

func toolErr(code, format string, a ...any) error { return &ToolError{code, fmt.Errorf(format, a...)} }

// SignToolRelease signs the SHA256SUMS bytes. cert is the sole-signer certificate the root issued for this key.
// When chain is given the certificate is checked first, by the rules a verifier applies, so CI never signs with a
// certificate that would be refused. The key is read from a file by the caller; nothing here prompts.
func SignToolRelease(k Key, cert Object, parents []Object, chain *Chain, id, version string, sequence int, platforms []string, sums []byte, now time.Time) (Object, error) {
	now = now.UTC().Truncate(time.Second)
	if id == "" || sequence < 1 || len(sums) == 0 {
		return nil, errors.New("a tool release needs an id, a sequence of 1 or more, and the SHA256SUMS")
	}
	if _, ok := parseVersion(version); !ok {
		return nil, fmt.Errorf("%q is not a version", version)
	}
	if chain != nil {
		if err := CheckPath(chain, nil, append([]Object{cert}, parents...), k.Public(), id, now); err != nil {
			return nil, err
		}
	}
	plats := slices.Clone(platforms)
	slices.Sort(plats)
	list := make([]any, len(plats))
	for i, p := range plats {
		list[i] = p
	}
	rec := Object{"record": "tool-release", "scheme": "ed25519", "key_id": k.ID(), "public_key": k.Public(),
		"id": id, "version": version, "sequence": json.Number(strconv.Itoa(sequence)), "platforms": list, "sums_sha256": Hash(sums),
		"signed_at": stamp(now), "path": pathOf(cert, parents)}
	return rec, k.signOne("tool-release", rec)
}

// ToolVerify says what a verifier requires.
type ToolVerify struct {
	Chain       *Chain
	Revocations Revocations
	Now         time.Time
	ID          string // the id the record must be for (it must lie inside the certificate's scope)
	MinSequence int    // the highest sequence seen before; a lower one is a rollback
	MinVersion  string // the version seen before; a lower one is a downgrade
}

// VerifyToolRelease checks the record against the SHA256SUMS bytes: the record's own signature, the certificate path to
// the root (scope, validity, revocation), the id, the sums hash and the anti-rollback numbers. A failure is a *ToolError.
func VerifyToolRelease(rec Object, sums []byte, o ToolVerify) (ToolRelease, error) {
	if rec["record"] != "tool-release" {
		return ToolRelease{}, toolErr(ToolBadRecord, "not a tool-release record")
	}
	var r struct {
		ToolRelease
		Public string `json:"public_key"`
		Path   []Object
	}
	if err := decode(rec, &r.ToolRelease); err != nil {
		return ToolRelease{}, toolErr(ToolBadRecord, "%v", err)
	}
	r.Public, _ = rec["public_key"].(string)
	for _, p := range paths(rec) {
		r.Path = append(r.Path, p)
	}
	_, keyID, err := ParsePublic(r.Public)
	if err != nil || keyID != r.KeyID {
		return ToolRelease{}, toolErr(ToolBadRecord, "the key id is not the key's")
	}
	if err := verifyOne("tool-release", rec, r.Public); err != nil {
		return ToolRelease{}, toolErr(ToolBadSignature, "%v", err)
	}
	if o.ID != "" && r.ID != o.ID {
		return ToolRelease{}, toolErr(ToolWrongID, "the record is for %s, not %s", r.ID, o.ID)
	}
	if Hash(sums) != r.SumsSHA256 {
		return ToolRelease{}, toolErr(ToolSumsMismatch, "SHA256SUMS is not the file the record signed")
	}
	signed, err := parseTime(r.SignedAt)
	if err != nil {
		return ToolRelease{}, toolErr(ToolBadRecord, "signed_at: %v", err)
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	if err := verifySole(o.Chain, o.Revocations, r.Path, r.Public, r.ID, signed, now, false); err != nil {
		var ce *CertificateError
		code := ToolNotCertified
		if errors.As(err, &ce) {
			switch ce.Reason {
			case CertRevoked:
				code = ToolRevoked
			case CertExpired:
				code = ToolExpired
			}
		}
		return ToolRelease{}, &ToolError{code, err}
	}
	if r.Sequence < 1 || r.Sequence < o.MinSequence {
		return ToolRelease{}, toolErr(ToolRollback, "sequence %d is lower than the %d already seen", r.Sequence, o.MinSequence)
	}
	if o.MinVersion != "" && newer(o.MinVersion, r.Version) {
		return ToolRelease{}, toolErr(ToolRollback, "version %s is lower than the %s already seen", r.Version, o.MinVersion)
	}
	if len(r.Path) == 1 {
		var c Certificate
		if decode(r.Path[0], &c) == nil {
			r.CertUntil = c.ValidUntil
		}
	}
	return r.ToolRelease, nil
}

// RevocationsURL is the optional, root-controlled address of a revocation list (document 12, section 3), "" when the
// root names none.
func (c *Chain) RevocationsURL() string {
	if c == nil {
		return ""
	}
	return c.latest.RevURL
}

// RevocationList is a verified revocations.json.
type RevocationList struct {
	Sequence int
	Entries  int
}

// AddRevocationList verifies and remembers every entry of a revocations.json against the root chain. An entry this
// root cannot verify is an error here (a tool update fails closed), not silently ignored.
func (rs Revocations) AddRevocationList(c *Chain, b []byte) (RevocationList, error) {
	o, err := Parse(b)
	if err != nil {
		return RevocationList{}, err
	}
	var l RevocationList
	if n, ok := o["sequence"].(json.Number); ok {
		v, _ := n.Int64()
		l.Sequence = int(v)
	} else if f, ok := o["sequence"].(float64); ok {
		l.Sequence = int(f)
	}
	list, _ := o["entries"].([]any)
	for _, e := range list {
		eo, ok := e.(Object)
		if !ok {
			return RevocationList{}, errors.New("bad revocation entry")
		}
		if err := rs.Add(c, eo); err != nil {
			return RevocationList{}, fmt.Errorf("a revocation entry does not verify: %w", err)
		}
		l.Entries++
	}
	return l, nil
}

// FetchRevocationList reads the root's revocation list over https (no other scheme, no redirect to another host).
func FetchRevocationList(ctx context.Context, address string) ([]byte, error) {
	u, err := checkHTTPS(address)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" || !strings.EqualFold(r.URL.Hostname(), u.Hostname()) {
			return errors.New("refused a redirect")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u.Redacted(), res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20+1))
	if err != nil || len(b) > 4<<20 {
		return nil, fmt.Errorf("%s: unreadable or over 4 MiB", u.Redacted())
	}
	return b, nil
}

// CertifySoleScope is CertifySole with the whole scope given: the namespaces, the attestations (which must include
// "sole" for this role), and optionally the kinds. until may be at most one year after from.
func CertifySoleScope(root Key, rootVersion int, subjectPublic string, scope Scope, from, until time.Time) (Object, error) {
	if !slices.Contains(scope.Attestations, "sole") {
		return nil, errors.New("a sole-signer certificate carries the attestation \"sole\"")
	}
	if len(scope.Namespaces) == 0 {
		return nil, errors.New("a certificate with no namespaces certifies nothing")
	}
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
	if !until.After(from) {
		return nil, errors.New("the certificate ends before it starts")
	}
	o, err := object(Certificate{Format: 1, KeyID: id, Public: subjectPublic, Role: "sole-signer", Scope: scope,
		ValidFrom: stamp(from), ValidUntil: stamp(until), Issuer: "root", RootVersion: rootVersion})
	if err != nil {
		return nil, err
	}
	return o, root.signMany("certificate", o)
}

// AddRevocationFiles adds each file's entries: a revocations.json (with "entries") or a single signed entry.
func (rs Revocations) AddRevocationFiles(c *Chain, files [][]byte) error {
	for _, b := range files {
		o, err := Parse(b)
		if err != nil {
			return err
		}
		if _, ok := o["entries"]; ok {
			if _, err := rs.AddRevocationList(c, b); err != nil {
				return err
			}
			continue
		}
		if err := rs.Add(c, o); err != nil {
			return err
		}
	}
	return nil
}
