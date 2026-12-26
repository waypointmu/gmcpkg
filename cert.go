package gmcpkg

// Trust format 2: certificates, roles and paths (trust contract, sections 1 to 3, 8 and 9). A path runs from a key's
// own certificate up to the one the root issued.

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Roles.
const (
	RoleIntermediate = "intermediate"
	RoleStaff        = "staff"
	RoleDevice       = "device"
	RoleGame         = "game"
	RoleAuthor       = "author"
	RoleSole         = "sole-signer"
	RoleNotary       = "notary"
	RoleList         = "list"
	RoleScanner      = "scanner"
	RoleReviewer     = "reviewer"
	RoleRepository   = "repository"
	// RoleDelegate is a short-lived key handed to an agent or a job (trust contract, section 9). It publishes or
	// signs for the key that certified it, and never certifies, approves, revokes or signs lists.
	RoleDelegate = "delegate"
	// RoleWeb is a community's short-lived key kept, encrypted, where a website can use it (trust contract, section
	// 11). It approves and certifies what people use, never a community or another web key, and what it signed stays
	// good after it ends. Only a community certifies one.
	RoleWeb       = "web"
	RoleConverter = "converter"
)

// Rights. An empty list of rights grants none.
const (
	RightIssue          = "issue"
	RightApproveGames   = "approve-games"
	RightApproveAuthors = "approve-authors"
	RightPublish        = "publish"
	RightSignList       = "sign-list"
	RightSignRepo       = "sign-repo"
	RightSignRelease    = "sign-release" // releases of the tool itself
	// RightBlock is blocking converted packages (document XIX). The root gives it to the community that runs the
	// converter, which may pass it to its web key and to no staff or device key.
	RightBlock = "block"
)

// Attestations.
const (
	AttestSole      = "sole"
	AttestNotarized = "notarized"
	AttestScanned   = "scanned"
	AttestAudited   = "audited"
)

const (
	// CertificateFormat is the only certificate format read.
	CertificateFormat = 2
	// MaxChain is the most certificates in a path: intermediate, staff, device and the certified key. A delegate at
	// the end of a path does not count, nor does a web key, which stands in for its community.
	MaxChain  = 4
	clockSkew = 5 * time.Minute
	day       = 24 * time.Hour
	testDays  = 90 // the longest a test certificate for localhost:* lasts
	webDays   = 90 // the longest a web key lasts
	// DefaultDelegateDays is how long a delegation lasts unless asked otherwise; MaxDays(RoleDelegate) the most.
	DefaultDelegateDays = 30
)

// Scope is what a certificate allows. Namespaces, origins, rights and attestations grant nothing when empty; kinds
// and platforms are restrictions, left out only when the signer has none.
type Scope struct {
	Namespaces   []string `json:"namespaces,omitempty"`
	Origins      []string `json:"origins,omitempty"` // host:port
	Platforms    []string `json:"platforms,omitempty"`
	Rights       []string `json:"rights,omitempty"`
	Attestations []string `json:"attestations,omitempty"`
	Kinds        []string `json:"kinds,omitempty"`
}

// Certificate grants a key a role and a scope.
type Certificate struct {
	Format      int    `json:"format"`
	Role        string `json:"role"`
	KeyID       string `json:"key_id"`
	Public      string `json:"public_key"`
	Scope       Scope  `json:"scope"`
	IssuedAt    string `json:"issued_at"`
	ValidFrom   string `json:"valid_from"`
	ValidUntil  string `json:"valid_until"`
	Issuer      string `json:"issuer"` // the signer's key id, or "root"
	RootVersion int    `json:"root_version"`
}

// CertificateReason says why a certificate, a path or a trust record does not serve.
type CertificateReason string

// The reasons in a CertificateError. The test vectors name them.
const (
	CertNoRoot          CertificateReason = "no_root"         // there is no root to check against
	CertMalformed       CertificateReason = "malformed"       // not a record this can read
	CertUnknownMember   CertificateReason = "unknown_member"  // a member this version does not know
	CertUnknownRoot     CertificateReason = "unknown_root"    // not from a root version that is accepted
	CertBadSignature    CertificateReason = "bad_signature"   // altered, or signed by another key
	CertWrongKey        CertificateReason = "wrong_key"       // it is for another key
	CertNotSoleSigner   CertificateReason = "not_sole_signer" // it grants something else
	CertWrongRole       CertificateReason = "wrong_role"
	CertNamespace       CertificateReason = "namespace" // it does not cover the package id
	CertNotYetValid     CertificateReason = "not_yet_valid"
	CertExpired         CertificateReason = "expired"
	CertRevoked         CertificateReason = "revoked"
	CertNotIntermediate CertificateReason = "not_intermediate"
	CertIssuer          CertificateReason = "issuer"   // the signer may not certify that role
	CertScope           CertificateReason = "scope"    // wider than its issuer
	CertDates           CertificateReason = "dates"    // the dates break the rules
	CertTooDeep         CertificateReason = "too_deep" // more than MaxChain certificates
	CertReserved        CertificateReason = "reserved" // a reserved name
	CertNameTaken       CertificateReason = "name_taken"
	CertUnlisted        CertificateReason = "unlisted"  // signed by a staff or device key and not on the trust list
	CertBackdated       CertificateReason = "backdated" // first seen after its signer had ended
	CertWrongOrigin     CertificateReason = "wrong_origin"
	CertListExpired     CertificateReason = "list_expired"
	CertListOlder       CertificateReason = "list_older"
	CertListHistory     CertificateReason = "list_history" // a later list rewrote when something was first seen
	CertListInvalid     CertificateReason = "list_invalid"
)

// CertificateError is why a certificate, a path or a trust record was refused.
type CertificateError struct {
	Reason CertificateReason
	Err    error
}

func (e *CertificateError) Error() string { return e.Err.Error() }
func (e *CertificateError) Unwrap() error { return e.Err }

func certErr(r CertificateReason, format string, a ...any) error {
	return &CertificateError{r, fmt.Errorf(format, a...)}
}

// ReasonOf is the CertificateReason in err, "" when it carries none.
func ReasonOf(err error) CertificateReason {
	var ce *CertificateError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	return ""
}

// inScope matches an id against "<kind>/<owner>/*" or full-id patterns.
func inScope(patterns []string, id string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		if ns, ok := strings.CutSuffix(p, "/*"); ok {
			return strings.HasPrefix(id, ns+"/")
		}
		return p == id
	})
}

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

// overlaps says whether two patterns share a name.
func overlaps(a, b string) bool {
	return patternCovered(a, []string{b}) || patternCovered(b, []string{a})
}

// only reports whether o holds none but the members allowed.
func only(o Object, allowed ...string) error {
	for k := range o {
		if !slices.Contains(allowed, k) {
			return certErr(CertUnknownMember, "unknown member %q", k)
		}
	}
	return nil
}

// signatureList checks the shape of "sigs": it is outside what is signed, so nothing else may ride in it.
func signatureList(o Object) error {
	v, ok := o["sigs"]
	if !ok {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		return certErr(CertMalformed, "sigs is not a list")
	}
	for _, e := range list {
		m, ok := e.(Object)
		if !ok {
			return certErr(CertMalformed, "a signature is not an object")
		}
		if err := only(m, "key_id", "sig"); err != nil {
			return err
		}
	}
	return nil
}

// parseCertificate reads a certificate strictly and checks what it says of itself.
func parseCertificate(o Object) (c Certificate, err error) {
	if err = only(o, "format", "role", "key_id", "public_key", "scope", "issued_at", "valid_from", "valid_until",
		"issuer", "root_version", "sigs"); err != nil {
		return c, err
	}
	scope, ok := o["scope"].(Object)
	if !ok {
		return c, certErr(CertMalformed, "a certificate has a scope")
	}
	if err = only(scope, "namespaces", "origins", "platforms", "rights", "attestations", "kinds"); err != nil {
		return c, err
	}
	if err = signatureList(o); err != nil {
		return c, err
	}
	if err := decode(o, &c); err != nil {
		return c, &CertificateError{CertMalformed, err}
	}
	if c.Format != CertificateFormat {
		return c, certErr(CertMalformed, "unknown certificate format %d", c.Format)
	}
	if _, id, err := ParsePublic(c.Public); err != nil || id != c.KeyID {
		return c, certErr(CertMalformed, "the key id is not the key's")
	}
	return c, c.checkShape()
}

var approveRights = []string{RightApproveGames, RightApproveAuthors}

func (c Certificate) isTest() bool {
	return c.Role == RoleGame && slices.Equal(c.Scope.Origins, []string{LocalWildcard})
}

// checkShape is what a role may and must hold, whoever signs it.
func (c Certificate) checkShape() error {
	s := c.Scope
	var rights, attest []string
	var needRights, needAttest []string
	needNames := false
	switch c.Role {
	case RoleIntermediate:
		rights = []string{RightIssue, RightApproveGames, RightApproveAuthors, RightSignRepo, RightSignRelease, RightPublish, RightBlock}
		attest, needNames = []string{AttestSole}, true
	case RoleWeb:
		// publish only so that it can be passed to a sole signer: no package is accepted from a web key itself
		rights, attest, needNames = []string{RightIssue, RightApproveGames, RightApproveAuthors, RightPublish, RightBlock}, []string{AttestSole}, true
		if len(s.Rights) == 0 {
			return certErr(CertScope, "a web certificate names its rights")
		}
		if len(s.Origins) > 0 {
			return certErr(CertScope, "a web certificate has no origins: its community's apply")
		}
	case RoleStaff, RoleDevice:
		rights = approveRights
		if len(s.Rights) == 0 {
			return certErr(CertScope, "a %s certificate names its rights", c.Role)
		}
	case RoleGame, RoleAuthor:
		rights, needRights, needNames = []string{RightPublish}, []string{RightPublish}, true
	case RoleSole:
		rights, attest, needAttest, needNames = []string{RightPublish, RightSignRelease}, []string{AttestSole}, []string{AttestSole}, true
	case RoleConverter:
		rights, needRights, needNames = []string{RightPublish}, []string{RightPublish}, true
		if len(s.Origins) > 0 {
			return certErr(CertScope, "a converter certificate has no origins")
		}
	case RoleNotary:
		attest, needAttest = []string{AttestNotarized}, []string{AttestNotarized}
	case RoleScanner:
		attest, needAttest = []string{AttestScanned}, []string{AttestScanned}
	case RoleReviewer:
		attest, needAttest = []string{AttestAudited}, []string{AttestAudited}
	case RoleList:
		rights, needRights = []string{RightSignList}, []string{RightSignList}
	case RoleRepository:
		rights, needRights, needNames = []string{RightSignRepo}, []string{RightSignRepo}, true
	case RoleDelegate:
		// no attestation: a delegate never carries sole
		rights, needNames = []string{RightPublish, RightSignRepo, RightSignRelease}, true
		if len(s.Rights) == 0 {
			return certErr(CertScope, "a delegate certificate names its rights")
		}
		if len(s.Origins) > 0 {
			return certErr(CertScope, "a delegate certificate has no origins: its issuer's apply")
		}
	default:
		return certErr(CertWrongRole, "unknown role %q", c.Role)
	}
	for _, l := range []struct {
		what                string
		have, allowed, need []string
	}{{"right", s.Rights, rights, needRights}, {"attestation", s.Attestations, attest, needAttest}} {
		for _, v := range l.have {
			if !slices.Contains(l.allowed, v) {
				return certErr(CertScope, "a %s certificate cannot hold the %s %q", c.Role, l.what, v)
			}
		}
		for _, v := range l.need {
			if !slices.Contains(l.have, v) {
				return certErr(CertScope, "a %s certificate needs the %s %q", c.Role, l.what, v)
			}
		}
	}
	if needNames && len(s.Namespaces) == 0 {
		return certErr(CertScope, "a %s certificate names its namespaces", c.Role)
	}
	for _, n := range s.Namespaces {
		if !goodPattern(n) {
			return certErr(CertScope, "bad namespace pattern %q", n)
		}
	}
	if err := checkNamespaces(c.Role, s.Namespaces); err != nil {
		return err
	}
	for _, o := range s.Origins {
		if c.isTest() {
			break
		}
		if pair, err := OriginPair(o, false); err != nil || pair != o {
			return certErr(CertScope, "bad origin %q: want a host:port in its plain form, not this computer's", o)
		}
	}
	switch c.Role {
	case RoleGame:
		if len(s.Origins) == 0 {
			return certErr(CertScope, "a game certificate names its origins")
		}
		if slices.Contains(s.Kinds, "extension") {
			return certErr(CertScope, "a game package is never a client extension")
		}
	case RoleAuthor:
		if len(s.Origins) > 0 {
			return certErr(CertScope, "an author certificate has no origins")
		}
	}
	return nil
}

// longest is the most a certificate lasts.
func (c Certificate) longest() time.Duration {
	switch {
	case c.isTest():
		return testDays * day
	case c.Role == RoleStaff || c.Role == RoleDevice:
		return 184 * day
	case c.Role == RoleIntermediate:
		return 731 * day
	case c.Role == RoleDelegate:
		return 90 * day
	case c.Role == RoleWeb:
		return webDays * day
	}
	return 366 * day
}

// MaxDays is the longest a certificate of the role lasts.
func MaxDays(role string) int { return int(Certificate{Role: role}.longest() / day) }

// rootRoles are what the root itself certifies: everything but a device.
var rootRoles = []string{RoleIntermediate, RoleStaff, RoleGame, RoleAuthor, RoleSole, RoleNotary, RoleList, RoleScanner, RoleReviewer, RoleRepository, RoleDelegate, RoleConverter}

// mayCertify reports whether signer may certify child's role.
func mayCertify(signer, child Certificate) error {
	roles := map[string][]string{
		RoleIntermediate: {RoleStaff, RoleDevice, RoleGame, RoleAuthor, RoleSole, RoleRepository, RoleDelegate, RoleWeb},
		RoleWeb:          {RoleStaff, RoleDevice, RoleGame, RoleAuthor, RoleSole},
		RoleAuthor:       {RoleDelegate},
		RoleGame:         {RoleDelegate},
		RoleStaff:        {RoleDevice, RoleGame, RoleAuthor},
		RoleDevice:       {RoleGame, RoleAuthor},
	}
	if !slices.Contains(roles[signer.Role], child.Role) {
		return certErr(CertIssuer, "a %s key cannot certify a %s", signer.Role, child.Role)
	}
	has := func(r string) bool { return slices.Contains(signer.Scope.Rights, r) }
	switch {
	case child.Role == RoleStaff && !has(RightIssue):
		return certErr(CertIssuer, "certifying staff needs the right %q", RightIssue)
	case child.Role == RoleGame && !has(RightApproveGames):
		return certErr(CertIssuer, "certifying a game needs the right %q", RightApproveGames)
	case child.Role == RoleAuthor && !has(RightApproveAuthors):
		return certErr(CertIssuer, "certifying an author needs the right %q", RightApproveAuthors)
	case child.Role == RoleSole && !slices.Contains(signer.Scope.Attestations, AttestSole):
		return certErr(CertIssuer, "certifying a sole signer needs the attestation %q", AttestSole)
	}
	return nil
}

// ruleContext is what the rules need beyond the path itself.
type ruleContext struct {
	root  *Root     // the version that signed the top certificate; nil leaves out what needs it
	names *TrustSet // the names file; nil refuses what only it could allow
	// reserved are the root's reserved names, as they are now.
	reserved []string
}

// maxPath is the most certificates any path holds: MaxChain, a web key and a delegate.
const maxPath = MaxChain + 2

// tooDeep says whether a path holds more than MaxChain certificates, a web key and a delegate at its end not counted.
func tooDeep(certs []Certificate) bool {
	n := len(certs)
	if n > 0 && certs[0].Role == RoleDelegate {
		n--
	}
	if slices.ContainsFunc(certs, func(c Certificate) bool { return c.Role == RoleWeb }) {
		n--
	}
	return n > MaxChain
}

// publishes reports whether a role's key signs packages, so the names file binds it.
func publishes(role string) bool {
	return role == RoleGame || role == RoleAuthor || role == RoleSole || role == RoleDelegate || role == RoleConverter
}

// principals are the key ids a path's leaf publishes as: its own, and for a delegate the key it acts for.
func principals(certs []Certificate) []string {
	if certs[0].Role == RoleDelegate && len(certs) > 1 {
		return []string{certs[0].KeyID, certs[1].KeyID}
	}
	return []string{certs[0].KeyID}
}

// checkRules is every rule about who may certify what and when, signatures apart.
func checkRules(certs []Certificate, x ruleContext) error {
	if len(certs) == 0 {
		return certErr(CertMalformed, "an empty certificate path")
	}
	if tooDeep(certs) {
		return certErr(CertTooDeep, "a certificate path holds 1 to %d certificates", MaxChain)
	}
	top := len(certs) - 1
	if certs[top].Issuer != "root" {
		return certErr(CertUnknownRoot, "the path does not end at a certificate the root issued")
	}
	if !slices.Contains(rootRoles, certs[top].Role) {
		return certErr(CertIssuer, "the root does not certify a %s", certs[top].Role)
	}
	type span struct{ issued, from, until time.Time }
	spans := make([]span, len(certs))
	seen := map[string]bool{}
	for i, c := range certs {
		var e1, e2, e3 error
		spans[i].issued, e1 = parseTime(c.IssuedAt)
		spans[i].from, e2 = parseTime(c.ValidFrom)
		spans[i].until, e3 = parseTime(c.ValidUntil)
		if err := errors.Join(e1, e2, e3); err != nil {
			return &CertificateError{CertMalformed, err}
		}
		s := spans[i]
		if !s.until.After(s.from) || s.until.Sub(s.from) > c.longest() {
			return certErr(CertDates, "a %s certificate lasts at most %d days", c.Role, c.longest()/day)
		}
		if s.from.Before(s.issued.Add(-clockSkew)) {
			return certErr(CertDates, "a certificate cannot start before it was issued")
		}
		if seen[c.KeyID] {
			return certErr(CertMalformed, "a key appears twice in the path")
		}
		seen[c.KeyID] = true
	}
	var rootUntil time.Time
	if x.root != nil {
		rootFrom, e1 := parseTime(x.root.ValidFrom)
		var e2 error
		rootUntil, e2 = parseTime(x.root.Expires)
		if err := errors.Join(e1, e2); err != nil {
			return &CertificateError{CertMalformed, err}
		}
		if spans[top].issued.Before(rootFrom) || spans[top].issued.After(rootUntil) {
			return certErr(CertUnknownRoot, "the certificate was not issued while its root version was valid")
		}
		if spans[top].until.After(rootUntil) {
			return certErr(CertDates, "a certificate cannot outlast the root version")
		}
		if slices.ContainsFunc(x.root.Keys, func(k rootKey) bool { return seen[k.ID] }) {
			return certErr(CertMalformed, "a root key is never certified")
		}
	}
	for i := top - 1; i >= 0; i-- {
		c, p := certs[i], certs[i+1]
		s, ps := spans[i], spans[i+1]
		if c.Issuer != p.KeyID {
			return certErr(CertMalformed, "a certificate is not issued by the one above it")
		}
		if err := mayCertify(p, c); err != nil {
			return err
		}
		if s.issued.Before(ps.from) || s.issued.After(ps.until) {
			return certErr(CertDates, "a certificate was issued outside its signer's validity")
		}
		// What a web key certifies is not held to the web key's own short life: the community's caps it, below.
		if p.Role != RoleWeb && (c.Role == RoleStaff || c.Role == RoleDevice || c.Role == RoleDelegate) && (s.from.Before(ps.from) || s.until.After(ps.until)) {
			return certErr(CertDates, "a %s certificate lies inside its signer's validity", c.Role)
		}
		// the nearest intermediate above, or else the root, caps everything
		if certs[top].Role == RoleIntermediate {
			if s.until.After(spans[top].until) || s.from.Before(spans[top].from) {
				return certErr(CertDates, "a certificate must lie inside the intermediate's validity")
			}
		} else if x.root != nil && s.until.After(rootUntil) {
			return certErr(CertDates, "a certificate cannot outlast the root version")
		}
		if err := narrows(certs, i, x); err != nil {
			return err
		}
	}
	if err := communityNames(certs); err != nil {
		return err
	}
	// the names file binds every key that publishes
	if leaf := certs[0]; x.names != nil && publishes(leaf.Role) {
		for _, ns := range leaf.Scope.Namespaces {
			if owner, taken := x.names.takenFrom(ns, principals(certs)...); taken {
				return certErr(CertNameTaken, "%s belongs to the key %s", ns, owner)
			}
		}
	}
	return nil
}

// narrows checks that certs[i] stays inside its signer, with the one exception for names.
func narrows(certs []Certificate, i int, x ruleContext) error {
	c, p := certs[i].Scope, certs[i+1].Scope
	role := certs[i].Role
	subset := func(what string, child, parent []string) error {
		for _, v := range child {
			if !slices.Contains(parent, v) {
				return certErr(CertScope, "the %s %q is not one the issuer holds", what, v)
			}
		}
		return nil
	}
	rights := c.Rights
	if role == RoleGame || role == RoleAuthor {
		// publishing is what the approval itself grants
		rights = slices.DeleteFunc(slices.Clone(rights), func(r string) bool { return r == RightPublish })
	}
	if err := subset("right", rights, p.Rights); err != nil {
		return err
	}
	if err := subset("attestation", c.Attestations, p.Attestations); err != nil {
		return err
	}
	for _, l := range []struct {
		what          string
		child, parent []string
	}{{"kind", c.Kinds, p.Kinds}, {"platform", c.Platforms, p.Platforms}} {
		if len(l.parent) == 0 {
			continue
		}
		if len(l.child) == 0 {
			return certErr(CertScope, "the issuer is limited to some %ss; the certificate must be too", l.what)
		}
		if err := subset(l.what, l.child, l.parent); err != nil {
			return err
		}
	}
	// A signer that lists addresses keeps those below it to them.
	for _, a := range certs[i+1:] {
		if len(a.Scope.Origins) > 0 {
			if err := subset("address", c.Origins, a.Scope.Origins); err != nil {
				return err
			}
		}
	}
	top := certs[len(certs)-1]
	for _, ns := range c.Namespaces {
		reserved := slices.ContainsFunc(x.reserved, func(r string) bool { return overlaps(ns, r) })
		if patternCovered(ns, p.Namespaces) && (!reserved || patternCovered(ns, top.Scope.Namespaces)) {
			continue
		}
		// The exception: an approver may give out, or pass on, a name outside its own that is neither reserved nor
		// somebody else's.
		mayExcept := role == RoleStaff || role == RoleDevice || role == RoleGame || role == RoleAuthor
		approves := slices.ContainsFunc(approveRights, func(r string) bool { return slices.Contains(p.Rights, r) })
		switch {
		case reserved:
			return certErr(CertReserved, "%s is a reserved name outside the issuer's scope", ns)
		case !mayExcept || !approves:
			return certErr(CertScope, "the scope %q is not inside the issuer's scope", ns)
		case x.names == nil || x.names.absent: // no names file shows the name is free
			return certErr(CertScope, "%q is outside the issuer's scope, and there is no names file to show it is free", ns)
		}
	}
	return nil
}

// signedPath reads a path and checks its signatures and who signed what, up to the root: what is needed of a
// revocation's authorizer. It looks at no dates and no scope.
func signedPath(c *Chain, path []Object) ([]Certificate, error) {
	if c == nil {
		return nil, certErr(CertNoRoot, "no root is built in")
	}
	if len(path) == 0 {
		return nil, certErr(CertMalformed, "an empty certificate path")
	}
	if len(path) > maxPath {
		return nil, certErr(CertTooDeep, "a certificate path holds 1 to %d certificates", MaxChain)
	}
	certs := make([]Certificate, len(path))
	for i, p := range path {
		var err error
		if certs[i], err = parseCertificate(p); err != nil {
			return nil, err
		}
		if _, ok := c.versions[certs[i].RootVersion]; !ok || certs[i].RootVersion < c.minCert() {
			return nil, certErr(CertUnknownRoot, "certificates of root version %d are not accepted", certs[i].RootVersion)
		}
	}
	if tooDeep(certs) {
		return nil, certErr(CertTooDeep, "a certificate path holds 1 to %d certificates", MaxChain)
	}
	top := len(certs) - 1
	if certs[top].Issuer != "root" {
		return nil, certErr(CertUnknownRoot, "the path does not end at a certificate the root issued")
	}
	root := c.versions[certs[top].RootVersion]
	keys, err := root.keyMap()
	if err != nil {
		return nil, err
	}
	if err := verifyThreshold(SigCertificate, path[top], keys, root.Threshold); err != nil {
		return nil, &CertificateError{CertBadSignature, err}
	}
	for i := range top {
		parent := certs[i+1]
		if certs[i].Issuer != parent.KeyID {
			return nil, certErr(CertMalformed, "a certificate is not issued by the one above it")
		}
		if err := mayCertify(parent, certs[i]); err != nil {
			return nil, err
		}
		pk, _, err := ParsePublic(parent.Public)
		if err != nil {
			return nil, &CertificateError{CertMalformed, err}
		}
		if sigs, _ := path[i]["sigs"].([]any); len(sigs) != 1 {
			return nil, certErr(CertBadSignature, "a certificate carries its issuer's signature and no other")
		}
		if err := verifyThreshold(SigCertificate, path[i], map[string]ed25519.PublicKey{parent.KeyID: pk}, 1); err != nil {
			return nil, &CertificateError{CertBadSignature, err}
		}
	}
	return certs, nil
}

// PathCheck is what a path is wanted for. Empty fields are not checked, except Public.
type PathCheck struct {
	Roles  []string // the certified key's role must be one of these; empty takes any
	Public string   // the key that signed, or that is being checked
	ID     string   // a package id the certificate must cover
	Kind   string   // the package's kind
	// Platforms are the package's targets, checked when the certificate is limited to some.
	Platforms []string
	// Origin is the host:port actually connected to. A game certificate counts for no other.
	Origin   string
	SignedAt time.Time // when the thing being checked was signed; zero means now
	Now      time.Time // zero means now
	// Release says a package release is being judged, not a key in use: an expired certificate then still serves for
	// what was signed inside its validity (see PathResult.Lapsed).
	Release bool
	// Installed says the player said yes to running this release before, so it goes on when its certificate only ran
	// out.
	Installed bool
	// Present says the release is installed already: a revocation for a reason other than compromised or distrusted
	// stops new signing and new installs, never this.
	Present bool
	// Notarized is when a notarization of the release was first on the trust list.
	Notarized   time.Time
	Revocations Revocations
	Trust       *TrustSet // the accepted trust list, nil when there is none
}

// PathResult is a path that serves.
type PathResult struct {
	Certificates []Certificate // the certified key's own first
	// Lapsed: the certificate has expired and nothing independent shows the release was signed while it was good. It
	// may be installed, with a warning, and runs only if the player says so.
	Lapsed bool
	// ListExpired: the trust list is past its end, so nothing runs without asking.
	ListExpired bool
}

// VerifyPath checks a certificate path (the certified key's own certificate first) by every rule of the trust
// contract. A refusal is a *CertificateError.
func VerifyPath(c *Chain, path []Object, q PathCheck) (res PathResult, err error) {
	certs, err := signedPath(c, path)
	if err != nil {
		return res, err
	}
	now := q.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second) // as signing records the time
	signed := q.SignedAt
	if signed.IsZero() {
		signed = now
	}
	res.Certificates = certs
	res.ListExpired = q.Trust != nil && q.Trust.Expired(now)
	root := c.versions[certs[len(certs)-1].RootVersion]
	if err := checkRules(certs, ruleContext{root: &root, names: q.Trust, reserved: c.latest.Reserved}); err != nil {
		return res, err
	}
	leaf := certs[0]
	_, keyID, err := ParsePublic(q.Public)
	if err != nil {
		return res, err
	}
	if leaf.Public != q.Public || leaf.KeyID != keyID {
		return res, certErr(CertWrongKey, "the certificate is for another key")
	}
	if len(q.Roles) > 0 && !slices.Contains(q.Roles, leaf.Role) {
		switch {
		case slices.Equal(q.Roles, []string{RoleSole}):
			return res, certErr(CertNotSoleSigner, "signer is not a sole signer")
		case slices.Equal(q.Roles, []string{RoleIntermediate}):
			return res, certErr(CertNotIntermediate, "the key is not an intermediate")
		}
		return res, certErr(CertWrongRole, "the certificate is for the role %s", leaf.Role)
	}
	if q.ID != "" && !inScope(leaf.Scope.Namespaces, q.ID) {
		return res, certErr(CertNamespace, "signer may not sign %s", q.ID)
	}
	if q.ID != "" && q.Trust != nil && publishes(leaf.Role) {
		if owner, taken := q.Trust.takenFrom(q.ID, principals(certs)...); taken {
			return res, certErr(CertNameTaken, "%s belongs to the key %s", q.ID, owner)
		}
	}
	if q.Kind != "" {
		if len(leaf.Scope.Kinds) > 0 && !slices.Contains(leaf.Scope.Kinds, q.Kind) {
			return res, certErr(CertScope, "the certificate does not cover a %s package", q.Kind)
		}
		if leaf.Role == RoleGame && q.Kind == "extension" {
			return res, certErr(CertScope, "a game package is never a client extension")
		}
		if p := leaf.Scope.Platforms; len(p) > 0 && (len(q.Platforms) == 0 || slices.ContainsFunc(q.Platforms, func(s string) bool { return !slices.Contains(p, s) })) {
			return res, certErr(CertScope, "the package targets platforms the certificate does not cover")
		}
	}
	// a game's key, or one acting for it, counts only at the game's addresses
	game := leaf
	if leaf.Role == RoleDelegate && len(certs) > 1 {
		game = certs[1]
	}
	if game.Role == RoleGame && !OriginCovered(game.Scope.Origins, q.Origin) {
		return res, certErr(CertWrongOrigin, "the game certificate is not for this address")
	}

	from, _ := parseTime(leaf.ValidFrom)
	until, _ := parseTime(leaf.ValidUntil)
	if signed.Before(from) {
		return res, certErr(CertNotYetValid, "signed outside the certificate's validity: before %s", leaf.ValidFrom)
	}
	if signed.After(until) {
		return res, certErr(CertExpired, "signed outside the certificate's validity: after %s", leaf.ValidUntil)
	}
	// seenWhileValid is a notarization inside the signing certificate's validity.
	seenWhileValid := !q.Notarized.IsZero() && !q.Notarized.Before(from) && !q.Notarized.After(until)
	// A staff or device certificate limits when its key may sign, not how long the result lasts; the certified key's
	// own and the intermediate's limit both.
	for i, cert := range certs {
		if i > 0 && cert.Role != RoleIntermediate {
			continue
		}
		from, _ := parseTime(cert.ValidFrom)
		end, _ := parseTime(cert.ValidUntil)
		if now.Before(from) {
			return res, certErr(CertNotYetValid, "a certificate is not currently valid: starts %s", cert.ValidFrom)
		}
		if now.After(end) {
			switch {
			case !q.Release:
				return res, certErr(CertExpired, "a certificate is not currently valid: expired %s", cert.ValidUntil)
			case !seenWhileValid && !q.Installed:
				res.Lapsed = true
			}
		}
	}
	firstSeen := func(i int) (time.Time, bool) {
		if q.Trust == nil {
			return time.Time{}, false
		}
		return q.Trust.FirstSeen(path[i])
	}
	for i := range len(certs) - 1 {
		signer := certs[i+1]
		// A web key may be kept on a server and ends soon, so what it signed, like what a staff or device key
		// signed, counts only if the trust list saw it before the signer ended.
		if signer.Role != RoleStaff && signer.Role != RoleDevice && signer.Role != RoleWeb {
			continue
		}
		seen, ok := firstSeen(i)
		if !ok {
			return res, certErr(CertUnlisted, "a certificate signed by a %s key is not on the trust list", signer.Role)
		}
		if end, _ := parseTime(signer.ValidUntil); seen.After(end) {
			return res, certErr(CertBackdated, "a certificate was first seen after its signer's certificate ended")
		}
	}

	for i, cert := range certs {
		var above []string
		for _, a := range certs[i+1:] {
			above = append(above, a.KeyID)
		}
		r, ok := q.Revocations.lookup(cert.KeyID, above)
		if !ok {
			continue
		}
		if q.Present && !r.stopsInstalled() {
			continue
		}
		refused := certErr(CertRevoked, "a certificate in the path is revoked (%s)", r.Reason)
		// revoking the key a delegate acts for revokes the delegation
		direct := i == 0 || i == 1 && leaf.Role == RoleDelegate
		at := r.from()
		revoked := !now.Before(at)
		if r.unknownStart() || at.IsZero() || r.Reason == ReasonDistrusted && revoked {
			return res, refused
		}
		if direct {
			// a release signed earlier stays only if a notary saw it in time
			if !signed.Before(at) || revoked && !(q.Release && seenWhileValid && q.Notarized.Before(at)) {
				return res, refused
			}
		}
		// what the revoked key signed, and everything that hangs on it
		for d := range i {
			issued, _ := parseTime(certs[d].IssuedAt)
			seen, listed := firstSeen(d)
			if !issued.Before(at) || listed && !seen.Before(at) || !listed && r.Reason == ReasonCompromised {
				return res, refused
			}
		}
	}
	return res, nil
}

// verifySole checks that a path makes public a sole signer for id, to sign or to have signed at signedAt.
func verifySole(c *Chain, revs Revocations, path []Object, public, id string, signedAt, now time.Time) error {
	_, err := VerifyPath(c, path, PathCheck{Roles: []string{RoleSole}, Public: public, ID: id, SignedAt: signedAt, Now: now, Revocations: revs})
	return err
}

// CheckCertificate reports whether cert lets the key public sole-sign the package id at now,
// by the same rules a client applies. public is Key.Public or KeyFileInfo.Public, so no
// passphrase is needed. revs may be nil. A refusal is a *CertificateError.
func CheckCertificate(chain *Chain, revs Revocations, cert Object, public, id string, now time.Time) error {
	return CheckPath(chain, revs, []Object{cert}, public, id, now)
}

// CheckPath is CheckCertificate for a path: cert, then its issuers, up to the one the root issued.
func CheckPath(chain *Chain, revs Revocations, path []Object, public, id string, now time.Time) error {
	return verifySole(chain, revs, path, public, id, time.Time{}, now)
}

// CheckIntermediate reports whether path makes public a currently valid intermediate that may issue for id.
func CheckIntermediate(chain *Chain, revs Revocations, path []Object, public, id string, now time.Time) error {
	_, err := VerifyPath(chain, path, PathCheck{Roles: []string{RoleIntermediate}, Public: public, ID: id, Now: now, Revocations: revs})
	return err
}

// CertificateSpec is a certificate to be made.
type CertificateSpec struct {
	Role   string
	Public string // the key being certified
	Scope  Scope
	// IssuedAt is when it is signed; zero means ValidFrom.
	IssuedAt, ValidFrom, ValidUntil time.Time
	// IssuerPath is the signer's own certificate and each one above it; empty when the root signs.
	IssuerPath []Object
	// RootVersion is the root version that signs; under an issuer it is the issuer's.
	RootVersion int
	// Chain, when given, checks the root's dates and reserved names; Trust, the names file.
	Chain *Chain
	Trust *TrustSet
}

// NewCertificate builds the unsigned certificate and checks it by the rules a verifier applies, so that nothing is
// signed which would be refused. Show it to whoever signs, sign it with SignObject(key, SigCertificate, o) or sign
// SigningBytes(SigCertificate, o) elsewhere and AttachSignature, then VerifyPath.
func NewCertificate(s CertificateSpec) (Object, error) {
	_, id, err := ParsePublic(s.Public)
	if err != nil {
		return nil, err
	}
	issued := s.IssuedAt
	if issued.IsZero() {
		issued = s.ValidFrom
	}
	c := Certificate{Format: CertificateFormat, Role: s.Role, KeyID: id, Public: s.Public, Scope: s.Scope,
		IssuedAt: stamp(issued), ValidFrom: stamp(s.ValidFrom), ValidUntil: stamp(s.ValidUntil), Issuer: "root", RootVersion: s.RootVersion}
	var certs []Certificate
	for _, p := range s.IssuerPath {
		pc, err := parseCertificate(p)
		if err != nil {
			return nil, fmt.Errorf("the issuer's certificate path: %w", err)
		}
		certs = append(certs, pc)
	}
	if len(certs) > 0 {
		c.Issuer, c.RootVersion = certs[0].KeyID, certs[0].RootVersion
	}
	if c.RootVersion < 1 {
		return nil, errors.New("a certificate names the root version it is issued under")
	}
	if err := c.checkShape(); err != nil {
		return nil, err
	}
	all := append([]Certificate{c}, certs...)
	x := ruleContext{names: s.Trust}
	if s.Chain != nil {
		root, ok := s.Chain.versions[all[len(all)-1].RootVersion]
		if !ok {
			return nil, certErr(CertUnknownRoot, "unknown root version")
		}
		x.root, x.reserved = &root, s.Chain.latest.Reserved
	}
	if err := checkRules(all, x); err != nil {
		return nil, err
	}
	return object(c)
}

// Certify signs a new certificate with the issuer's key: the root, or the key of the first certificate of
// spec.IssuerPath.
func Certify(issuer Key, spec CertificateSpec) (Object, error) {
	o, err := NewCertificate(spec)
	if err != nil {
		return nil, err
	}
	if o["public_key"] == issuer.Public() {
		return nil, errors.New("a key does not certify itself, and a root key never signs packages: certify a separate key")
	}
	if len(spec.IssuerPath) > 0 && spec.IssuerPath[0]["key_id"] != issuer.ID() {
		return nil, errors.New("the issuer's certificate is for another key")
	}
	return o, issuer.signMany(SigCertificate, o)
}

// CheckReleaseSigner reports whether path makes public a key that may sign the tool release id at signedAt: a sole
// signer or a delegate, either one holding the right sign-release.
func CheckReleaseSigner(chain *Chain, revs Revocations, path []Object, public, id string, signedAt, now time.Time) error {
	res, err := VerifyPath(chain, path, PathCheck{Roles: []string{RoleSole, RoleDelegate}, Public: public, ID: id, SignedAt: signedAt, Now: now, Revocations: revs})
	if err != nil {
		return err
	}
	if leaf := res.Certificates[0]; !slices.Contains(leaf.Scope.Rights, RightSignRelease) {
		return certErr(CertScope, "the %s certificate may not sign releases", leaf.Role)
	}
	return nil
}

// Delegate has a key hand part of its own standing to another: the key of an agent or a job. issuerPath is the
// issuer's certificate path, empty when the root signs. Days 0 is DefaultDelegateDays.
func Delegate(issuer Key, issuerPath []Object, rootVersion int, public string, scope Scope, from time.Time, days int) (Object, error) {
	if days == 0 {
		days = DefaultDelegateDays
	}
	return Certify(issuer, CertificateSpec{Role: RoleDelegate, Public: public, Scope: scope, IssuerPath: issuerPath, RootVersion: rootVersion,
		ValidFrom: from, ValidUntil: from.Add(time.Duration(days) * day)})
}

// CertifySole has the root grant a key the right to publish alone.
func CertifySole(root Key, rootVersion int, subjectPublic string, namespaces []string, from, until time.Time) (Object, error) {
	return Certify(root, CertificateSpec{Role: RoleSole, Public: subjectPublic, RootVersion: rootVersion, ValidFrom: from, ValidUntil: until,
		Scope: Scope{Namespaces: namespaces, Attestations: []string{AttestSole}}})
}

// CertifyRepository has the root certify the key that signs a repository.
func CertifyRepository(root Key, rootVersion int, subjectPublic string, namespaces []string, from, until time.Time) (Object, error) {
	return Certify(root, CertificateSpec{Role: RoleRepository, Public: subjectPublic, RootVersion: rootVersion, ValidFrom: from, ValidUntil: until,
		Scope: Scope{Namespaces: namespaces, Rights: []string{RightSignRepo}}})
}

// CertifyIntermediate has the root certify a community key inside scope.
func CertifyIntermediate(root Key, rootVersion int, subjectPublic string, scope Scope, from, until time.Time) (Object, error) {
	return Certify(root, CertificateSpec{Role: RoleIntermediate, Public: subjectPublic, RootVersion: rootVersion,
		Scope: scope, ValidFrom: from, ValidUntil: until})
}

// WebScope is what a web key is given by default: all of its community's that a web key may hold.
func WebScope(community Object) (Scope, error) {
	c, err := parseCertificate(community)
	if err != nil {
		return Scope{}, err
	}
	if c.Role != RoleIntermediate {
		return Scope{}, certErr(CertNotIntermediate, "only a community makes a web key")
	}
	s := Scope{Namespaces: c.Scope.Namespaces, Platforms: c.Scope.Platforms, Kinds: c.Scope.Kinds, Attestations: c.Scope.Attestations}
	for _, r := range c.Scope.Rights {
		if r == RightIssue || r == RightPublish || r == RightBlock || slices.Contains(approveRights, r) {
			s.Rights = append(s.Rights, r)
		}
	}
	return s, nil
}
