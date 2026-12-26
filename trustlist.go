package gmcpkg

// The trust list and its records (trust contract, sections 5, 8 and 9): the trust/ tree of a repository, carried
// whole in trust.tar.zst.

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	// TrustFile is the bundle's name in a repository.
	TrustFile = "trust.tar.zst"
	// DefaultListLife is how long a trust list lasts, and MaxListLife the most a reader takes.
	DefaultListLife = 14 * day
	MaxListLife     = 31 * day

	maxTrustBundle   = 8 << 20
	maxTrustUnpacked = 64 << 20
	maxTrustFiles    = 20000
)

var trustPath = regexp.MustCompile(`^(revocations\.json|names\.json|(certs|revoked|notary)/[0-9a-f]{64}\.json|(scans|audits)/[0-9a-f]{64}\.[0-9a-f]{64}\.json|blocks/[0-9a-f]{64}\.[0-9]{1,12}\.([0-9a-f]{64}|root)\.json)$`)

func inTree(name string) bool {
	return name == "list.json" || name == "list.sig.json" || trustPath.MatchString(name)
}

// TrustSet is an accepted trust list and the records it covers.
type TrustSet struct {
	Sequence  int
	Generated time.Time
	Expires   time.Time
	Hash      string // the canonical hash of list.json
	Names     map[string]string
	// Revocations are the ones the bundle carries.
	Revocations Revocations
	Paths       map[string][]Object // certs/: the canonical hash of the certified key's certificate -> its path
	Notarized   map[string]Notarization
	Reviews     map[string][]Review // by manifest: the scans and audits
	Blocks      Blocks              // converted originals blocked or unblocked
	Raw         []byte              // the bundle as read
	seen        map[string]time.Time
	absent      bool // stands for a list that is not there: it names nobody and shows nothing
	entries     map[string]listEntry
	signer      string     // the list key
	before      TrustFloor // the floor it was accepted over, less what was dropped
}

type listEntry struct {
	Path      string `json:"path"`
	SHA       string `json:"sha256"`
	FirstSeen string `json:"first_seen"`
}

type trustList struct {
	Format    int         `json:"format"`
	Sequence  int         `json:"sequence"`
	Generated string      `json:"generated_at"`
	Expires   string      `json:"expires"`
	Entries   []listEntry `json:"entries"`
}

type namesFile struct {
	Format   int `json:"format"`
	Sequence int `json:"sequence"`
	Names    []struct {
		Namespace string `json:"namespace"`
		KeyID     string `json:"key_id"`
	} `json:"names"`
}

// Expired reports that nothing runs without asking on the strength of this list.
func (t *TrustSet) Expired(now time.Time) bool { return now.After(t.Expires) }

// FirstSeen is when a certificate was first on a trust list, in a path file of its own or of a key below it.
func (t *TrustSet) FirstSeen(cert Object) (time.Time, bool) {
	h, err := CanonicalHash(cert)
	if err != nil {
		return time.Time{}, false
	}
	at, ok := t.seen[h]
	return at, ok
}

// takenFrom reports that the names file gives part of pattern to another key than keyID.
func (t *TrustSet) takenFrom(pattern string, keyIDs ...string) (owner string, taken bool) {
	for _, ns := range sortedKeys(t.Names) {
		if !slices.Contains(keyIDs, t.Names[ns]) && overlaps(ns, pattern) {
			return t.Names[ns], true
		}
	}
	return "", false
}

// revokedAbove looks for a revocation of keyID by a key above it, in the paths the list shows.
func (t *TrustSet) revokedAbove(keyID string, rs Revocations) (Revocation, bool) {
	for _, path := range t.Paths {
		if path[0]["key_id"] != keyID {
			continue
		}
		var above []string
		for _, c := range path[1:] {
			id, _ := c["key_id"].(string)
			above = append(above, id)
		}
		if r, ok := rs.lookup(keyID, above); ok {
			return r, true
		}
	}
	return Revocation{}, false
}

// dropped reports that t was signed by a list key since revoked as compromised.
func (t *TrustSet) dropped(revs Revocations) bool {
	r, ok := revs.lookup(t.signer, nil)
	return t.signer != "" && ok && r.stopsInstalled()
}

// TrustFloor is what a reader has already accepted. A list below it, or one that rewrites history, is refused.
type TrustFloor struct {
	Sequence  int
	Hash      string
	Generated string // the accepted list's generated_at
	// Seen are the first_seen times already accepted, by "path|sha256".
	Seen map[string]string
	// Signer is the list key, and Names the names file of its list.
	Signer string
	Names  map[string]string
	// Earlier holds, for each other list key, the floor its last accepted list set.
	Earlier []TrustFloor
	// NotBefore is set once a list key was dropped as compromised: no list generated before it is taken.
	NotBefore string
}

// Without is the floor with everything learned from lists of a key since revoked as compromised or distrusted taken
// out, so that what a stolen key signed cannot hold back the honest list. Only a root entry in revs counts: the root
// alone certifies list keys. What other list keys set stays. dropped reports that something was taken out.
func (f TrustFloor) Without(revs Revocations, now time.Time) (out TrustFloor, dropped bool) {
	notBefore := f.NotBefore
	bad := func(signer string) bool {
		r, ok := revs.lookup(signer, nil)
		if signer == "" || !ok || !r.stopsInstalled() {
			return false
		}
		// a date ahead of now would shut out the honest list of today
		if at := r.from(); !at.IsZero() && !at.After(now) && stamp(at) > notBefore {
			notBefore = stamp(at)
		}
		dropped = true
		return true
	}
	var keep []TrustFloor
	for _, l := range append([]TrustFloor{f}, f.Earlier...) {
		l.Earlier, l.NotBefore = nil, ""
		if l.Sequence > 0 && !bad(l.Signer) {
			keep = append(keep, l)
		}
	}
	if !dropped {
		return f, false
	}
	slices.SortStableFunc(keep, func(a, b TrustFloor) int { return b.Sequence - a.Sequence })
	if len(keep) > 0 {
		out, out.Earlier = keep[0], keep[1:]
	}
	out.NotBefore = notBefore
	return out, true
}

// names is what the lists behind the floor gave, a later list over an earlier one.
func (f TrustFloor) names() map[string]string {
	out := map[string]string{}
	for i := len(f.Earlier) - 1; i >= 0; i-- {
		maps.Copy(out, f.Earlier[i].Names)
	}
	maps.Copy(out, f.Names)
	return out
}

// Floor is what a reader that accepted t remembers.
func (t *TrustSet) Floor() TrustFloor {
	f := TrustFloor{Sequence: t.Sequence, Hash: t.Hash, Generated: stamp(t.Generated), Seen: map[string]string{},
		Signer: t.signer, Names: maps.Clone(t.Names), NotBefore: t.before.NotBefore}
	for _, l := range append([]TrustFloor{t.before}, t.before.Earlier...) {
		l.Earlier, l.NotBefore = nil, ""
		if l.Sequence > 0 && l.Signer != t.signer {
			f.Earlier = append(f.Earlier, l)
		}
	}
	for _, e := range t.entries {
		f.Seen[e.Path+"|"+e.SHA] = e.FirstSeen
	}
	return f
}

// OpenTrust reads and verifies a trust.tar.zst. revs, which may be nil, are revocations already known; every
// revocation in the bundle that verifies is added to it, even when the bundle is then refused. An expired list is
// returned without error: see TrustSet.Expired.
func OpenTrust(c *Chain, revs Revocations, bundle []byte, now time.Time, floor TrustFloor) (*TrustSet, error) {
	files, err := UnpackTrust(bundle)
	if err != nil {
		return nil, &CertificateError{CertListInvalid, err}
	}
	t, err := VerifyTrustFiles(c, revs, files, now, floor)
	if t != nil {
		t.Raw = bundle
	}
	return t, err
}

func listBad(format string, a ...any) error { return certErr(CertListInvalid, format, a...) }

// strict parses a file of the trust tree that may hold only the members named.
func strictFile(b []byte, name string, v any, members ...string) (Object, error) {
	o, err := Parse(b)
	if err != nil {
		return nil, listBad("%s: %w", name, err)
	}
	if err := only(o, members...); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if v != nil {
		if err := decode(o, v); err != nil {
			return nil, listBad("%s: %w", name, err)
		}
	}
	return o, nil
}

// each checks that every element of a list member holds only the members named.
func each(o Object, list string, members ...string) error {
	raw, _ := o[list].([]any)
	for _, r := range raw {
		m, _ := r.(Object)
		if err := only(m, members...); err != nil {
			return err
		}
	}
	return nil
}

func parseNames(b []byte) (map[string]string, error) {
	var n namesFile
	o, err := strictFile(b, "names.json", &n, "format", "sequence", "names")
	if err != nil {
		return nil, err
	}
	if err := each(o, "names", "namespace", "key_id"); err != nil {
		return nil, fmt.Errorf("names.json: %w", err)
	}
	if n.Format != 1 {
		return nil, listBad("names.json: unknown format")
	}
	out := map[string]string{}
	for _, x := range n.Names {
		if _, dup := out[x.Namespace]; dup || !goodPattern(x.Namespace) || x.KeyID == "" {
			return nil, listBad("names.json: bad or repeated name %q", x.Namespace)
		}
		out[x.Namespace] = x.KeyID
	}
	return out, nil
}

// VerifyTrustFiles is OpenTrust over the files of a trust/ folder, named relative to it.
func VerifyTrustFiles(c *Chain, revs Revocations, files map[string][]byte, now time.Time, floor TrustFloor) (*TrustSet, error) {
	if c == nil {
		return nil, certErr(CertNoRoot, "no root is built in")
	}
	now = now.UTC().Truncate(time.Second)
	if revs == nil {
		revs = Revocations{}
	}
	t := &TrustSet{Names: map[string]string{}, Revocations: Revocations{}, Paths: map[string][]Object{},
		Notarized: map[string]Notarization{}, Reviews: map[string][]Review{}, Blocks: Blocks{}, seen: map[string]time.Time{}, entries: map[string]listEntry{}}

	// Revocations first: each proves itself, and they only take trust away.
	// One a web key signed waits until the list says when it first saw it.
	var revErr error
	webRevs := map[string]Object{}
	addRev := func(name string, o Object) {
		if ByWebKey(o) {
			if err := (Revocations{}).Add(c, o); err != nil {
				revErr = errors.Join(revErr, listBad("%s: %w", name, err))
				return
			}
			webRevs[name] = o
			return
		}
		if err := t.Revocations.Add(c, o); err != nil {
			revErr = errors.Join(revErr, listBad("%s: %w", name, err))
			return
		}
		_ = revs.Add(c, o)
	}
	for _, name := range sortedKeys(files) {
		switch {
		case name == "revocations.json":
			var l struct {
				Entries []Object `json:"entries"`
			}
			if _, err := strictFile(files[name], name, &l, "format", "sequence", "generated_at", "entries"); err != nil {
				revErr = errors.Join(revErr, err)
				continue
			}
			for _, e := range l.Entries {
				if e["authorizer"] != "root" {
					revErr = errors.Join(revErr, listBad("%s holds the root's entries only", name))
					continue
				}
				addRev(name, e)
			}
		case strings.HasPrefix(name, "revoked/"):
			o, err := Parse(files[name])
			if err != nil {
				revErr = errors.Join(revErr, listBad("%s: %w", name, err))
				continue
			}
			addRev(name, o)
		}
	}

	var list trustList
	lo, err := strictFile(files["list.json"], "list.json", &list, "format", "sequence", "generated_at", "expires", "entries")
	if err != nil {
		return nil, err
	}
	if err := each(lo, "entries", "path", "sha256", "first_seen"); err != nil {
		return nil, fmt.Errorf("list.json: %w", err)
	}
	var sig struct {
		Path []Object `json:"path"`
	}
	so, err := strictFile(files["list.sig.json"], "list.sig.json", &sig, "path", "sigs")
	if err != nil {
		return nil, err
	}
	if err := signatureList(so); err != nil {
		return nil, err
	}
	gen, e1 := parseTime(list.Generated)
	exp, e2 := parseTime(list.Expires)
	if errors.Join(e1, e2) != nil || list.Format != 1 || list.Sequence < 1 || !exp.After(gen) || exp.Sub(gen) > MaxListLife {
		return nil, listBad("list.json: bad format, sequence or dates")
	}
	if gen.After(now.Add(clockSkew)) {
		return nil, listBad("the trust list is dated in the future")
	}
	if len(sig.Path) == 0 {
		return nil, listBad("list.sig.json carries no certificate")
	}
	public, _ := sig.Path[0]["public_key"].(string)
	// What a list key since compromised set is dropped before anything is held against it.
	floor, _ = floor.Without(revs, now)
	// A list already accepted stays good by the certificate it was made under. Any other must have a signer that is
	// good now: an ended key could date a list back and number it past every real one.
	hash, err := CanonicalHash(lo)
	if err != nil {
		return nil, err
	}
	judged := now
	if floor.Hash != "" && list.Sequence == floor.Sequence && hash == floor.Hash {
		judged = gen
	}
	res, err := VerifyPath(c, sig.Path, PathCheck{Roles: []string{RoleList}, Public: public, SignedAt: gen, Now: judged, Revocations: revs})
	if err != nil {
		return nil, fmt.Errorf("the trust list's certificate: %w", err)
	}
	signer := res.Certificates[0].KeyID
	if r, ok := revs.lookup(signer, nil); ok && (r.unknownStart() || r.Reason == ReasonCompromised || r.Reason == ReasonDistrusted || !now.Before(r.from())) {
		return nil, certErr(CertRevoked, "the trust list's key is revoked (%s)", r.Reason)
	}
	pk, _, err := ParsePublic(public)
	if err != nil {
		return nil, err
	}
	signed := maps.Clone(lo)
	signed["sigs"] = so["sigs"]
	if err := verifyThreshold(SigTrustList, signed, map[string]ed25519.PublicKey{signer: pk}, 1); err != nil {
		return nil, &CertificateError{CertBadSignature, err}
	}
	t.Sequence, t.Generated, t.Expires = list.Sequence, gen, exp
	t.Hash = hash
	if list.Sequence < floor.Sequence || list.Sequence == floor.Sequence && floor.Hash != "" && floor.Hash != t.Hash {
		return nil, certErr(CertListOlder, "the trust list is older than one already accepted (%d, have %d)", list.Sequence, floor.Sequence)
	}
	if nb, err := parseTime(floor.NotBefore); err == nil && gen.Before(nb) {
		return nil, certErr(CertListOlder, "the trust list was generated before a list key was compromised")
	}
	if revErr != nil {
		return nil, revErr
	}
	t.signer, t.before = signer, floor

	accepted, _ := parseTime(floor.Generated)
	for _, e := range list.Entries {
		if _, dup := t.entries[e.Path]; dup || !trustPath.MatchString(e.Path) {
			return nil, listBad("bad or repeated entry %q", e.Path)
		}
		b, ok := files[e.Path]
		if !ok || Hash(b) != e.SHA {
			return nil, listBad("%s is missing or is not the listed file", e.Path)
		}
		at, err := parseTime(e.FirstSeen)
		if err != nil || at.After(gen.Add(clockSkew)) {
			return nil, listBad("%s: bad first_seen", e.Path)
		}
		if was, ok := floor.Seen[e.Path+"|"+e.SHA]; ok {
			if was != e.FirstSeen {
				return nil, certErr(CertListHistory, "%s: first_seen changed from %s to %s", e.Path, was, e.FirstSeen)
			}
		} else if !accepted.IsZero() && at.Before(accepted.Add(-clockSkew)) {
			return nil, certErr(CertListHistory, "%s: a new entry dated before the list already accepted", e.Path)
		}
		t.entries[e.Path] = e
	}
	for name := range files {
		if _, ok := t.entries[name]; !ok && name != "list.json" && name != "list.sig.json" {
			return nil, listBad("%s is not on the trust list", name)
		}
	}

	for _, name := range sortedKeys(webRevs) {
		at, _ := parseTime(t.entries[name].FirstSeen)
		if listedWhileGood(webRevs[name], "authorizer_path", at, revs, now) {
			if err := t.Revocations.Add(c, webRevs[name]); err != nil {
				return nil, listBad("%s: %w", name, err)
			}
			_ = revs.Add(c, webRevs[name])
		}
	}

	for _, name := range sortedKeys(t.entries) {
		at, _ := parseTime(t.entries[name].FirstSeen)
		kind, file, _ := strings.Cut(name, "/")
		file = strings.TrimSuffix(file, ".json")
		switch {
		case name == "names.json":
			if t.Names, err = parseNames(files[name]); err != nil {
				return nil, err
			}
		case kind == "certs":
			var p struct {
				Path []Object `json:"path"`
			}
			if _, err := strictFile(files[name], name, &p, "path"); err != nil {
				return nil, err
			}
			// (a web key in the path is one more)
			web := slices.ContainsFunc(p.Path, func(o Object) bool { return o["role"] == RoleWeb })
			if len(p.Path) == 0 || len(p.Path) > MaxChain && !(web && len(p.Path) == MaxChain+1) {
				return nil, listBad("%s: bad path", name)
			}
			if h, err := CanonicalHash(p.Path[0]); err != nil || h != file {
				return nil, listBad("%s is not named for its certificate", name)
			}
			t.Paths[file] = p.Path
			for _, cert := range p.Path {
				h, err := CanonicalHash(cert)
				if err != nil {
					return nil, listBad("%s: %w", name, err)
				}
				if old, ok := t.seen[h]; !ok || at.Before(old) {
					t.seen[h] = at
				}
			}
		}
	}
	// Records last: their paths may rest on the certs/ just read.
	for _, name := range sortedKeys(t.entries) {
		kind, file, _ := strings.Cut(name, "/")
		file = strings.TrimSuffix(file, ".json")
		if kind == "blocks" {
			o, err := Parse(files[name])
			if err != nil {
				return nil, listBad("%s: %w", name, err)
			}
			b, err := VerifyBlock(c, revs, o, now)
			if err != nil {
				continue // a record that does not verify counts for nothing; the list still stands
			}
			if want, err := BlockFileName(o); err != nil || want != name {
				return nil, listBad("%s is not named for its original, time and signer", name)
			}
			// The date in a record is its signer's word. A web key's, and anyone's lifting of a block, counts only if
			// the list saw it while the signer was good. A community's block counts whenever it is listed.
			at, _ := parseTime(t.entries[name].FirstSeen)
			if b.Root || b.Action == ActionBlock && !signedByWeb(o, "path") || listedWhileGood(o, "path", at, revs, now) {
				t.Blocks.Add(b)
			}
			continue
		}
		if kind != "notary" && kind != "scans" && kind != "audits" {
			continue
		}
		o, err := Parse(files[name])
		if err != nil {
			return nil, listBad("%s: %w", name, err)
		}
		if kind == "notary" {
			n, err := VerifyNotarization(c, revs, o, now)
			if ReasonOf(err) == CertRevoked {
				continue // the record counts for nothing; the list still stands
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			if n.Manifest != file {
				return nil, listBad("%s is not named for its manifest", name)
			}
			n.FirstSeen, _ = parseTime(t.entries[name].FirstSeen)
			if seenWhileSigner(o, n.FirstSeen) {
				t.Notarized[file] = n
			}
			continue
		}
		attest := AttestScanned
		if kind == "audits" {
			attest = AttestAudited
		}
		v, err := VerifyReview(c, revs, attest, o, now)
		if ReasonOf(err) == CertRevoked {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if v.Manifest+"."+v.KeyID != file {
			return nil, listBad("%s is not named for its manifest and signer", name)
		}
		// A pass first listed outside its signer's certificate counts for nothing; a fail always counts.
		if at, _ := parseTime(t.entries[name].FirstSeen); v.Verdict != VerdictPass || seenWhileSigner(o, at) {
			t.Reviews[v.Manifest] = append(t.Reviews[v.Manifest], v)
		}
	}
	return t, nil
}

// seenWhileSigner reports that a record was first listed while the certificate it was signed under was good.
func seenWhileSigner(record Object, seen time.Time) bool {
	path := paths(record)
	if len(path) == 0 {
		return false
	}
	from, e1 := parseTime(fmt.Sprint(path[0]["valid_from"]))
	until, e2 := parseTime(fmt.Sprint(path[0]["valid_until"]))
	return e1 == nil && e2 == nil && !seen.Before(from) && !seen.After(until)
}

// signedByWeb reports a record whose certificate path, under member, starts at a web key.
func signedByWeb(o Object, member string) bool {
	p := paths(Object{"path": o[member]})
	return len(p) > 0 && p[0]["role"] == RoleWeb
}

// ByWebKey reports a revocation a web key signed. It counts where a trust list saw it while that key was good, so
// whoever takes revocations from anywhere else leaves these.
func ByWebKey(o Object) bool { return signedByWeb(o, "authorizer_path") }

// listedWhileGood reports that the list first saw a record while the key that signed it was good: inside its
// certificate's time, and neither it nor one above it revoked then.
func listedWhileGood(o Object, member string, seen time.Time, revs Revocations, now time.Time) bool {
	p := paths(Object{"path": o[member]})
	if !seenWhileSigner(Object{"path": o[member]}, seen) {
		return false
	}
	for i := range p {
		var above []string
		for _, a := range p[i+1:] {
			id, _ := a["key_id"].(string)
			above = append(above, id)
		}
		id, _ := p[i]["key_id"].(string)
		if r, ok := revs.lookup(id, above); ok && (r.unknownStart() || !seen.Before(r.from()) || r.Reason == ReasonDistrusted && !now.Before(r.from())) {
			return false
		}
	}
	return true
}

// reviewed is what the list's scans and audits attest of a release: "" when there is none, or any of them failed it.
func (t *TrustSet) reviewed(manifest string) string {
	out := ""
	for _, r := range t.Reviews[manifest] {
		if r.Verdict != VerdictPass {
			return ""
		}
		if out != AttestAudited {
			out = r.Attests
		}
	}
	return out
}

// UnpackTrust reads the files of a trust.tar.zst, named relative to trust/.
func UnpackTrust(bundle []byte) (map[string][]byte, error) {
	if len(bundle) > maxTrustBundle {
		return nil, errors.New("the trust bundle is too large")
	}
	d, err := zstd.NewReader(bytes.NewReader(bundle), zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(zstdWindow), zstd.WithDecoderMaxMemory(2*maxTrustUnpacked))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	stream := &io.LimitedReader{R: d, N: maxTrustUnpacked}
	r := tar.NewReader(stream)
	files := map[string][]byte{}
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar: %w", err)
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || !inTree(h.Name) {
			return nil, fmt.Errorf("%q does not belong in the trust tree", h.Name)
		}
		if _, dup := files[h.Name]; dup || len(files) >= maxTrustFiles || h.Size > int64(maxMetadata) {
			return nil, fmt.Errorf("%q: repeated, too large or too many files", h.Name)
		}
		if files[h.Name], err = io.ReadAll(r); err != nil {
			return nil, err
		}
	}
	rest, err := io.ReadAll(stream)
	if err != nil || stream.N <= 0 || len(bytes.Trim(rest, "\x00")) != 0 {
		return nil, errors.New("tar: too large, or data after the end of the archive")
	}
	return files, nil
}

// PackTrust makes a trust.tar.zst of the files of a trust/ folder. The same files give the same bytes.
func PackTrust(files map[string][]byte) ([]byte, error) {
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	for _, n := range sortedKeys(files) {
		if err := w.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := w.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(zstdWindow))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(raw.Bytes(), nil), nil
}

// CertificateFileName is the name under trust/ of the file holding the path of a certificate.
func CertificateFileName(cert Object) (string, error) {
	h, err := CanonicalHash(cert)
	return "certs/" + h + ".json", err
}

// CertificateFile is the content of that file.
func CertificateFile(path []Object) ([]byte, error) {
	return Canonical(Object{"path": objectList(path)})
}

// NewTrustList builds the unsigned list over the files of a trust/ folder (list.json and list.sig.json among them
// are left out). previous is the list being replaced, nil for the first: its sequence is passed and each unchanged
// entry keeps its first_seen. life 0 is DefaultListLife. Sign it with SigTrustList.
func NewTrustList(files map[string][]byte, previous Object, now time.Time, life time.Duration) (Object, error) {
	return newTrustList(files, previous, 0, now, life)
}

// newTrustList is NewTrustList whose sequence also passes after.
func newTrustList(files map[string][]byte, previous Object, after int, now time.Time, life time.Duration) (Object, error) {
	if life == 0 {
		life = DefaultListLife
	}
	if life < 0 || life > MaxListLife {
		return nil, fmt.Errorf("a trust list lasts at most %d days", MaxListLife/day)
	}
	var old trustList
	if previous != nil {
		if err := decode(previous, &old); err != nil {
			return nil, err
		}
	}
	seen := map[string]string{}
	for _, e := range old.Entries {
		seen[e.Path+"|"+e.SHA] = e.FirstSeen
	}
	l := trustList{Format: 1, Sequence: max(old.Sequence, after) + 1, Generated: stamp(now), Expires: stamp(now.Add(life)), Entries: []listEntry{}}
	for _, name := range sortedKeys(files) {
		if name == "list.json" || name == "list.sig.json" {
			continue
		}
		if !trustPath.MatchString(name) {
			return nil, fmt.Errorf("%q does not belong in the trust tree", name)
		}
		e := listEntry{Path: name, SHA: Hash(files[name]), FirstSeen: stamp(now)}
		if at, ok := seen[e.Path+"|"+e.SHA]; ok {
			e.FirstSeen = at
		}
		l.Entries = append(l.Entries, e)
	}
	return object(l)
}

// NewListSignature is the content of list.sig.json: the list certificate's path, and one signature over the list
// made elsewhere (base64, over SigningBytes(SigTrustList, list)).
func NewListSignature(list Object, listPath []Object, public, signature string) (Object, error) {
	signed := maps.Clone(list)
	delete(signed, "sigs")
	signed, err := AttachSignature(SigTrustList, signed, public, signature)
	if err != nil {
		return nil, err
	}
	return Object{"path": objectList(listPath), "sigs": signed["sigs"]}, nil
}

// ReadTrustDir reads the files of a trust/ folder.
func ReadTrustDir(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if !inTree(name) {
			return fmt.Errorf("%q does not belong in the trust tree", name)
		}
		if len(files) >= maxTrustFiles {
			return errors.New("too many files")
		}
		files[name], err = readLocal(p, maxMetadata)
		return err
	})
	return files, err
}

// TrustBuild is what BuildTrust needs besides the folder.
type TrustBuild struct {
	Key  Key
	Path []Object // the list key's certificate path
	Now  time.Time
	Life time.Duration // 0 is DefaultListLife
	// After is a sequence the new list must pass, for a folder that may not hold the last one.
	After int
	// Previous is the list being replaced, when it is not the folder's list.json.
	Previous Object
}

// BuildTrust signs a new list over a trust/ folder with a list key, writes list.json and list.sig.json into it, and
// returns the bundle. The result is checked as a reader would before anything is written.
func BuildTrust(c *Chain, dir string, b TrustBuild) ([]byte, *TrustSet, error) {
	files, err := ReadTrustDir(dir)
	if err != nil {
		return nil, nil, err
	}
	previous := b.Previous
	if raw, ok := files["list.json"]; ok && previous == nil {
		if previous, err = Parse(raw); err != nil {
			return nil, nil, fmt.Errorf("the list already there: %w", err)
		}
	}
	list, err := newTrustList(files, previous, b.After, b.Now, b.Life)
	if err != nil {
		return nil, nil, err
	}
	sig, err := Sign(b.Key, SigTrustList, list)
	if err != nil {
		return nil, nil, err
	}
	ls, err := NewListSignature(list, b.Path, b.Key.Public(), sig)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]Object{"list.json": list, "list.sig.json": ls}
	names := slices.Sorted(maps.Keys(out))
	for _, name := range names {
		if files[name], err = Canonical(out[name]); err != nil {
			return nil, nil, err
		}
	}
	bundle, err := PackTrust(files)
	if err != nil {
		return nil, nil, err
	}
	set, err := OpenTrust(c, nil, bundle, b.Now, TrustFloor{})
	if err != nil {
		return nil, nil, err
	}
	for _, name := range names {
		if err := writeFileAtomic(filepath.Join(dir, name), files[name], 0o644); err != nil {
			return nil, nil, err
		}
	}
	return bundle, set, nil
}

// FolderView reads what a trust/ folder says before it is signed: the names, the revocations and the certificate
// paths. It is for whoever issues and publishes; a client goes by VerifyTrustFiles. Nothing in it counts as seen.
func FolderView(c *Chain, files map[string][]byte) (*TrustSet, error) {
	t := &TrustSet{Names: map[string]string{}, Revocations: Revocations{}, Paths: map[string][]Object{}}
	for _, name := range sortedKeys(files) {
		var entries []Object
		switch {
		case name == "names.json":
			var err error
			if t.Names, err = parseNames(files[name]); err != nil {
				return nil, err
			}
		case name == "revocations.json" || strings.HasPrefix(name, "revoked/"):
			o, err := Parse(files[name])
			if err != nil {
				return nil, listBad("%s: %w", name, err)
			}
			if name != "revocations.json" {
				entries = []Object{o}
				break
			}
			l, _ := o["entries"].([]any)
			for _, e := range l {
				m, _ := e.(Object)
				entries = append(entries, m)
			}
		case strings.HasPrefix(name, "certs/"):
			o, err := Parse(files[name])
			if err != nil {
				return nil, listBad("%s: %w", name, err)
			}
			if p := paths(o); len(p) > 0 {
				t.Paths[strings.TrimSuffix(strings.TrimPrefix(name, "certs/"), ".json")] = p
			}
		}
		for _, e := range entries {
			if err := t.Revocations.Add(c, e); err != nil {
				return nil, listBad("%s: %w", name, err)
			}
		}
	}
	return t, nil
}

// Revoked reports whether a key in a path is revoked at now, by the root or by one above it.
func (rs Revocations) Revoked(path []Object, now time.Time) (Revocation, bool) {
	for i := range path {
		var above []string
		for _, a := range path[i+1:] {
			id, _ := a["key_id"].(string)
			above = append(above, id)
		}
		id, _ := path[i]["key_id"].(string)
		if r, ok := rs.lookup(id, above); ok && !now.Before(r.from()) {
			return r, true
		}
	}
	return Revocation{}, false
}
