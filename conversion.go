package gmcpkg

// Conversion records (document XIX): where a converted package came from. A record says nothing about the package
// being safe.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Sources a package can be converted from.
const (
	SourceMudlet   = "mudlet"
	SourceMudForge = "mudforge"
)

// Conversion is a converter's statement about one converted package.
type Conversion struct {
	Format    int    `json:"format"`
	Source    string `json:"source"`
	SourceSHA string `json:"source_sha256"`
	Manifest  string `json:"manifest_sha256"`
	Converter struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"converter"`
	Permissions []Permission  `json:"permissions"`
	Unconverted []Unconverted `json:"unconverted"`
	// Ported lists code written by hand for this input rather than translated.
	Ported []Ported `json:"ported,omitempty"`
	// Bundled lists third-party code the converter added.
	Bundled []Bundled `json:"bundled,omitempty"`
	Time    string    `json:"time"`
	KeyID   string    `json:"-"` // the signer
}

// Unconverted is something that could not be converted.
type Unconverted struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	What string `json:"what"`
}

// Ported is a part written by hand for one version of the input.
type Ported struct {
	What       string `json:"what"`
	ForVersion string `json:"for_version"`
}

// Bundled is third-party code added to the package, with its licence and where its source is.
type Bundled struct {
	Name    string `json:"name"`
	License string `json:"license"`
	Source  string `json:"source"`
}

func (r Conversion) check() error {
	bad := func(why string) error { return errors.New("bad conversion record: " + why) }
	switch {
	case r.Format != 1:
		return bad("unknown format")
	case r.Source != SourceMudlet && r.Source != SourceMudForge:
		return bad("the source is mudlet or mudforge")
	case !sha256Hex.MatchString(r.SourceSHA) || !sha256Hex.MatchString(r.Manifest):
		return bad("it names the source and the manifest by SHA-256")
	case r.Converter.Name == "" || r.Converter.Version == "" || chars(r.Converter.Name) > 80 || chars(r.Converter.Version) > 40:
		return bad("it names the converter and its version")
	}
	for _, p := range r.Permissions {
		if _, ok := platformOf(p.Name); !ok {
			if _, known := permission(p.Name); !known {
				return bad(fmt.Sprintf("unknown permission %q", p.Name))
			}
		}
	}
	for _, u := range r.Unconverted {
		if u.What == "" || u.Line < 0 {
			return bad("each unconverted entry says what")
		}
	}
	for _, p := range r.Ported {
		if p.What == "" || p.ForVersion == "" {
			return bad("each ported entry says what and for which version")
		}
	}
	for _, b := range r.Bundled {
		if b.Name == "" || b.License == "" || b.Source == "" {
			return bad("each bundled entry has a name, a license and a source")
		}
	}
	return nil
}

// NewConversion builds the unsigned record; path is the converter's certificate path. Sign it with SigConversion.
func NewConversion(r Conversion, path []Object) (Object, error) {
	r.Format = 1
	r.Permissions, r.Unconverted = append([]Permission{}, r.Permissions...), append([]Unconverted{}, r.Unconverted...)
	if err := r.check(); err != nil {
		return nil, err
	}
	o, err := object(r)
	if err != nil {
		return nil, err
	}
	o["path"] = objectList(path)
	return o, nil
}

// VerifyConversion checks a conversion record and its signer.
func VerifyConversion(c *Chain, revs Revocations, o Object, now time.Time) (Conversion, error) {
	var r Conversion
	if err := only(o, "format", "source", "source_sha256", "manifest_sha256", "converter", "permissions", "unconverted", "ported", "bundled", "time", "path", "sigs"); err != nil {
		return r, err
	}
	if err := decode(o, &r); err != nil {
		return r, &CertificateError{CertMalformed, err}
	}
	if err := r.check(); err != nil {
		return r, &CertificateError{CertMalformed, err}
	}
	cert, err := recordSigner(c, revs, RoleConverter, SigConversion, o, r.Time, now)
	r.KeyID = cert.KeyID
	return r, err
}

// ConvertedID is the id of a converted package: cv/<source>/<name>-<first 8 of the source hash>, the name reduced to
// the characters of an id part.
func ConvertedID(source, name, sourceSHA string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', (r == '.' || r == '_' || r == '-') && b.Len() > 0:
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	n := b.String()
	if len(n) > 55 {
		n = n[:55]
	}
	if n = strings.TrimRight(n, "-._"); n == "" {
		n = "package"
	}
	return KindConverted + "/" + source + "/" + n + "-" + sourceSHA[:min(8, len(sourceSHA))]
}

// Matches reports whether a record is about this package: the manifest, a cv/ id of the record's source and hash, the
// same permissions, and the author signature of the converter that signed the record.
func (r Conversion) Matches(p *Package) error {
	if p.SHA != r.Manifest {
		return errors.New("the record is for another package")
	}
	if id := p.Manifest.ID; !strings.HasPrefix(id, KindConverted+"/"+r.Source+"/") || !strings.HasSuffix(id, "-"+r.SourceSHA[:8]) {
		return fmt.Errorf("a converted package is %s/%s/<name>-%s, not %s", KindConverted, r.Source, r.SourceSHA[:8], id)
	}
	_, keyID, err := VerifyAuthor(p)
	if err != nil {
		return err
	}
	if keyID != r.KeyID {
		return errors.New("the package is not signed by the converter that made the record")
	}
	names := func(l []Permission) []string {
		var out []string
		for _, x := range l {
			out = append(out, x.Name+"\n"+x.Reason)
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(names(r.Permissions), names(p.Manifest.Permissions)) {
		return errors.New("the record's permissions are not the manifest's")
	}
	return nil
}

// The records a converted package may carry under signatures/, beside its author signature: the conversion record,
// and a scan of the converted package. They are outside the manifest, and signed themselves.
const (
	recordConversion = "conversion"
	recordScan       = "scan"
)

// What Change.Scan says.
const (
	ScanPassed = "Scanned"
	ScanFailed = "Scan failed"
	ScanNone   = "Not scanned"
)

// ConvertedInfo is what the player is shown about a converted package, beside the permissions of the change: it
// comes from outside this system of trust, so nothing about it is taken as given.
type ConvertedInfo struct {
	Source string `json:"source"` // mudlet or mudforge
	// SourceSHA is the hash of the original; "" when no conversion record came with the package.
	SourceSHA string `json:"source_sha256,omitempty"`
	Converter string `json:"converter,omitempty"` // name and version
	Author    string `json:"author,omitempty"`    // of the original, as the package states it; nobody vouches for it
	Address   string `json:"address,omitempty"`   // of the original, where the package states one
	// Permissions is everything the conversion says it does, send and lines included.
	Permissions []Permission `json:"permissions,omitempty"`
	// Found and Findings are from a scan of the converted package, if one came with it.
	Found    []string `json:"found,omitempty"`
	Findings []string `json:"findings,omitempty"`
	// Unconverted is what could not be converted. It is only known when SourceSHA is set.
	Unconverted []Unconverted `json:"unconverted,omitempty"`
	Ported      []Ported      `json:"ported,omitempty"`
	Bundled     []Bundled     `json:"bundled,omitempty"`
}

// convertedInfo reads what Client.converted has already verified.
func convertedInfo(c *Client, p *Package) *ConvertedInfo {
	m := p.Manifest
	info := &ConvertedInfo{Permissions: m.Permissions}
	if parts := strings.Split(m.ID, "/"); len(parts) == 3 {
		info.Source = parts[1]
	}
	if m.Publisher != nil {
		info.Author = m.Publisher.Name
	}
	if m.Origin != nil {
		info.Address = m.Origin.Repo
	}
	if o, has := p.Records[recordConversion]; has {
		if r, err := VerifyConversion(c.Chain, c.Revocations(), o, c.Now()); err == nil && r.Matches(p) == nil {
			info.SourceSHA, info.Converter = r.SourceSHA, r.Converter.Name+" "+r.Converter.Version
			info.Unconverted, info.Ported, info.Bundled = r.Unconverted, r.Ported, r.Bundled
		}
	}
	if o, has := p.Records[recordScan]; has {
		if r, err := VerifyReview(c.Chain, c.Revocations(), AttestScanned, o, c.Now()); err == nil && r.Manifest == p.SHA {
			info.Found, info.Findings = r.Permissions, r.Findings
		}
	}
	return info
}

// scanWord is what the player is told of the scan of a release: from the trust list, or for a converted package
// from the scan that came with it.
func scanWord(c *Client, p *Package) string {
	word := ScanNone
	if t := c.trustView(); t != nil {
		for _, r := range t.Reviews[p.SHA] {
			if r.Verdict != VerdictPass {
				return ScanFailed
			}
			word = ScanPassed
		}
	}
	if o, has := p.Records[recordScan]; has && word == ScanNone && c.Chain != nil && nameKind(p.Manifest.ID) == KindConverted {
		if r, err := VerifyReview(c.Chain, c.Revocations(), AttestScanned, o, c.Now()); err == nil && r.Manifest == p.SHA {
			if r.Verdict != VerdictPass {
				return ScanFailed
			}
			word = ScanPassed
		}
	}
	return word
}

// reviewsOf is every verified scan of a release: the trust list's, and the one that came with a converted package.
func reviewsOf(c *Client, p *Package) []Review {
	var out []Review
	if t := c.trustView(); t != nil {
		out = append(out, t.Reviews[p.SHA]...)
	}
	if o, has := p.Records[recordScan]; has && nameKind(p.Manifest.ID) == KindConverted {
		if r, err := VerifyReview(c.Chain, c.Revocations(), AttestScanned, o, c.Now()); err == nil && r.Manifest == p.SHA {
			out = append(out, r)
		}
	}
	return out
}
