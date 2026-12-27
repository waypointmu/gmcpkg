package gmcpkg

// The publisher's check of linked packages (part III, section 7.8): would the dependencies in
// this package's own namespace link to it, as it is about to be signed.

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/waypointmu/gmcpkg/gmcpplus"
)

// Signing is who a source folder will be signed by (BuildOptions.Signing).
type Signing struct {
	Public   string   // Key.Public or KeyFileInfo.Public
	Cert     Object   // the certificate it will be packed with, if any
	Parents  []Object // the certificates above Cert, when it was issued by an intermediate
	Rotation Object   // the rotation record it will carry, if any
	// Chain checks certificates. Without it a certificate is taken at its word.
	Chain *Chain
	Now   time.Time // the zero value is now
}

type linkTarget struct {
	version string
	pkg     *Package // nil for a source folder, which nothing has signed yet
}

func linkTargets(paths []string) (map[string]linkTarget, error) {
	out := map[string]linkTarget{}
	for _, path := range paths {
		fail := func(err error) (map[string]linkTarget, error) {
			return nil, fmt.Errorf("dependency %s: %w", path, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			return fail(err)
		}
		if info.IsDir() {
			var m Manifest
			b, err := readLocal(filepath.Join(path, rules.ManifestFile), rules.Limits.Manifest)
			if err != nil {
				return fail(err)
			}
			o, err := Parse(b)
			if err == nil {
				err = decode(o, &m)
			}
			if err != nil {
				return fail(err)
			}
			out[m.ID] = linkTarget{version: m.Version}
			continue
		}
		b, err := readLocal(path, Limits{}.archive())
		if err != nil {
			return fail(err)
		}
		p, err := openAny(b)
		if err != nil {
			return fail(err)
		}
		out[p.Manifest.ID] = linkTarget{p.Manifest.Version, p}
	}
	return out, nil
}

// wouldLink compares the signing to come with a packed dependency.
func wouldLink(id string, s Signing, dependency *Package) LinkReason {
	if s.Now.IsZero() {
		s.Now = time.Now()
	}
	c := NewClient(s.Chain, "", "")
	c.Now = func() time.Time { return s.Now }
	theirs, why := publisherOf(c, dependency, false, false, "")
	if why != "" {
		return why
	}
	if _, has := dependency.Records["author"]["path"]; has && s.Chain == nil {
		theirs.certified = true
	}
	_, key, err := ParsePublic(s.Public)
	if err != nil {
		return LinkBadSignature
	}
	mine := publisher{id: id, key: key, certified: s.Cert != nil, rotation: s.Rotation}
	if s.Cert != nil && s.Chain != nil && CheckPath(s.Chain, nil, append([]Object{s.Cert}, s.Parents...), s.Public, id, s.Now) != nil {
		return LinkBadSignature
	}
	certified := s.Chain.Reserved(id) || s.Chain.Reserved(theirs.id)
	return samePublisher(mine, theirs, certified, c.Revocations(), s.Now)
}

var linkAdvice = map[LinkReason]string{
	LinkUnsigned:       "it is not signed",
	LinkBadSignature:   "a signature or certificate is not valid",
	LinkNotCertified:   "the namespace is certified, and both must be signed with a certificate for it",
	LinkOtherPublisher: "it is signed with another key: sign both with one key, or pack the newer key's release with the rotation record",
}

// checkLinks warns of each dependency in the same namespace that would not link, or that was
// not to hand to be checked.
func (t *sourceTree) checkLinks(m Manifest, o BuildOptions) error {
	targets, err := linkTargets(o.LinkWith)
	if err != nil {
		return err
	}
	// What the package declares as art packs, and the art libraries given for their names.
	var g gmcpplus.GMCP
	var artPacks []string
	if b := t.payload[gmcpplus.JSONFile]; b != nil && gmcpplus.Decode(b, &g) == nil {
		artPacks = slices.Collect(maps.Values(g.ArtPacks))
	}
	given, err := linkTargets(o.ArtPacks)
	if err != nil {
		return err
	}
	artPacks = append(artPacks, slices.Collect(maps.Keys(given))...)
	for _, n := range m.Requires {
		if n.ID == "" || n.ID == m.ID || publisherName(n.ID) != publisherName(m.ID) {
			continue
		}
		warn := func(code, format string, a ...any) {
			t.warnings = append(t.warnings, gmcpplus.Issue{File: rules.ManifestFile, Code: code, Warning: true,
				Message: n.ID + ": " + fmt.Sprintf(format, a...)})
		}
		dep, given := targets[n.ID]
		art := given && dep.pkg != nil && dep.pkg.Manifest.IsArtLibrary() || slices.Contains(artPacks, n.ID)
		if art {
			continue // drawn from without a link
		}
		if slices.ContainsFunc(m.Targets, func(t Target) bool { return t.Platform == "gnext" && !slices.Contains(t.Features, "linked") }) {
			warn("link_feature", `a package that relies on the link lists "linked" in the features of its gnext target`)
		}
		switch {
		case !given:
			warn("link_unchecked", "give its release to check that the two link")
		case !InRange(dep.version, n.Version):
			warn("link_version", "%s is outside the required %s, so the two would not link", dep.version, n.Version)
		case dep.pkg == nil:
			warn("link_unchecked", "a source folder shows no signer; give its packed release")
		case o.Signing == nil:
			warn("link_unchecked", "give the key this package will be signed with")
		default:
			if why := wouldLink(m.ID, *o.Signing, dep.pkg); why != "" {
				warn("link_"+string(why), "the two would not link: %s", linkAdvice[why])
			}
		}
	}
	return nil
}
