package gmcpkg

// Package names (trust contract, section 2.1). An id is <kind>/<owner>/<package>, and a name pattern is that or
// <kind>/<owner>/*. The publisher is <kind>/<owner>. Games are under mu/, developers under dev/; srv/ (server makers)
// and c/ (client makers) are held by communities.

import (
	"regexp"
	"strings"
)

const (
	KindDeveloper = "dev"
	KindGame      = "mu"
	KindServer    = "srv"
	KindClient    = "c"
	// KindConverted holds packages a converter made from another client's: cv/<source>/<name>-<hash>.
	KindConverted = "cv"
)

const (
	namePart      = `[a-z0-9][a-z0-9._-]{0,63}`
	publisherPart = `(?:` + KindDeveloper + `|` + KindGame + `|` + KindServer + `|` + KindClient + `|` + KindConverted + `)/` + namePart
)

var (
	idRe      = regexp.MustCompile(`^` + publisherPart + `/` + namePart + `$`)
	patternRe = regexp.MustCompile(`^` + publisherPart + `/(?:\*|` + namePart + `)$`)
)

// goodPattern reports whether p is <kind>/<owner>/* or an id.
func goodPattern(p string) bool { return patternRe.MatchString(p) }

// publisherName is the publisher of an id: <kind>/<owner>. (A host package's "_format" for its two-part id.)
func publisherName(id string) string {
	i := strings.LastIndex(id, "/")
	if i < 0 {
		return id
	}
	return id[:i]
}

// nameKind is the first part of an id or pattern.
func nameKind(p string) string {
	kind, _, _ := strings.Cut(p, "/")
	return kind
}

// heldByCommunity reports a name only a community holds.
func heldByCommunity(p string) bool { return nameKind(p) == KindServer || nameKind(p) == KindClient }

// checkNamespaces is the part of the naming rules that a role and its names settle alone. That srv/ and c/ names are
// the issuing community's takes the path: see communityNames.
func checkNamespaces(role string, patterns []string) error {
	for _, p := range patterns {
		kind := nameKind(p)
		switch {
		case role == RoleConverter:
			if owner := publisherName(p); owner != KindConverted+"/"+SourceMudlet && owner != KindConverted+"/"+SourceMudForge {
				return certErr(CertScope, "%q: a converter's names are under %s/%s/ and %s/%s/", p, KindConverted, SourceMudlet, KindConverted, SourceMudForge)
			}
		case kind == KindConverted:
			return certErr(CertScope, "%q: only a converter holds %s/ names", p, KindConverted)
		case role == RoleGame && kind != KindGame:
			return certErr(CertScope, "%q: a game's names are under %s/<name>/", p, KindGame)
		case role == RoleAuthor && kind != KindDeveloper && (kind == KindGame || strings.HasSuffix(p, "/*")):
			return certErr(CertScope, "%q: an author's names are under %s/<name>/, or single ids of its community", p, KindDeveloper)
		case (role == RoleIntermediate || role == RoleWeb) && !heldByCommunity(p):
			return certErr(CertScope, "%q: a community holds only %s/ and %s/ names", p, KindServer, KindClient)
		case role == RoleSole && kind == KindGame:
			return certErr(CertScope, "%q: a game publishes with its game certificate only, never as a sole signer", p)
		}
	}
	return nil
}

// communityNames holds every srv/ and c/ name of a certificate that publishes to those of the community whose
// certificate tops the path. A repository certificate serves names and holds none, so it is not held to this.
func communityNames(certs []Certificate) error {
	top := certs[len(certs)-1]
	for i, c := range certs {
		switch c.Role {
		case RoleStaff, RoleDevice, RoleAuthor, RoleSole, RoleDelegate:
		default:
			continue
		}
		for _, p := range c.Scope.Namespaces {
			if heldByCommunity(p) && (i == len(certs)-1 || top.Role != RoleIntermediate || !patternCovered(p, top.Scope.Namespaces)) {
				return certErr(CertScope, "%q is held by communities: it is no name of an issuing community", p)
			}
		}
	}
	return nil
}
