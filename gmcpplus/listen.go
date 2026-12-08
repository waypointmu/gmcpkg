package gmcpplus

// <listen name="..."/>: the GMCP messages a package listens for (SPEC.3 3.3.3).

import (
	"regexp"
	"slices"
	"strings"
)

var reListen = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*)*(\.\*)?$`)

// notListened are the namespaces no package may listen under. Names match without regard to case.
var notListened = []string{"core", "char.login", "gnext"}

// ValidListen reports whether a <listen> may name this: a message name, or a prefix ending in
// ".*", not under Core, Char.Login or GNext.
func ValidListen(name string) bool {
	if !reListen.MatchString(name) {
		return false
	}
	n := strings.ToLower(strings.TrimSuffix(name, ".*"))
	return !slices.ContainsFunc(notListened, func(r string) bool { return n == r || strings.HasPrefix(n, r+".") })
}

// Listened reports whether a name, or a prefix ending in ".*", is wholly within what a <listen>
// list declares. "A.*" is the names under A, not A itself.
func Listened(listen []string, name string) bool {
	if !ValidListen(name) {
		return false
	}
	want, wild := strings.CutSuffix(strings.ToLower(name), ".*")
	return slices.ContainsFunc(listen, func(d string) bool {
		if !ValidListen(d) {
			return false
		}
		base, prefix := strings.CutSuffix(strings.ToLower(d), ".*")
		switch {
		case !prefix:
			return !wild && want == base
		case wild && want == base:
			return true
		}
		return strings.HasPrefix(want, base+".")
	})
}
