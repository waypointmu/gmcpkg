package gmcpkg

// Built-in libraries: a choice a host may make (Config.BuiltIn), not part of the standard.
// The host's program carries the library itself, so a requirement it meets is met with nothing
// installed and nothing locked. A requirement it does not meet is resolved like any other
// library's: an installed one, then the sources. Packages declare it the ordinary way.

import (
	"path"
	"slices"
	"strings"

	"github.com/waypointmu/gmcpkg/gmcpplus"
)

// builtInMeets reports whether a built-in library meets a requirement.
func builtInMeets(built []Provide, n Need, lang string) bool {
	return slices.ContainsFunc(built, func(p Provide) bool {
		return p.ID == n.ID && p.Lang == lang && InRange(p.Version, n.Version) && !slices.ContainsFunc(n.Features, func(f Feature) bool {
			return !f.Optional && !slices.ContainsFunc(p.Features, func(g Feature) bool { return g.Name == f.Name && g.Version >= f.Version })
		})
	})
}

// builtInVersion is the version of the built-in library of a name, "" when there is none.
func builtInVersion(built []Provide, name, lang string) string {
	for _, p := range built {
		if p.ID == name && p.Lang == lang {
			return p.Version
		}
	}
	return ""
}

// bundled warns of a copy of cairn inside a package: a client gives require("cairn") its own
// or a library package the manifest asks for, never a file of the package.
func bundled(files []File, m *Manifest) []gmcpplus.Issue {
	if m != nil && slices.ContainsFunc(m.Provides, func(p Provide) bool { return p.ID == "cairn" }) {
		return nil
	}
	for _, f := range files {
		ext := path.Ext(f.Path)
		if ext != ".lua" && ext != ".js" {
			continue
		}
		parts := strings.Split(f.Path, "/")
		base := strings.TrimSuffix(parts[len(parts)-1], ext)
		if slices.Contains(parts[:len(parts)-1], "cairn") || base == "cairn" || base == "cairn.wpmu" {
			return []gmcpplus.Issue{{File: f.Path, Code: "bundled_cairn",
				Message: `a copy of cairn is in the package and is not used for require("cairn"): leave it out and list cairn in the entry's "libraries"`}}
		}
	}
	return nil
}
