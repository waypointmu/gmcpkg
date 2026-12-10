package gmcpkg

// Art libraries (part III, section 4.3): a library of role "art" holds pictures that other
// packages share, and nothing that runs.

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

func artRole(kind string, attributes map[string]any) bool {
	role, _ := attributes["role"].(string)
	return kind == "library" && role == rules.ArtLibrary.Role
}

// IsArtLibrary reports whether a manifest is an art library: kind "library" with
// attributes.role "art".
func (m Manifest) IsArtLibrary() bool { return artRole(m.Kind, m.Attributes) }

// ArtLibraryFile reports whether an art library may hold a file: compiled art, pictures, 3D models, fonts and
// metadata, nothing that runs.
func ArtLibraryFile(name string) bool { return artFile(name) }

// artFile reports whether an art library may hold a file.
func artFile(name string) bool {
	base := path.Base(name)
	if slices.Contains(rules.ArtLibrary.Names, base) {
		return true
	}
	ext, ok := strings.CutPrefix(path.Ext(base), ".")
	return ok && slices.Contains(rules.ArtLibrary.Extensions, strings.ToLower(ext))
}

func (m Manifest) checkArtLibrary(e *FieldErrors) {
	if len(m.Entries) > 0 {
		e.add("entries", "an art library has no entries")
	}
	if len(m.Permissions) > 0 {
		e.add("permissions", "an art library has no permissions")
	}
	if len(m.Provides) > 0 {
		e.add("provides", "an art library provides nothing: it is required by id")
	}
	if m.ABI != nil {
		e.add("abi", "an art library has no abi")
	}
	for i, f := range m.Files {
		if !artFile(f.Path) {
			e.add(fmt.Sprintf("files[%d].path", i), "%s is not allowed in an art library: only compiled art, models, pictures, fonts and metadata", f.Path)
		}
	}
}
