package gmcpkg

// The manifest checks, field by field: the same constraints as the standard's schemas, so a
// publisher learns of every mistake at once and a host refuses what a schema would.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// FieldError is one problem with one manifest member, such as "entries[0].priority".
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// FieldErrors is every problem found.
type FieldErrors []FieldError

func (e FieldErrors) Error() string {
	var out []string
	for _, f := range e {
		if f.Field == "" {
			out = append(out, f.Message)
		} else {
			out = append(out, f.Field+": "+f.Message)
		}
	}
	return strings.Join(out, "; ")
}

func (e *FieldErrors) add(field, format string, args ...any) {
	*e = append(*e, FieldError{field, fmt.Sprintf(format, args...)})
}

var (
	sha256Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	publicKeyRe  = regexp.MustCompile(`^ed25519:[A-Za-z0-9+/_-]+={0,2}$`)
	libNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	platformIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	capabilityRe = regexp.MustCompile(`^[a-z0-9]+:[a-z0-9._-]+$`)
	tokenRe      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	featureRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	rangeRe      = regexp.MustCompile(`^(\*|(\^|~|>=|<=|<|>|=)?[0-9]+(\.[0-9]+){0,2}( (\^|~|>=|<=|<|>|=)?[0-9]+(\.[0-9]+){0,2})*)$`)
	fullSemverRe = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
)

func chars(s string) int { return utf8.RuneCountInString(s) }

func unique[T comparable](list []T) bool {
	seen := map[T]bool{}
	for _, v := range list {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func (m Manifest) validate() error {
	if p := m.problems(); len(p) > 0 {
		return p
	}
	return nil
}

// problems checks everything about a manifest that does not need the files' bytes.
func (m Manifest) problems() FieldErrors {
	var e FieldErrors
	kind, known := rules.Kinds[m.Kind]
	if m.Format != 1 {
		e.add("format", "unknown manifest format")
	}
	if !idRe.MatchString(m.ID) {
		e.add("id", "bad id %q: <kind>/<owner>/<package> in lower case, kind dev, mu, srv, c or cv", m.ID)
	}
	if !fullSemverRe.MatchString(m.Version) {
		e.add("version", "bad version %q", m.Version)
	}
	if !known {
		e.add("kind", "unknown kind %q", m.Kind)
	}
	if n := chars(m.Title); n < 1 || n > rules.Limits.Title {
		e.add("title", "a title of 1 to %d characters is required", rules.Limits.Title)
	}
	if chars(m.Description) > rules.Limits.Description {
		e.add("description", "over %d characters", rules.Limits.Description)
	}
	if slices.ContainsFunc(m.Scopes, func(s string) bool { return s != "world" && s != "global" }) || !unique(m.Scopes) ||
		m.Scope != "" && m.Scope != "world" && m.Scope != "global" {
		e.add("scope", "bad scope: world, global or both")
	}
	if len(m.Buildable) > 0 {
		switch {
		case m.Kind != "world" && m.Kind != "library":
			e.add("buildable", "only a world package or a library may be built on")
		case !unique(m.Buildable):
			e.add("buildable", "a kind is listed twice")
		case slices.ContainsFunc(m.Buildable, func(k string) bool { return !slices.Contains(buildableKinds, k) }):
			e.add("buildable", "the kinds are %s", strings.Join(buildableKinds, ", "))
		}
	}
	art := m.IsArtLibrary()
	if art {
		m.checkArtLibrary(&e)
	}
	if known {
		if kind.Targets && !art && len(m.Targets) == 0 {
			e.add("targets", "targets are required")
		}
		if !kind.Entries && len(m.Entries) > 0 {
			e.add("entries", "a %s declares no entries", m.Kind)
		}
		if !kind.Permissions && len(m.Permissions) > 0 {
			e.add("permissions", "a %s declares no permissions", m.Kind)
		}
		if !art && kind.Provides != (len(m.Provides) > 0) {
			e.add("provides", "provides is for libraries, and every library has it")
		}
		if want := rules.KindScope[m.Kind]; want != "" && !m.Allows(want) {
			e.add("scope", "a %s has scope %s", m.Kind, want)
		} else if want == "" && kind.Scope != "" && !m.Allows(kind.Scope) {
			e.add("scope", "a %s has scope %s", m.Kind, kind.Scope)
		}
	}
	if m.Publisher != nil && m.Publisher.Name == "" {
		e.add("publisher.name", "required")
	}
	if m.Publisher != nil && m.Publisher.Key != "" && !publicKeyRe.MatchString(m.Publisher.Key) {
		e.add("publisher.key", "is ed25519:<base64>")
	}
	platforms := map[string]bool{}
	for i, t := range m.Targets {
		at := fmt.Sprintf("targets[%d]", i)
		if !platformIDRe.MatchString(t.Platform) {
			e.add(at+".platform", "bad platform id %q", t.Platform)
		}
		if !rangeRe.MatchString(t.Versions) {
			e.add(at+".versions", "bad version range %q", t.Versions)
		}
		if t.Sandbox != "" && t.Sandbox != "enforced" && t.Sandbox != "none" {
			e.add(at+".sandbox", "is enforced or none, not %q", t.Sandbox)
		}
		if !unique(t.Features) || slices.ContainsFunc(t.Features, func(f string) bool { return !tokenRe.MatchString(f) }) {
			e.add(at+".features", "bad or repeated token")
		}
		if platforms[t.Platform] {
			e.add(at+".platform", "one target per platform")
		}
		platforms[t.Platform] = true
	}
	for i, p := range m.Permissions {
		at := fmt.Sprintf("permissions[%d]", i)
		rule, ok := permission(p.Name)
		if _, platform := platformOf(p.Name); platform {
			ok = true // the platform defines it; a host checks its own
		}
		if !ok {
			e.add(at+".name", "bad permission %q", p.Name)
		}
		if n := chars(p.Reason); n < 1 || n > rules.Limits.Reason {
			e.add(at+".reason", "bad permission %q: a reason of 1 to %d characters is required", p.Name, rules.Limits.Reason)
		}
		if rule.GlobalOnly && !m.Allows("global") {
			e.add(at+".name", "a world package may not ask for %s", p.Name)
		}
	}
	has := func(p string) bool { return slices.ContainsFunc(m.Files, func(f File) bool { return f.Path == p }) }
	needs := func(at string, list []Feature) {
		for i, f := range list {
			if !featureRe.MatchString(f.Name) || f.Version < 1 {
				e.add(fmt.Sprintf("%s.features[%d]", at, i), "a name and a version of at least 1 are required")
			}
		}
	}
	// script checks one script an entry names, its own or one of also
	script := func(at, lang, file string) {
		// A language that cannot be confined to a world is for client extensions only.
		if slices.Contains(rules.ClientOnly, lang) && (kind.Scope != "global" || m.Allows("world")) {
			e.add(at+".lang", "a %s entry is only for a client extension with global scope", lang)
		}
		if want := rules.LangTarget[lang]; want != "" && !slices.ContainsFunc(m.Targets, func(t Target) bool { return t.Platform == want }) {
			e.add(at+".lang", "a %s entry needs a %s target", lang, want)
		}
		if !has(file) {
			e.add(at+".file", "entry %s is not a file of the package", file)
		}
	}
	for i, n := range m.Entries {
		at := fmt.Sprintf("entries[%d]", i)
		// Any language may be named; a host runs the ones it knows (part III, section 2).
		if !langRe.MatchString(n.Lang) {
			e.add(at+".lang", "bad language name %q", n.Lang)
		}
		script(at, n.Lang, n.File)
		if n.Priority < 1 {
			e.add(at+".priority", "must be at least 1")
		}
		if !unique(n.Requires) || slices.ContainsFunc(n.Requires, func(t string) bool { return !tokenRe.MatchString(t) }) {
			e.add(at+".requires", "bad or repeated token")
		}
		if !unique(n.For) || slices.ContainsFunc(n.For, func(p string) bool { return !platformIDRe.MatchString(p) }) {
			e.add(at+".for", "bad or repeated platform id")
		}
		if len(n.Also) > 0 && !slices.Contains(n.Requires, FeatureEntryAlso) {
			e.add(at+".requires", "an entry with also must require %s", FeatureEntryAlso)
		}
		langs := map[string]bool{n.Lang: true}
		for j, s := range n.Also {
			sa := fmt.Sprintf("%s.also[%d]", at, j)
			switch {
			case !langRe.MatchString(s.Lang):
				e.add(sa+".lang", "bad language name %q", s.Lang)
			case langs[s.Lang]:
				e.add(sa+".lang", "the entry already runs a %s script; one script per language", s.Lang)
			}
			langs[s.Lang] = true
			script(sa, s.Lang, s.File)
		}
		for j, l := range n.Libraries {
			la := fmt.Sprintf("%s.libraries[%d]", at, j)
			if !libNameRe.MatchString(l.ID) {
				e.add(la+".id", "bad library name %q: the name a library provides, not a package id", l.ID)
			}
			if !rangeRe.MatchString(l.Version) {
				e.add(la+".version", "bad version range %q", l.Version)
			}
			needs(la, l.Features)
		}
	}
	for i, n := range m.Requires {
		at := fmt.Sprintf("requires[%d]", i)
		switch {
		case (n.ID == "") == (n.Capability == ""):
			e.add(at, "give exactly one of id or capability")
		case n.ID != "" && !idRe.MatchString(n.ID):
			e.add(at+".id", "bad id %q", n.ID)
		case n.Capability != "" && !capabilityRe.MatchString(n.Capability):
			e.add(at+".capability", "bad capability %q", n.Capability)
		}
		if n.Version != "" && !rangeRe.MatchString(n.Version) {
			e.add(at+".version", "bad version range %q", n.Version)
		}
		if !unique(n.Accepts) || slices.ContainsFunc(n.Accepts, func(id string) bool { return !idRe.MatchString(id) }) {
			e.add(at+".accepts", "bad or repeated id")
		}
		needs(at, n.Features)
	}
	for i, id := range m.Conflicts {
		if !idRe.MatchString(id) || slices.Index(m.Conflicts, id) != i {
			e.add(fmt.Sprintf("conflicts[%d]", i), "bad or repeated id %q", id)
		}
	}
	for i, p := range m.Provides {
		at := fmt.Sprintf("provides[%d]", i)
		if p.ID == "" && p.Capability == "" {
			e.add(at, "give an id or a capability")
		}
		if p.ID != "" {
			if !libNameRe.MatchString(p.ID) {
				e.add(at+".id", "bad library name %q", p.ID)
			}
			if !has(p.Module) {
				e.add(at+".module", "library %s needs a module file", p.ID)
			}
			if p.Lang == "" {
				e.add(at+".lang", "required")
			}
		}
		if p.Capability != "" && !capabilityRe.MatchString(p.Capability) {
			e.add(at+".capability", "bad capability %q", p.Capability)
		}
		if p.Lang != "" && !langRe.MatchString(p.Lang) {
			e.add(at+".lang", "bad language name %q", p.Lang)
		}
		if p.Version == "" {
			e.add(at+".version", "required")
		}
		needs(at, p.Features)
	}
	if m.ABI != nil && (m.ABI.Name == "" || m.ABI.Version < 1) {
		e.add("abi", "a name and a version of at least 1 are required")
	}
	for name, p := range m.Profiles {
		if !platformIDRe.MatchString(name) || !goodName(p.File) {
			e.add("profiles."+name, "bad profile name or file")
		}
	}
	for i, f := range m.Files {
		if !goodName(f.Path) || !fs.ValidPath(f.Path) {
			e.add(fmt.Sprintf("files[%d].path", i), "bad file name %q", f.Path)
		}
		if !sha256Re.MatchString(f.SHA) {
			e.add(fmt.Sprintf("files[%d].sha256", i), "is 64 lower-case hexadecimal digits")
		}
	}
	m.checkAttributes(&e, has)
	if err := checkSettings(m.Settings); err != nil {
		e.add("settings", "%s", strings.TrimPrefix(err.Error(), "settings: "))
	}
	return e
}

func (m Manifest) checkAttributes(e *FieldErrors, has func(string) bool) {
	if m.Attributes == nil {
		return
	}
	if b, err := json.Marshal(m.Attributes); err != nil || len(b) > rules.Limits.Attributes {
		e.add("attributes", "over %d bytes", rules.Limits.Attributes)
	}
	words := func(name string, max int, ok func(string) bool) {
		v, present := m.Attributes[name]
		if !present {
			return
		}
		list, isList := v.([]any)
		good := isList && (max == 0 || len(list) <= max)
		seen := map[string]bool{}
		for _, item := range list {
			s, isString := item.(string)
			good = good && isString && ok(s) && !seen[s]
			seen[s] = true
		}
		if !good {
			e.add("attributes."+name, "bad, repeated or too many values")
		}
	}
	if v, ok := m.Attributes["role"]; ok {
		if s, _ := v.(string); !platformIDRe.MatchString(s) {
			e.add("attributes.role", "is one lower-case word")
		}
	}
	words("audience", 0, func(s string) bool { return slices.Contains([]string{"player", "builder", "author", "staff"}, s) })
	words("categories", 16, func(s string) bool { return chars(s) >= 1 && chars(s) <= 64 })
	if v, ok := m.Attributes["documents"]; ok {
		list, _ := v.([]any)
		good := len(list) > 0
		for _, item := range list {
			o, _ := item.(Object)
			id, _ := o["id"].(string)
			rng, has := o["versions"].(string)
			n := 1
			if _, ok := o["versions"]; ok {
				n = 2
				good = good && has && rangeRe.MatchString(rng)
			}
			good = good && idRe.MatchString(id) && len(o) == n
		}
		if !good {
			e.add("attributes.documents", "is a list of {id, versions}")
		}
	}
	if v, ok := m.Attributes["icon"]; ok {
		if s, _ := v.(string); !goodName(s) || !has(s) {
			e.add("attributes.icon", "is not a file of the package")
		}
	}
}

// known are the members the schemas allow in each object below the top level.
var known = map[string][]string{
	"publisher": {"name", "key"}, "source": {"repo", "commit"}, "abi": {"name", "version"},
	"targets":     {"platform", "versions", "features", "sandbox"},
	"permissions": {"name", "reason"},
	"entries":     {"lang", "file", "requires", "priority", "for", "libraries", "also"},
	"also":        {"lang", "file"},
	"libraries":   {"id", "version", "optional", "features"},
	"requires":    {"id", "capability", "version", "optional", "features", "accepts"},
	"provides":    {"id", "lang", "capability", "version", "features", "coverage", "notes", "module"},
	"features":    {"name", "version", "optional"},
	"settings":    {"key", "type", "default", "label", "help", "choices", "min", "max", "secret", "perWorld"},
}

// strict finds what only a publisher refuses: unknown members, and members present but empty.
func strict(o Object) FieldErrors {
	var e FieldErrors
	var walk func(at, kind string, v any)
	walk = func(at, kind string, v any) {
		switch x := v.(type) {
		case []any:
			for i, item := range x {
				walk(fmt.Sprintf("%s[%d]", at, i), kind, item)
			}
		case Object:
			for _, k := range sortedKeys(x) {
				if !slices.Contains(known[kind], k) {
					e.add(at+"."+k, "unknown member")
				} else if k == "libraries" || k == "also" || k == "features" && kind != "targets" {
					walk(at+"."+k, k, x[k])
				}
			}
		}
	}
	for _, k := range sortedKeys(o) {
		if !slices.Contains(rules.Members, k) {
			e.add(k, "unknown manifest member %q", k)
		} else if _, ok := known[k]; ok {
			walk(k, k, o[k])
		}
	}
	if v, ok := o["license"]; ok && v == "" {
		e.add("license", "is empty")
	}
	if v, ok := o["targets"].([]any); ok && len(v) == 0 {
		e.add("targets", "is empty")
	}
	return e
}

// CheckManifest checks a source folder's mudpackage.json (one without "files") or a packed one,
// returning every problem. With a source manifest, whether the named files exist is checked
// by CheckSource.
func CheckManifest(manifest []byte) FieldErrors {
	o, err := Parse(manifest)
	if err != nil {
		return FieldErrors{{"", rules.ManifestFile + ": " + err.Error()}}
	}
	_, packed := o["files"]
	m, e := checkObject(o)
	if !packed {
		e = slices.DeleteFunc(e, func(f FieldError) bool {
			return strings.Contains(f.Message, "is not a file of the package") || strings.Contains(f.Message, "needs a module file") && m != nil
		})
	}
	return e
}

func checkObject(o Object) (*Manifest, FieldErrors) {
	e := strict(o)
	if _, err := Canonical(o); err != nil {
		e.add("", "%v", err)
	}
	var m Manifest
	if err := decode(o, &m); err != nil {
		var t *json.UnmarshalTypeError
		if errors.As(err, &t) {
			e.add(strings.TrimPrefix(t.Field, "plain."), "wrong type: %s given", t.Value)
		} else {
			e.add("", "%v", err)
		}
		return nil, e
	}
	return &m, append(e, m.problems()...)
}
