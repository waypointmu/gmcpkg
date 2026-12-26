package gmcpkg

import (
	"archive/zip"
	"bytes"
	"cmp"
	"compress/flate"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// rules.json is a copy of the standard's own file: kinds, permissions and limits change there,
// not in code. scripts/sync-rules.sh refreshes it and a test fails if it is stale.
//
//go:embed rules.json
var rulesJSON []byte

type kindRule struct {
	Targets     bool   `json:"targets"`
	Entries     bool   `json:"entries"`
	Provides    bool   `json:"provides"`
	Permissions bool   `json:"permissions"`
	Scope       string `json:"scope"`
}

type permissionRule struct {
	Name       string `json:"name"`
	Value      string `json:"value"`
	GlobalOnly bool   `json:"global_only"`
}

var rules = func() (r struct {
	Limits struct {
		Archive  int `json:"archive"`
		Unpacked int `json:"unpacked"`
		Ratio    int `json:"ratio"`
		Files    int `json:"files"`
		Script   int `json:"script"`
		Manifest int `json:"manifest"`
		Path     int `json:"path"`
		Depth    int `json:"dependency_depth"`

		Settings       int `json:"settings"`
		SettingKey     int `json:"setting_key"`
		SettingLabel   int `json:"setting_label"`
		SettingHelp    int `json:"setting_help"`
		SettingChoices int `json:"setting_choices"`
		SettingString  int `json:"setting_string"`
		Attributes     int `json:"attributes"`

		Title              int `json:"title"`
		Reason             int `json:"reason"`
		Description        int `json:"description"`
		RepositoryMetadata int `json:"repository_metadata"`
		Storage            int `json:"storage"`
	} `json:"limits"`
	KnownLanguages []string `json:"known_languages"`
	ClientOnly     []string `json:"client_only_languages"`
	SideBySide     []string `json:"side_by_side_kinds"`
	ArtLibrary     struct {
		Role       string   `json:"role"`
		Extensions []string `json:"extensions"`
		Names      []string `json:"names"`
	} `json:"art_library"`
	DefaultAccepts map[string][]string `json:"default_accepts"`
	DocumentRoles  map[string]struct {
		Default string   `json:"default"`
		Others  []string `json:"others"`
	} `json:"document_roles"`
	SettingTypes []string            `json:"setting_types"`
	Members      []string            `json:"manifest_members"`
	Kinds        map[string]kindRule `json:"kinds"`
	Permissions  []permissionRule    `json:"permissions"`
	GameImplied  []string            `json:"game_package_implied_permissions"`
	KindScope    map[string]string   `json:"kind_scope_includes"`      // kind -> a scope it must have
	LangTarget   map[string]string   `json:"language_requires_target"` // entry lang -> platform
	ManifestFile string              `json:"manifest_file"`            // in a package or source folder
}) {
	if err := json.Unmarshal(rulesJSON, &r); err != nil {
		panic("rules.json: " + err.Error())
	}
	return r
}()

var (
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	langRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,31}$`)
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,63}$`)
	semverRe = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

var platformRe = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,31})/[^\s]+$`)

// platformOf reports the platform of a "<platform>/<name>" permission (part II, section 3.1).
func platformOf(name string) (string, bool) {
	m := platformRe.FindStringSubmatch(name)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// permission finds the rule for a declared name such as "notify" or "net:example.org".
func permission(name string) (permissionRule, bool) {
	for _, p := range rules.Permissions {
		if p.Value == "" && name == p.Name {
			return p, true
		}
		if v, ok := strings.CutPrefix(name, p.Name+":"); p.Value != "" && ok && v != "" && !strings.ContainsAny(v, " \t\r\n") {
			// A host name never contains a path or a further colon.
			if p.Value != "host" || !strings.ContainsAny(v, ":/") {
				return p, true
			}
		}
	}
	return permissionRule{}, false
}

// File is a payload file in a manifest.
type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	SHA  string `json:"sha256"`
}

// Permission is a declared permission.
type Permission struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// Target is a platform the package supports.
type Target struct {
	Platform string   `json:"platform"`
	Versions string   `json:"versions"`
	Features []string `json:"features,omitempty"`
	Sandbox  string   `json:"sandbox,omitempty"`
}

// Need is a dependency: a package id or capability in "requires", or a library name in an entry.
type Need struct {
	ID         string    `json:"id,omitempty"`
	Capability string    `json:"capability,omitempty"`
	Version    string    `json:"version,omitempty"`
	Optional   bool      `json:"optional,omitempty"`
	Features   []Feature `json:"features,omitempty"`
	Accepts    []string  `json:"accepts,omitempty"`
}

// Feature is a feature set a library provides or a requirement names (part III, section 4.1).
type Feature struct {
	Name     string `json:"name"`
	Version  int    `json:"version"`
	Optional bool   `json:"optional,omitempty"`
}

// Publisher is the manifest's own statement of who published it. It proves nothing.
type Publisher struct {
	Name string `json:"name"`
	Key  string `json:"key,omitempty"`
}

// ABI is the host interface a library binds to.
type ABI struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// Profile names the file that carries a profile's entry document (part II, section 6).
type Profile struct {
	File string `json:"file"`
}

// FeatureEntryAlso is the host feature an entry with "also" must require, so that a host which does not know the
// member skips the entry instead of running only half of it.
const FeatureEntryAlso = "entry-also"

// Script is one script an entry runs beside its own (Entry.Also).
type Script struct {
	Lang string `json:"lang"`
	File string `json:"file"`
}

// Entry is a script entry point. Entries are alternatives: a host runs one of them. Also are scripts that start
// and stop with the chosen entry, as the same package.
type Entry struct {
	Lang      string   `json:"lang"`
	File      string   `json:"file"`
	Priority  int      `json:"priority"`
	Requires  []string `json:"requires,omitempty"`
	For       []string `json:"for,omitempty"`
	Libraries []Need   `json:"libraries,omitempty"`
	Also      []Script `json:"also,omitempty"`
}

// Langs are the languages a host needs to run the entry: its own, then those of Also.
func (e Entry) Langs() []string {
	out := []string{e.Lang}
	for _, s := range e.Also {
		out = append(out, s.Lang)
	}
	return out
}

// Provide is what a library supplies.
type Provide struct {
	ID         string    `json:"id,omitempty"`
	Lang       string    `json:"lang,omitempty"`
	Capability string    `json:"capability,omitempty"`
	Version    string    `json:"version"`
	Module     string    `json:"module,omitempty"`
	Features   []Feature `json:"features,omitempty"`
}

// Manifest is the part of mudpackage.json this implementation reads.
type Manifest struct {
	Format      int          `json:"format"`
	ID          string       `json:"id"`
	Kind        string       `json:"kind"`
	Version     string       `json:"version"`
	Title       string       `json:"title"`
	Description string       `json:"description,omitempty"`
	Scope       string       `json:"scope,omitempty"`
	Targets     []Target     `json:"targets,omitempty"`
	Permissions []Permission `json:"permissions,omitempty"`
	Entries     []Entry      `json:"entries,omitempty"`
	Requires    []Need       `json:"requires,omitempty"`
	Provides    []Provide    `json:"provides,omitempty"`
	Files       []File       `json:"files"`

	Publisher *Publisher         `json:"publisher,omitempty"`
	License   string             `json:"license,omitempty"`
	Conflicts []string           `json:"conflicts,omitempty"`
	ABI       *ABI               `json:"abi,omitempty"`
	Profiles  map[string]Profile `json:"profiles,omitempty"`
	Settings  []Setting          `json:"settings,omitempty"`
	Autorun   *bool              `json:"autorun,omitempty"` // nil means true
	// Buildable lists the kinds of dependent that another publisher may link to this package
	// read-only (ADR 0001 of the package standard): "skin", "look" and "art". Absent, it is closed.
	// Being in the manifest, it is covered by this package's author signature.
	Buildable []string `json:"buildable,omitempty"`
	// Attributes describe the package for browsing and placing it in an interface. They
	// grant nothing and never name a place to write (part II, section 6A).
	Attributes map[string]any `json:"attributes,omitempty"`
	Origin     *SourceRef     `json:"source,omitempty"`

	// Scopes is every scope the manifest names. Scope holds the value when there is one and
	// is empty for a package that may be used either way.
	Scopes []string `json:"-"`
}

// SourceRef says where a release was built from (the manifest's "source").
type SourceRef struct {
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
}

// UnmarshalJSON accepts "scope" as a string or a list.
func (m *Manifest) UnmarshalJSON(b []byte) error {
	type plain Manifest
	var in struct {
		plain
		Scope json.RawMessage `json:"scope"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*m = Manifest(in.plain)
	m.Scope, m.Scopes = "", nil
	if len(in.Scope) == 0 || string(in.Scope) == "null" {
		return nil
	}
	if in.Scope[0] == '[' {
		if err := json.Unmarshal(in.Scope, &m.Scopes); err != nil {
			return err
		}
		if len(m.Scopes) == 0 {
			return errors.New("scope: empty list")
		}
	} else {
		var one string
		if err := json.Unmarshal(in.Scope, &one); err != nil {
			return err
		}
		m.Scopes = []string{one}
	}
	if len(m.Scopes) == 1 {
		m.Scope = m.Scopes[0]
	}
	return nil
}

// MarshalJSON writes "scope" the way it was read.
func (m Manifest) MarshalJSON() ([]byte, error) {
	type plain Manifest
	out := struct {
		plain
		Scope any `json:"scope,omitempty"`
	}{plain: plain(m)}
	if len(m.Scopes) > 1 {
		out.Scope = m.Scopes
	} else if m.Scope != "" {
		out.Scope = m.Scope
	}
	return json.Marshal(out)
}

// Allows reports whether the package may be used in a scope, "world" or "global". With no
// scope stated it is a world package.
func (m Manifest) Allows(scope string) bool {
	switch {
	case len(m.Scopes) > 0:
		return slices.Contains(m.Scopes, scope)
	case m.Scope != "":
		return m.Scope == scope
	}
	return scope == "world"
}

// LangMpackage is the code form of a Mudlet package file, which Mudlet's own installer runs
// (part III, section 5).
const LangMpackage = "mpackage"

// isScript goes by the extension of the languages the standard names. A Mudlet package file
// is a container, not a script module, so the script limit does not apply to it.
func isScript(p string) bool {
	p = strings.ToLower(p)
	return slices.ContainsFunc(rules.KnownLanguages, func(l string) bool { return l != LangMpackage && strings.HasSuffix(p, "."+l) })
}

func goodName(n string) bool {
	if len(n) > rules.Limits.Path || !nameRe.MatchString(n) {
		return false
	}
	for _, s := range strings.Split(n, "/") {
		if s == "" || strings.HasSuffix(s, ".") {
			return false
		}
	}
	return true
}

// CheckAuthoring is the publisher's stricter check: a host ignores unknown manifest members,
// a publisher refuses them, since they are usually mistakes.
func CheckAuthoring(manifest Object) error {
	for k := range manifest {
		if !slices.Contains(rules.Members, k) {
			return fmt.Errorf("unknown manifest member %q", k)
		}
	}
	return nil
}

// Package is an opened and verified .mudcpk. Signatures are checked separately.
type Package struct {
	Manifest Manifest
	Raw      Object
	SHA      string // manifest hash: the identity
	Files    map[string][]byte
	Records  map[string]Object // signatures/<name>.json
}

// layout walks the raw zip structure, which archive/zip does not expose: local headers must
// agree with the central directory, with no gaps, overlaps or trailing data.
func layout(b []byte, files []*zip.File) error {
	le := binary.LittleEndian
	end := bytes.LastIndex(b, []byte("PK\x05\x06"))
	if end < 0 || end+22 > len(b) || end+22+int(le.Uint16(b[end+20:])) != len(b) {
		return errors.New("zip: data after the end record")
	}
	if le.Uint16(b[end+4:]) != 0 || le.Uint16(b[end+6:]) != 0 {
		return errors.New("zip: multi-disk")
	}
	cdSize, cdOff := int(le.Uint32(b[end+12:])), int(le.Uint32(b[end+16:]))
	if cdOff+cdSize != end {
		return errors.New("zip: central directory does not meet the end record")
	}
	type span struct{ from, to int }
	var spans []span
	cd := cdOff
	for _, f := range files {
		if cd+46 > end || string(b[cd:cd+4]) != "PK\x01\x02" {
			return errors.New("zip: bad central directory")
		}
		off := int(le.Uint32(b[cd+42:]))
		cd += 46 + int(le.Uint16(b[cd+28:])) + int(le.Uint16(b[cd+30:])) + int(le.Uint16(b[cd+32:]))
		if off+30 > cdOff || string(b[off:off+4]) != "PK\x03\x04" {
			return errors.New("zip: bad local header")
		}
		flags := le.Uint16(b[off+6:])
		n, x := int(le.Uint16(b[off+26:])), int(le.Uint16(b[off+28:]))
		data := off + 30 + n + x
		if data > cdOff || string(b[off+30:off+30+n]) != f.Name || le.Uint16(b[off+8:]) != f.Method {
			return errors.New("zip: local header disagrees: " + f.Name)
		}
		next := data + int(f.CompressedSize64)
		if flags&8 == 0 {
			if le.Uint32(b[off+14:]) != f.CRC32 || uint64(le.Uint32(b[off+18:])) != f.CompressedSize64 || uint64(le.Uint32(b[off+22:])) != f.UncompressedSize64 {
				return errors.New("zip: local sizes disagree: " + f.Name)
			}
		} else if next+4 <= len(b) && string(b[next:next+4]) == "PK\x07\x08" {
			next += 16
		} else {
			next += 12
		}
		spans = append(spans, span{off, next})
	}
	slices.SortFunc(spans, func(p, q span) int { return cmp.Compare(p.from, q.from) })
	at := 0
	for _, s := range spans {
		if s.from != at {
			return errors.New("zip: gap or overlap between entries")
		}
		at = s.to
	}
	if at != cdOff {
		return errors.New("zip: data before the central directory")
	}
	return nil
}

// Open applies every rule of part I to an archive.
func Open(b []byte) (*Package, error) {
	if len(b) > rules.Limits.Archive {
		return nil, errors.New("archive too large")
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("zip: %w", err)
	}
	if err := layout(b, z.File); err != nil {
		return nil, err
	}
	seen, files, total := map[string]bool{}, map[string][]byte{}, 0
	for _, f := range z.File {
		dir := strings.HasSuffix(f.Name, "/")
		name := strings.TrimSuffix(f.Name, "/")
		if !goodName(name) || seen[strings.ToLower(name)] {
			return nil, fmt.Errorf("bad or duplicate file name %q", f.Name)
		}
		seen[strings.ToLower(name)] = true
		if f.Flags&1 != 0 || (f.Method != zip.Store && f.Method != zip.Deflate) {
			return nil, errors.New("encrypted or unsupported compression: " + f.Name)
		}
		if m := f.Mode(); m&(fs.ModeSymlink|fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeCharDevice|fs.ModeIrregular) != 0 {
			return nil, errors.New("special file: " + f.Name)
		}
		if dir {
			if f.UncompressedSize64 != 0 {
				return nil, errors.New("directory with data")
			}
			continue
		}
		if f.UncompressedSize64 > uint64(rules.Limits.Unpacked) {
			return nil, errors.New("unpacked total too large")
		}
		raw, err := f.OpenRaw()
		if err != nil {
			return nil, err
		}
		if f.Method == zip.Deflate {
			raw = flate.NewReader(raw)
		}
		data, err := io.ReadAll(io.LimitReader(raw, int64(f.UncompressedSize64)+1))
		if err != nil || uint64(len(data)) != f.UncompressedSize64 || crc32.ChecksumIEEE(data) != f.CRC32 {
			return nil, errors.New("size or CRC mismatch: " + f.Name)
		}
		if total += len(data); total > rules.Limits.Unpacked || total > rules.Limits.Ratio*len(b) {
			return nil, errors.New("unpacked total or ratio too large")
		}
		files[name] = data
	}

	return assemble(files)
}

// assemble applies the manifest and file-list rules to the contents of any container.
func assemble(files map[string][]byte) (*Package, error) {
	var err error
	mb, ok := files[rules.ManifestFile]
	if !ok || len(mb) > rules.Limits.Manifest || bytes.HasPrefix(mb, []byte("\xef\xbb\xbf")) {
		return nil, errors.New(rules.ManifestFile + " missing, too large or has a BOM")
	}
	p := &Package{Files: map[string][]byte{}, Records: map[string]Object{}}
	if p.Raw, err = Parse(mb); err != nil {
		return nil, fmt.Errorf("%s: %w", rules.ManifestFile, err)
	}
	if p.SHA, err = CanonicalHash(p.Raw); err != nil {
		return nil, err
	}
	if err := decode(p.Raw, &p.Manifest); err != nil {
		return nil, fmt.Errorf("%s: %w", rules.ManifestFile, err)
	}
	for name, data := range files {
		if rec, ok := strings.CutPrefix(name, "signatures/"); ok {
			o, err := Parse(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			p.Records[strings.TrimSuffix(rec, ".json")] = o
		} else if name != rules.ManifestFile {
			p.Files[name] = data
		}
	}
	m := p.Manifest
	if len(p.Files) != len(m.Files) || len(p.Files) > rules.Limits.Files {
		return nil, errors.New("file list does not match the archive")
	}
	prev := ""
	for _, f := range m.Files {
		data, ok := p.Files[f.Path]
		if !ok || f.Path <= prev || int64(len(data)) != f.Size || Hash(data) != f.SHA {
			return nil, errors.New("file list mismatch or not sorted: " + f.Path)
		}
		if isScript(f.Path) && len(data) > rules.Limits.Script {
			return nil, errors.New("script too large: " + f.Path)
		}
		prev = f.Path
	}
	return p, m.validate()
}

func fileList(payload map[string][]byte) []File {
	list := []File{}
	for name, data := range payload {
		list = append(list, File{name, int64(len(data)), Hash(data)})
	}
	slices.SortFunc(list, func(p, q File) int { return strings.Compare(p.Path, q.Path) })
	return list
}

// entryNames is the order files are written in: manifest, records, payload.
func entryNames(man []byte, payload map[string][]byte, records map[string]Object) ([]string, map[string][]byte, error) {
	names := []string{rules.ManifestFile}
	all := map[string][]byte{rules.ManifestFile: man}
	recs := make([]string, 0, len(records))
	for name := range records {
		recs = append(recs, name)
	}
	slices.Sort(recs)
	for _, name := range recs {
		b, err := Canonical(records[name])
		if err != nil {
			return nil, nil, err
		}
		n := "signatures/" + name + ".json"
		names, all[n] = append(names, n), b
	}
	for _, f := range fileList(payload) {
		names = append(names, f.Path)
		all[f.Path] = payload[f.Path]
	}
	return names, all, nil
}

func writeArchive(man []byte, payload map[string][]byte, records map[string]Object) ([]byte, error) {
	names, all, err := entryNames(man, payload, records)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	add := func(name string, data []byte) error {
		// Sizes go in the local header (no data descriptor), so every reader sees the same.
		var c bytes.Buffer
		fw, err := flate.NewWriter(&c, flate.DefaultCompression)
		if err != nil {
			return err
		}
		fw.Write(data)
		if err := fw.Close(); err != nil {
			return err
		}
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(data),
			UncompressedSize64: uint64(len(data)), CompressedSize64: uint64(c.Len())}
		body := c.Bytes()
		if c.Len() >= len(data) {
			h.Method, h.CompressedSize64, body = zip.Store, uint64(len(data)), data
		}
		zw, err := w.CreateRaw(h)
		if err != nil {
			return err
		}
		_, err = zw.Write(body)
		return err
	}
	for _, n := range names {
		if err := add(n, all[n]); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	// Never emit a package a host would refuse.
	if _, err := Open(out.Bytes()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
