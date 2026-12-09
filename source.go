package gmcpkg

// Source folders: what ships, checking it, and building it signed or unsigned.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/waypointmu/gmcpkg/gmcpplus"
	"github.com/waypointmu/gmcpkg/mud3d"
)

// IgnoreFile, in a source folder, lists what does not ship: one pattern a line, "#" for
// comments. A pattern without a slash matches a name at any depth; one with a slash is from
// the folder's root; a trailing slash matches folders only; "!" ships something after all.
const IgnoreFile = ".gmcpkgignore"

// DefaultIgnore is left out unless a source says otherwise. Hidden files and signatures/
// never ship. A default folder the manifest points into is shipped. Apart from these names,
// packing refuses any shipped file whose content is a secret key (IsSecretKey).
var DefaultIgnore = []string{"/README*", "/tools/", "/source/", "/src/", "node_modules/", "__pycache__/",
	"/Makefile", "/package.json", "/package-lock.json", "/tsconfig*.json", "*.mudcpk", "*.wpkz", "*.key", "*.pem"}

// SecretKeyMessage is the FieldError message for a file that would ship a secret key; its
// Field is the file.
const SecretKeyMessage = "this is a private key: move it out of the package folder"

// BuildOptions adjusts which files of a source folder ship.
type BuildOptions struct {
	// Parents are the certificates above Cert when the signer was certified through an intermediate, nearest first,
	// ending with the one the root issued (document 12, section 4).
	Parents    []Object
	Ignore     []string // further patterns, after the ignore file's
	NoDefaults bool
	// KeepXML ships a GMCP+ package's XML sources beside the compiled files, for clients that
	// read only XML (SPEC.3 3.3.3, the transition).
	KeepXML bool
	// ArtPacks are folders of art libraries, to check the names a package or a skin takes
	// from them.
	ArtPacks []string
	// LinkWith are packed releases (or source folders) of dependencies in the package's own
	// namespace, and Signing is who the package will be signed by: together they check that
	// the pairs would link.
	LinkWith []string
	Signing  *Signing
}

type ignoreRule struct {
	pattern               string
	dirOnly, rooted, keep bool
}

func parseRules(lines []string) ([]ignoreRule, error) {
	var out []ignoreRule
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		var r ignoreRule
		l, r.keep = strings.CutPrefix(l, "!")
		l, r.dirOnly = strings.CutSuffix(l, "/")
		r.rooted = strings.Contains(l, "/")
		r.pattern = strings.TrimPrefix(l, "/")
		if _, err := path.Match(r.pattern, ""); err != nil {
			return nil, fmt.Errorf("%s: bad pattern %q", IgnoreFile, l)
		}
		out = append(out, r)
	}
	return out, nil
}

// ignored applies the rules in order; the last that matches decides.
func ignored(rules []ignoreRule, rel string, dir bool) bool {
	out := false
	for _, r := range rules {
		if r.dirOnly && !dir {
			continue
		}
		name := rel
		if !r.rooted {
			name = path.Base(rel)
		}
		if ok, _ := path.Match(r.pattern, name); ok {
			out = !r.keep
		}
	}
	return out
}

// referenced are the files a manifest names.
func referenced(man Object) []string {
	var m Manifest
	if decode(man, &m) != nil {
		return nil
	}
	var out []string
	for _, e := range m.Entries {
		out = append(out, e.File)
	}
	for _, p := range m.Provides {
		out = append(out, p.Module)
	}
	for _, p := range m.Profiles {
		out = append(out, p.File)
	}
	return out
}

type sourceTree struct {
	manifest Object
	payload  map[string][]byte
	excluded []string // folders end in "/"
	warnings []gmcpplus.Issue
}

// walkSource reads a source folder's manifest and the files that ship.
func walkSource(dir string, o BuildOptions) (*sourceTree, error) {
	mb, err := readLocal(filepath.Join(dir, rules.ManifestFile), rules.Limits.Manifest)
	if err != nil {
		return nil, err
	}
	man, err := Parse(mb)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rules.ManifestFile, err)
	}
	var lines []string
	if !o.NoDefaults {
		named := referenced(man)
		for _, p := range DefaultIgnore {
			folder, isDir := strings.CutSuffix(strings.TrimPrefix(p, "/"), "/")
			if isDir && slices.ContainsFunc(named, func(f string) bool { return strings.HasPrefix(f, folder+"/") }) {
				continue
			}
			lines = append(lines, p)
		}
	}
	own, err := os.ReadFile(filepath.Join(dir, IgnoreFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	lines = append(lines, strings.Split(string(own), "\n")...)
	skip, err := parseRules(append(lines, o.Ignore...))
	if err != nil {
		return nil, err
	}
	t := &sourceTree{manifest: man, payload: map[string][]byte{}}
	total := int64(0)
	var secrets FieldErrors
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		hidden := strings.HasPrefix(d.Name(), ".")
		if d.IsDir() {
			if hidden || rel == "signatures" {
				return filepath.SkipDir
			}
			if ignored(skip, rel, true) {
				t.excluded = append(t.excluded, rel+"/")
				return filepath.SkipDir
			}
			return nil
		}
		if hidden || rel == rules.ManifestFile {
			return nil
		}
		if ignored(skip, rel, false) {
			t.excluded = append(t.excluded, rel)
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("not a regular file: " + rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if total += info.Size(); total > int64(rules.Limits.Unpacked) || len(t.payload) >= rules.Limits.Files {
			return fmt.Errorf("too much for one package: over %d bytes or %d files", rules.Limits.Unpacked, rules.Limits.Files)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		// By content, whatever the file is called and whatever the ignore options say.
		if len(b) <= maxKeyFile && IsSecretKey(b) {
			secrets.add(rel, SecretKeyMessage)
		}
		t.payload[rel] = b
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(secrets) > 0 {
		return nil, secrets
	}
	// 3D models ship compiled (experimental, mud3d/FORMAT.md): <name>.mud3d is the project's source.
	if !o.NoDefaults {
		if err := t.compileModels(); err != nil {
			return nil, err
		}
	}
	// An SVG that has been compiled stays at home: clients load <name>.mudart (document 14).
	if !o.NoDefaults {
		for name := range t.payload {
			if stem, ok := strings.CutSuffix(name, ".svg"); ok {
				if _, compiled := t.payload[stem+".mudart"]; compiled {
					delete(t.payload, name)
					t.excluded = append(t.excluded, name)
				}
			}
		}
	}
	var m Manifest
	if decode(man, &m) != nil {
		m = Manifest{} // the manifest's own checks say what is wrong
	}
	packs, done, err := t.artPacksFor(m, o.ArtPacks)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := t.compileGMCP(dir, o, packs); err != nil {
		return nil, err
	}
	if err := t.checkArt(m, packs); err != nil {
		return nil, err
	}
	if err := t.checkLinks(m, o); err != nil {
		return nil, err
	}
	return t, addDocsIndex(man, t.payload)
}

// compileModels replaces every <name>.mud3d with <name>.m3b compiled from it, so a .m3b left over
// from an earlier source never ships. A .m3b that has no source is checked and kept.
func (t *sourceTree) compileModels() error {
	var bad FieldErrors
	var names []string
	for name := range t.payload {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if stem, ok := strings.CutSuffix(name, mud3d.SourceExt); ok {
			b, err := mud3d.Convert(t.payload[name])
			if err != nil {
				bad.add(name, "%v", err)
				continue
			}
			delete(t.payload, name)
			t.excluded = append(t.excluded, name)
			t.payload[stem+mud3d.Ext] = b
		} else if stem, ok := strings.CutSuffix(name, mud3d.Ext); ok {
			if _, source := t.payload[stem+mud3d.SourceExt]; !source {
				if _, err := mud3d.Decode(t.payload[name]); err != nil {
					bad.add(name, "%v", err)
				}
			}
		}
	}
	if len(bad) > 0 {
		return bad
	}
	return nil
}

// compileGMCP gives a GMCP+ package its compiled forms (SPEC.3 3.2.22): gmcp.json and the
// compiled layouts, catalogue and widget definitions replace the XML, and the profile names
// gmcp.json. A folder that has only compiled files is checked and left alone.
func (t *sourceTree) compileGMCP(dir string, o BuildOptions, packs gmcpplus.Packs) error {
	var m Manifest
	if decode(t.manifest, &m) != nil {
		return nil // the manifest's own checks say what is wrong
	}
	if p, ok := m.Profiles[gmcpplus.Profile]; !ok || p.File != gmcpplus.XMLFile && p.File != gmcpplus.JSONFile {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	files := root.FS()
	_, xerr := fs.Stat(files, gmcpplus.XMLFile)
	_, jerr := fs.Stat(files, gmcpplus.JSONFile)
	if xerr != nil && jerr != nil {
		return nil // the profile names a missing file, which is reported as such
	}
	r, err := gmcpplus.CompileWith(files, packs)
	if err != nil {
		return FieldErrors{{"profiles." + gmcpplus.Profile, err.Error()}}
	}
	var bad FieldErrors
	for _, i := range r.Issues {
		if i.Warning {
			t.warnings = append(t.warnings, i)
		} else {
			at := ""
			if i.Line > 0 {
				at = fmt.Sprintf(" (line %d)", i.Line)
			}
			bad.add(i.File, "%s: %s%s", i.Code, i.Message, at)
		}
	}
	if len(bad) > 0 {
		return bad
	}
	if len(r.Files) == 0 {
		return nil
	}
	if !o.KeepXML {
		for _, name := range r.Sources {
			delete(t.payload, name)
			t.excluded = append(t.excluded, name)
		}
	}
	for name, b := range r.Files {
		t.payload[name] = b
	}
	if profiles, ok := t.manifest["profiles"].(map[string]any); ok {
		if p, ok := profiles[gmcpplus.Profile].(map[string]any); ok {
			p["file"] = gmcpplus.JSONFile
		}
	}
	return nil
}

// withFiles completes the manifest and returns its canonical bytes.
func (t *sourceTree) withFiles() ([]byte, error) {
	if _, ok := t.manifest["files"]; ok {
		return nil, FieldErrors{{"files", "a source manifest has no file list; packing writes it"}}
	}
	lo, err := object(Object{"files": fileList(t.payload)})
	if err != nil {
		return nil, err
	}
	t.manifest["files"] = lo["files"]
	return Canonical(t.manifest)
}

// SourceReport is what CheckSource found.
type SourceReport struct {
	Manifest *Manifest   `json:"manifest,omitempty"`
	Errors   FieldErrors `json:"errors,omitempty"`
	Files    []File      `json:"files"`              // what would ship
	Excluded []string    `json:"excluded,omitempty"` // what is left out
	// Warnings are the GMCP+ and link checks that do not stop packing.
	Warnings []gmcpplus.Issue `json:"warnings,omitempty"`
}

// CheckSource checks a source folder as packing would, reporting every problem by field. The
// error is only for a folder that cannot be read.
func CheckSource(dir string, o BuildOptions) (SourceReport, error) {
	t, err := walkSource(dir, o)
	if err != nil {
		var fe FieldErrors
		if errors.As(err, &fe) {
			return SourceReport{Errors: fe, Files: []File{}}, nil
		}
		return SourceReport{}, err
	}
	r := SourceReport{Files: fileList(t.payload), Excluded: t.excluded, Warnings: t.warnings}
	if _, err := t.withFiles(); err != nil {
		var fe FieldErrors
		if errors.As(err, &fe) {
			r.Errors = fe
			return r, nil
		}
		r.Errors = FieldErrors{{"", err.Error()}}
		return r, nil
	}
	r.Manifest, r.Errors = checkObject(t.manifest)
	r.Warnings = append(r.Warnings, bundled(r.Files, r.Manifest)...)
	for _, f := range r.Files {
		if !goodName(f.Path) {
			r.Errors.add("files", "bad file name %q: letters, digits, . _ - and /", f.Path)
		} else if isScript(f.Path) && f.Size > int64(rules.Limits.Script) {
			r.Errors.add("files", "script %s is over %d bytes", f.Path, rules.Limits.Script)
		}
	}
	// Whatever the fields do not show (compression ratio, archive size) shows in a build.
	if len(r.Errors) == 0 {
		if _, err := Build(dir, o); err != nil {
			r.Errors.add("", "%v", err)
		}
	}
	return r, nil
}

func (t *sourceTree) check() ([]byte, error) {
	if err := CheckAuthoring(t.manifest); err != nil {
		return nil, err
	}
	if e := strict(t.manifest); len(e) > 0 {
		return nil, e
	}
	return t.withFiles()
}

// Build packs a source folder without signing it: for developer mode (part V, section 4C),
// where it runs unverified, or to inspect what would ship.
func Build(dir string, o BuildOptions) ([]byte, error) {
	t, err := walkSource(dir, o)
	if err != nil {
		return nil, err
	}
	mb, err := t.check()
	if err != nil {
		return nil, err
	}
	return writeArchive(mb, t.payload, nil)
}

// Pack builds a signed .mudcpk from a folder holding mudpackage.json without its "files".
// cert is the signer's certificate, or nil for a key with none.
func Pack(dir string, signer Key, cert Object, now time.Time) ([]byte, error) {
	return PackFolder(dir, signer, cert, now, nil, BuildOptions{})
}

// PackWith is Pack with further signature records, such as "rotation", stored as
// signatures/<name>.json.
func PackWith(dir string, signer Key, cert Object, now time.Time, records map[string]Object) ([]byte, error) {
	return PackFolder(dir, signer, cert, now, records, BuildOptions{})
}

// PackFolder is PackWith with a say in which files ship.
func PackFolder(dir string, signer Key, cert Object, now time.Time, records map[string]Object, o BuildOptions) ([]byte, error) {
	t, err := walkSource(dir, o)
	if err != nil {
		return nil, err
	}
	mb, err := t.check()
	if err != nil {
		return nil, err
	}
	return sign(mb, t.payload, signer, cert, o.Parents, now, records)
}

// sign adds the author record and writes the archive.
func sign(mb []byte, payload map[string][]byte, signer Key, cert Object, parents []Object, now time.Time, records map[string]Object) ([]byte, error) {
	rec := Object{"record": "author", "scheme": "ed25519", "key_id": signer.ID(), "public_key": signer.Public(),
		"signed_at": stamp(now), "manifest_sha256": Hash(mb)}
	if cert != nil {
		rec["path"] = pathOf(cert, parents)
	}
	if err := signer.signOne("author", rec); err != nil {
		return nil, err
	}
	all := map[string]Object{"author": rec}
	for name, r := range records {
		if name == "author" || !goodName(name) || strings.Contains(name, "/") {
			return nil, fmt.Errorf("bad record name %q", name)
		}
		all[name] = r
	}
	return writeArchive(mb, payload, all)
}

// pathOf is the "path" member of a signed record: the signer's certificate, then those above it.
func pathOf(cert Object, parents []Object) []any {
	out := []any{cert}
	for _, p := range parents {
		out = append(out, p)
	}
	return out
}
