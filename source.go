package gmcpkg

// Source folders: what ships, checking it, and building it signed or unsigned.

import (
	"encoding/json"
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
	"github.com/waypointmu/gmcpkg/m3b"
	"github.com/waypointmu/gmcpkg/mud3d"
	"github.com/waypointmu/gmcpkg/mud3de"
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
		for _, s := range e.Also {
			out = append(out, s.File)
		}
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

// sourceRules are the ignore rules of a source folder: the defaults (but for a default folder the manifest points
// into), the folder's ignore file and the caller's further patterns.
func sourceRules(dir string, man Object, o BuildOptions) ([]ignoreRule, error) {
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
	return parseRules(append(lines, o.Ignore...))
}

// Excluded reports which paths of a source folder packing leaves out: hidden files, signatures/ and what the ignore
// rules name. A tool that looks over a source folder asks this, so that it sees the files a package would hold. man is
// the folder's manifest, nil where it cannot be read. rel is a path below dir with forward slashes; a folder that is
// left out takes everything below it, so ask about folders as they are walked. The manifest itself is not asked about.
func Excluded(dir string, man Object, o BuildOptions) (func(rel string, isDir bool) bool, error) {
	skip, err := sourceRules(dir, man, o)
	if err != nil {
		return nil, err
	}
	return func(rel string, isDir bool) bool {
		return strings.HasPrefix(path.Base(rel), ".") || (isDir && rel == "signatures") || ignored(skip, rel, isDir)
	}, nil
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
	skip, err := sourceRules(dir, man, o)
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

// compileModels packs the 3D models. A <name>.mud3de that has baked views beside it (<name>.views/views.json and the
// compiled drawings it lists) becomes <name>.m3b, the one file a client uses: the recipe, the views, a thumbnail and the
// maps a planet names (M3B.md). A <name>.mud3de without views, and a <name>.mud3d, ship as they are after being read, so
// a model that no client could load is refused here. A .m3b already in the source is read as a client would.
func (t *sourceTree) compileModels() error {
	var bad FieldErrors
	var names []string
	for name := range t.payload {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		b := t.payload[name]
		switch {
		case strings.HasSuffix(name, mud3d.SourceExt):
			if _, err := mud3d.ParseSource(b); err != nil {
				bad.add(name, "%v", err)
			}
		case strings.HasSuffix(name, ".mud3de"):
			if err := t.packModel(name, b); err != nil {
				bad.add(name, "%v", err)
			}
		case strings.HasSuffix(name, m3b.Ext):
			if f, err := m3b.Parse(b); err != nil {
				bad.add(name, "%v", err)
			} else if err := f.Check(); err != nil {
				bad.add(name, "%v", err)
			}
		}
	}
	if len(bad) > 0 {
		return bad
	}
	return nil
}

// bakedViews is <name>.views/views.json: which compiled drawings are views of the model, and from where.
type bakedViews struct {
	Alt  string    `json:"alt"`
	Bake *m3b.Bake `json:"bake"`
	// How the mesh is packed (M3B.md, "The mesh section"); the names are the Studio's model_pack_m3b options. A solid
	// gets a level 0 mesh with smooth normals unless these say otherwise; a planet or a star never gets one.
	NoMesh    bool `json:"noMesh,omitempty"`    // leave the mesh out
	MeshLevel int  `json:"meshLevel,omitempty"` // level of detail of the mesh, 0 to 3
	NoNormals bool `json:"noNormals,omitempty"` // store no normals; a client shades with the crease angle
	Views     []struct {
		ID        string  `json:"id"`
		File      string  `json:"file"`
		Heading   float64 `json:"heading"`
		Elevation float64 `json:"elevation"`
		Palette   string  `json:"palette"`
		Width     int     `json:"width"`
		Height    int     `json:"height"`
		Locked    bool    `json:"locked"`
	} `json:"views"`
}

// packModel makes <stem>.m3b of <stem>.mud3de when views are baked beside it, and checks the recipe either way.
func (t *sourceTree) packModel(name string, recipe []byte) error {
	doc, err := mud3de.Parse(recipe)
	if err != nil {
		return err
	}
	stem := strings.TrimSuffix(name, ".mud3de")
	dir := path.Dir(name)
	vdir := stem + ".views/"
	idx, ok := t.payload[vdir+"views.json"]
	if !ok {
		return nil // no views: the recipe ships as it is
	}
	var bv bakedViews
	if err := json.Unmarshal(idx, &bv); err != nil {
		return fmt.Errorf("%sviews.json: %v", vdir, err)
	}
	in := m3b.Input{Recipe: recipe, Alt: bv.Alt, Bake: bv.Bake, NoMesh: bv.NoMesh, MeshLevel: bv.MeshLevel, NoNormals: bv.NoNormals}
	used := []string{vdir + "views.json"}
	for _, v := range bv.Views {
		file := vdir + path.Clean(v.File)
		art, ok := t.payload[file]
		if !ok || strings.Contains(v.File, "..") {
			return fmt.Errorf("the view %q names %s, which the package does not hold", v.ID, file)
		}
		used = append(used, file)
		in.Views = append(in.Views, m3b.View{ID: v.ID, Heading: v.Heading, Elevation: v.Elevation, Palette: v.Palette, Width: v.Width,
			Height: v.Height, Locked: v.Locked, Art: art})
	}
	if th, ok := t.payload[vdir+"thumbnail.png"]; ok {
		in.Thumbnail = th
		used = append(used, vdir+"thumbnail.png")
	}
	if doc.Body != nil {
		for _, m := range []string{doc.Body.Maps.Albedo, doc.Body.Maps.Clouds, doc.Body.Maps.Lights, doc.Body.Maps.Height} {
			if m == "" {
				continue
			}
			file := path.Join(dir, m)
			data, ok := t.payload[file]
			if !ok {
				return fmt.Errorf("the recipe names the map %s, which the package does not hold", file)
			}
			in.Maps = append(in.Maps, m3b.Map{Path: m, Data: data})
			used = append(used, file)
		}
	}
	packed, err := m3b.Write(in)
	if err != nil {
		return err
	}
	for u := range t.payload { // the recipe, and everything of the views, ship inside the .m3b
		if u == name || strings.HasPrefix(u, vdir) {
			delete(t.payload, u)
			t.excluded = append(t.excluded, u)
		}
	}
	for _, u := range used { // the maps may sit elsewhere
		if _, ok := t.payload[u]; ok {
			delete(t.payload, u)
			t.excluded = append(t.excluded, u)
		}
	}
	t.payload[stem+m3b.Ext] = packed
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
		if err := certificateNames(cert, mb); err != nil {
			return nil, err
		}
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

// certificateNames refuses to sign a package under a certificate that does not name it: every client would refuse the result.
// Whether the certificate itself is good is for the verifier.
func certificateNames(cert Object, manifest []byte) error {
	var c Certificate
	if err := decode(cert, &c); err != nil {
		return err
	}
	var m struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return err
	}
	if !inScope(c.Scope.Namespaces, m.ID) {
		return certErr(CertNamespace, "the certificate does not cover %s", m.ID)
	}
	return nil
}

// pathOf is the "path" member of a signed record: the signer's certificate, then those above it.
func pathOf(cert Object, parents []Object) []any {
	out := []any{cert}
	for _, p := range parents {
		out = append(out, p)
	}
	return out
}
