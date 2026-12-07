package gmcpkg

// Mudlet's own package format, for publishers: export a source folder as a .mpackage, or
// carry an existing one as a package of kind "mpackage". Installing and running Mudlet
// packages stays with the host.

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// MudletOptions adjusts an export.
type MudletOptions struct {
	BuildOptions
	// Loader writes a one-script Mudlet XML when the folder has none: it runs the manifest's
	// first Lua entry from the installed folder, and calls start() if the file returns a table
	// that has it. It passes no api object, so use it only for code that needs none.
	Loader bool
}

const mudletPlatform = "mudlet"

// luaString quotes a value for config.lua or a script, in a form Lua 5.1 reads.
func luaString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := range len(s) {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func loaderXML(pkg, entry string) []byte {
	script := "-- Written by gmcpkg: loads " + entry + " from this package's folder.\n" +
		"local chunk = assert(loadfile(getMudletHomeDir() .. " + luaString("/"+pkg+"/"+entry) + "))\n" +
		"local exports = chunk()\n" +
		"if type(exports) == \"table\" and exports.start then exports.start() end\n"
	var esc bytes.Buffer
	_ = xml.EscapeText(&esc, []byte(script))
	var name bytes.Buffer
	_ = xml.EscapeText(&name, []byte(pkg))
	return []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE MudletPackage>\n<MudletPackage version=\"1.001\">\n" +
		" <ScriptPackage>\n  <Script isActive=\"yes\" isFolder=\"no\">\n   <name>" + name.String() + " loader</name>\n" +
		"   <packageName></packageName>\n   <script>" + esc.String() + "</script>\n   <eventHandlerList />\n  </Script>\n" +
		" </ScriptPackage>\n</MudletPackage>\n")
}

// ExportMudlet builds a .mpackage from a source folder that targets Mudlet: the files that
// ship, with config.lua written from the manifest unless the folder has its own. The Mudlet
// XML must be at the folder's root. It returns the package's Mudlet name and the archive,
// which carries no signature: Mudlet reads none.
func ExportMudlet(dir string, o MudletOptions) (string, []byte, error) {
	t, err := walkSource(dir, o.BuildOptions)
	if err != nil {
		return "", nil, err
	}
	var m Manifest
	if err := decode(t.manifest, &m); err != nil {
		return "", nil, fmt.Errorf("manifest.json: %w", err)
	}
	if !idRe.MatchString(m.ID) || m.Version == "" || m.Title == "" {
		return "", nil, errors.New("manifest.json needs an id, a version and a title")
	}
	if !slices.ContainsFunc(m.Targets, func(t Target) bool { return t.Platform == mudletPlatform }) {
		return "", nil, errors.New("manifest.json does not target mudlet")
	}
	_, name, _ := strings.Cut(m.ID, "/")
	files := t.payload
	hasXML := false
	for p, b := range files {
		if !strings.Contains(p, "/") && strings.HasSuffix(strings.ToLower(p), ".xml") && bytes.Contains(b, []byte("<MudletPackage")) {
			hasXML = true
		}
	}
	if !hasXML {
		var entry string
		for _, e := range m.Entries {
			if e.Lang == "lua" && files[e.File] != nil {
				entry = e.File
				break
			}
		}
		if !o.Loader || entry == "" {
			return "", nil, errors.New("no Mudlet XML at the folder's root (a loader can be written for a Lua entry)")
		}
		files[name+".xml"] = loaderXML(name, entry)
	}
	if files["config.lua"] == nil {
		author := ""
		if m.Publisher != nil {
			author = m.Publisher.Name
		}
		var c strings.Builder
		for _, kv := range [][2]string{{"mpackage", name}, {"title", m.Title}, {"version", m.Version},
			{"author", author}, {"description", m.Description}} {
			fmt.Fprintf(&c, "%s = %s\n", kv[0], luaString(kv[1]))
		}
		files["config.lua"] = []byte(c.String())
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range fileList(files) {
		fw, err := w.Create(f.Path)
		if err != nil {
			return "", nil, err
		}
		if _, err := fw.Write(files[f.Path]); err != nil {
			return "", nil, err
		}
	}
	if err := w.Close(); err != nil {
		return "", nil, err
	}
	return name, out.Bytes(), nil
}

// WrapMpackage carries an existing .mpackage as the payload of a package of kind "mpackage"
// (part III, section 5). man gives the id, version, title and whatever else is wanted; its
// kind and files are set here, and a Mudlet target is added if it has none. A nil signer
// makes an unsigned build.
func WrapMpackage(mpackage []byte, fileName string, man Manifest, signer *Key, cert Object, now time.Time) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(mpackage), int64(len(mpackage)))
	if err != nil {
		return nil, fmt.Errorf("not a .mpackage: %w", err)
	}
	if !slices.ContainsFunc(z.File, func(f *zip.File) bool {
		return !strings.Contains(f.Name, "/") && (f.Name == "config.lua" || strings.HasSuffix(strings.ToLower(f.Name), ".xml"))
	}) {
		return nil, errors.New("not a .mpackage: no config.lua or XML at its root")
	}
	stem := strings.TrimSuffix(path.Base(strings.ReplaceAll(fileName, "\\", "/")), path.Ext(fileName))
	stem = strings.Trim(regexpUnsafe.ReplaceAllString(stem, "-"), "-.")
	if stem == "" {
		_, stem, _ = strings.Cut(man.ID, "/")
	}
	payload := map[string][]byte{stem + ".mpackage": mpackage}
	man.Format, man.Kind, man.Files, man.Entries, man.Provides = 1, "mpackage", nil, nil, nil
	if len(man.Targets) == 0 {
		man.Targets = []Target{{Platform: mudletPlatform, Versions: "*", Sandbox: "none"}}
	}
	o, err := object(man)
	if err != nil {
		return nil, err
	}
	t := &sourceTree{manifest: o, payload: payload}
	delete(o, "files")
	mb, err := t.check()
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return writeArchive(mb, payload, nil)
	}
	return sign(mb, payload, *signer, cert, now, nil)
}
