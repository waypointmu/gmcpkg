package gmcpkg

// Releases from before the standard (part I, section 9): tar+zstd archives (.wpk, .gnpk)
// published through the WaypointMU registry. They keep their earlier trust rules until they
// are republished as .mudcpk: a release is accepted only if it is the one named by an owner
// manifest signed with a key the registry lists, and the registry is signed with a key built
// into the host. Nothing here gives them a place in the standard's own trust.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// LegacyKey is a registry or owner key as the registry writes it.
type LegacyKey struct {
	ID      string `json:"id"`
	Ed25519 string `json:"ed25519"` // base64
	Revoked bool   `json:"revoked,omitempty"`
}

// LegacyRegistry is the registry a host accepts earlier releases from. Without one in Config,
// none can be installed; those already installed still run.
type LegacyRegistry struct {
	URL  string      // of manifest.json; its signature is at the same address plus ".sig"
	Keys []LegacyKey // built into the host
	API  int         // the client API number releases may require; 0 checks none
}

// WaypointRegistry is the registry and the two keys the WaypointMU engine pins today.
func WaypointRegistry() *LegacyRegistry {
	return &LegacyRegistry{URL: "https://raw.githubusercontent.com/waypointmu/waypointmu-packages/main/manifest.json",
		Keys: []LegacyKey{
			{ID: "registry-2026", Ed25519: "UWSO44+4okDVEt+J5hFfHgiCPk1RI871hebehFo1k0g="},
			{ID: "registry-next-2027", Ed25519: "8GUAHuCU1ZQOfc2L6gDBdwBAsn7vfZ5Z9ytgFVD2XUo="},
		}}
}

// OriginRegistry marks a record installed from the earlier registry.
const OriginRegistry = "registry"

// LegacyEntry is one package the earlier registry lists.
type LegacyEntry struct {
	Name    string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Kind    string `json:"kind"` // world-package, extension, mpackage, library
	Lang    string `json:"lang"`
	Licence string `json:"licence"`
	Status  string `json:"status"`

	Keys   []LegacyKey `json:"keys"`
	Source struct {
		Manifest string `json:"manifest"`
	} `json:"source"`
	Yanked []string `json:"yanked,omitempty"`
}

// LegacyRelease is the registry's current release of a package.
type LegacyRelease struct {
	Name    string      `json:"name"`
	Entry   LegacyEntry `json:"entry"`
	Version string      `json:"version"`
	URL     string      `json:"url"`
	SHA256  string      `json:"sha256"`
	Signer  string      `json:"signer"` // the id of the owner key that signed
}

func legacyVerify(keys []LegacyKey, data, sigFile []byte) (string, error) {
	var s struct{ Alg, Key, Sig string }
	if err := json.Unmarshal(sigFile, &s); err != nil || s.Alg != "ed25519" {
		return "", errors.New("unreadable signature file")
	}
	raw, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil {
		return "", errors.New("bad signature encoding")
	}
	for _, k := range keys {
		if k.ID != s.Key || k.Revoked {
			continue
		}
		p, err := base64.StdEncoding.DecodeString(k.Ed25519)
		if err == nil && len(p) == ed25519.PublicKeySize && ed25519.Verify(p, data, raw) {
			return k.ID, nil
		}
	}
	return "", fmt.Errorf("signature does not verify (key %q)", s.Key)
}

// signed fetches a file and its detached signature.
func (m *Manager) signed(ctx context.Context, url string, keys []LegacyKey) ([]byte, string, error) {
	body, err := fetchURL(ctx, m.cfg.HTTP, url, maxMetadata)
	if err != nil {
		return nil, "", err
	}
	sig, err := fetchURL(ctx, m.cfg.HTTP, url+".sig", rules.Limits.Manifest)
	if err != nil {
		return nil, "", err
	}
	signer, err := legacyVerify(keys, body, sig)
	return body, signer, err
}

// LegacyList returns what the earlier registry offers, libraries included.
func (m *Manager) LegacyList(ctx context.Context) ([]LegacyEntry, error) {
	if m.cfg.Legacy == nil {
		return nil, errors.New("this host reads no earlier registry")
	}
	body, _, err := m.signed(ctx, m.cfg.Legacy.URL, m.cfg.Legacy.Keys)
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	var r struct {
		Packages []LegacyEntry `json:"packages"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	return r.Packages, nil
}

func (m *Manager) legacyRelease(ctx context.Context, list []LegacyEntry, name string) (LegacyRelease, error) {
	i := slices.IndexFunc(list, func(e LegacyEntry) bool { return e.Name == name })
	if i < 0 || list[i].Status == "pulled" {
		return LegacyRelease{}, fmt.Errorf("%w: %s is not in the registry", errMissing, name)
	}
	e := list[i]
	body, signer, err := m.signed(ctx, e.Source.Manifest, e.Keys)
	if err != nil {
		return LegacyRelease{}, fmt.Errorf("%s owner manifest: %w", name, err)
	}
	var om struct {
		ID       string `json:"id"`
		Releases []struct {
			Version  string `json:"version"`
			URL      string `json:"url"`
			SHA256   string `json:"sha256"`
			NeedsAPI int    `json:"needs_api"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(body, &om); err != nil || om.ID != name {
		return LegacyRelease{}, fmt.Errorf("%s: unreadable owner manifest", name)
	}
	out := LegacyRelease{Name: name, Entry: e, Signer: signer}
	for _, r := range om.Releases {
		api := m.cfg.Legacy.API
		if _, ok := parseVersion(r.Version); !ok || slices.Contains(e.Yanked, r.Version) || api > 0 && r.NeedsAPI > api {
			continue
		}
		if out.Version == "" || newer(r.Version, out.Version) {
			out.Version, out.URL, out.SHA256 = r.Version, r.URL, strings.ToLower(r.SHA256)
		}
	}
	if out.Version == "" {
		return out, fmt.Errorf("%w: %s: no release fits this client", errMissing, name)
	}
	return out, nil
}

func (m *Manager) legacyDownload(ctx context.Context, r LegacyRelease) ([]byte, error) {
	b, err := fetchURL(ctx, m.cfg.HTTP, r.URL, m.cfg.Limits.archive())
	if err == nil && Hash(b) != r.SHA256 {
		err = fmt.Errorf("%s %s: the download does not match the signed release", r.Name, r.Version)
	}
	return b, err
}

// LegacyFetch returns the registry's current release of a package and its verified bytes, for
// a format the host unpacks itself (an "mpackage" entry); keep it with AddHost.
func (m *Manager) LegacyFetch(ctx context.Context, name string) (LegacyRelease, []byte, error) {
	list, err := m.LegacyList(ctx)
	if err != nil {
		return LegacyRelease{}, nil, err
	}
	r, err := m.legacyRelease(ctx, list, name)
	if err != nil {
		return r, nil, err
	}
	b, err := m.legacyDownload(ctx, r)
	return r, b, err
}

// Reading the archives.

const (
	legacyUnpacked = 16 << 20
	legacyFiles    = 4096
)

type legacyPackage struct {
	host  HostPackage
	files map[string][]byte
}

func untar(b []byte) ([]string, map[string][]byte, error) {
	d, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(zstdWindow))
	if err != nil {
		return nil, nil, fmt.Errorf("zstd: %w", err)
	}
	defer d.Close()
	t := tar.NewReader(io.LimitReader(d, 2*legacyUnpacked))
	var names []string
	files := map[string][]byte{}
	total := 0
	seen := map[string]bool{}
	for {
		h, err := t.Next()
		if err == io.EOF {
			return names, files, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("tar: %w", err)
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, nil, fmt.Errorf("%q is not a regular file or folder", h.Name)
		}
		if !fs.ValidPath(h.Name) || h.Name == "." || strings.ContainsAny(h.Name, "\\\x00:") ||
			!filepath.IsLocal(filepath.FromSlash(h.Name)) || seen[strings.ToLower(h.Name)] {
			return nil, nil, fmt.Errorf("bad or repeated file name %q", h.Name)
		}
		seen[strings.ToLower(h.Name)] = true
		data, err := io.ReadAll(io.LimitReader(t, int64(legacyUnpacked-total)+1))
		if err != nil {
			return nil, nil, err
		}
		if total += len(data); total > legacyUnpacked || len(names) >= legacyFiles {
			return nil, nil, errors.New("the archive unpacks to too much")
		}
		names, files[h.Name] = append(names, h.Name), data
	}
}

func (m *Manager) readLegacy(b []byte) (*legacyPackage, error) {
	if !bytes.HasPrefix(b, zstdMagic) || len(b) > m.cfg.Limits.archive() {
		return nil, errors.New("not a .wpk or .gnpk archive")
	}
	names, files, err := untar(b)
	if err != nil {
		return nil, err
	}
	var p *legacyPackage
	switch hasXML, hasJSON := files["package.xml"] != nil, files["manifest.json"] != nil; {
	case hasXML == hasJSON:
		return nil, errors.New("an archive holds either package.xml or manifest.json")
	case hasXML && names[0] == "package.xml":
		p, err = m.readPackageXML(b, files)
	case hasJSON && names[0] == "manifest.json":
		p, err = readOldManifest(files)
	default:
		return nil, errors.New("the manifest must be the first entry")
	}
	if err != nil {
		return nil, err
	}
	h := &p.host
	h.SHA256 = Hash(b)
	if !libNameRe.MatchString(h.Name) {
		return nil, fmt.Errorf("bad package name %q", h.Name)
	}
	if !semverRe.MatchString(h.Version) {
		return nil, fmt.Errorf("bad version %q", h.Version)
	}
	if err := checkSettings(h.Settings); err != nil {
		return nil, err
	}
	return p, nil
}

// kindOf maps the earlier kinds to the standard's.
func kindOf(old string, scopes []string) (kind string, allowed []string, err error) {
	switch old {
	case "world-package":
		kind, allowed = "world", []string{"world"}
	case "extension":
		kind, allowed = "extension", []string{"global"}
	case "library":
		kind, allowed = "library", []string{"global"}
	default:
		return "", nil, fmt.Errorf("unknown kind %q", old)
	}
	if len(scopes) > 0 {
		for _, s := range scopes {
			if s != "world" && s != "global" {
				return "", nil, fmt.Errorf("bad scope %q", s)
			}
		}
		allowed = scopes
	}
	return kind, allowed, nil
}

func oldPermissions(names []string, reasons map[string]string, scopes []string) ([]Permission, error) {
	var out []Permission
	for _, n := range names {
		name := EnginePermission(n)
		if rule, ok := permission(name); ok && rule.GlobalOnly && !slices.Contains(scopes, "global") {
			return nil, fmt.Errorf("a world package may not ask for %s", n)
		}
		out = append(out, Permission{name, reasons[n]})
	}
	return out, nil
}

func readOldManifest(files map[string][]byte) (*legacyPackage, error) {
	var o struct {
		ID, Version, Kind, Lang, Title, Entry, Licence string
		Files                                          []struct {
			Path   string
			Size   int64
			SHA256 string
		}
		Settings    []Setting
		Scope       json.RawMessage
		Needs       *struct{ Lua map[string]string }
		Deps        map[string]string
		Permissions []string
	}
	if err := json.Unmarshal(files["manifest.json"], &o); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	var scopes []string
	if len(o.Scope) > 0 {
		var one string
		if json.Unmarshal(o.Scope, &one) == nil {
			if one != "" {
				scopes = []string{one}
			}
		} else if err := json.Unmarshal(o.Scope, &scopes); err != nil {
			return nil, fmt.Errorf("scope: %w", err)
		}
	}
	// Every file is listed with its size and hash, and nothing else is in the archive.
	payload := map[string][]byte{}
	for _, f := range o.Files {
		data, ok := files[f.Path]
		if !ok || f.Path == "manifest.json" || int64(len(data)) != f.Size || Hash(data) != strings.ToLower(f.SHA256) {
			return nil, fmt.Errorf("%s does not match its manifest entry", f.Path)
		}
		payload[f.Path] = data
	}
	if len(payload) != len(files)-1 {
		return nil, errors.New("the archive holds files its manifest does not list")
	}
	kind, scopes, err := kindOf(o.Kind, scopes)
	if err != nil {
		return nil, err
	}
	perms, err := oldPermissions(o.Permissions, nil, scopes)
	if err != nil {
		return nil, err
	}
	if o.Entry != "" && payload[o.Entry] == nil {
		return nil, fmt.Errorf("entry %s is not a file of the package", o.Entry)
	}
	h := HostPackage{Format: FormatWPK, Name: o.ID, Version: o.Version, Kind: kind, Title: o.Title, Lang: strings.ToLower(o.Lang),
		Entry: o.Entry, Scopes: scopes, Permissions: perms, Settings: o.Settings, Deps: o.Deps, Info: map[string]string{"licence": o.Licence}}
	if o.Needs != nil {
		h.NeedsLua = o.Needs.Lua
	}
	return &legacyPackage{h, payload}, nil
}

// readPackageXML reads the parts of package.xml the manager needs. Views, layouts, routes and
// sounds stay in the installed files for the host to read.
func (m *Manager) readPackageXML(archive []byte, files map[string][]byte) (*legacyPackage, error) {
	total := 0
	for name, b := range files {
		total += len(b)
		ext := strings.ToLower(path.Ext(name))
		if !goodName(name) || strings.HasPrefix(name, "scripts/") && (ext == ".js" || ext == ".lua") && len(b) > 2<<20 {
			return nil, fmt.Errorf("bad file name or oversized script %q", name)
		}
	}
	if len(archive) > 4<<20 || len(files) > 512 || total > 20*len(archive) {
		return nil, errors.New("package.xml archive is over its limits")
	}
	var x struct {
		XMLName  xml.Name `xml:"package"`
		ID       string   `xml:"id,attr"`
		Version  string   `xml:"version,attr"`
		Format   string   `xml:"format,attr"`
		Scope    string   `xml:"scope,attr"`
		Title    string   `xml:"title"`
		Features []string `xml:"requires>feature"`
		Entries  []struct {
			Lang     string `xml:"lang,attr"`
			File     string `xml:"file,attr"`
			Requires string `xml:"requires,attr"`
			Priority string `xml:"priority,attr"`
		} `xml:"entries>entry"`
		Subscribe []struct {
			Pkg string `xml:"pkg,attr"`
		} `xml:"subscribe"`
		Permissions []struct {
			Name   string `xml:"name,attr"`
			Reason string `xml:"reason,attr"`
		} `xml:"permission"`
	}
	if err := xml.Unmarshal(files["package.xml"], &x); err != nil {
		return nil, fmt.Errorf("package.xml: %w", err)
	}
	if x.Format != "1" {
		return nil, fmt.Errorf("package.xml format %q is not supported", x.Format)
	}
	for _, f := range x.Features {
		if !slices.Contains(m.cfg.Features, strings.TrimSpace(f)) {
			return nil, fmt.Errorf("it requires the feature %q, which this client does not have", f)
		}
	}
	old := "world-package"
	var scopes []string
	switch x.Scope {
	case "", "world":
	case "global":
		old = "extension"
	default:
		return nil, fmt.Errorf("bad scope %q", x.Scope)
	}
	kind, scopes, err := kindOf(old, scopes)
	if err != nil {
		return nil, err
	}
	var names []string
	reasons := map[string]string{}
	for _, p := range x.Permissions {
		names = append(names, p.Name)
		reasons[p.Name] = p.Reason
	}
	perms, err := oldPermissions(names, reasons, scopes)
	if err != nil {
		return nil, err
	}
	h := HostPackage{Format: FormatGNPK, Name: x.ID, Version: x.Version, Kind: kind, Title: strings.TrimSpace(x.Title),
		Scopes: scopes, Permissions: perms}
	for _, s := range x.Subscribe {
		h.Subscribe = append(h.Subscribe, s.Pkg)
	}
	// The entry that runs: the lowest priority this host can run, ties in document order.
	best := 0
	for _, e := range x.Entries {
		n, err := strconv.Atoi(e.Priority)
		if e.Priority == "" {
			n, err = 1, nil
		}
		if err != nil || files[e.File] == nil {
			return nil, fmt.Errorf("package.xml: bad entry %q", e.File)
		}
		met := !slices.ContainsFunc(strings.Fields(e.Requires), func(t string) bool { return !slices.Contains(m.cfg.Features, t) })
		if met && slices.Contains(m.cfg.Languages, e.Lang) && (h.Entry == "" || n < best) {
			h.Lang, h.Entry, best = e.Lang, e.File, n
		}
	}
	return &legacyPackage{h, files}, nil
}

// LegacyRequest names an earlier release: by its registry name, or as a file (a path or https
// address), which must be the release the registry has now.
type LegacyRequest struct {
	Name       string `json:"name,omitempty"`
	File       string `json:"file,omitempty"`
	World      string `json:"world,omitempty"` // switch it on there; "" is every world
	NoActivate bool   `json:"no_activate,omitempty"`
}

// PrepareLegacy plans installing an earlier release under its earlier trust rules. It is kept
// as a host record, under HostID.
func (m *Manager) PrepareLegacy(ctx context.Context, req LegacyRequest) (*Pending, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	list, err := m.LegacyList(ctx)
	if err != nil {
		return nil, err
	}
	p := &Pending{m: m, before: map[string]string{}, Plan: Plan{Changes: []Change{}}}
	for key, r := range d.Installed {
		p.before[key] = r.Manifest + "|" + string(r.Path)
	}
	it, err := m.legacyItem(ctx, d, list, req)
	if err != nil {
		return nil, err
	}
	if it != nil {
		p.items, p.Plan.Changes = []*item{it}, []Change{it.change}
	}
	return p, nil
}

// legacyItem verifies one release against the registry. It is nil when nothing would change.
func (m *Manager) legacyItem(ctx context.Context, d *disk, list []LegacyEntry, req LegacyRequest) (*item, error) {
	var b []byte
	var read *legacyPackage
	var err error
	name := req.Name
	if req.File != "" {
		if strings.Contains(req.File, "://") {
			b, err = fetchURL(ctx, m.cfg.HTTP, req.File, m.cfg.Limits.archive())
		} else {
			b, err = readLocal(req.File, m.cfg.Limits.archive())
		}
		if err != nil {
			return nil, err
		}
		if read, err = m.readLegacy(b); err != nil {
			return nil, err
		}
		name = read.host.Name
	}
	rel, err := m.legacyRelease(ctx, list, name)
	if err != nil {
		return nil, err
	}
	switch rel.Entry.Kind {
	case "world-package", "extension":
	case "mpackage":
		return nil, fmt.Errorf("%s is in a format the client installs itself (LegacyFetch, then AddHost)", name)
	default:
		return nil, fmt.Errorf("%w: this does not install the registry's %s packages", ErrNotForThisClient, rel.Entry.Kind)
	}
	if b == nil {
		if b, err = m.legacyDownload(ctx, rel); err != nil {
			return nil, err
		}
		if read, err = m.readLegacy(b); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	h := read.host
	if h.Name != name || h.Version != rel.Version || h.SHA256 != rel.SHA256 {
		return nil, fmt.Errorf("%s %s does not match the registry's signed release (%s); refused", h.Name, h.Version, rel.Version)
	}
	if why := m.notAccepted(h.Kind, nil); why != "" {
		return nil, fmt.Errorf("%w: %s", ErrNotForThisClient, why)
	}
	h.Source, h.Origin, h.Signer, h.NoActivate = rel.URL, OriginRegistry, rel.Signer, req.NoActivate
	h.ClientWide = !slices.Contains(h.Scopes, "world")
	if req.World != "" {
		if h.ClientWide {
			return nil, fmt.Errorf("%s runs client-wide only", name)
		}
		h.In = req.World
	}
	if h.Title == "" {
		h.Title = rel.Entry.Title
	}
	h.Description = clip(rel.Entry.Summary, rules.Limits.Description)

	id := HostID(h.Format, h.Name)
	c := Change{ID: id, Title: h.Title, Description: h.Description, Kind: h.Kind, Version: h.Version, Action: ActionNew,
		File: req.File, Source: OriginRegistry, Trust: HostRules, Signer: h.Signer, License: h.Info["licence"],
		HasCode: h.Entry != "", Language: h.Lang, Settings: h.Settings, Download: len(b), Autorun: true}
	if c.Language != "" {
		c.Contained = slices.Contains(m.cfg.Contained, c.Language)
		c.FullAccess = !c.Contained
	}
	if rec := d.Installed[recordKey("", id)]; rec != nil {
		c.From = rec.Version
		switch {
		case rec.Archive == h.SHA256:
			on := rec.Worlds[req.World].Active
			if req.World == "" || on != nil && *on {
				return nil, nil
			}
			c.Action = ActionReinstall
		case newer(h.Version, rec.Version):
			c.Action = ActionUpdate
		case newer(rec.Version, h.Version):
			c.Action = ActionOlder
		default:
			c.Action = ActionReinstall
		}
	}
	for _, perm := range h.Permissions {
		c.Permissions = append(c.Permissions, PermissionAsk{perm.Name, perm.Reason, d.Grants[grantKey(everyWorld, id, h.Signer)][perm.Name]})
	}
	read.host = h
	return &item{planned: &planned{Step: Step{Package: &Package{Manifest: Manifest{ID: id, Kind: h.Kind, Version: h.Version}, SHA: h.SHA256},
		Path: HostRules}}, change: c, explicit: true, old: read}, nil
}

// commitLegacy unpacks a verified earlier release and records it. Callers hold the lock.
func (m *Manager) commitLegacy(d *disk, p *legacyPackage) error {
	if err := os.MkdirAll(m.path("tmp"), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.path("tmp"), "l-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for name, data := range p.files {
		f := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(f, data, 0o600); err != nil {
			return err
		}
	}
	h := p.host
	h.Dir = tmp
	rec, err := m.hostRecord(h)
	if err != nil {
		return err
	}
	return m.putHost(d, rec, false)
}

// fromRegistry reports a record the earlier registry can update: one of its own archives.
func fromRegistry(r *Installed) bool {
	return r.Foreign != nil && r.Origin == OriginRegistry && (r.Foreign.Format == FormatWPK || r.Foreign.Format == FormatGNPK)
}

// legacyUpdates asks the earlier registry about records installed from it.
func (m *Manager) legacyUpdates(ctx context.Context, d *disk) (out []Update, yanked map[string]string, warnings []string) {
	var mine []string
	for _, key := range sortedKeys(d.Installed) {
		if fromRegistry(d.Installed[key]) {
			mine = append(mine, key)
		}
	}
	yanked = map[string]string{}
	if len(mine) == 0 || m.cfg.Legacy == nil {
		return nil, yanked, nil
	}
	list, err := m.LegacyList(ctx)
	if err != nil {
		return nil, yanked, []string{err.Error()}
	}
	for _, key := range mine {
		r := d.Installed[key]
		u := Update{World: r.World, ID: r.ID, From: r.Version, Source: OriginRegistry, Pinned: r.Pinned}
		i := slices.IndexFunc(list, func(e LegacyEntry) bool { return e.Name == r.Foreign.Name })
		if i < 0 {
			continue
		}
		if list[i].Status == "pulled" || slices.Contains(list[i].Yanked, r.Version) {
			u.Yanked = "withdrawn"
		}
		yanked[key] = u.Yanked
		if rel, err := m.legacyRelease(ctx, list, r.Foreign.Name); err == nil {
			if newer(rel.Version, r.Version) && !slices.Contains(r.Failed, rel.SHA256) {
				u.To = rel.Version
			}
		} else if u.Yanked == "" {
			warnings = append(warnings, err.Error())
		}
		if u.To != "" || u.Yanked != "" {
			out = append(out, u)
		}
	}
	return out, yanked, warnings
}
