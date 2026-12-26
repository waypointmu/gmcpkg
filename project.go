package gmcpkg

// Opening a package as a project (document 08, section 3C): any kind, for any client, written
// out as a source folder. Nothing is installed or run, no trust is granted, and the original
// signatures are left behind: packing again makes a release that needs the packer's own.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// OriginFile records, in a project folder, where its files came from. It is hidden, so it
// never ships.
const OriginFile = ".gmcpkg-origin.json"

// SignatureStatus says what an archive's author signature shows.
type SignatureStatus struct {
	Status     string `json:"status"` // "none", "valid" or "invalid"
	Signer     string `json:"signer,omitempty"`
	SoleSigned bool   `json:"sole_signed,omitempty"` // certified by the root given
	Detail     string `json:"detail,omitempty"`
}

// Project is what opening produced.
type Project struct {
	Dir       string          `json:"dir"`
	ID        string          `json:"id"`
	Version   string          `json:"version"`
	Kind      string          `json:"kind"`
	Manifest  string          `json:"manifest_sha256"`
	Archive   string          `json:"archive_sha256"`
	From      string          `json:"from,omitempty"` // a file or a source
	Signature SignatureStatus `json:"signature"`
	OpenedAt  string          `json:"opened_at"`
	Warnings  []string        `json:"warnings,omitempty"`
}

func signatureStatus(p *Package, chain *Chain, revs Revocations, now time.Time) SignatureStatus {
	rec, ok := p.Records["author"]
	if !ok {
		return SignatureStatus{Status: "none"}
	}
	public, _ := rec["public_key"].(string)
	_, id, err := ParsePublic(public)
	if err == nil {
		err = verifyOne("author", rec, public)
	}
	if err == nil && (rec["manifest_sha256"] != p.SHA || rec["key_id"] != id) {
		err = errors.New("it is for a different manifest or key")
	}
	if err != nil {
		return SignatureStatus{Status: "invalid", Detail: err.Error()}
	}
	s := SignatureStatus{Status: "valid", Signer: id}
	c := NewClient(chain, "any", "0.0.0")
	c.Now = func() time.Time { return now }
	if revs != nil {
		maps.Copy(c.Revocations(), revs)
	}
	if trust, err := c.Verify(p, nil); err != nil {
		s.Detail = err.Error()
	} else {
		s.SoleSigned = trust == Sole
	}
	return s
}

// Unpack checks a .mudcpk or tar+zstd archive (part I) and writes it into dir as a source
// folder. dir must be empty or not yet exist. chain, which may be nil, lets the signature be
// judged; none is needed.
func Unpack(archive []byte, dir, from string, chain *Chain) (Project, error) {
	p, err := openAny(archive)
	if err != nil {
		return Project{}, err
	}
	return unpack(p, archive, dir, from, signatureStatus(p, chain, nil, time.Now()))
}

func unpack(p *Package, archive []byte, dir, from string, status SignatureStatus) (Project, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Project{}, err
	}
	if len(entries) > 0 {
		return Project{}, fmt.Errorf("%s is not empty", dir)
	}
	m := p.Manifest
	out := Project{Dir: dir, ID: m.ID, Version: m.Version, Kind: m.Kind, Manifest: p.SHA, Archive: Hash(archive),
		From: from, Signature: status, OpenedAt: stamp(time.Now())}
	write := func(name string, b []byte) error {
		f := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			return err
		}
		return os.WriteFile(f, b, 0o644)
	}
	// What the default ignore rules would drop on repacking is named as shipping after all.
	defaults, err := parseRules(DefaultIgnore)
	if err != nil {
		return out, err
	}
	var keep []string
	for _, f := range m.Files {
		parts := strings.Split(f.Path, "/")
		for i := range parts {
			prefix, isDir := path.Join(parts[:i+1]...), i < len(parts)-1
			for j, r := range defaults {
				if ignored([]ignoreRule{r}, prefix, isDir) && !slices.Contains(keep, "!"+DefaultIgnore[j]) {
					keep = append(keep, "!"+DefaultIgnore[j])
				}
			}
			if strings.HasPrefix(parts[i], ".") {
				out.Warnings = append(out.Warnings, f.Path+" is hidden and would not ship when packed again")
				break
			}
		}
		if f.Path == IgnoreFile || f.Path == OriginFile {
			return out, fmt.Errorf("the package holds a file named %s", f.Path)
		}
		if err := write(f.Path, p.Files[f.Path]); err != nil {
			return out, err
		}
	}
	source := Object{}
	for k, v := range p.Raw {
		if k != "files" {
			source[k] = v
		}
	}
	mb, err := json.MarshalIndent(source, "", "  ")
	if err != nil {
		return out, err
	}
	if err := write(rules.ManifestFile, append(mb, '\n')); err != nil {
		return out, err
	}
	if len(keep) > 0 {
		if err := write(IgnoreFile, []byte("# shipped in the release this was opened from\n"+strings.Join(keep, "\n")+"\n")); err != nil {
			return out, err
		}
	}
	ob, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return out, err
	}
	return out, write(OriginFile, append(ob, '\n'))
}

// ProjectRequest names a package to open: a file, or an id from a source.
type ProjectRequest struct {
	Dir     string // where to write it
	File    string // a path or https address
	ID      string // or an id,
	Version string // a range,
	Source  string // and the name of an added source or a repository location
}

// OpenProject opens a package to work on, whatever its kind or platform. Nothing about the
// installed packages or the player's trust changes.
func (m *Manager) OpenProject(ctx context.Context, req ProjectRequest) (Project, error) {
	d, err := m.load()
	if err != nil {
		return Project{}, err
	}
	c, err := m.newClient(d)
	if err != nil {
		return Project{}, err
	}
	var archive []byte
	var pkg *Package
	from := req.File
	switch {
	case strings.Contains(req.File, "://"):
		archive, err = fetchURL(ctx, m.cfg.HTTP, req.File, m.cfg.Limits.archive())
	case req.File != "":
		archive, err = readLocal(req.File, m.cfg.Limits.archive())
	default:
		cfg := SourceConfig{Name: "project", Location: req.Source}
		if i := d.source(req.Source); i >= 0 {
			cfg = d.Sources[i]
		} else {
			look, err := m.InspectSource(ctx, req.Source)
			if err != nil {
				return Project{}, err
			}
			cfg.Fingerprint = look.KeyID
		}
		src, serr := m.addTo(ctx, &session{d: d, c: c, roots: d.Roots}, cfg)
		if serr != nil {
			return Project{}, serr
		}
		var best Release
		for _, r := range src.releases[req.ID] {
			if !r.Yanked && InRange(r.Version, req.Version) && (best.Version == "" || newer(r.Version, best.Version)) {
				best = r
			}
		}
		if best.Version == "" {
			return Project{}, fmt.Errorf("%w: %s %s", errMissing, req.ID, req.Version)
		}
		archive, pkg, err = c.download(src, req.ID, best)
		if err == nil && (pkg.SHA != best.Manifest || pkg.Manifest.ID != req.ID) {
			err = errors.New("the archive is not the listed release")
		}
		from = cfg.Location
	}
	if err != nil {
		return Project{}, err
	}
	if pkg == nil {
		if pkg, err = openAny(archive); err != nil {
			return Project{}, err
		}
	}
	return unpack(pkg, archive, req.Dir, from, signatureStatus(pkg, c.Chain, c.Revocations(), c.Now()))
}
