package gmcpkg

// Export and import: a choice a host may offer, not part of the standard; see
// docs/waypointmu-client.md. One file holds the sources, what is installed, the player's
// choices, setting values and optionally package data. It never holds secrets, trust
// decisions, permission grants or keys: import asks again, installs by the normal checks and
// lists what it cannot find instead of putting something else there.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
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
)

const (
	exportList = "export.json"
	maxExport  = 512 << 20 // the package data of one file, unpacked
)

type exported struct {
	Format   int               `json:"gmcpkg_export"`
	Sources  []exportedSource  `json:"sources,omitempty"`
	Packages []exportedPackage `json:"packages"`
	Lines    map[string]string `json:"default_lines,omitempty"`
	Data     []exportedData    `json:"data,omitempty"`
}

type exportedSource struct {
	Name     string   `json:"name"`
	Location string   `json:"location"`
	Only     []string `json:"only,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
}

type exportedPackage struct {
	World      string                `json:"world,omitempty"`
	ID         string                `json:"id"`
	Version    string                `json:"version"`
	Kind       string                `json:"kind"`
	Source     string                `json:"source,omitempty"`
	From       string                `json:"from,omitempty"` // why no source has it
	Requires   []string              `json:"requires,omitempty"`
	Explicit   bool                  `json:"explicit"`
	Pinned     bool                  `json:"pinned,omitempty"`
	Disabled   bool                  `json:"disabled,omitempty"`
	Default    bool                  `json:"active_by_default"`
	Order      int                   `json:"order,omitempty"`
	Worlds     map[string]Activation `json:"worlds,omitempty"`
	AutoStart  *bool                 `json:"auto_start,omitempty"`
	ClientWide bool                  `json:"client_wide,omitempty"`
	Settings   *values               `json:"settings,omitempty"`
}

type exportedData struct {
	World string `json:"world,omitempty"` // where the data is used
	ID    string `json:"id"`
	Of    string `json:"installed_in,omitempty"` // the record's world
	Dir   string `json:"dir"`
}

// ExportOptions says what to take along.
type ExportOptions struct {
	Data bool `json:"data,omitempty"` // the packages' own stored data
}

// Missing is something an export or import could not carry over, and why.
type Missing struct {
	World   string `json:"world,omitempty"`
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	Why     string `json:"why"`
}

// ExportReport is what went into the file.
type ExportReport struct {
	Packages int       `json:"packages"`
	Data     int       `json:"data"`
	LeftOut  []Missing `json:"left_out,omitempty"`
}

// public drops secrets, and anything no longer declared, which could have been one.
func public(v values, settings []Setting) *values {
	keep := map[string]bool{}
	for _, s := range settings {
		keep[s.Key] = !s.Secret
	}
	clean := func(m map[string]any) map[string]any {
		out := map[string]any{}
		for k, x := range m {
			if keep[k] {
				out[k] = x
			}
		}
		return out
	}
	out := &values{Global: clean(v.Global), Worlds: map[string]map[string]any{}}
	for w, m := range v.Worlds {
		if c := clean(m); len(c) > 0 {
			out.Worlds[w] = c
		}
	}
	return out
}

// Export writes the file.
func (m *Manager) Export(file string, o ExportOptions) (ExportReport, error) {
	var report ExportReport
	d, err := m.load()
	if err != nil {
		return report, err
	}
	e := exported{Format: 1, Packages: []exportedPackage{}, Lines: d.Lines}
	for _, s := range d.Sources {
		if !s.Unverified {
			e.Sources = append(e.Sources, exportedSource{s.Name, s.Location, s.Only, s.Disabled})
		}
	}
	// World names, to name the data folders by.
	worlds := map[string]string{"_global": ""}
	name := func(w string) { worlds[worldDir(w)] = w }
	for _, r := range d.Installed {
		name(r.World)
		for w := range r.Worlds {
			name(w)
		}
	}
	for k := range d.Grants {
		if w, _, ok := strings.Cut(k, "\x00"); ok && w != everyWorld {
			name(w)
		}
	}
	type folder struct{ dir, as string }
	var folders []folder
	for _, key := range sortedKeys(d.Installed) {
		head := d.Installed[key]
		if head.Foreign != nil {
			report.LeftOut = append(report.LeftOut, Missing{head.World, head.ID, head.Version, "it is in this client's own format"})
			continue
		}
		v, err := readValues(m.valuesPath(leaf(*head)))
		if err != nil {
			return report, err
		}
		for w := range v.Worlds {
			name(w)
		}
		for i, r := range head.copies() {
			p := exportedPackage{World: head.World, ID: r.ID, Version: r.Version, Kind: r.Kind, Source: r.Source,
				Explicit: head.Explicit, Pinned: head.Pinned, Disabled: head.Disabled, Default: head.Default, Order: head.Order,
				Worlds: head.Worlds, AutoStart: head.AutoStart, ClientWide: head.ClientWide}
			switch {
			case r.Source != "":
			case strings.HasPrefix(r.Origin, "game:"):
				p.From = "it came from the game " + strings.TrimPrefix(r.Origin, "game:")
			case r.Origin == originShipped:
				p.From = "it was shipped with the client"
			default:
				p.From = "it was opened from a file or folder"
			}
			for _, l := range r.Requires {
				p.Requires = append(p.Requires, l.ID)
			}
			if i == 0 {
				if pkg, _, err := m.stored(r); err == nil {
					p.Settings = public(v, pkg.Manifest.Settings)
				}
			}
			e.Packages = append(e.Packages, p)
		}
		if !o.Data {
			continue
		}
		for _, dir := range m.covered(d, *head) {
			if !holdsFiles(dir) {
				continue
			}
			world, ok := worlds[worldOf(dir)]
			if !ok && !strings.HasPrefix(worldOf(dir), "_") {
				world, ok = worldOf(dir), true // the folder is named as the world is
			}
			if !ok {
				report.LeftOut = append(report.LeftOut, Missing{ID: head.ID, Why: "the data in " + worldOf(dir) + " belongs to a world whose name is unknown"})
				continue
			}
			as := "data/" + strconv.Itoa(len(e.Data))
			e.Data = append(e.Data, exportedData{world, head.ID, head.World, as})
			folders = append(folders, folder{dir, as})
		}
	}
	report.Packages, report.Data = len(e.Packages), len(e.Data)

	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	add := func(name string, r io.Reader) error {
		w, err := z.Create(name)
		if err == nil {
			_, err = io.Copy(w, r)
		}
		return err
	}
	b, err := json.MarshalIndent(e, "", " ")
	if err != nil {
		return report, err
	}
	if err := add(exportList, bytes.NewReader(b)); err != nil {
		return report, err
	}
	total := int64(0)
	for _, f := range folders {
		err := filepath.WalkDir(f.dir, func(p string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() {
				return err
			}
			rel, err := filepath.Rel(f.dir, p)
			if err != nil {
				return err
			}
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			defer in.Close()
			if st, err := in.Stat(); err != nil {
				return err
			} else if total += st.Size(); total > maxExport {
				return fmt.Errorf("the packages' data is over %d bytes; export without it", maxExport)
			}
			return add(f.as+"/"+filepath.ToSlash(rel), in)
		})
		if err != nil {
			return report, err
		}
	}
	if err := z.Close(); err != nil {
		return report, err
	}
	return report, writeFileAtomic(file, buf.Bytes(), 0o600)
}

// ImportPlan is what a file would bring, to show before asking.
type ImportPlan struct {
	Sources  []SourceInfo `json:"sources,omitempty"` // to be added, with the key each has now
	Packages []Missing    `json:"packages"`          // to be installed (Why is empty)
	Missing  []Missing    `json:"missing,omitempty"`
	Data     int          `json:"data,omitempty"` // folders of package data
}

// ImportReport is what an import did.
type ImportReport struct {
	Installed []Missing `json:"installed"` // Why is empty
	Missing   []Missing `json:"missing,omitempty"`
	Notes     []string  `json:"notes,omitempty"`
}

// Import is a read export, waiting for the player's yes.
type Import struct {
	Plan    ImportPlan
	m       *Manager
	file    string
	sum     string
	list    exported
	renamed map[string]string // source name in the file -> name here
}

func (m *Manager) readExport(file string) (*zip.Reader, exported, string, error) {
	var e exported
	b, err := readLocal(file, maxExport)
	if err != nil {
		return nil, e, "", err
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, e, "", fmt.Errorf("not an export file: %w", err)
	}
	f, err := z.Open(exportList)
	if err != nil {
		return nil, e, "", fmt.Errorf("not an export file: %w", err)
	}
	defer f.Close()
	if err := json.NewDecoder(io.LimitReader(f, 16<<20)).Decode(&e); err != nil || e.Format != 1 {
		return nil, e, "", errors.New("not an export file of a known format")
	}
	return z, e, Hash(b), nil
}

// PrepareImport reads a file and says what it would do. Nothing is changed.
func (m *Manager) PrepareImport(ctx context.Context, file string) (*Import, error) {
	_, e, sum, err := m.readExport(file)
	if err != nil {
		return nil, err
	}
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	i := &Import{m: m, file: file, sum: sum, list: e, renamed: map[string]string{}, Plan: ImportPlan{Packages: []Missing{}, Data: len(e.Data)}}
	for _, s := range e.Sources {
		at := slices.IndexFunc(d.Sources, func(o SourceConfig) bool { return o.Location == s.Location })
		switch {
		case at >= 0:
			i.renamed[s.Name] = d.Sources[at].Name
		case d.source(s.Name) >= 0:
			i.Plan.Missing = append(i.Plan.Missing, Missing{ID: "source " + s.Name, Why: "that name is used here for another address, " + d.Sources[d.source(s.Name)].Location})
		default:
			info, err := m.InspectSource(ctx, s.Location)
			if err != nil {
				i.Plan.Missing = append(i.Plan.Missing, Missing{ID: "source " + s.Name, Why: err.Error()})
				continue
			}
			info.Name, info.Location, info.Only, info.Disabled = s.Name, s.Location, s.Only, s.Disabled
			i.renamed[s.Name] = s.Name
			i.Plan.Sources = append(i.Plan.Sources, info)
		}
	}
	for _, p := range e.Packages {
		entry := Missing{World: p.World, ID: p.ID, Version: p.Version}
		switch {
		case p.Source == "" && !m.isCore(p.ID):
			entry.Why = p.From
		case p.Source != "" && i.renamed[p.Source] == "":
			entry.Why = "its source " + p.Source + " cannot be added"
		}
		if entry.Why != "" {
			i.Plan.Missing = append(i.Plan.Missing, entry)
		} else {
			i.Plan.Packages = append(i.Plan.Packages, entry)
		}
	}
	return i, nil
}

// has reports whether this version is already in place, or another one is.
func has(d *disk, p exportedPackage) (this, other bool) {
	head := d.Installed[recordKey(p.World, p.ID)]
	if head == nil {
		return false, false
	}
	for _, c := range head.copies() {
		if c.Version == p.Version {
			return true, false
		}
		// A library of another line goes beside it.
		if head.Kind != "library" || Line(c.Version) == Line(p.Version) {
			other = true
		}
	}
	return false, other
}

// ordered puts what others need first.
func ordered(list []exportedPackage) []exportedPackage {
	var out []exportedPackage
	done := map[int]bool{}
	var add func(i int)
	add = func(i int) {
		if done[i] {
			return
		}
		done[i] = true
		for _, need := range list[i].Requires {
			for j, o := range list {
				if o.ID == need && (o.World == list[i].World || o.World == "") {
					add(j)
				}
			}
		}
		out = append(out, list[i])
	}
	for i := range list {
		add(i)
	}
	return out
}

// Commit does the import as the player approved it: sources are added (their code runs only
// for those in Approval.TrustSource), packages are installed at exactly the exported version,
// and the choices, setting values and data are put back where nothing is there already.
// Permissions are not granted unless Approval.Grant says so.
func (i *Import) Commit(ctx context.Context, a Approval) (ImportReport, error) {
	m := i.m
	report := ImportReport{Installed: []Missing{}, Missing: slices.Clone(i.Plan.Missing)}
	z, _, sum, err := m.readExport(i.file)
	if err != nil {
		return report, err
	}
	if sum != i.sum {
		return report, ErrStale
	}
	for _, s := range i.Plan.Sources {
		cfg := SourceConfig{Name: s.Name, Location: s.Location, Only: s.Only, Disabled: s.Disabled,
			Fingerprint: s.KeyID, TrustCode: slices.Contains(a.TrustSource, s.Name)}
		if _, err := m.AddSource(ctx, cfg); err != nil {
			report.Missing = append(report.Missing, Missing{ID: "source " + s.Name, Why: err.Error()})
		}
	}
	wanted := map[string]string{} // record key -> version, for what must not be substituted
	for _, p := range i.list.Packages {
		wanted[recordKey(p.World, p.ID)+"\x00"+Line(p.Version)] = p.Version
	}
	var mine []exportedPackage
	for _, p := range ordered(i.list.Packages) {
		entry := Missing{World: p.World, ID: p.ID, Version: p.Version}
		if !slices.ContainsFunc(i.Plan.Packages, func(q Missing) bool { return q == entry }) {
			continue // already listed as missing
		}
		d, err := m.load()
		if err != nil {
			return report, err
		}
		if this, other := has(d, p); this || other {
			if other {
				entry.Why = "another version is installed here and was left alone"
				report.Missing = append(report.Missing, entry)
			}
			continue
		}
		pending, err := m.PrepareInstall(ctx, Request{ID: p.ID, Version: p.Version, Source: i.renamed[p.Source], World: p.World, NoActivate: true})
		if err == nil {
			found := false
			give := Approval{Run: a.Run, Grant: map[string][]string{}}
			for _, c := range pending.Plan.Changes {
				if c.ID == p.ID && c.Version == p.Version {
					found = true
				} else if v, ok := wanted[recordKey(c.World, c.ID)+"\x00"+Line(c.Version)]; ok && v != c.Version {
					err = fmt.Errorf("it would bring %s %s where the file has %s", c.ID, c.Version, v)
				}
				for _, ask := range c.Permissions {
					if slices.Contains(a.Grant[c.ID], ask.Name) {
						give.Grant[c.ID] = append(give.Grant[c.ID], ask.Name)
					}
				}
			}
			if err == nil && !found {
				if this, _ := has(d, p); !this {
					err = fmt.Errorf("%s %s was not found", p.ID, p.Version)
				}
			}
			if err == nil {
				_, err = pending.Commit(give)
			}
		}
		if err != nil {
			entry.Why = err.Error()
			report.Missing = append(report.Missing, entry)
			continue
		}
		report.Installed = append(report.Installed, entry)
		mine = append(mine, p)
	}
	// The player's choices, for what this import installed.
	err = m.update(func(d *disk) error {
		for _, p := range mine {
			r := d.Installed[recordKey(p.World, p.ID)]
			if r == nil {
				continue
			}
			r.Explicit, r.Pinned, r.Default, r.Order, r.AutoStart = p.Explicit || m.isCore(p.ID), p.Pinned, p.Default, p.Order, p.AutoStart
			r.Worlds = p.Worlds
			if p.Disabled && !m.isCore(p.ID) {
				r.Disabled, r.DisabledBy = true, "user"
			}
			r.ClientWide = r.ClientWide && p.ClientWide // never wider than the install asked
		}
		for name, line := range i.list.Lines {
			if d.Lines[name] == "" {
				d.Lines[name] = line
			}
		}
		for _, p := range mine {
			r := d.Installed[recordKey(p.World, p.ID)]
			if r == nil || p.Settings == nil {
				continue
			}
			pkg, _, err := m.stored(r)
			if err != nil {
				return err
			}
			from := public(*p.Settings, pkg.Manifest.Settings)
			into, err := readValues(m.valuesPath(leaf(*r)))
			if err != nil {
				return err
			}
			merge := func(to, from map[string]any) {
				for k, x := range from {
					if _, set := to[k]; !set {
						to[k] = x
					}
				}
			}
			merge(into.Global, from.Global)
			for w, v := range from.Worlds {
				if into.Worlds[w] == nil {
					into.Worlds[w] = map[string]any{}
				}
				merge(into.Worlds[w], v)
			}
			if err := writeValues(m.valuesPath(leaf(*r)), into); err != nil {
				return err
			}
		}
		for _, data := range i.list.Data {
			r := d.Installed[recordKey(data.Of, data.ID)]
			if r == nil {
				report.Notes = append(report.Notes, "the data of "+data.ID+" was not brought: it is not installed")
				continue
			}
			to := m.path("data", worldDir(data.World), leaf(*r))
			if holdsFiles(to) {
				report.Notes = append(report.Notes, data.ID+" already has data in "+data.World+", which was kept")
				continue
			}
			if err := m.unpack(z, data.Dir, to); err != nil {
				return err
			}
		}
		return nil
	})
	return report, err
}

// unpack writes one data folder of an export, complete or not at all.
func (m *Manager) unpack(z *zip.Reader, dir, to string) error {
	if err := os.MkdirAll(m.path("tmp"), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.path("tmp"), "i-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	left := int64(maxExport)
	for _, f := range z.File {
		rel, ok := strings.CutPrefix(f.Name, dir+"/")
		if !ok || strings.HasSuffix(rel, "/") {
			continue
		}
		if !fs.ValidPath(rel) || !filepath.IsLocal(filepath.FromSlash(rel)) || strings.Contains(rel, `\`) || path.Clean(rel) != rel {
			return fmt.Errorf("bad file name %q in the export", f.Name)
		}
		at := filepath.Join(tmp, "d", filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			return err
		}
		in, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(at, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			in.Close()
			return err
		}
		n, err := io.Copy(out, io.LimitReader(in, left+1))
		in.Close()
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if left -= n; left < 0 {
			return errors.New("the export unpacks to too much")
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "d")); err != nil {
		return nil
	}
	if err := os.RemoveAll(to); err != nil { // empty folders only
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	return os.Rename(filepath.Join(tmp, "d"), to)
}
