package gmcpkg

// The .wpk and .gnpk formats are retired: nothing here reads, installs or updates their
// archives. What Migrate brought over from them stays as host records until the .mudcpk
// release of the same package takes its place, with Replace.

import (
	"context"
	"errors"
	"fmt"
)

// ReplacementID is the id the .mudcpk release of a retired package is published under.
func ReplacementID(name string) string { return "c/waypointmu/" + name }

func retired(r *Installed) bool {
	return r.Foreign != nil && (r.Foreign.Format == FormatWPK || r.Foreign.Format == FormatGNPK)
}

// replacement is the entry Updates gives a record of a retired format: the release that can
// take its place, or why none can.
func (m *Manager) replacement(s *session, rec *Installed) Update {
	id := ReplacementID(rec.Foreign.Name)
	u := Update{World: rec.World, ID: rec.ID, From: rec.Version, Pinned: rec.Pinned, Replacement: id}
	r := m.resolverFor(s, rec.World)
	published := false
	for _, name := range sortedKeys(s.sources) {
		src := s.sources[name]
		published = published || len(src.releases[id]) > 0
		it := src.items[id]
		if m.cannotRun(it.Languages) != "" {
			continue
		}
		for _, rel := range r.releases(src, id, "") {
			if (u.To == "" || newer(rel.Version, u.To)) && m.unobtainable(r, rel.Requires) == "" {
				u.To, u.Source = rel.Version, name
				break
			}
		}
	}
	switch {
	case u.To == "" && published:
		u.Status = "no release of " + id + " fits this client"
	case u.To == "":
		u.Status = "no .mudcpk replacement is published (" + id + ")"
	case rec.World != "":
		u.To, u.Status = "", "kept for one world only: install "+id+" there, then remove this"
	}
	return u
}

// prepareReplacement plans installing a retired record's replacement; committing the plan also
// moves the player's choices over and removes the old record.
func (m *Manager) prepareReplacement(ctx context.Context, rec *Installed) (*Pending, error) {
	id := ReplacementID(rec.Foreign.Name)
	if rec.World != "" {
		return nil, fmt.Errorf("%s is kept for one world only: install %s there, then remove it", rec.ID, id)
	}
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	var p *Pending
	// Only a signed release whose code may run takes over the player's data.
	vouched := func(signer string, path Path) error {
		if signer == "" || !path.RunsCode() {
			return fmt.Errorf("%s is not signed by anyone this client trusts, so it cannot take the place of %s", id, rec.ID)
		}
		return nil
	}
	if have := d.Installed[recordKey("", id)]; have != nil {
		if err := vouched(have.Signer, have.Path); err != nil {
			return nil, err
		}
		p = &Pending{m: m, Plan: Plan{Changes: []Change{{ID: id, Title: have.Title, Kind: have.Kind, Version: have.Version,
			From: have.Version, Action: ActionReinstall}}}}
	} else if p, err = m.PrepareInstall(ctx, Request{ID: id, NoActivate: true}); errors.Is(err, errMissing) {
		return nil, fmt.Errorf("%s is in a retired format and no .mudcpk replacement can be had: %w", rec.ID, err)
	} else if err != nil {
		return nil, err
	}
	for i := range p.Plan.Changes {
		if p.Plan.Changes[i].ID == id {
			c := p.Plan.Changes[i]
			if _, installed := d.Installed[recordKey("", id)]; !installed {
				if err := vouched(c.Signer, c.Trust); err != nil {
					return nil, err
				}
			}
			p.Plan.Changes[i].Replaces, p.replaces, p.with = rec.ID, rec.ID, id
			p.Plan.Changes[i].Takeover = m.handover(d, rec)
		}
	}
	return p, nil
}

// replace finishes a committed replacement plan and returns the record that took over.
func (p *Pending) replace() (Installed, error) {
	if err := p.m.Replace(p.replaces, p.with); err != nil {
		return Installed{}, err
	}
	return p.m.Get("", p.with)
}
