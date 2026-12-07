package gmcpkg

// Who something is (part V, section 12): data, setting values, secrets and granted
// permissions belong to a package id and who it came from. Another signer or origin gets a
// space of its own, unless the player hands the installed one's over.

import (
	"errors"
	"slices"
	"strings"
)

// Takeover is what a plan would hand over from an installed package that came from someone
// else, if the player agrees (Approval.TakeOver). Without that agreement the two are kept
// apart and the new one starts with nothing.
type Takeover struct {
	From        string   `json:"from"`    // who the installed one came from
	Version     string   `json:"version"` // and its version
	Data        bool     `json:"data"`    // it has stored data
	Settings    []string `json:"settings,omitempty"`
	Permissions []string `json:"permissions,omitempty"` // allowed to it
}

// ErrBlocked means a package was switched off because its code was revoked or broke its
// containment; switching it on again is not enough.
var ErrBlocked = errors.New("disabled for safety")

// blocks reports whether a reason for disabling is one the player cannot simply undo.
func blocks(by string) bool { return by == "revoked" || by == "breached" }

// who is the identity a record's data belongs to.
func who(origin string, path Path, signer string, foreign bool) string {
	switch {
	case foreign:
		return "host"
	case path == Sole:
		return "chain"
	case strings.HasPrefix(origin, "game:"):
		return origin
	case signer != "":
		return "key:" + signer
	case origin == "file" || strings.HasPrefix(origin, "unverified:"):
		return "unsigned"
	}
	return "origin:" + origin
}

func (r Installed) who() string { return who(r.Origin, r.Path, r.Signer, r.Foreign != nil) }

// newcomer is what is known of a package about to be installed.
type newcomer struct {
	id, origin, signer string
	path               Path
	pkg                *Package
}

func (n newcomer) who() string { return who(n.origin, n.path, n.signer, false) }

// sameAs reports whether the newcomer is who the installed record is: the same identity, the
// same author's key, or a key the old one handed over to or the player accepted.
func (n newcomer) sameAs(d *disk, old *Installed, c *Client) bool {
	if old.who() == n.who() {
		return true
	}
	game := func(origin string) bool { return strings.HasPrefix(origin, "game:") }
	if old.Signer == "" || n.signer == "" || game(old.Origin) || game(n.origin) {
		return false
	}
	if old.Signer == n.signer || d.Accepted[n.id+"|"+n.signer] == old.Signer {
		return true
	}
	handed, err := rotated(n.pkg, c.State.Revocations, old.Signer, n.signer, c.Now())
	return err == nil && handed
}

// installedSeen is the record the newcomer would replace or hide in a world.
func installedSeen(d *disk, world, id string) *Installed {
	r, err := d.find(world, id)
	if err != nil {
		return nil
	}
	return r
}

// spaceFor chooses where the newcomer's data lives.
func (n newcomer) spaceFor(d *disk, world string, takeOver bool, c *Client) string {
	if old := installedSeen(d, world, n.id); old != nil && (takeOver || n.sameAs(d, old, c)) {
		return old.Space
	}
	spaces := d.Spaces[n.id]
	for _, space := range sortedKeys(spaces) {
		if spaces[space] == n.who() {
			return space
		}
	}
	if _, used := spaces[""]; !used {
		return ""
	}
	return "~" + Hash([]byte(n.who()))[:12]
}

func (d *disk) claim(id, space, who string) {
	if d.Spaces[id] == nil {
		d.Spaces[id] = map[string]string{}
	}
	d.Spaces[id][space] = who
}

// grantsOf is the key of a record's remembered permissions in one place.
func grantsOf(where string, r *Installed) string { return grantKey(where, r.ID, r.Signer+r.Space) }

// forget drops what was remembered for records removed with their data, once nothing else
// uses the same space.
func (d *disk) forget(gone []Installed) {
	for _, g := range gone {
		if slices.ContainsFunc(sortedKeys(d.Installed), func(k string) bool { return leaf(*d.Installed[k]) == leaf(g) }) {
			continue
		}
		delete(d.Spaces[g.ID], g.Space)
		if len(d.Spaces[g.ID]) == 0 {
			delete(d.Spaces, g.ID)
		}
		for _, k := range sortedKeys(d.Grants) {
			parts := strings.SplitN(k, "\x00", 3)
			if len(parts) != 3 || parts[1] != g.ID {
				continue
			}
			if _, space, has := strings.Cut(parts[2], "~"); has && "~"+space == g.Space || !has && g.Space == "" {
				delete(d.Grants, k)
			}
		}
	}
}

// handover describes what the installed record has that a takeover would give away.
func (m *Manager) handover(d *disk, old *Installed) *Takeover {
	from := old.who()
	if signer, ok := strings.CutPrefix(from, "key:"); ok {
		from = "author key " + signer
	}
	switch from {
	case "chain":
		from = "a certified signer"
	case "unsigned":
		from = "an unsigned file or folder"
	case "host":
		from = "this client's earlier format"
	}
	t := &Takeover{From: from, Version: old.Version}
	for _, dir := range m.dataDirs(leaf(*old)) {
		t.Data = t.Data || holdsFiles(dir)
	}
	if v, err := readValues(m.valuesPath(leaf(*old))); err == nil {
		set := map[string]bool{}
		for k := range v.Global {
			set[k] = true
		}
		for _, w := range v.Worlds {
			for k := range w {
				set[k] = true
			}
		}
		t.Settings = sortedKeys(set)
	}
	allowed := map[string]bool{}
	for k, g := range d.Grants {
		if parts := strings.SplitN(k, "\x00", 3); len(parts) == 3 && parts[1] == old.ID && parts[2] == old.Signer+old.Space {
			for name, yes := range g {
				if yes {
					allowed[name] = true
				}
			}
		}
	}
	t.Permissions = sortedKeys(allowed)
	return t
}

// certifiedID reports whether only a signature the root chain allows may provide an id: its
// namespace is reserved, a certified repository publishes it, or it is installed from one.
func (m *Manager) certifiedID(d *disk, c *Client, id string) bool {
	if c.Chain.Reserved(id) || inScope(d.Certified, id) {
		return true
	}
	for _, r := range d.Installed {
		if r.ID == id && r.Path == Sole {
			return true
		}
	}
	for _, s := range c.sources {
		if s.certified && inScope(s.scope, id) {
			return true
		}
	}
	return false
}

// Leftover is data no installed package uses: kept at removal, set aside by a rollback, or
// belonging to an earlier owner of an id.
type Leftover struct {
	ID    string `json:"id,omitempty"` // "" for what was set aside
	World string `json:"world"`        // the folder name of the world
	Path  string `json:"path"`         // under the data folder
	Bytes int64  `json:"bytes"`
}
