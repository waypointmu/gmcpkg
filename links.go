package gmcpkg

// Linked packages (part III, section 7.8): a package may use the data, widgets and code of a
// package it requires by id, when both are in one namespace and signed by one publisher. This
// file only says whether that holds; the host does the sharing. A link gives nothing the
// manager keeps: permissions, grants, settings, secrets, storage and files stay with the id
// they belong to, and Allowed, SettingFor, Storage and Overlay never look across a link.

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// LinkReason says why a dependency is not linked. The values are stable.
type LinkReason string

// The reasons in a Link. An empty reason means linked.
const (
	LinkOtherNamespace LinkReason = "other_namespace" // never linked, and nothing to tell the player
	LinkMissing        LinkReason = "missing"         // not installed where this world sees it
	LinkInactive       LinkReason = "inactive"        // one of the two is disabled or switched off in the world
	LinkVersion        LinkReason = "version"         // the installed release is outside the required range
	LinkBroken         LinkReason = "broken"          // the dependency's files do not verify
	LinkUnsigned       LinkReason = "unsigned"        // one has no author signature, or was installed unverified
	LinkBadSignature   LinkReason = "bad_signature"   // a signature is wrong, revoked or no longer valid
	LinkNotCertified   LinkReason = "not_certified"   // a certified namespace, and one is not certified for it
	LinkOtherPublisher LinkReason = "other_publisher" // different keys, with no hand-over between them
	LinkNotDeclared    LinkReason = "not_declared"    // not required by id; only in a NotLinkedError
	// LinkReadOnly is a link of another publisher's codeless package to a base that allows it
	// (Manifest.Buildable). It is not a full link: Linked is false, so a host that does not know
	// the case shares nothing. See Link.ReadOnly.
	LinkReadOnly LinkReason = "read_only"
)

// Link is one package that a package requires by id, and whether the two are linked now.
type Link struct {
	Dependent string `json:"dependent"`
	ID        string `json:"id"`                // the dependency, as the manifest names it
	Version   string `json:"version,omitempty"` // the installed release
	World     string `json:"world,omitempty"`   // where it is installed: "" is the shared library
	Optional  bool   `json:"optional,omitempty"`
	Linked    bool   `json:"linked"`
	// ReadOnly is set, with Linked false and Reason LinkReadOnly, when the dependent is of
	// another publisher and the base lists its kind in Buildable: it may use the base's published
	// data, widget definitions, tokens and palettes, and nothing else. No calls to the base's code,
	// no use of its UI, never its permissions, settings, secrets or storage.
	ReadOnly bool       `json:"read_only,omitempty"`
	Reason   LinkReason `json:"reason,omitempty"`
	// Warning is for the player: set when two packages of one namespace are not linked.
	Warning string `json:"warning,omitempty"`
}

// buildableKinds are the values of Manifest.Buildable.
var buildableKinds = []string{"skin", "look", "art"}

// dependentKind is the kind of dependent a package is for Manifest.Buildable, or "" when it
// cannot link read-only: only a package with no code of its own can.
func dependentKind(m Manifest) string {
	switch {
	case m.Kind == "skin":
		return "skin"
	case m.IsArtLibrary():
		return "art"
	case m.Kind == "world" && len(m.Entries) == 0 && len(m.Permissions) == 0:
		return "look"
	}
	return ""
}

// buildableBy reports whether the base lets this dependent link to it read-only.
func buildableBy(dependent, base Manifest) bool {
	k := dependentKind(dependent)
	return k != "" && slices.Contains(base.Buildable, k)
}

func linkWarning(dependent, dependency string, why LinkReason) string {
	because := map[LinkReason]string{
		LinkMissing:        "it is not installed",
		LinkInactive:       "one of the two is switched off",
		LinkVersion:        "the installed version is not one that is asked for",
		LinkBroken:         "its files are damaged",
		LinkUnsigned:       "one of them is not signed",
		LinkBadSignature:   "a signature is not valid any more",
		LinkNotCertified:   "one of them is not certified for this namespace",
		LinkOtherPublisher: "they are not from the same publisher",
	}[why]
	if because == "" {
		return ""
	}
	return fmt.Sprintf("%s cannot use %s, so parts of it may be empty or plain: %s.", dependent, dependency, because)
}

// publisher is what one release proves about who made it.
type publisher struct {
	id        string
	key       string // author key id
	certified bool   // signed under a certificate path the chain allows for id
	rotation  Object // the hand-over it carries, if any
}

// publisherIn is publisherOf for a release installed or about to be.
func publisherIn(c *Client, r release) (publisher, LinkReason) {
	was := c.present
	c.present = r.present
	// as when it is loaded: an expired certificate does not stop what the player had said yes to
	ran := c.installed
	c.installed = r.runApproved
	defer func() { c.present, c.installed = was, ran }()
	return publisherOf(c, r.pkg, r.unverified, r.listed, r.origin)
}

// publisherOf reads a release's publisher. This is where it is decided that unsigned and
// unverified releases have none (ADR 0003, Q1). listed says a certified repository vouches
// for the release, as when rights are checked. origin is where the release came from: a game's
// approval of its package counts only against that game's address.
func publisherOf(c *Client, p *Package, unverified, listed bool, origin string) (publisher, LinkReason) {
	if _, signed := p.Records["author"]; unverified || !signed {
		return publisher{}, LinkUnsigned
	}
	src := &Source{certified: listed}
	if strings.HasPrefix(origin, "game:") {
		src.pin = origin
	}
	path, err := c.Verify(p, src)
	if err != nil {
		return publisher{}, LinkBadSignature
	}
	return publisher{p.Manifest.ID, signerOf(p), path == Sole, p.Records["rotation"]}, ""
}

// handedTo reports whether newer carries older's hand-over to it. The record is signed by the
// old key only, so it counts only from the release of the new key: otherwise anyone could
// "hand over" a key of their own to somebody else's and be taken for them.
func handedTo(older, newer publisher, revs Revocations, now time.Time) bool {
	if newer.rotation == nil {
		return false
	}
	ok, err := handOver(newer.rotation, revs, older.key, newer.key, now)
	return err == nil && ok
}

// samePublisher is the third condition. certified says the namespace is certified or
// reserved, where any signer the chain allows will do and nothing else will.
func samePublisher(a, b publisher, certified bool, revs Revocations, now time.Time) LinkReason {
	switch {
	case certified || a.certified || b.certified:
		if !a.certified || !b.certified {
			return LinkNotCertified
		}
	case a.key != b.key && !handedTo(a, b, revs, now) && !handedTo(b, a, revs, now):
		return LinkOtherPublisher
	}
	return ""
}

// release is a package as the link test sees it, installed or about to be.
type release struct {
	pkg                *Package
	unverified, listed bool
	local              bool // from the player's own file or folder
	present            bool // installed now
	origin             string
	runApproved        bool // the player said it may run
}

func releaseOf(r *Installed, pkg *Package) release {
	return release{pkg, r.Path == Developer || r.Foreign != nil || strings.HasPrefix(r.Origin, "unverified:"), r.Listed, r.Local, true, r.Origin, r.RunApproved}
}

// ownWork is an unsigned release the player loaded from this machine. In
// developer mode two of them link, so that authors can try packages before signing them. What
// a game, a repository or a web address delivered is never one.
func (r release) ownWork() bool {
	_, signed := r.pkg.Records["author"]
	return r.local && !signed
}

func (m *Manager) signedAlike(d *disk, c *Client, dependent, dependency release) LinkReason {
	if d.Developer && dependent.ownWork() && dependency.ownWork() {
		return ""
	}
	a, why := publisherIn(c, dependent)
	if why != "" {
		return why
	}
	b, why := publisherIn(c, dependency)
	if why != "" {
		return why
	}
	certified := m.certifiedID(d, c, a.id) || m.certifiedID(d, c, b.id)
	return samePublisher(a, b, certified, c.Revocations(), c.Now())
}

// switchedOff reports a package the player does not have on in a world. One that is only a
// dependency is on with what needs it.
func switchedOff(r *Installed, world string) bool {
	a := r.Worlds[world]
	return r.Disabled || a.Active != nil && !*a.Active
}

// Links says, for each package that id requires by id, whether the two are linked in a world
// now, and if not why not. Everything is checked again on each call; keep no answer across a
// load or a change to what is installed. Only what the manifest lists itself is here: not a
// dependency's dependency, not an accepts alternate, not a library chosen by name.
func (m *Manager) Links(world, id string) ([]Link, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	rec, err := d.find(world, id)
	if err != nil {
		return nil, err
	}
	pkg, _, err := m.stored(rec)
	if err != nil {
		return nil, err
	}
	return m.links(d, world, rec, pkg)
}

func (m *Manager) links(d *disk, world string, rec *Installed, pkg *Package) ([]Link, error) {
	var out []Link
	var c *Client
	for _, n := range pkg.Manifest.Requires {
		if n.ID == "" || n.ID == rec.ID {
			continue
		}
		l := Link{Dependent: rec.ID, ID: n.ID, Optional: n.Optional}
		art, readOnly := false, false
		why, err := func() (LinkReason, error) {
			cross := publisherName(n.ID) != publisherName(rec.ID)
			if cross {
				// another namespace links only read-only, to a base that allows it
				base, err := d.find(world, n.ID)
				if err != nil {
					return LinkOtherNamespace, nil
				}
				basePkg, _, err := m.stored(base)
				if err != nil || !buildableBy(pkg.Manifest, basePkg.Manifest) {
					return LinkOtherNamespace, nil
				}
			}
			dep, err := d.find(world, n.ID)
			if err != nil {
				return LinkMissing, nil
			}
			l.World, l.Version = dep.World, dep.Version
			// A library may have several lines installed; take the one this package uses.
			if i := slices.IndexFunc(rec.Requires, func(k Lock) bool { return k.ID == n.ID && k.Library == "" && k.World == dep.World }); i >= 0 && dep.Kind == "library" {
				dep = d.pick(rec.Requires[i])
				l.Version = dep.Version
			}
			if switchedOff(rec, world) || switchedOff(d.Installed[recordKey(l.World, n.ID)], world) {
				return LinkInactive, nil
			}
			depPkg, _, err := m.stored(dep)
			if err != nil {
				return LinkBroken, nil
			}
			art = depPkg.Manifest.IsArtLibrary()
			l.Version = depPkg.Manifest.Version
			if !InRange(l.Version, n.Version) {
				return LinkVersion, nil
			}
			if c == nil {
				if c, err = m.newClient(d); err != nil {
					return "", err
				}
			}
			why := m.signedAlike(d, c, releaseOf(rec, pkg), releaseOf(dep, depPkg))
			if cross && why == "" || (why == LinkOtherPublisher || why == LinkNotCertified) && buildableBy(pkg.Manifest, depPkg.Manifest) {
				// both are signed and valid, but not one publisher's: the base allows this one to read it
				a, aWhy := publisherIn(c, releaseOf(rec, pkg))
				b, bWhy := publisherIn(c, releaseOf(dep, depPkg))
				if aWhy == "" && bWhy == "" && a.key != "" && b.key != "" {
					readOnly = true
					return LinkReadOnly, nil
				}
			}
			if cross {
				return LinkOtherNamespace, nil // not read-only: nothing is shared across namespaces
			}
			return why, nil
		}()
		if err != nil {
			return nil, err
		}
		l.Linked, l.Reason, l.ReadOnly = why == "", why, readOnly
		if !art && !readOnly { // an art library is drawn from whether or not it is linked
			l.Warning = linkWarning(rec.ID, n.ID, why)
		}
		out = append(out, l)
	}
	return out, nil
}

// warnLinks tells the player, before agreeing, of a pair of one namespace that the plan would
// leave unlinked for want of a common publisher, and notes on a change whose code it would use.
func (m *Manager) warnLinks(d *disk, p *Pending) error {
	c, err := m.newClient(d)
	if err != nil {
		return err
	}
	planned := map[string]*item{}
	for _, it := range p.items {
		planned[recordKey(it.change.World, it.change.ID)] = it
	}
	of := func(it *item) release {
		return release{it.Package, it.Path == Developer || strings.HasPrefix(it.origin, "unverified:"), it.listed, it.local, false, it.origin, false}
	}
	installed := func(r *Installed) (release, error) {
		pkg, _, err := m.stored(r)
		if err != nil {
			return release{}, err
		}
		return releaseOf(r, pkg), nil
	}
	check := func(dependent release, world string) {
		man := dependent.pkg.Manifest
		for _, n := range man.Requires {
			if n.ID == "" || n.ID == man.ID {
				continue
			}
			if publisherName(n.ID) != publisherName(man.ID) {
				// another namespace: read-only, and only to a base that allows it
				if base := m.baseManifest(d, planned, world, n.ID); base != nil && buildableBy(man, *base) {
					p.readsData(recordKey(world, man.ID), n.ID)
				}
				continue
			}
			var dependency release
			var changes bool
			if it := planned[recordKey(world, n.ID)]; it != nil {
				dependency, changes = of(it), true
			} else if it := planned[recordKey("", n.ID)]; it != nil && d.Installed[recordKey(world, n.ID)] == nil {
				dependency, changes = of(it), true
			} else if r, err := d.find(world, n.ID); err == nil {
				if dependency, err = installed(r); err != nil {
					continue
				}
			} else {
				continue // the resolver says what is missing
			}
			if planned[recordKey(world, man.ID)] == nil && !changes {
				continue
			}
			if dependency.pkg.Manifest.IsArtLibrary() || !InRange(dependency.pkg.Manifest.Version, n.Version) {
				continue
			}
			if why := m.signedAlike(d, c, dependent, dependency); why == LinkOtherPublisher || why == LinkNotCertified {
				if buildableBy(man, dependency.pkg.Manifest) {
					p.readsData(recordKey(world, man.ID), n.ID) // a read-only link, not a warning
				} else {
					p.warn(linkWarning(man.ID, n.ID, why))
				}
			} else if why != "" {
				p.warn(linkWarning(man.ID, n.ID, why))
			} else if len(dependency.pkg.Manifest.Entries) > 0 {
				p.usesCode(recordKey(world, man.ID), n.ID)
			}
		}
	}
	for _, it := range p.items {
		check(of(it), it.change.World)
	}
	// What is installed already is read only where the plan changes something it is paired with.
	for _, key := range sortedKeys(d.Installed) {
		r := d.Installed[key]
		if planned[key] != nil || !slices.ContainsFunc(r.Requires, func(l Lock) bool {
			return publisherName(l.ID) == publisherName(r.ID) && planned[recordKey(l.World, l.ID)] != nil
		}) {
			continue
		}
		if dependent, err := installed(r); err == nil { // a damaged one is reported when loaded
			check(dependent, r.World)
		}
	}
	return nil
}

// baseManifest is the manifest of a package a plan or the installed set has, or nil.
func (m *Manager) baseManifest(d *disk, planned map[string]*item, world, id string) *Manifest {
	if it := planned[recordKey(world, id)]; it != nil {
		return &it.Package.Manifest
	}
	if it := planned[recordKey("", id)]; it != nil {
		return &it.Package.Manifest
	}
	if r, err := d.find(world, id); err == nil {
		if pkg, _, err := m.stored(r); err == nil {
			return &pkg.Manifest
		}
	}
	return nil
}

// readsData notes on a planned change that it would read another publisher's package: its
// published data, widget definitions, tokens and palettes, and nothing more.
func (p *Pending) readsData(key, base string) {
	note := func(c *Change) {
		if c.Action != ActionRefused && recordKey(c.World, c.ID) == key && !slices.Contains(c.ReadsDataOf, base) {
			c.ReadsDataOf = append(c.ReadsDataOf, base)
		}
	}
	for _, it := range p.items {
		note(&it.change)
	}
	for i := range p.Plan.Changes {
		note(&p.Plan.Changes[i])
	}
}

// usesCode notes on a planned change that it would use a linked package's code.
func (p *Pending) usesCode(key, base string) {
	note := func(c *Change) {
		if c.Action != ActionRefused && recordKey(c.World, c.ID) == key && !slices.Contains(c.UsesCodeOf, base) {
			c.UsesCodeOf = append(c.UsesCodeOf, base)
		}
	}
	for _, it := range p.items {
		note(&it.change)
	}
	for i := range p.Plan.Changes {
		note(&p.Plan.Changes[i])
	}
}
