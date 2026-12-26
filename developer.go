package gmcpkg

// Developer mode and what was installed before it was on (part V, section 4C).

import (
	"errors"
	"fmt"
	"strings"
)

// unvouched reports whether a record is a package file the player opened that nothing vouches
// for: no signature, so only developer mode could run its code.
func unvouched(r *Installed) bool {
	return r.Path == DataOnly && r.Signer == "" && r.Foreign == nil && (r.Origin == "file" || strings.HasPrefix(r.Origin, "unverified:")) &&
		(r.Entry != nil || len(r.Provides) > 0)
}

// Unvouched lists the installed package files with code that developer mode could run, after
// the player agrees to each (RunUnverified).
func (m *Manager) Unvouched() ([]Installed, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	var out []Installed
	for _, key := range sortedKeys(d.Installed) {
		if r := d.Installed[key]; unvouched(r) {
			out = append(out, *r)
		}
	}
	return out, nil
}

// RunUnverified lets an installed package file that nothing vouches for run, as if it had been
// installed with developer mode on. Developer mode must be on and the player must have agreed
// to this package, after being told that it is not checked at all. Turning developer mode off
// stops it again.
func (m *Manager) RunUnverified(world, id string) error {
	return m.update(func(d *disk) error {
		if !d.Developer {
			return errors.New("developer mode is off")
		}
		r := d.Installed[recordKey(world, id)]
		if r == nil || !unvouched(r) || nameKind(id) == KindConverted {
			return fmt.Errorf("%s is not an unsigned package file installed here", id)
		}
		c, err := m.newClient(d)
		if err != nil {
			return err
		}
		if m.certifiedID(d, c, id) {
			return fmt.Errorf("%s is a certified id and this is not signed for it", id)
		}
		for _, l := range r.Requires {
			if dep := d.Installed[recordKey(l.World, l.ID)]; dep != nil && unvouched(dep) && !m.certifiedID(d, c, dep.ID) {
				dep.Path, dep.RunApproved = Developer, true
			}
		}
		r.Path, r.RunApproved = Developer, true
		return nil
	})
}
