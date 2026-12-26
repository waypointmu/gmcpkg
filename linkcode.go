package gmcpkg

// The code of a linked dependency, for the host (part III, section 7.8): a dependent's screens
// may call its base's functions, and a dependent with code may load its base's modules. Both
// are asked for here, and only a link that holds now answers.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// NotLinkedError says why a dependency's code is not a dependent's to use.
type NotLinkedError struct {
	Dependent, ID string
	Reason        LinkReason
}

func (e *NotLinkedError) Error() string {
	return fmt.Sprintf("%s is not linked to %s: %s", e.Dependent, e.ID, e.Reason)
}

// ParseLinkedName splits the two names a dependent's code uses for a linked dependency (part
// III, section 7.8): "@<id>", which calls what its running entry exports, and "@<id>/<path>",
// which loads a copy of one of its modules (path has no extension).
func ParseLinkedName(name string) (id, path string, ok bool) {
	rest, ok := strings.CutPrefix(name, "@")
	parts := strings.SplitN(rest, "/", 4)
	if !ok || len(parts) < 3 || !idRe.MatchString(strings.Join(parts[:3], "/")) {
		return "", "", false
	}
	if len(parts) == 4 {
		if !goodName(parts[3]) || slices.Contains(strings.Split(parts[3], "/"), "..") {
			return "", "", false
		}
		path = parts[3]
	}
	return strings.Join(parts[:3], "/"), path, true
}

// LinkedCode is what a dependent may use of a linked dependency's code. It holds nothing of
// the dependency's permissions, grants, settings or storage, and no folder.
//
//   - Calling ("@<id>", or a function a screen names): runs in the dependency's running entry,
//     started from Load(world, ID), with the dependency's rights. Pass copies of data only,
//     and never "start". A dependent without code may call from its screens.
//   - Loading ("@<id>/<path>", with Module): runs in the dependent's sandbox as the dependent,
//     with the dependent's rights, settings and storage.
type LinkedCode struct {
	ID, Version string
	World       string // where it is installed
	// RunsCode says the dependency's code may run, so it can be called; Why says why not.
	RunsCode bool
	Why      string
	Entry    *Entry // the dependency's entry for this program, which exports its functions
	// Loads says the dependent may load modules: both have the right to run code and the
	// dependent has an entry of its own. Lang is that entry's language.
	Loads   bool
	Lang    string
	Modules []string // the dependency's files in Lang, by path in the package
	dir     string
}

// LinkedCode resolves the code of a dependency linked to a package in a world, checking the
// link and both packages' rights now. Keep the answer no longer than the load it is for.
// Not linked is a *NotLinkedError.
func (m *Manager) LinkedCode(world, dependent, dependency string) (*LinkedCode, error) {
	links, err := m.Links(world, dependent)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(links, func(l Link) bool { return l.ID == dependency })
	if i < 0 {
		return nil, &NotLinkedError{dependent, dependency, LinkNotDeclared}
	}
	l := links[i]
	if !l.Linked { // a read-only link (Link.ReadOnly) is not one: no code is shared across publishers
		return nil, &NotLinkedError{dependent, dependency, l.Reason}
	}
	base, err := m.Load(world, dependency)
	if err != nil {
		return nil, err
	}
	out := &LinkedCode{ID: l.ID, Version: l.Version, World: l.World, RunsCode: base.RunsCode, Why: base.Why}
	if base.Manifest.Version != l.Version {
		out.RunsCode, out.Why = false, "the linked version is not the one that runs"
	}
	if !out.RunsCode {
		return out, nil
	}
	out.Entry = base.Record.Entry
	user, err := m.Load(world, dependent)
	if err != nil {
		return nil, err
	}
	if !user.RunsCode || user.Record.Entry == nil {
		return out, nil
	}
	out.Loads, out.Lang, out.dir = true, user.Record.Entry.Lang, base.Dir
	for _, f := range base.Manifest.Files {
		if isScript(f.Path) && strings.HasSuffix(f.Path, "."+out.Lang) {
			out.Modules = append(out.Modules, f.Path)
		}
	}
	return out, nil
}

// Module reads the module "@<id>/<path>" names, and says which file it is. path is also what a
// relative require inside such a module resolves to, from the dependency's root.
func (c *LinkedCode) Module(path string) (file string, source []byte, err error) {
	file = path + "." + c.Lang
	if !c.Loads || !slices.Contains(c.Modules, file) {
		return "", nil, fmt.Errorf("%s has no module %q to load", c.ID, path)
	}
	err = inRoot(c.dir, func(r *os.Root) error {
		h, err := r.Open(filepath.FromSlash(file))
		if err != nil {
			return err
		}
		defer h.Close()
		source, err = io.ReadAll(io.LimitReader(h, int64(rules.Limits.Script)))
		return err
	})
	return file, source, err
}
