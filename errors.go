package gmcpkg

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// codeError gives a failure the code the management API reports, without changing what it
// wraps.
type codeError struct {
	code string
	err  error
}

func (e *codeError) Error() string { return e.err.Error() }
func (e *codeError) Unwrap() error { return e.err }

func coded(code string, format string, args ...any) error {
	return &codeError{code, fmt.Errorf(format, args...)}
}

// explain says why a package asked for by name cannot be had, and what to do next.
func (m *Manager) explain(s *session, id string, err error) error {
	if !errors.Is(err, errMissing) || slices.ContainsFunc(sortedKeys(s.sources), func(n string) bool { return len(s.sources[n].releases[id]) > 0 }) {
		return errors.Join(err, asError(s.warnings))
	}
	enabled := 0
	for _, cfg := range s.d.Sources {
		if !cfg.Disabled {
			enabled++
		}
	}
	if enabled == 0 {
		return coded("no_sources", "%w: no source is configured, so %s cannot be found; add one with `gmcpkg source add NAME LOCATION`", errMissing, id)
	}
	if len(s.sources) == 0 {
		return coded("unreachable", "%w: no source could be read (%s); check the connection and `gmcpkg source list`", errMissing, strings.Join(s.warnings, "; "))
	}
	var libraries []string
	for _, name := range sortedKeys(s.sources) {
		for _, item := range sortedKeys(s.sources[name].items) {
			if slices.ContainsFunc(s.sources[name].items[item].Provides, func(p Provide) bool { return p.ID == id }) {
				libraries = append(libraries, item)
			}
		}
	}
	if len(libraries) > 0 {
		return coded("library_name", "%w: %s is a library's name, not a package; install %s with `gmcpkg install %s`",
			errMissing, id, strings.Join(libraries, " or "), libraries[0])
	}
	if len(s.sources) < enabled {
		return coded("unreachable", "%w: %s is in none of the sources that could be read (%s)", errMissing, id, strings.Join(s.warnings, "; "))
	}
	return coded("unknown_name", "%w: no source has %s; look with `gmcpkg search`", errMissing, id)
}
