package gmcpplus

// Reading a package's GMCP+ files, and compiling a source folder's. Names in gmcp.xml and
// gmcp.json are paths inside the package; nothing else is ever opened.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
)

// File names.
const (
	XMLFile  = "gmcp.xml"
	JSONFile = "gmcp.json"
	// Profile is the manifest's profile name.
	Profile = "gmcp-plus"
)

func readFile(files fs.FS, name string) ([]byte, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, fmt.Errorf("%q is not a path inside the package", name)
	}
	f, err := files.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err == nil && len(b) > MaxFile {
		err = errors.New("the file is too large")
	}
	return b, err
}

// Problem is a file a client cannot use.
type Problem struct {
	File    string
	Missing bool
	Err     error
}

// Read reads a package's GMCP+ files. profile is the file the manifest names. A compiled file
// is preferred; where only XML is there, it is compiled in memory (the transition of 3.3.3).
// Only gmcp itself failing is an error: another file that cannot be used is a Problem, and
// the rest of the package works.
func Read(files fs.FS, profile string) (Set, []Problem, error) {
	s := Set{Layouts: map[string]*Layout{}}
	if profile == "" {
		profile = JSONFile
	}
	var problems []Problem
	var xml bool
	g := &GMCP{}
	switch stem := strings.TrimSuffix(strings.TrimSuffix(profile, ".xml"), ".json"); {
	default:
		b, err := readFile(files, stem+".json")
		if err == nil {
			if err = Decode(b, g); err != nil {
				return s, nil, fmt.Errorf("%s.json: %w", stem, err)
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return s, nil, fmt.Errorf("%s.json: %w", stem, err)
		}
		if b, err = readFile(files, stem+".xml"); err != nil {
			return s, nil, fmt.Errorf("its GMCP+ file %s is missing: %w", profile, err)
		}
		if g, _, err = CompileGMCP(b); err != nil {
			return s, nil, fmt.Errorf("%s.xml: %w", stem, err)
		}
		xml = true
	}
	s.GMCP = g
	// load reads one referenced file in its compiled form, or from XML beside it.
	load := func(name string, v any, compile func([]byte, string) error) bool {
		stem, isJSON := strings.CutSuffix(name, ".json")
		var b []byte
		var err error
		fromXML := false
		switch {
		case !isJSON && strings.HasSuffix(name, ".xml"):
			b, err = readFile(files, name)
			fromXML = true
		default:
			b, err = readFile(files, name)
			if errors.Is(err, fs.ErrNotExist) && isJSON && xml {
				b, err = readFile(files, stem+".xml")
				fromXML = true
			}
		}
		if err == nil {
			if fromXML {
				err = compile(b, name)
			} else {
				err = Decode(b, v)
			}
		}
		if err != nil {
			problems = append(problems, Problem{File: name, Missing: errors.Is(err, fs.ErrNotExist), Err: err})
			return false
		}
		return true
	}
	for _, v := range g.Views {
		for _, a := range v.Layouts {
			if a.File == "" || s.Layouts[a.File] != nil {
				continue
			}
			l := &Layout{}
			if load(a.File, l, func(b []byte, name string) error {
				c, err := CompileLayout(b, name)
				if err == nil {
					*l = *c
				}
				return err
			}) {
				s.Layouts[a.File] = l
			}
		}
	}
	if g.Widgets != "" {
		c := &Catalogue{}
		if load(g.Widgets, c, func(b []byte, name string) error {
			x, err := CompileCatalogue(b, name)
			if err == nil {
				*c = *x
			}
			return err
		}) {
			s.Catalogue = c
		}
	}
	if g.WidgetDefs != "" {
		d := &Defs{}
		if load(g.WidgetDefs, d, func(b []byte, name string) error {
			x, err := CompileDefs(b, name)
			if err == nil {
				*d = *x
			}
			return err
		}) {
			s.Defs = d
		}
	}
	return s, problems, nil
}

// Result is what compiling a source folder made.
type Result struct {
	Files   map[string][]byte // compiled files, by name
	Sources []string          // the XML files they were compiled from
	Issues  []Issue
}

// Failed reports whether any issue is an error.
func (r Result) Failed() bool {
	return slices.ContainsFunc(r.Issues, func(i Issue) bool { return !i.Warning })
}

// Compile compiles every GMCP+ source of a package folder: gmcp.xml and the XML files it names.
// files is the folder's content. A file that is already compiled is left as it is, and checked.
// Without gmcp.xml, Result has no files and only the checks of what is there.
func Compile(files fs.FS) (Result, error) { return CompileWith(files, nil) }

// CompileWith is Compile with the art packs the checker resolved.
func CompileWith(files fs.FS, packs Packs) (Result, error) {
	r := Result{Files: map[string][]byte{}}
	fail := func(file, code string, err error) {
		r.Issues = append(r.Issues, Issue{File: file, Line: ErrorLine(err), Code: code, Message: err.Error()})
	}
	text, err := readFile(files, XMLFile)
	if errors.Is(err, fs.ErrNotExist) {
		s, problems, err := Read(files, JSONFile)
		if err != nil {
			return r, err
		}
		for _, p := range problems {
			fail(p.File, "bad_file", p.Err)
		}
		r.Issues = append(r.Issues, CheckWith(s, files, packs)...)
		return r, nil
	}
	if err != nil {
		return r, err
	}
	g, sources, err := compileGMCP(text, true)
	if err != nil {
		return r, fmt.Errorf("%s: %w", XMLFile, err)
	}
	set := Set{GMCP: g, Layouts: map[string]*Layout{}}
	put := func(name string, v any) error {
		b, err := Marshal(v)
		if err == nil {
			r.Files[name] = b
		}
		return err
	}
	r.Sources = []string{XMLFile}
	done := map[string]bool{}
	for _, src := range sources {
		if done[src] {
			continue
		}
		done[src] = true
		name := CompiledName(src)
		b, err := readFile(files, src)
		if err != nil {
			fail(src, "missing_file", err)
			continue
		}
		compiled := name != src
		if compiled {
			r.Sources = append(r.Sources, src)
		}
		var out any
		switch name {
		case g.Widgets:
			c := &Catalogue{}
			if compiled {
				c, err = compileCatalogue(b, src, true)
			} else {
				err = Decode(b, c)
			}
			set.Catalogue, out = c, c
		case g.WidgetDefs:
			d := &Defs{}
			if compiled {
				d, err = compileDefs(b, src, true)
			} else {
				err = Decode(b, d)
			}
			set.Defs, out = d, d
		default:
			l := &Layout{}
			if compiled {
				l, err = compileLayout(b, src, true)
			} else {
				err = Decode(b, l)
			}
			set.Layouts[name], out = l, l
		}
		if err != nil {
			fail(src, "bad_file", err)
			continue
		}
		if compiled {
			if err := put(name, out); err != nil {
				return r, err
			}
		}
	}
	r.Issues = append(r.Issues, CheckWith(set, files, packs)...)
	if err := put(JSONFile, g); err != nil {
		return r, err
	}
	return r, nil
}

// Names lists the compiled files of a Result, sorted.
func (r Result) Names() []string { return slices.Sorted(maps.Keys(r.Files)) }
