package gmcpplus

// The publisher's checks (SPEC.3 3.3.15, rule 2). A client does not refuse a package for
// failing them; packing does for the errors.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Issue is one finding.
type Issue struct {
	File string `json:"file"`
	// Line is where in the XML the finding is, counted from 1: the line the element starts on,
	// in the source File was compiled from (gmcp.xml for "gmcp" and "gmcp:<view>"). 0 is
	// unknown, as for a file that came already compiled.
	Line    int    `json:"line,omitempty"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Warning bool   `json:"warning,omitempty"`
}

func (i Issue) Error() string {
	file := i.File
	if i.Line > 0 {
		file += ":" + strconv.Itoa(i.Line)
	}
	return file + ": " + i.Code + ": " + i.Message
}

// Effects are the standard effects (3.2.2).
var Effects = []string{"sweep", "pulse", "blink", "scan", "shimmer", "flicker"}

// Properties are the animatable properties of version 1 (3.2.17).
var Properties = []string{"x", "y", "w", "h", "opacity", "scale", "scaleX", "scaleY", "rotation", "fill", "stroke", "glow"}

var (
	reEase     = regexp.MustCompile(`^(in|out|inOut)(Quad|Cubic|Quart|Quint|Sine|Expo|Circ|Back|Elastic|Bounce)$`)
	reSteps    = regexp.MustCompile(`^steps\(([0-9]{1,3})\)$`)
	reCubic    = regexp.MustCompile(`^cubic\(([^()]*)\)$`)
	reBadBound = regexp.MustCompile(`\{@[^{}:|]+:[^{}|]*\|[^{}]*\}`)
	reDefID    = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$`)
)

// Transition limits (3.2.17, rule 5).
const (
	MaxTransitions = 64
	MaxMS          = 5000
)

// ValidEase reports whether a name is in the easing vocabulary ("" is the default).
func ValidEase(e string) bool {
	switch {
	case e == "" || e == "linear" || e == "smooth" || reEase.MatchString(e):
		return true
	case reSteps.MatchString(e):
		n, _ := strconv.Atoi(reSteps.FindStringSubmatch(e)[1])
		return n >= 1 && n <= 100
	case reCubic.MatchString(e):
		p := strings.Split(reCubic.FindStringSubmatch(e)[1], ",")
		if len(p) != 4 {
			return false
		}
		for i, s := range p {
			f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
			if err != nil || i%2 == 0 && (f < 0 || f > 1) {
				return false
			}
		}
		return true
	}
	return false
}

// AfterCycle is the first transition id whose after chain comes back to itself, or "".
func AfterCycle(ts []Transition) string {
	after := map[string]string{}
	for _, t := range ts {
		if t.ID != "" && t.After != "" {
			after[t.ID] = t.After
		}
	}
	for _, t := range ts {
		seen := map[string]bool{}
		for id := t.ID; id != ""; id = after[id] {
			if seen[id] {
				return id
			}
			seen[id] = true
		}
	}
	return ""
}

type checker struct {
	file  string
	line  int  // of what is being checked
	skin  bool // it may have no code
	look  bool // it declares a look, so "show" may name a view that is not its own
	views []string
	// listen is gmcp.xml's <listen> list, which a "gmcp:<name>" trigger must be within
	listen []string
	pack   packCheck
	out    []Issue
}

func (c *checker) err(code, format string, a ...any) {
	c.out = append(c.out, Issue{File: c.file, Line: c.line, Code: code, Message: fmt.Sprintf(format, a...)})
}

func (c *checker) warn(code, format string, a ...any) {
	c.out = append(c.out, Issue{File: c.file, Line: c.line, Code: code, Message: fmt.Sprintf(format, a...), Warning: true})
}

func (c *checker) value(v Value) {
	switch v.Kind {
	case Literal:
		if s, ok := v.Lit.(string); ok && reBadBound.MatchString(s) {
			c.err("unknown_filter", "%q", s)
		}
	case Template:
		for _, p := range v.Parts {
			c.value(p)
		}
	case Func:
		if c.skin {
			c.err("skin_code", "a skin has no code, but names the function %q", v.Name)
		}
	}
	for _, f := range v.Filters {
		if !ValidFilter(f) {
			c.err("unknown_filter", "%q", f)
		}
	}
}

func (c *checker) opt(v *Value) {
	if v != nil {
		c.value(*v)
	}
}

func (c *checker) args(x any) {
	if IsValueForm(x) {
		c.value(FromAny(x))
		return
	}
	switch v := x.(type) {
	case string:
		c.value(Lit(v))
	case []any:
		for _, e := range v {
			c.args(e)
		}
	case map[string]any:
		if v["error"] == badArgs {
			c.err("bad_args", "%v", v["raw"])
			return
		}
		for _, e := range v {
			c.args(e)
		}
	}
}

func (c *checker) actions(as []Action) {
	for _, a := range as {
		c.line = a.line
		if a.Set != "" {
			if pkg, _, ok := strings.Cut(a.Set, ":"); ok && pkg != "UI" {
				c.err("set_package", "set writes %q; only UI may be written", a.Set)
			}
		}
		if a.Show != nil && !c.look && c.views != nil {
			if s, ok := a.Show.Str(); ok && !slices.Contains(c.views, s) {
				c.err("unknown_view", "show names %q, which is not a view", s)
			}
		}
		if a.Send != "" {
			if why := BadSend(a.Send); why != "" {
				c.err("bad_send", "%s", why)
			}
		}
		c.opt(a.To)
		c.opt(a.Show)
		c.args(a.Args)
	}
}

// node checks a node and returns how many textports and slots are in it.
func (c *checker) node(n Node) (textports, slots int) {
	switch n.W {
	case "textport":
		textports++
	case "slot":
		slots++
	}
	c.line = n.line
	for k, v := range n.Props {
		if k == "on-change" && c.skin {
			c.err("skin_code", "a skin has no on-change")
		}
		c.value(v)
	}
	c.actions(n.On)
	for _, k := range n.Children {
		if k.W == "when" || k.W == "variant" {
			c.node(k)
			continue
		}
		t, s := c.node(k)
		textports, slots = textports+t, slots+s
	}
	return textports, slots
}

// triggers checks the gmcp:<name> triggers of an on attribute (section 3.2.17).
func (c *checker) triggers(on string) {
	for t := range strings.SplitSeq(on, "|") {
		t = strings.TrimSpace(t)
		name, ok := strings.CutPrefix(t, "gmcp:")
		switch {
		case strings.HasPrefix(t, "event:"):
			c.err("unknown_trigger", "%q: a trigger for a game message is gmcp:<name>", t)
		case ok && !Listened(c.listen, name):
			c.err("not_listened", "%q: gmcp.xml has no <listen> covering it", t)
		}
	}
}

func (c *checker) layout(l *Layout, widgets bool) {
	c.line = l.line
	if l.ID == "" {
		c.err("no_id", "the layout has no id")
	}
	if len(l.Screens) == 0 {
		c.err("no_screen", "the layout has no screen")
	}
	for _, s := range l.Screens {
		n := 0
		for _, r := range s.Root {
			t, _ := c.node(r)
			n += t
		}
		c.line = s.line
		if !widgets && s.Textport != "none" && n != 1 {
			c.warn("textport", "screen %q has %d textports; a screen has one, or says textport=\"none\"", s.ID, n)
		}
	}
	for _, p := range l.Parts {
		c.line = p.line
		c.opt(p.Fill)
		c.opt(p.Stroke)
	}
	for _, h := range l.Hits {
		c.line = h.line
		c.opt(h.HoverFill)
		c.actions(h.On)
	}
	for _, a := range l.Animate {
		c.line = a.line
		c.opt(a.When)
		c.triggers(a.On)
		if !slices.Contains(Effects, a.Effect) {
			c.err("unknown_effect", "%q", a.Effect)
		}
	}
	for _, a := range l.ArtStates {
		c.line = a.line
		c.opt(a.When)
	}
	for _, p := range l.Plays {
		c.line = p.line
		c.opt(p.When)
	}
	c.line = l.line
	if len(l.Transitions)+len(l.States) > MaxTransitions {
		c.err("limit_exceeded", "more than %d transitions and states", MaxTransitions)
	}
	motion := func(ref, ease string, ms *int, sets ...map[string]any) {
		if !ValidEase(ease) {
			c.err("unknown_easing", "%s: %q", ref, ease)
		}
		if ms != nil && (*ms < 0 || *ms > MaxMS) {
			c.err("limit_exceeded", "%s: ms %d is not from 0 to %d", ref, *ms, MaxMS)
		}
		for _, m := range sets {
			for k := range m {
				if !slices.Contains(Properties, k) {
					c.err("unsupported_property", "%s: %q", ref, k)
				}
			}
		}
	}
	for _, t := range l.Transitions {
		c.line = t.line
		motion(t.Ref, t.Ease, t.MS, t.To, t.From)
		c.triggers(t.On)
		if t.OnFinish != "" && c.skin {
			c.err("skin_code", "a skin has no on-finish")
		}
	}
	for _, s := range l.States {
		c.line = s.line
		motion(s.Ref, s.Ease, s.MS, s.Set)
	}
	if id := AfterCycle(l.Transitions); id != "" {
		for _, t := range l.Transitions {
			if t.ID == id {
				c.line = t.line
				break
			}
		}
		c.err("transition_cycle", "after comes back to %q", id)
	}
}

// artIDs are the names of a drawing's parts, read without trusting its shape.
func artIDs(b []byte) map[string]bool {
	var doc any
	if checkDepth(b) != nil || json.Unmarshal(b, &doc) != nil {
		return nil
	}
	out := map[string]bool{}
	var walk func(any)
	walk = func(x any) {
		switch v := x.(type) {
		case map[string]any:
			if id, ok := v["id"].(string); ok {
				out[id] = true
			}
			for _, e := range v {
				walk(e)
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		}
	}
	walk(doc)
	return out
}

// artRef is a part of a drawing that something names, and where it does.
type artRef struct {
	ref  string
	line int
}

func (c *checker) art(files fs.FS, art string, artLine int, refs []artRef) {
	c.line = artLine
	if art == "" || files == nil {
		return
	}
	if !fs.ValidPath(path.Clean(art)) {
		c.err("missing_file", "%q is not a file of the package", art)
		return
	}
	b, err := fs.ReadFile(files, art)
	if err != nil {
		if stem, ok := strings.CutSuffix(art, ".mudart"); ok {
			if _, serr := fs.Stat(files, stem+".svg"); serr == nil {
				c.warn("not_compiled", "%s.svg is not compiled to %s, which is what ships", stem, art)
				return
			}
		}
		c.err("missing_file", "the drawing %s is not in the package", art)
		return
	}
	ids := artIDs(b)
	for _, r := range refs {
		if r.ref != "" && ids != nil && !ids[r.ref] {
			c.line = r.line
			c.warn("unknown_ref", "%s has no part %q", art, r.ref)
		}
	}
}

// mayCall reports whether the manifest lets a package with a look name functions: it is a world
// package, or requires a package of its own namespace to link to (section 3.2.25).
func mayCall(files fs.FS, g *GMCP) bool {
	if files == nil {
		return false
	}
	b, err := readFile(files, "mudpackage.json")
	if err != nil {
		return false
	}
	var m struct {
		ID, Kind string
		Requires []struct{ ID string }
	}
	if json.Unmarshal(b, &m) != nil {
		return false
	}
	ns := m.ID[:max(strings.LastIndex(m.ID, "/"), 0)] // <kind>/<owner>
	return m.Kind == "world" || slices.ContainsFunc(m.Requires, func(n struct{ ID string }) bool {
		for _, pack := range g.ArtPacks {
			if pack == n.ID {
				return false // an art library has no functions
			}
		}
		return ns != "" && strings.HasPrefix(n.ID, ns+"/")
	})
}

// Set is a package's GMCP+ files, read.
type Set struct {
	GMCP      *GMCP
	Layouts   map[string]*Layout // by the compiled file name
	Defs      *Defs
	Catalogue *Catalogue
}

// Check applies the publisher's rules. files, which may be nil, is the package's content, to
// check that the drawings exist.
func Check(s Set, files fs.FS) []Issue { return CheckWith(s, files, nil) }

// CheckWith is Check with the art packs the checker resolved, to check the names taken from
// them.
func CheckWith(s Set, files fs.FS, packs Packs) []Issue {
	c := &checker{pack: packCheck{packs: packs}}
	g := s.GMCP
	if g == nil {
		return nil
	}
	// A look makes a skin, unless the manifest says the package is a world package: a linked
	// pack with its own code declares a look too (section 3.2.25).
	c.look = g.Look != nil
	c.skin = c.look && !mayCall(files, g)
	c.pack.aliases = g.ArtPacks
	c.artPacks(g, files)
	c.listen = g.Listen
	c.file, c.line = "gmcp", 0
	for i, n := range g.Listen {
		c.line = 0
		if i < len(g.listenLines) {
			c.line = g.listenLines[i]
		}
		if !ValidListen(n) {
			c.err("bad_listen", "%q is not a message name or a prefix ending in \".*\", or is under Core, Char.Login or GNext", n)
		}
	}
	c.line = 0
	c.views = []string{}
	for _, v := range g.Views {
		c.views = append(c.views, v.Name)
	}
	for _, r := range g.Routes {
		c.line = r.line
		if !slices.Contains(c.views, r.View) {
			c.err("unknown_view", "a route names %q, which is not a view", r.View)
		}
	}
	check := func(name string, l *Layout, widgets bool) {
		c.file = name
		c.layout(l, widgets)
		var refs []artRef
		for _, h := range l.Hits {
			refs = append(refs, artRef{h.Ref, h.line})
		}
		c.drawing(files, artUse{l.Drawing(), l.ArtFallback, l.artLine, refs}, false)
	}
	for _, v := range g.Views {
		floor, classed := false, false
		for _, a := range v.Layouts {
			if len(a.Needs()) == 0 {
				floor = true
			}
			classed = classed || slices.Contains(a.Needs(), "cell") || slices.Contains(a.Needs(), "graphical")
			if a.Layout != nil {
				check("gmcp:"+v.Name, a.Layout, a.Kind == "widgets")
			} else if l := s.Layouts[a.File]; l != nil {
				check(a.File, l, a.Kind == "widgets")
			}
		}
		if classed && !floor {
			c.file, c.line = "gmcp", v.line
			c.warn("no_floor", "view %q has no alternative with requires=\"\"", v.Name)
		}
	}
	if s.Catalogue != nil {
		c.file = g.Widgets
		ids := map[string]bool{}
		for _, w := range s.Catalogue.Widgets {
			c.line = w.line
			if w.ID == "" || ids[w.ID] {
				c.err("duplicate_id", "widget %q", w.ID)
			}
			ids[w.ID] = true
			if w.Zone != "" && !slices.Contains([]string{"left", "right", "top", "bottom", "float"}, w.Zone) {
				c.err("bad_zone", "widget %q: %q", w.ID, w.Zone)
			}
			styles := map[string]bool{}
			for _, st := range w.Styles {
				c.line = st.line
				if styles[st.ID] {
					c.err("duplicate_id", "widget %q: style %q", w.ID, st.ID)
				}
				styles[st.ID] = true
				for _, n := range st.Root {
					c.node(n)
				}
			}
			c.line = w.line
			if len(w.Styles) == 0 {
				c.err("no_style", "widget %q shows nothing", w.ID)
			}
		}
	}
	if s.Defs != nil {
		c.file = g.WidgetDefs
		for _, d := range s.Defs.Defs {
			c.line = d.line
			if !reDefID.MatchString(d.ID) {
				c.err("no_namespace", "widget definition %q needs an id like name.widget", d.ID)
			}
			if d.Fallback == "" {
				c.warn("no_fallback", "widget definition %q has no fallback", d.ID)
			}
			if d.Drawing() == nil {
				c.err("missing_file", "widget definition %q has no drawing", d.ID)
			}
			var refs []artRef
			attrs := func(ps []Part) {
				for _, p := range ps {
					refs = append(refs, artRef{p.Ref, p.line})
					c.line = p.line
					for _, v := range p.Attrs {
						c.value(v)
					}
					c.drawing(files, artUse{art: p.Art, fallback: p.ArtFallback, line: p.line}, true)
				}
			}
			attrs(d.Parts)
			for _, r := range d.Repeats {
				refs = append(refs, artRef{r.Ref, r.line})
				attrs(r.Parts)
				c.line = r.line
				c.value(r.Rows)
				c.actions(r.On)
			}
			for _, h := range d.Hits {
				refs = append(refs, artRef{h.Ref, h.line})
				c.line = h.line
				c.actions(h.On)
			}
			c.drawing(files, artUse{d.Drawing(), d.ArtFallback, d.artLine, refs}, true)
		}
	}
	return c.out
}
