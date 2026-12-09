package gmcpplus

// The compiler: XML as authored to the compiled forms. Its output matches cairn's reference
// (testdata/cairn-xml) except where SPEC.3 differs from it: see compile_test.go.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// FNV is the FNV-1a (32 bit, 8 hex digits) of a source file: sourceFnv.
func FNV(b []byte) string {
	h := fnv.New32a()
	h.Write(b)
	return fmt.Sprintf("%08x", h.Sum32())
}

// CompiledName is the compiled file's name of a source: .xml becomes .json.
func CompiledName(source string) string {
	if s, ok := strings.CutSuffix(source, ".xml"); ok {
		return s + ".json"
	}
	return source
}

// artName names the compiled drawing: the SVG is not shipped (section 3.2.2).
func artName(src string) string {
	if s, ok := strings.CutSuffix(src, ".svg"); ok {
		return s + ".mudart"
	}
	return src
}

// root parses a document. lines keeps where each element is, for Compile's findings.
func root(text []byte, name string, lines bool) (*element, error) {
	e, err := parseXML(text)
	if err != nil {
		return nil, err
	}
	if e.name != name {
		return nil, &lineError{e.line, fmt.Errorf("the root element is <%s>, not <%s>", e.name, name)}
	}
	if !lines {
		e.forget()
	}
	return e, nil
}

func optValue(s string) *Value {
	if s == "" {
		return nil
	}
	v := ParseValue(s)
	return &v
}

func intAttr(e *element, name string) (int, bool) {
	s := e.attr(name)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > 1<<53 || n < -(1<<53) {
		return 0, false
	}
	return int(n), true
}

func optInt(e *element, name string) *int {
	if n, ok := intAttr(e, name); ok {
		return &n
	}
	return nil
}

func fields(s string) []string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return nil
	}
	return f
}

// walkArgs replaces every string the XML rules read as a value.
func walkArgs(v any) any {
	switch x := v.(type) {
	case string:
		if p := ParseValue(x); p.Kind != Literal {
			return shape(p)
		}
	case []any:
		for i := range x {
			x[i] = walkArgs(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = walkArgs(x[k])
		}
	}
	return v
}

// shape is a value as a decoded file would hold it, so args read the same either way.
func shape(v Value) any {
	b, err := v.MarshalJSON()
	var out any
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		return nil
	}
	return out
}

// badArgs is what args that are not JSON compile to; Check reports it and a client sends
// nothing for it.
const badArgs = "args are not valid JSON"

func compileArgs(raw string) any {
	t := strings.Trim(raw, spaces)
	if t == "" {
		return nil
	}
	if w := ParseValue(t); w.Kind == Func || w.Kind == Bound && len(w.Filters) == 0 {
		return shape(w)
	}
	d := json.NewDecoder(strings.NewReader(t))
	d.UseNumber()
	var j any
	if err := d.Decode(&j); err != nil || d.More() {
		return map[string]any{"error": badArgs, "raw": t}
	}
	return walkArgs(j)
}

func action(e *element) Action {
	return Action{pos: pos{e.line}, Event: e.attr("event"), Cmd: e.attr("cmd"), Send: e.attr("send"), Args: compileArgs(e.attr("args")), Set: e.attr("set"),
		To: optValue(e.attr("to")), Show: optValue(e.attr("show")), Emit: e.attr("emit"), Sound: e.attr("sound")}
}

func actions(e *element) []Action {
	var out []Action
	for _, c := range e.children {
		if c.name == "on" {
			out = append(out, action(c))
		}
	}
	return out
}

func hit(e *element) Hit {
	return Hit{pos: pos{e.line}, Ref: e.attr("ref"), Value: e.attr("value"), Key: e.attr("key"), HoverFill: optValue(e.attr("hover-fill")),
		DownScale: e.attr("down-scale"), Name: e.attr("accessible-name"), On: actions(e)}
}

// scalar keeps numbers as numbers in to, from and a state's set.
func scalar(s string) any {
	if f, err := strconv.ParseFloat(s, 64); err == nil && !strings.ContainsAny(s, "xXnN_") {
		return f
	}
	return s
}

// pairs reads "name:value,name:value"; commas inside parentheses belong to the value.
func pairs(s string) map[string]any {
	out := map[string]any{}
	depth, start := 0, 0
	add := func(p string) {
		k, v, ok := strings.Cut(p, ":")
		if k = strings.Trim(k, spaces); ok && k != "" {
			out[k] = scalar(strings.Trim(v, spaces))
		}
	}
	for i, c := range s {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth <= 0 {
				add(s[start:i])
				start = i + 1
			}
		}
	}
	add(s[start:])
	if len(out) == 0 {
		return nil
	}
	return out
}

func condition(e *element) Condition {
	return Condition{When: optValue(e.attr("when")), WhenIn: fields(e.attr("when-in"))}
}

// collect takes the declarations that the compiled form lists beside the screens, wherever the
// XML puts them. It reports whether e was one.
func (l *Layout) collect(e *element) bool {
	switch e.name {
	case "svg-part":
		l.Parts = append(l.Parts, SVGPart{pos: pos{e.line}, Ref: e.attr("ref"), Fill: optValue(e.attr("fill")), Stroke: optValue(e.attr("stroke"))})
	case "hit":
		l.Hits = append(l.Hits, hit(e))
	case "animate":
		a := Animate{pos: pos{e.line}, Ref: e.attr("ref"), Effect: e.attr("effect"), Condition: condition(e), On: e.attr("on")}
		a.Period, _ = intAttr(e, "period")
		a.For, _ = intAttr(e, "for")
		l.Animate = append(l.Animate, a)
	case "transition":
		t := Transition{pos: pos{e.line}, Ref: e.attr("ref"), ID: e.attr("id"), After: e.attr("after"), On: e.attr("on"), To: pairs(e.attr("to")),
			From: pairs(e.attr("from")), MS: optInt(e, "ms"), Ease: e.attr("ease"), OnFinish: e.attr("on-finish"),
			Yoyo: e.attr("yoyo") == "true"}
		t.Delay, _ = intAttr(e, "delay")
		t.Loop, _ = intAttr(e, "loop")
		l.Transitions = append(l.Transitions, t)
	case "state":
		s := StateDecl{pos: pos{e.line}, Ref: e.attr("ref"), On: e.attr("on"), Set: map[string]any{}, MS: optInt(e, "ms"), Ease: e.attr("ease")}
		s.Delay, _ = intAttr(e, "delay")
		for _, a := range e.attrs {
			switch a.Name.Local {
			case "ref", "on", "ms", "ease", "delay", "id":
			default:
				s.Set[a.Name.Local] = scalar(a.Value)
			}
		}
		l.States = append(l.States, s)
	case "art-state":
		l.ArtStates = append(l.ArtStates, ArtState{pos: pos{e.line}, Name: e.attr("name"), Condition: condition(e)})
	case "play":
		l.Plays = append(l.Plays, Play{pos: pos{e.line}, Animation: e.attr("animation"), Condition: condition(e)})
	default:
		return false
	}
	return true
}

// node compiles an element to a widget node, or nil for one that is not a node.
func (l *Layout) node(e *element) *Node {
	if l.collect(e) {
		return nil
	}
	switch e.name {
	case "on", "tokens", "token", "panels", "panel", "column":
		return nil
	case "art":
		for _, c := range e.children {
			l.collect(c)
		}
		return nil
	}
	n := &Node{pos: pos{e.line}, W: e.name, ID: e.attr("id"), Anchor: e.attr("anchor")}
	for _, a := range e.attrs {
		if k := a.Name.Local; k != "id" && k != "anchor" {
			if n.Props == nil {
				n.Props = map[string]Value{}
			}
			n.Props[k] = ParseValue(a.Value)
		}
	}
	for _, c := range e.children {
		switch c.name {
		case "column":
			n.Columns = append(n.Columns, Column{c.attr("key"), c.attr("title")})
		case "on":
			n.On = append(n.On, action(c))
		default:
			if k := l.node(c); k != nil {
				n.Children = append(n.Children, *k)
			}
		}
	}
	return n
}

func tokensInto(m map[string]string, e *element) {
	for _, t := range e.children {
		if t.name == "token" {
			m[t.attr("name")] = t.attr("value")
		}
	}
}

// layout compiles the content of a <layout> element.
func layout(e *element) *Layout {
	l := &Layout{pos: pos{e.line}, Format: Format, Kind: KindLayout, ID: e.attr("id"), Version: e.attr("version"), Screens: []Screen{}}
	tokens := map[string]string{}
	for _, c := range e.children {
		switch c.name {
		case "art":
			l.Art, l.ArtPack, l.artLine = "", nil, c.line
			if r := compileRef(c.attr("src"), false); r != nil {
				if r.Pack != "" {
					l.ArtPack = r
				} else {
					l.Art = r.File
				}
			}
			l.ArtFallback = compileRef(c.attr("fallback"), false)
			l.node(c)
		case "tokens":
			tokensInto(tokens, c)
		case "palettes":
			p := &Palettes{Default: c.attr("default"), Sets: map[string]map[string]string{}}
			edge := map[string]bool{}
			for _, ps := range c.children {
				if ps.name != "palette" {
					continue
				}
				set := map[string]string{}
				tokensInto(set, ps)
				for _, t := range ps.children {
					if t.name == "token" && t.attr("edge") == "true" {
						edge[t.attr("name")] = true
					}
				}
				p.Sets[ps.attr("for")] = set
			}
			if by := ParseValue(c.attr("by")); by.Kind == Bound {
				p.By = by.Bind
			}
			if len(edge) > 0 {
				p.Edge = slices.Sorted(maps.Keys(edge))
			}
			l.Palettes = p
		case "screen":
			s := Screen{pos: pos{c.line}, ID: c.attr("id"), Title: c.attr("title"), Root: []Node{}}
			if c.attr("textport") == "none" {
				s.Textport = "none"
			}
			for _, n := range c.children {
				if k := l.node(n); k != nil {
					s.Root = append(s.Root, *k)
				}
			}
			l.Screens = append(l.Screens, s)
		default:
			l.collect(c)
		}
	}
	if len(tokens) > 0 {
		l.Tokens = tokens
	}
	return l
}

// CompileLayout compiles a <layout> document. source is the path recorded in it.
func CompileLayout(text []byte, source string) (*Layout, error) {
	return compileLayout(text, source, false)
}

func compileLayout(text []byte, source string, lines bool) (*Layout, error) {
	e, err := root(text, "layout", lines)
	if err != nil {
		return nil, err
	}
	l := layout(e)
	l.Source, l.SourceFnv = source, FNV(text)
	return l, nil
}

func defPart(e *element) Part {
	p := Part{pos: pos{e.line}, Attrs: map[string]Value{}}
	for _, a := range e.attrs {
		switch a.Name.Local {
		case "ref":
			p.Ref = a.Value
		case "art":
			p.Art = compileRef(a.Value, true)
		case "fallback":
			p.ArtFallback = compileRef(a.Value, true)
		default:
			p.Attrs[a.Name.Local] = ParseDefValue(a.Value)
		}
	}
	return p
}

// CompileDefs compiles <widget-defs>: definitions sorted by id.
func CompileDefs(text []byte, source string) (*Defs, error) {
	return compileDefs(text, source, false)
}

func compileDefs(text []byte, source string, lines bool) (*Defs, error) {
	e, err := root(text, "widget-defs", lines)
	if err != nil {
		return nil, err
	}
	byID := map[string]Def{}
	for _, d := range e.children {
		if d.name != "widget-def" {
			continue
		}
		def := Def{pos: pos{d.line}, ID: d.attr("id"), Fallback: d.attr("fallback")}
		art := false
		for _, c := range d.children {
			switch c.name {
			case "art":
				if !art {
					def.artLine, art = c.line, true
					if r := compileRef(c.attr("src"), true); r != nil {
						if r.Pack != "" {
							def.ArtPack = r
						} else {
							def.Art = r.File
						}
					}
					def.ArtFallback = compileRef(c.attr("fallback"), true)
				}
			case "prop":
				def.Props = append(def.Props, DefProp{c.attr("name"), c.attr("default")})
			case "part":
				def.Parts = append(def.Parts, defPart(c))
			case "hit":
				def.Hits = append(def.Hits, hit(c))
			case "repeat":
				r := Repeat{pos: pos{c.line}, Ref: c.attr("ref"), Rows: ParseDefValue(c.attr("rows"))}
				r.StepX, _ = strconv.ParseFloat(c.attr("step-x"), 64)
				r.StepY, _ = strconv.ParseFloat(c.attr("step-y"), 64)
				r.StepX, r.StepY = finite(r.StepX), finite(r.StepY)
				for _, rc := range c.children {
					if rc.name == "part" {
						r.Parts = append(r.Parts, defPart(rc))
					}
				}
				r.On = actions(c)
				def.Repeats = append(def.Repeats, r)
			}
		}
		byID[def.ID] = def
	}
	out := &Defs{Format: Format, Kind: KindDefs, Source: source, Defs: []Def{}}
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		out.Defs = append(out.Defs, byID[id])
	}
	return out, nil
}

func finite(f float64) float64 {
	if f != f || f > 1e9 || f < -1e9 {
		return 0
	}
	return f
}

// CompileCatalogue compiles the widget catalogue. A widget without <style> has one style
// "default".
func CompileCatalogue(text []byte, source string) (*Catalogue, error) {
	return compileCatalogue(text, source, false)
}

func compileCatalogue(text []byte, source string, lines bool) (*Catalogue, error) {
	e, err := root(text, "widgets", lines)
	if err != nil {
		return nil, err
	}
	out := &Catalogue{Format: Format, Kind: KindCatalogue, Source: source, Widgets: []CatalogWidget{}}
	var scratch Layout // declarations inside a catalogue node have nowhere to go
	for _, w := range e.children {
		if w.name != "widget" {
			continue
		}
		c := CatalogWidget{pos: pos{w.line}, ID: w.attr("id"), Name: w.attr("name"), Group: w.attr("group"), Default: w.attr("default") == "true",
			Places: fields(w.attr("places")), Zone: w.attr("zone"), Styles: []Style{}}
		var plain []Node
		for _, ch := range w.children {
			if ch.name != "style" {
				if n := scratch.node(ch); n != nil {
					plain = append(plain, *n)
				}
				continue
			}
			s := Style{pos: pos{ch.line}, ID: ch.attr("id"), Name: ch.attr("name"), Requires: fields(ch.attr("requires")), Root: []Node{}}
			for _, x := range ch.children {
				if n := scratch.node(x); n != nil && len(s.Root) == 0 {
					s.Root = append(s.Root, *n)
				}
			}
			c.Styles = append(c.Styles, s)
		}
		if len(c.Styles) == 0 && len(plain) > 0 {
			c.Styles = []Style{{ID: "default", Root: plain[:1]}}
		}
		out.Widgets = append(out.Widgets, c)
	}
	return out, nil
}

// CompileGMCP compiles gmcp.xml. File names in the result are the compiled ones; the source
// names are those with .xml.
func CompileGMCP(text []byte) (*GMCP, []string, error) {
	return compileGMCP(text, false)
}

func compileGMCP(text []byte, lines bool) (*GMCP, []string, error) {
	e, err := root(text, "gmcp", lines)
	if err != nil {
		return nil, nil, err
	}
	g := &GMCP{Format: Format, Kind: KindGMCP}
	var sources []string
	file := func(name string) string {
		if name != "" {
			sources = append(sources, name)
		}
		return CompiledName(name)
	}
	for _, c := range e.children {
		switch c.name {
		case "look":
			g.Look = &Look{c.attr("id"), c.attr("title")}
		case "subscribe":
			if p := c.attr("pkg"); p != "" {
				g.Subscribe = append(g.Subscribe, p)
			}
		case "listen":
			if n := c.attr("name"); n != "" {
				g.Listen = append(g.Listen, n)
				g.listenLines = append(g.listenLines, c.line)
			}
		case "art-pack":
			alias, id := c.attr("alias"), c.attr("id")
			if g.ArtPacks == nil {
				g.ArtPacks = map[string]string{}
			}
			if _, twice := g.ArtPacks[alias]; twice {
				g.badPacks = append(g.badPacks, packDecl{alias, c.line})
				continue
			}
			g.ArtPacks[alias] = id
			if c.line > 0 {
				if g.packLines == nil {
					g.packLines = map[string]int{}
				}
				g.packLines[alias] = c.line
			}
		case "widgets":
			g.Widgets = file(c.attr("file"))
		case "widget-defs":
			g.WidgetDefs = file(c.attr("file"))
		case "views":
			for _, v := range c.children {
				if v.name != "view" {
					continue
				}
				view := View{pos: pos{v.line}, Name: v.attr("name"), Reads: fields(v.attr("reads")), Layouts: []Alternative{}}
				for _, a := range v.children {
					if a.name != "layout" {
						continue
					}
					alt := Alternative{Kind: a.attr("kind"), Audience: a.attr("audience"), For: a.attr("for")}
					if a.has("requires") {
						r := strings.Fields(a.attr("requires"))
						if r == nil {
							r = []string{}
						}
						alt.Requires = &r
					}
					if a.has("file") {
						alt.File = file(a.attr("file"))
					} else {
						l := layout(a)
						if l.ID == "" {
							l.ID = view.Name
						}
						if l.Version == "" {
							l.Version = "0.0.0"
						}
						alt.Layout = l
					}
					view.Layouts = append(view.Layouts, alt)
				}
				g.Views = append(g.Views, view)
			}
		case "panels":
			for _, p := range c.children {
				if p.name == "panel" {
					g.Panels = append(g.Panels, Panel{p.attr("id"), p.attr("title"), p.attr("bind")})
				}
			}
		case "routes":
			for _, r := range c.children {
				if r.name != "route" {
					continue
				}
				rt := Route{pos: pos{r.line}, Kind: r.attr("kind"), ID: r.attr("id"), View: r.attr("view"), Region: r.attr("region")}
				rt.Priority, _ = intAttr(r, "priority")
				g.Routes = append(g.Routes, rt)
			}
		}
	}
	return g, sources, nil
}

// Marshal writes a compiled form as it ships.
func Marshal(v any) ([]byte, error) { return marshal(v) }

// Decode reads a compiled file of the kind v is. Members it does not know are ignored; a file
// that is not JSON, or says it is another kind or a later format, is refused.
func Decode(b []byte, v any) error {
	if len(b) > MaxFile {
		return fmt.Errorf("the file is too large")
	}
	if err := checkDepth(b); err != nil {
		return err
	}
	var head struct {
		Format int    `json:"format"`
		Kind   string `json:"kind"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		if x, ok := err.(*json.SyntaxError); ok {
			return &lineError{1 + bytes.Count(b[:min(int(x.Offset), len(b))], []byte("\n")), err}
		}
		return err
	}
	want := ""
	switch v.(type) {
	case *GMCP:
		want = KindGMCP
	case *Layout:
		want = KindLayout
	case *Defs:
		want = KindDefs
	case *Catalogue:
		want = KindCatalogue
	}
	if head.Format > Format || head.Kind != "" && head.Kind != want {
		return fmt.Errorf("not a compiled %s of format %d", want, Format)
	}
	err := json.Unmarshal(b, v)
	// a member of the wrong type is left out; the rest of the file is read (A12)
	if _, wrong := err.(*json.UnmarshalTypeError); wrong {
		return nil
	}
	return err
}

// checkDepth bounds the nesting of a hostile file before it is decoded.
func checkDepth(b []byte) error {
	depth, quoted := 0, false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{' || c == '[':
			if depth++; depth > 3*MaxDepth {
				return fmt.Errorf("the file nests too deeply")
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return nil
}
