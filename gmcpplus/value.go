// Package gmcpplus is the GMCP+ part of a package (SPEC.3.PACKAGE.md): the compiled forms of
// section 3.2.22 and 3.3.3, the compiler that makes them from the XML an author writes, and the
// publisher's checks of section 3.3.15. It reads no files and touches no network, so packing,
// clients and editors share it.
package gmcpplus

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// ValueKind says which of the forms of section 3.2.22 a Value is.
type ValueKind int

// The forms of a compiled value.
const (
	Literal  ValueKind = iota // a fixed value (Lit; a string in a conforming file)
	Bound                     // {bind, filters?}
	Template                  // {tpl}
	Func                      // {fn}
	Token                     // {token}
	EventRef                  // {event}
	PropRef                   // {prop, filters?}, widget definitions only
	RowRef                    // {row, filters?}, widget definitions only
)

// Binding is a data path.
type Binding struct {
	Pkg  string `json:"pkg"`
	Path string `json:"path"`
}

// Value is a compiled value. The zero Value is the literal nil.
type Value struct {
	Kind    ValueKind
	Lit     any
	Bind    *Binding
	Filters []string
	Parts   []Value // Template: Literal strings and Bound values
	Name    string  // Func, Token, EventRef, PropRef, RowRef
}

// Lit is a literal value.
func Lit(v any) Value { return Value{Lit: v} }

// Str is the literal string, and whether the value is one.
func (v Value) Str() (string, bool) {
	s, ok := v.Lit.(string)
	return s, ok && v.Kind == Literal
}

func (v Value) form() any {
	withFilters := func(m map[string]any) map[string]any {
		if len(v.Filters) > 0 {
			m["filters"] = v.Filters
		}
		return m
	}
	switch v.Kind {
	case Bound:
		return withFilters(map[string]any{"bind": v.Bind})
	case Template:
		return map[string]any{"tpl": v.Parts}
	case Func:
		return map[string]any{"fn": v.Name}
	case Token:
		return map[string]any{"token": v.Name}
	case EventRef:
		return map[string]any{"event": v.Name}
	case PropRef:
		return withFilters(map[string]any{"prop": v.Name})
	case RowRef:
		return withFilters(map[string]any{"row": v.Name})
	}
	return v.Lit
}

// MarshalJSON writes the compiled form.
func (v Value) MarshalJSON() ([]byte, error) { return marshal(v.form()) }

// UnmarshalJSON reads the compiled form. It never fails on a shape it does not know: that is
// kept as a literal, for the client to leave out (A12).
func (v *Value) UnmarshalJSON(b []byte) error {
	var x any
	if err := decodeAny(b, &x); err != nil {
		return err
	}
	*v = FromAny(x)
	return nil
}

// FromAny reads a decoded JSON value as a compiled value.
func FromAny(x any) Value {
	m, ok := x.(map[string]any)
	if !ok {
		return Value{Lit: x}
	}
	var filters []string
	if l, ok := m["filters"].([]any); ok {
		for _, f := range l {
			if s, ok := f.(string); ok {
				filters = append(filters, s)
			}
		}
	}
	str := func(k string) (string, bool) { s, ok := m[k].(string); return s, ok }
	if b, ok := m["bind"].(map[string]any); ok {
		pkg, _ := b["pkg"].(string)
		path, _ := b["path"].(string)
		if pkg != "" {
			return Value{Kind: Bound, Bind: &Binding{pkg, path}, Filters: filters}
		}
	}
	if l, ok := m["tpl"].([]any); ok {
		out := Value{Kind: Template, Parts: []Value{}}
		for _, p := range l {
			out.Parts = append(out.Parts, FromAny(p))
		}
		return out
	}
	for _, k := range []struct {
		name string
		kind ValueKind
	}{{"fn", Func}, {"token", Token}, {"event", EventRef}, {"prop", PropRef}, {"row", RowRef}} {
		if s, ok := str(k.name); ok {
			v := Value{Kind: k.kind, Name: s}
			if k.kind == PropRef || k.kind == RowRef {
				v.Filters = filters
			}
			return v
		}
	}
	return Value{Lit: x}
}

// IsValueForm reports whether a decoded JSON value (inside an action's args) is a value object.
func IsValueForm(x any) bool {
	m, ok := x.(map[string]any)
	if !ok {
		return false
	}
	n := len(m)
	if _, f := m["filters"]; f {
		n--
	}
	if n != 1 {
		return false
	}
	return FromAny(x).Kind != Literal
}

var (
	reFixed = regexp.MustCompile(`^%\.[0-6]f$`)
	reSI    = regexp.MustCompile(`^si:[A-Za-z/]{1,8}$`)
)

// ValidFilter reports whether a filter is in the closed set of section 3.2.2.
func ValidFilter(f string) bool {
	switch {
	case f == "upper" || f == "lower" || f == "%d":
		return true
	case reFixed.MatchString(f), reSI.MatchString(f), strings.HasPrefix(f, "default:"):
		return true
	}
	rest, ok := strings.CutPrefix(f, "map:")
	if !ok || rest == "" {
		return false
	}
	for pair := range strings.SplitSeq(rest, ",") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.ContainsAny(k+v, "=|{}") {
			return false
		}
	}
	return true
}

const spaces = " \t\n\v\f\r"

type segment struct {
	lit     string
	bind    *Binding
	filters []string
}

// parseTemplate looks only at {@pkg:path|filter...} forms; other braces stay literal. ok is
// false for an unknown filter, which leaves the whole string literal.
func parseTemplate(s string) (segs []segment, ok bool) {
	for s != "" {
		i := strings.Index(s, "{@")
		if i < 0 {
			return append(segs, segment{lit: s}), true
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			return append(segs, segment{lit: s}), true
		}
		j += i
		if i > 0 {
			segs = append(segs, segment{lit: s[:i]})
		}
		body := s[i+2 : j]
		s = s[j+1:]
		parts := strings.Split(body, "|")
		pkg, path, colon := strings.Cut(parts[0], ":")
		if !colon || pkg == "" {
			segs = append(segs, segment{lit: "{@" + body + "}"})
			continue
		}
		var filters []string
		for _, f := range parts[1:] {
			if !ValidFilter(f) {
				return nil, false
			}
			filters = append(filters, f)
		}
		segs = append(segs, segment{bind: &Binding{pkg, path}, filters: filters})
	}
	return segs, true
}

var (
	reIdent = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	reEvent = regexp.MustCompile(`^[A-Za-z0-9_.]+$`)
)

// ParseValue reads the text of an XML attribute: {@pkg:path|filter}, {fn:name},
// {$event.a.b}, @color.x, a template, or a fixed string.
func ParseValue(s string) Value {
	t := strings.Trim(s, spaces)
	n := len(t)
	if n >= 4 && t[0] == '{' && t[n-1] == '}' {
		inner := t[1 : n-1]
		if inner[0] == '@' {
			if c := strings.IndexByte(inner, ':'); c > 1 && !strings.ContainsAny(inner, "}|") {
				return Value{Kind: Bound, Bind: &Binding{inner[1:c], inner[c+1:]}}
			}
		} else if id, ok := strings.CutPrefix(inner, "fn:"); ok && reIdent.MatchString(id) {
			return Value{Kind: Func, Name: id}
		} else if p, ok := strings.CutPrefix(inner, "$event."); ok && reEvent.MatchString(p) {
			return Value{Kind: EventRef, Name: p}
		}
	}
	if strings.Contains(t, "{@") {
		if segs, ok := parseTemplate(t); ok {
			if len(segs) == 1 && segs[0].bind != nil {
				return Value{Kind: Bound, Bind: segs[0].bind, Filters: segs[0].filters}
			}
			out := Value{Kind: Template, Parts: []Value{}}
			for _, g := range segs {
				if g.bind != nil {
					out.Parts = append(out.Parts, Value{Kind: Bound, Bind: g.bind, Filters: g.filters})
				} else {
					out.Parts = append(out.Parts, Lit(g.lit))
				}
			}
			return out
		}
	}
	if n > 1 && t[0] == '@' && (strings.HasPrefix(t, "@color.") || !strings.ContainsAny(t, " {}:")) {
		return Value{Kind: Token, Name: t[1:]}
	}
	return Lit(s)
}

// ParseDefValue is ParseValue for the attributes of a widget definition, which also read
// {@prop:name} and {@row:field}, with filters.
func ParseDefValue(s string) Value {
	t := strings.Trim(s, spaces)
	n := len(t)
	if n > 7 && t[0] == '{' && t[n-1] == '}' && !strings.ContainsAny(t[1:n-1], "{}") {
		for _, k := range []struct {
			prefix string
			kind   ValueKind
		}{{"@prop:", PropRef}, {"@row:", RowRef}} {
			rest, ok := strings.CutPrefix(t[1:n-1], k.prefix)
			if !ok {
				continue
			}
			parts := strings.Split(rest, "|")
			valid := parts[0] != ""
			for _, f := range parts[1:] {
				valid = valid && ValidFilter(f)
			}
			if valid {
				v := Value{Kind: k.kind, Name: parts[0]}
				if len(parts) > 1 {
					v.Filters = parts[1:]
				}
				return v
			}
		}
	}
	return ParseValue(s)
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func decodeAny(b []byte, x any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	return d.Decode(x)
}
