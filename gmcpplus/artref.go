package gmcpplus

// References to drawings (section 3.2.24): a file of the package, or "@alias/path.mudart" in a
// shared art pack, where the file name may be chosen by data. ArtRef.Path is the one place a
// data value becomes part of a name, and it refuses what it does not allow; nothing is ever
// repaired.

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Limits and report codes of shared art.
const (
	// MaxArtPath is the longest path inside a pack.
	MaxArtPath = 200
	// ArtMissing: an art pack, or a name in it, is not there. The subject is "@alias/path".
	ArtMissing = "ART_MISSING"
	// ArtNameRefused: a value for a file name was missing or not allowed. The subject is the
	// reference as written (ArtRef.String), never the value.
	ArtNameRefused = "ART_NAME_REFUSED"
)

// ErrArtName is a reference or a value that may not name a drawing: ArtNameRefused.
var ErrArtName = errors.New(ArtNameRefused)

var (
	reAlias     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	rePackID    = regexp.MustCompile(`^(?:dev|mu|srv|c)/[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,63}$`)
	reFolder    = regexp.MustCompile(`^[A-Za-z0-9._-]*[A-Za-z0-9_-]$`)
	reNameText  = regexp.MustCompile(`^[A-Za-z0-9._-]*$`)
	reNameValue = regexp.MustCompile(`^[a-z0-9_.-]+$`)
)

const artSuffix = ".mudart"

// ValidAlias reports whether a name may be an art pack's alias.
func ValidAlias(a string) bool { return reAlias.MatchString(a) }

// ArtRef names a drawing. With Pack "" it is File, a file of the package. Otherwise Pack is an
// alias of GMCP.ArtPacks, and the path in the pack is File, or Name when data chooses it.
type ArtRef struct {
	Pack string
	File string
	Name []Value // literal strings, and Bound, PropRef or RowRef values
}

// Fixed reports whether no data chooses the name.
func (r ArtRef) Fixed() bool { return r.Name == nil }

// String is the reference as written: the subject of a report.
func (r ArtRef) String() string {
	var b strings.Builder
	if r.Pack != "" {
		b.WriteString("@" + r.Pack + "/")
	}
	if r.Fixed() {
		b.WriteString(r.File)
		return b.String()
	}
	for _, v := range r.Name {
		var body string
		switch v.Kind {
		case Literal:
			s, _ := v.Lit.(string)
			b.WriteString(s)
			continue
		case Bound:
			if v.Bind != nil {
				body = v.Bind.Pkg + ":" + v.Bind.Path
			}
		case PropRef:
			body = "prop:" + v.Name
		case RowRef:
			body = "row:" + v.Name
		}
		b.WriteString("{@" + strings.Join(append([]string{body}, v.Filters...), "|") + "}")
	}
	return b.String()
}

// packPath reports whether a fixed path may name a drawing in a pack.
func packPath(p string) bool {
	if len(p) > MaxArtPath || !strings.HasSuffix(p, artSuffix) {
		return false
	}
	parts := strings.Split(p, "/")
	for _, s := range parts[:len(parts)-1] {
		if !reFolder.MatchString(s) {
			return false
		}
	}
	return reNameText.MatchString(parts[len(parts)-1])
}

// Path is the drawing the reference names now: "path" for a file of the package, and
// "@alias/path" for one of a pack. value gives each placeholder's text after its filters, and
// false when there is none; it is not asked for a fixed reference and may then be nil. An error
// is ErrArtName: take the fallback and report r.String().
func (r ArtRef) Path(value func(Value) (string, bool)) (string, error) {
	if r.Pack == "" {
		// A file of the package is looked up among the package's files by the host.
		if !r.Fixed() || r.File == "" || strings.HasPrefix(r.File, "@") {
			return "", ErrArtName
		}
		return r.File, nil
	}
	if !ValidAlias(r.Pack) {
		return "", ErrArtName
	}
	path := r.File
	if !r.Fixed() {
		var b strings.Builder
		chosen := false
		for _, v := range r.Name {
			switch v.Kind {
			case Literal:
				s, ok := v.Lit.(string)
				// Folders are fixed text before the first value.
				if !ok || chosen && strings.Contains(s, "/") {
					return "", ErrArtName
				}
				b.WriteString(s)
			case Bound, PropRef, RowRef:
				chosen = true
				if value == nil {
					return "", ErrArtName
				}
				s, ok := value(v)
				if !ok || len(s) > MaxArtPath || !reNameValue.MatchString(s) || strings.Contains(s, "..") {
					return "", ErrArtName
				}
				b.WriteString(s)
			default:
				return "", ErrArtName
			}
			if b.Len() > MaxArtPath {
				return "", ErrArtName
			}
		}
		path = b.String()
	}
	if !packPath(path) {
		return "", ErrArtName
	}
	return "@" + r.Pack + "/" + path, nil
}

// SplitArtPath splits "@alias/path" and checks both. ok is false for anything else, and for a
// name no pack may be asked for.
func SplitArtPath(ref string) (alias, path string, ok bool) {
	rest, at := strings.CutPrefix(ref, "@")
	alias, path, ok = strings.Cut(rest, "/")
	if !at || !ok || !ValidAlias(alias) || !packPath(path) {
		return "", "", false
	}
	return alias, path, true
}

// ParseArtRef reads a drawing's name as an author writes it. def says that it is in a widget
// definition, which also has {@prop:name} and {@row:field}.
func ParseArtRef(s string, def bool) (ArtRef, error) {
	rest, ok := strings.CutPrefix(s, "@")
	if !ok {
		if strings.ContainsAny(s, "{}") {
			return ArtRef{}, errors.New("only a pack reference (@alias/...) may have a placeholder")
		}
		return ArtRef{File: s}, nil
	}
	alias, path, ok := strings.Cut(rest, "/")
	if !ok || !ValidAlias(alias) {
		return ArtRef{}, errors.New("a pack reference is @alias/path.mudart")
	}
	r := ArtRef{Pack: alias}
	if !strings.ContainsAny(path, "{}") {
		if !packPath(path) {
			return ArtRef{}, fmt.Errorf("not a path of a drawing in a pack: folders and a name of letters, digits, . _ - ending in %s, at most %d characters", artSuffix, MaxArtPath)
		}
		r.File = path
		return r, nil
	}
	open := strings.IndexByte(path, '{')
	if open < 0 {
		return ArtRef{}, errors.New("unmatched brace")
	}
	slash := strings.LastIndexByte(path[:open], '/')
	if slash >= 0 {
		for _, f := range strings.Split(path[:slash], "/") {
			if !reFolder.MatchString(f) {
				return ArtRef{}, errors.New("a folder name is fixed text")
			}
		}
	}
	literal := func(t string) error {
		if !reNameText.MatchString(t) {
			return fmt.Errorf("%q: a placeholder is in the file name, which is otherwise letters, digits, . _ -", t)
		}
		if t != "" {
			r.Name = append(r.Name, Lit(t))
		}
		return nil
	}
	if slash >= 0 {
		r.Name = append(r.Name, Lit(path[:slash+1]))
	}
	tail := path[slash+1:]
	for {
		i := strings.IndexByte(tail, '{')
		if i < 0 {
			break
		}
		j := strings.IndexByte(tail[i:], '}')
		if j < 0 {
			return ArtRef{}, errors.New("unmatched brace")
		}
		if err := literal(tail[:i]); err != nil {
			return ArtRef{}, err
		}
		v, err := placeholder(tail[i:i+j+1], def)
		if err != nil {
			return ArtRef{}, err
		}
		r.Name = append(r.Name, v)
		tail = tail[i+j+1:]
	}
	if err := literal(tail); err != nil {
		return ArtRef{}, err
	}
	if !strings.HasSuffix(tail, artSuffix) {
		return ArtRef{}, fmt.Errorf("the name ends in %s", artSuffix)
	}
	return r, nil
}

func placeholder(s string, def bool) (Value, error) {
	bad := fmt.Errorf("%s is not a placeholder of a data value with known filters", s)
	if !strings.HasPrefix(s, "{@") || strings.Count(s, "{") != 1 {
		return Value{}, bad
	}
	v := ParseValue(s)
	if def {
		v = ParseDefValue(s)
	}
	switch {
	case v.Kind == PropRef || v.Kind == RowRef:
		return v, nil
	case v.Kind != Bound || v.Bind == nil || v.Bind.Pkg == "prop" || v.Bind.Pkg == "row":
		return Value{}, bad
	}
	for _, f := range v.Filters {
		if !ValidFilter(f) {
			return Value{}, bad
		}
	}
	return v, nil
}

// compileRef is a reference as compiled. One that cannot be read is kept as written, as a file
// of the package: the checks report it, and a client finds no such file and falls back.
func compileRef(src string, def bool) *ArtRef {
	if src == "" {
		return nil
	}
	if !strings.HasPrefix(src, "@") {
		return &ArtRef{File: artName(src)}
	}
	r, err := ParseArtRef(src, def)
	if err != nil {
		return &ArtRef{File: src}
	}
	return &r
}

// MarshalJSON writes the compiled form: a string for a file of the package.
func (r ArtRef) MarshalJSON() ([]byte, error) {
	if r.Pack == "" {
		return marshal(r.File)
	}
	var file any = r.File
	if !r.Fixed() {
		file = map[string]any{"tpl": r.Name}
	}
	return marshal(struct {
		Pack string `json:"pack"`
		File any    `json:"file"`
	}{r.Pack, file})
}

// UnmarshalJSON reads the compiled form. A shape it does not know leaves a reference that
// names nothing (Path refuses it), and never fails the file (A12).
func (r *ArtRef) UnmarshalJSON(b []byte) error {
	*r = ArtRef{}
	var s string
	if json.Unmarshal(b, &s) == nil {
		r.File = s
		return nil
	}
	var o struct {
		Pack any `json:"pack"`
		File any `json:"file"`
	}
	if json.Unmarshal(b, &o) != nil {
		return nil
	}
	pack, _ := o.Pack.(string)
	if !ValidAlias(pack) {
		return nil
	}
	r.Pack = pack
	switch f := o.File.(type) {
	case string:
		r.File = f
	case map[string]any:
		if v := FromAny(f); v.Kind == Template {
			r.Name = v.Parts
		}
	}
	return nil
}

// artField is the member "art" of a layout or a definition: a string, or a pack reference.
func artField(file string, pack *ArtRef) any {
	if pack != nil {
		return pack
	}
	return file
}

func readArtField(b json.RawMessage, file *string, pack **ArtRef) {
	if len(b) == 0 {
		return
	}
	var r ArtRef
	_ = r.UnmarshalJSON(b)
	if r.Pack != "" {
		*pack = &r
	} else {
		*file = r.File
	}
}

func drawing(file string, pack *ArtRef) *ArtRef {
	switch {
	case pack != nil:
		return pack
	case file != "":
		return &ArtRef{File: file}
	}
	return nil
}

// Drawing is the layout's drawing, or nil.
func (l *Layout) Drawing() *ArtRef { return drawing(l.Art, l.ArtPack) }

// Drawing is the definition's drawing, or nil.
func (d *Def) Drawing() *ArtRef { return drawing(d.Art, d.ArtPack) }

// MarshalJSON writes "art" from Art or ArtPack.
func (l Layout) MarshalJSON() ([]byte, error) {
	type plain Layout
	var art any
	if l.Art != "" || l.ArtPack != nil {
		art = artField(l.Art, l.ArtPack)
	}
	return marshal(struct {
		plain
		Art any `json:"art,omitempty"`
	}{plain(l), art})
}

// UnmarshalJSON reads "art" into Art or ArtPack.
func (l *Layout) UnmarshalJSON(b []byte) error {
	type plain Layout
	aux := struct {
		*plain
		Art json.RawMessage `json:"art"`
	}{plain: (*plain)(l)}
	err := json.Unmarshal(b, &aux)
	readArtField(aux.Art, &l.Art, &l.ArtPack)
	return lenient(err)
}

// MarshalJSON writes "art" from Art or ArtPack.
func (d Def) MarshalJSON() ([]byte, error) {
	type plain Def
	return marshal(struct {
		plain
		Art any `json:"art"`
	}{plain(d), artField(d.Art, d.ArtPack)})
}

// UnmarshalJSON reads "art" into Art or ArtPack.
func (d *Def) UnmarshalJSON(b []byte) error {
	type plain Def
	aux := struct {
		*plain
		Art json.RawMessage `json:"art"`
	}{plain: (*plain)(d)}
	err := json.Unmarshal(b, &aux)
	readArtField(aux.Art, &d.Art, &d.ArtPack)
	return lenient(err)
}

// lenient leaves out a member of the wrong type, as Decode does (A12).
func lenient(err error) error {
	var wrong *json.UnmarshalTypeError
	if errors.As(err, &wrong) {
		return nil
	}
	return err
}
