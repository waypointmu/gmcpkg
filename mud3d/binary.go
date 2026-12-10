package mud3d

// .m3b (FORMAT.md): a 20-byte header, a small JSON head with what is named (colours, zones,
// palettes) and the counts, then the geometry as little-endian 16-bit columns. A reader needs a
// JSON reader and byte arithmetic, nothing more.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"slices"
)

// Version of .m3b: 1 for a model with faces only, 2 for one with a kind or sections (FORMAT.md). Both are read.
// A reader of version 1 only refuses a version 2 file.
const Version = 2

// magic is like PNG's: a byte above 127 and both line endings, so text handling is noticed.
var magic = []byte("\x89M3B\r\n\x1a\n")

const headerLen = 8 + 2 + 2 + 4 + 4

const (
	flagWideVertices = 1 << iota // vertices take 4 bytes, not 2
	knownFlags       = flagWideVertices
)

// IsBinary reports whether b starts as a .m3b does.
func IsBinary(b []byte) bool { return bytes.HasPrefix(b, magic) }

type head struct {
	Name      string         `json:"name"`
	Title     string         `json:"title"`
	Faction   string         `json:"faction,omitempty"`
	Q         float64        `json:"q"`
	Radius    float64        `json:"radius,omitempty"`
	LineWidth float64        `json:"line_width,omitempty"`
	SizeM     float64        `json:"size_m,omitempty"`
	View      [2]float64     `json:"view"`
	Kind      string         `json:"kind,omitempty"`
	Halo      []any          `json:"halo,omitempty"`
	Globe     map[string]any `json:"globe,omitempty"`
	Shading   map[string]any `json:"shading,omitempty"`
	Vortex    map[string]any `json:"vortex,omitempty"`
	Field     map[string]any `json:"field,omitempty"`
	Sprite    map[string]any `json:"sprite,omitempty"`
	Slots     [][]string     `json:"slots"`
	Zones     []string       `json:"zones"`
	Palettes  [][]any        `json:"palettes,omitempty"`
	Glows     [][]any        `json:"glows,omitempty"`
	Counts    [5]int         `json:"counts"` // vertices, normals, faces, corners, nodes
}

func hex(c Colour) string { return fmt.Sprintf("#%02x%02x%02x", c[0], c[1], c[2]) }

func glowText(g GlowColour) string {
	if g.Ref != "" {
		return "@" + g.Ref
	}
	return hex(g.Colour)
}

func ramps(r Ramp) []string { return []string{hex(r[0]), hex(r[1]), hex(r[2]), hex(r[3])} }

// Encode writes a model that ParseSource or Decode returned. A model built by hand that breaks
// the format's rules is refused.
func Encode(m *Model) ([]byte, error) {
	nv, nn, nf, nc, nt := len(m.Vertices)/3, len(m.Normals)/3, len(m.Faces), len(m.Corners), len(m.Tree)
	if nc > MaxCorners || len(m.Codes) != nc || nv > MaxVertices || nn > MaxNormals || nf > MaxFaces || nt > MaxNodes {
		return nil, errors.New("mud3d: the model breaks the format's limits")
	}
	if m.Format != 1 && m.Format != 2 {
		return nil, errors.New("mud3d: the model has no format")
	}
	h := head{Name: m.Name, Title: m.Title, Faction: m.Faction, Q: m.Q, Radius: m.Radius, LineWidth: m.LineWidth,
		SizeM: m.SizeM, View: [2]float64{m.Heading, m.Elevation}, Zones: m.Zones, Counts: [5]int{nv, nn, nf, nc, nt}}
	if m.Format == 2 && m.Kind != "solid" {
		h.Kind = m.Kind
	}
	if m.Halo != nil {
		h.Halo = []any{m.Halo.Radius, hex(m.Halo.Colour)}
	}
	names := make([]string, len(m.Slots))
	for i, s := range m.Slots {
		h.Slots = append(h.Slots, append([]string{s.Name}, ramps(s.Ramp)...))
		names[i] = s.Name
	}
	if !checkGlobe(m) {
		return nil, errors.New("mud3d: the model's globe breaks the format's rules")
	}
	if m.Globe != nil {
		h.Globe = globeHead(m.Globe, names)
	}
	if m.Sprite != nil {
		if m.Format != 2 || !checkSprite(m) {
			return nil, errors.New("mud3d: the model's sprite breaks the format's rules")
		}
		h.Sprite = spriteHead(m.Sprite)
	}
	if m.Field != nil {
		if m.Format != 2 || !checkField(m) {
			return nil, errors.New("mud3d: the model's field breaks the format's rules")
		}
		h.Field = fieldHead(m.Field, names)
	}
	if m.Vortex != nil {
		if m.Format != 2 || !checkVortex(m) {
			return nil, errors.New("mud3d: the model's vortex breaks the format's rules")
		}
		h.Vortex = vortexHead(m.Vortex, names)
	}
	if m.Shading != nil {
		if m.Format != 2 || (!m.Shading.All && len(m.Shading.Zones) == 0) {
			return nil, errors.New("mud3d: the model's shading breaks the format's rules")
		}
		h.Shading = shadingHead(m.Shading)
	}
	for _, p := range m.Palettes {
		entries := []any{}
		for _, e := range p.Entries {
			if e.Ramp != nil {
				entries = append(entries, []any{e.Name, ramps(*e.Ramp)})
			} else {
				entries = append(entries, []any{e.Name, glowText(e.Colour)})
			}
		}
		h.Palettes = append(h.Palettes, []any{p.Name, entries})
	}
	for _, g := range m.Glows {
		h.Glows = append(h.Glows, []any{g.Radius, glowText(g.Colour)})
	}
	text, err := json.Marshal(h)
	if err != nil {
		return nil, fmt.Errorf("mud3d: %w", err)
	}
	var flags uint16
	for _, v := range m.Vertices {
		if v < math.MinInt16 || v > math.MaxInt16 {
			flags |= flagWideVertices
			break
		}
	}
	le := binary.LittleEndian
	b := make([]byte, headerLen, 64<<10)
	b = le.AppendUint32(b, uint32(len(text)))
	b = append(b, text...)
	for axis := range 3 {
		for i := range nv {
			if flags&flagWideVertices != 0 {
				b = le.AppendUint32(b, uint32(m.Vertices[3*i+axis]))
			} else {
				b = le.AppendUint16(b, uint16(m.Vertices[3*i+axis]))
			}
		}
	}
	for axis := range 3 {
		for i := range nn {
			b = le.AppendUint16(b, uint16(m.Normals[3*i+axis]))
		}
	}
	for _, f := range m.Faces {
		b = append(b, f.K)
	}
	for _, f := range m.Faces {
		b = le.AppendUint16(b, f.Slot)
	}
	for _, f := range m.Faces {
		b = le.AppendUint16(b, f.Zone)
	}
	for _, f := range m.Faces {
		b = le.AppendUint16(b, f.Normal)
	}
	for _, c := range m.Corners {
		b = le.AppendUint16(b, c)
	}
	for _, c := range m.Codes {
		b = le.AppendUint16(b, uint16(c))
	}
	for _, n := range m.Tree {
		b = le.AppendUint16(b, uint16(n.Items))
	}
	for _, n := range m.Tree {
		b = append(b, n.Children)
	}
	if len(b) > MaxBytes {
		return nil, errors.New("mud3d: the compiled model is too large")
	}
	copy(b, magic)
	le.PutUint16(b[8:], uint16(m.Format))
	le.PutUint16(b[10:], flags)
	le.PutUint32(b[12:], uint32(len(b)-headerLen))
	le.PutUint32(b[16:], crc32.ChecksumIEEE(b[headerLen:]))
	// what was written must read back: a hand-built model cannot make a bad file
	if _, err := Decode(b); err != nil {
		return nil, err
	}
	return b, nil
}

type reader struct{ b []byte }

func (r *reader) take(n int) []byte {
	if n < 0 || n > len(r.b) {
		bad("the file is cut short")
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

// Decode reads and checks a .m3b.
func Decode(b []byte) (m *Model, err error) {
	if len(b) > MaxBytes {
		return nil, refusal("the file is too large")
	}
	if !IsBinary(b) || len(b) < headerLen+4 {
		return nil, refusal("not a compiled model")
	}
	le := binary.LittleEndian
	version := int(le.Uint16(b[8:]))
	if version != 1 && version != 2 {
		return nil, refusal("not a version 1 model")
	}
	flags := le.Uint16(b[10:])
	if flags&^uint16(knownFlags) != 0 {
		return nil, refusal("unknown flags")
	}
	body := b[headerLen:]
	if int64(le.Uint32(b[12:])) != int64(len(body)) {
		return nil, refusal("the file is cut short")
	}
	if crc32.ChecksumIEEE(body) != le.Uint32(b[16:]) {
		return nil, refusal("the file is damaged")
	}
	defer guard(&m, &err)
	r := &reader{body}
	n := int64(le.Uint32(r.take(4)))
	if n > int64(len(r.b)) {
		bad("the file is cut short")
	}
	v, err := readJSON(r.take(int(n)))
	if err != nil {
		return nil, err
	}
	return decode(v, r, flags, version), nil
}

// count bounds a count from the file before anything is made that long.
func count(v any, low, high int, what string) int {
	n, ok := v.(float64)
	if !ok {
		bad(what)
	}
	return integer(n, low, high, what)
}

func text(v any, max int, what string) string {
	s, ok := v.(string)
	if !ok || len(s) > max || s != cut(s, max) {
		bad(what)
	}
	return s
}

func key(v any, what string) string {
	s, ok := v.(string)
	if !ok || !isKey(s) {
		bad(what)
	}
	return s
}

// optional is a number that may be left out, which is 0.
func optional(v any, high float64, what string) float64 {
	if v == nil {
		return 0
	}
	return number(v, 0, high, what)
}

// items is the elements of a list that may be left out.
func items(v any, low, high int, what string) []any {
	if v == nil && low == 0 {
		return nil
	}
	out := make([]any, listLen(v, low, high, what))
	for i := range out {
		out[i] = at(v, i)
	}
	return out
}

func pair(v any, what string) (any, any) {
	if listLen(v, 2, 2, what) != 2 {
		bad(what)
	}
	return at(v, 0), at(v, 1)
}

func decodeHead(v any, version int) (*Model, [5]int) {
	o, _ := v.(*object)
	if o == nil {
		bad("bad head")
	}
	d := o.m
	var n [5]int
	c := d["counts"]
	listLen(c, 5, 5, "bad counts")
	// a version 2 model with a section that draws may have no faces at all
	low := 1
	if version == 2 {
		low = 0
	}
	n[0] = count(at(c, 0), low, MaxVertices, "bad vertices")
	n[1] = count(at(c, 1), low, MaxNormals, "bad normals")
	n[2] = count(at(c, 2), low, MaxFaces, "bad faces")
	n[3] = count(at(c, 3), 0, MaxCorners, "too many corners")
	n[4] = count(at(c, 4), low, MaxNodes, "bad bsp")

	m := &Model{Format: version, Kind: "solid", Name: text(d["name"], maxName, "bad name"), Title: text(d["title"], maxTitle, "bad title")}
	m.Q = number(d["q"], 1, 10000, "bad q")
	if version == 2 && d["kind"] != nil {
		m.Kind = text(d["kind"], maxName, "bad kind")
		if !slices.Contains(Kinds, m.Kind) {
			bad("bad kind")
		}
	}
	m.Radius = optional(d["radius"], maxCoord, "bad radius")
	m.LineWidth = optional(d["line_width"], 10, "bad line_width")
	m.SizeM = optional(d["size_m"], 1e12, "bad size")
	a, b := pair(d["view"], "bad view")
	m.Heading, m.Elevation = number(a, -360, 360, "bad view"), number(b, -90, 90, "bad view")
	if d["halo"] != nil {
		r, c := pair(d["halo"], "bad halo")
		col, ok := hexColour(c)
		if !ok {
			bad("bad halo")
		}
		m.Halo = &Halo{number(r, 0, maxCoord, "bad halo"), col}
	}
	for _, s := range items(d["slots"], 1, MaxSlots, "bad slots") {
		l := items(s, 5, 5, "bad slot")
		r, ok := readRamp(l[1:])
		if !ok {
			bad("bad slot")
		}
		m.Slots = append(m.Slots, Slot{key(l[0], "bad slot"), r})
	}
	zlow := 1
	if version == 2 {
		zlow = 0
	}
	for _, z := range items(d["zones"], zlow, MaxZones, "bad part") {
		s, ok := z.(string)
		if !ok || !IsName(s) || (len(m.Zones) > 0 && s <= m.Zones[len(m.Zones)-1]) {
			bad("bad part")
		}
		m.Zones = append(m.Zones, s)
	}
	for _, p := range items(d["palettes"], 0, MaxPalettes, "bad palettes") {
		name, entries := pair(p, "bad palette")
		pal := Palette{Name: key(name, "bad palette")}
		if len(m.Palettes) > 0 && pal.Name <= m.Palettes[len(m.Palettes)-1].Name {
			bad("bad palette")
		}
		for _, x := range items(entries, 0, MaxSlots, "bad palette") {
			k, value := pair(x, "bad palette entry")
			e := Entry{Name: key(k, "bad palette entry")}
			ok := false
			if r, isRamp := readRamp(value); isRamp && len(items(value, 4, 4, "bad palette entry")) == 4 {
				e.Ramp, ok = &r, true
			} else {
				e.Colour, ok = readGlowColour(value)
			}
			if !ok {
				bad("bad palette entry")
			}
			pal.Entries = append(pal.Entries, e)
		}
		m.Palettes = append(m.Palettes, pal)
	}
	if d["faction"] != nil {
		m.Faction = text(d["faction"], maxName, "bad faction")
		if m.Faction != "" && !slices.ContainsFunc(m.Palettes, func(p Palette) bool { return p.Name == m.Faction }) {
			bad("bad faction")
		}
	}
	for _, g := range items(d["glows"], 0, MaxGlows, "bad glows") {
		r, c := pair(g, "bad glow")
		col, ok := readGlowColour(c)
		if !ok {
			bad("bad glow")
		}
		m.Glows = append(m.Glows, Glow{float32(number(r, 0, 10000, "bad glow")), col})
	}
	if d["sprite"] != nil && version == 2 {
		names := make([]string, len(m.Slots))
		for i, s := range m.Slots {
			names[i] = s.Name
		}
		m.Sprite = parseSprite(d["sprite"], names)
		if !checkSprite(m) {
			bad("bad sprite")
		}
	}
	if d["field"] != nil && version == 2 {
		names := make([]string, len(m.Slots))
		for i, s := range m.Slots {
			names[i] = s.Name
		}
		m.Field = parseField(d["field"], names)
	}
	if d["vortex"] != nil && version == 2 {
		names := make([]string, len(m.Slots))
		for i, s := range m.Slots {
			names[i] = s.Name
		}
		m.Vortex = parseVortex(d["vortex"], names)
		if !checkVortex(m) {
			bad("bad vortex")
		}
	}
	if d["shading"] != nil && version == 2 {
		m.Shading = parseShading(d["shading"], m.Zones)
	}
	if d["globe"] != nil && version == 2 {
		names := make([]string, len(m.Slots))
		for i, s := range m.Slots {
			names[i] = s.Name
		}
		m.Globe = parseGlobe(d["globe"], names)
	}
	return m, n
}

func decode(v any, r *reader, flags uint16, version int) *Model {
	m, n := decodeHead(v, version)
	nv, nn, nf, nc, nt := n[0], n[1], n[2], n[3], n[4]
	le := binary.LittleEndian
	wide := 2
	if flags&flagWideVertices != 0 {
		wide = 4
	}
	// the arrays' size is known from the counts: refuse a short file before making anything
	if want := 3*nv*wide + 6*nn + 7*nf + 4*nc + 3*nt; want != len(r.b) {
		bad("the arrays do not match the counts")
	}
	m.Vertices = make([]int32, 3*nv)
	for axis := range 3 {
		col := r.take(wide * nv)
		for i := range nv {
			var x int32
			if wide == 4 {
				x = int32(le.Uint32(col[4*i:]))
			} else {
				x = int32(int16(le.Uint16(col[2*i:])))
			}
			if x < -maxCoord || x > maxCoord {
				bad("bad vertex")
			}
			m.Vertices[3*i+axis] = x
		}
	}
	m.Normals = make([]int16, 3*nn)
	for axis := range 3 {
		col := r.take(2 * nn)
		for i := range nn {
			x := int16(le.Uint16(col[2*i:]))
			if x < -maxNormal || x > maxNormal {
				bad("bad normal")
			}
			m.Normals[3*i+axis] = x
		}
	}
	ks := r.take(nf)
	slot, zone, normal := r.take(2*nf), r.take(2*nf), r.take(2*nf)
	m.Faces = make([]Face, nf)
	used := 0
	for i := range m.Faces {
		f := Face{K: ks[i], Slot: le.Uint16(slot[2*i:]), Zone: le.Uint16(zone[2*i:]), Normal: le.Uint16(normal[2*i:]), First: int32(used)}
		switch {
		case f.K > MaxSides:
			bad("bad face size")
		case int(f.Zone) >= len(m.Zones):
			bad("face part out of range")
		case int(f.Normal) >= nn:
			bad("face normal out of range")
		case f.K == 0 && int(f.Slot) >= len(m.Glows):
			bad("glow out of range")
		case f.K > 0 && int(f.Slot) >= len(m.Slots):
			bad("slot out of range")
		}
		used += max(int(f.K), 1)
		m.Faces[i] = f
	}
	if used != nc {
		bad("bad face length")
	}
	corners, codes := r.take(2*nc), r.take(2*nc)
	m.Corners, m.Codes = make([]uint16, nc), make([]int16, nc)
	for i := range nc {
		m.Corners[i] = le.Uint16(corners[2*i:])
		if int(m.Corners[i]) >= nv {
			bad("vertex out of range")
		}
		m.Codes[i] = int16(le.Uint16(codes[2*i:]))
		if c := int(m.Codes[i]); c < -(nn+9) || c > nn {
			bad("edge code out of range")
		}
	}
	its, children := r.take(2*nt), r.take(nt)
	m.Tree = make([]Node, nt)
	for i := range m.Tree {
		m.Tree[i] = Node{int16(le.Uint16(its[2*i:])), children[i]}
	}
	checkTree(m.Tree, nn, nf)
	return m
}
