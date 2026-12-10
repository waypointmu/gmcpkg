package mud3d

import (
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

func number(v any, low, high float64, what string) float64 {
	n, ok := v.(float64)
	if !ok || !(n >= low && n <= high) {
		bad(what)
	}
	return n
}

func integer(v float64, low, high int, what string) int {
	if !(v >= float64(low) && v <= float64(high)) || v != math.Trunc(v) {
		bad(what)
	}
	return int(v)
}

// listLen is the length of a list; an empty object counts as an empty list, as it does in Lua.
func listLen(v any, low, high int, what string) int {
	n := -1
	switch l := v.(type) {
	case []float64:
		n = len(l)
	case []any:
		n = len(l)
	case *object:
		if len(l.keys) == 0 {
			n = 0
		}
	}
	if n < low || n > high {
		bad(what)
	}
	return n
}

// at is element i of a list.
func at(v any, i int) any {
	switch l := v.(type) {
	case []float64:
		if i < len(l) {
			return l[i]
		}
	case []any:
		if i < len(l) {
			return l[i]
		}
	}
	return nil
}

// numbers is a list that must hold numbers only.
func numbers(v any, what string) []float64 {
	if l, ok := v.([]float64); ok {
		return l
	}
	bad(what)
	return nil
}

func hexColour(v any) (Colour, bool) {
	s, ok := v.(string)
	if !ok || len(s) != 7 || s[0] != '#' {
		return Colour{}, false
	}
	var n uint32
	for i := 1; i < 7; i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			n = n<<4 | uint32(c-'0')
		case c >= 'a' && c <= 'f':
			n = n<<4 | uint32(c-'a'+10)
		case c >= 'A' && c <= 'F':
			n = n<<4 | uint32(c-'A'+10)
		default:
			return Colour{}, false
		}
	}
	return Colour{uint8(n >> 16), uint8(n >> 8), uint8(n)}, true
}

func readRamp(v any) (Ramp, bool) {
	l, ok := v.([]any)
	if !ok || len(l) < 3 || len(l) > 4 {
		return Ramp{}, false
	}
	var r Ramp
	for i, x := range l {
		c, ok := hexColour(x)
		if !ok {
			return Ramp{}, false
		}
		r[i] = c
	}
	if len(l) == 3 {
		r[3] = r[0]
	}
	return r, true
}

func readGlowColour(v any) (GlowColour, bool) {
	if c, ok := hexColour(v); ok {
		return GlowColour{Colour: c}, true
	}
	if s, ok := v.(string); ok && strings.HasPrefix(s, "@") && isKey(s[1:]) {
		return GlowColour{Ref: s[1:]}, true
	}
	return GlowColour{}, false
}

// cut keeps at most n bytes of s, whole characters only.
func cut(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return s
}

// ParseSource reads and checks a .mud3d.
func ParseSource(text []byte) (m *Model, err error) {
	if len(text) > MaxBytes {
		return nil, refusal("the file is too large")
	}
	v, err := readJSON(text)
	if err != nil {
		return nil, err
	}
	defer guard(&m, &err)
	return build(v), nil
}

// hasSection reports whether a version 2 source has a section that draws without faces.
func hasSection(d map[string]any) bool {
	for _, k := range []string{"globe", "vortex", "field", "sprite"} {
		if d[k] != nil {
			return true
		}
	}
	return false
}

func build(v any) *Model {
	o, _ := v.(*object)
	if o == nil || (o.m["mud3d"] != float64(1) && o.m["mud3d"] != float64(2)) {
		bad("not a version 1 model")
	}
	d := o.m
	format := 1
	if o.m["mud3d"] == float64(2) {
		format = 2
	}
	// a version 2 model may have no faces at all when it has a section that draws (a globe, ...)
	sections := format == 2 && hasSection(d)
	solid := format == 1 || d["f"] != nil || !sections
	m := &Model{Name: "model", Format: format, Kind: "solid", Q: number(d["q"], 1, 10000, "bad q")}
	if format == 2 {
		if k, ok := d["kind"].(string); ok {
			if !slices.Contains(Kinds, k) {
				bad("bad kind")
			}
			m.Kind = k
		} else if d["kind"] != nil {
			bad("bad kind")
		}
	}
	if s, ok := d["name"].(string); ok {
		m.Name = cut(s, maxName)
	}
	m.Title = m.Name
	if s, ok := d["title"].(string); ok {
		m.Title = cut(s, maxTitle)
	}

	nv, nn := 0, 0
	if !solid {
		m.Vertices, m.Normals, m.Faces, m.Corners, m.Codes, m.Tree = []int32{}, []int16{}, []Face{}, []uint16{}, []int16{}, []Node{}
	}
	if solid {
		nv = listLen(d["v"], 3, 3*MaxVertices, "bad vertices")
		if nv%3 != 0 {
			bad("bad vertices")
		}
		m.Vertices = make([]int32, nv)
		for i, x := range numbers(d["v"], "bad vertex") {
			m.Vertices[i] = int32(integer(x, -maxCoord, maxCoord, "bad vertex"))
		}
		nv /= 3

		nn = listLen(d["n"], 3, 3*MaxNormals, "bad normals")
		if nn%3 != 0 {
			bad("bad normals")
		}
		m.Normals = make([]int16, nn)
		for i, x := range numbers(d["n"], "bad normal") {
			m.Normals[i] = int16(integer(x, -maxNormal, maxNormal, "bad normal"))
		}
		nn /= 3
	}

	slots, _ := d["slots"].(*object)
	if slots == nil || len(slots.keys) == 0 || len(slots.keys) > MaxSlots {
		bad("bad slots")
	}
	for _, name := range slots.keys {
		r, ok := readRamp(slots.m[name])
		if !ok || !isKey(name) {
			bad("bad slot")
		}
		m.Slots = append(m.Slots, Slot{name, r})
	}

	switch p := d["palettes"].(type) {
	case nil:
	case []float64:
		if len(p) != 0 {
			bad("bad palettes")
		}
	case *object:
		if len(p.keys) > MaxPalettes {
			bad("bad palettes")
		}
		for _, id := range p.keys {
			var from *object
			switch f := p.m[id].(type) {
			case *object:
				from = f
			case []float64:
				if len(f) == 0 {
					from = &object{}
				}
			}
			if !isKey(id) || from == nil || len(from.keys) > MaxSlots {
				bad("bad palette")
			}
			pal := Palette{Name: id}
			for _, k := range from.keys {
				e := Entry{Name: k}
				ok := false
				if r, isRamp := readRamp(from.m[k]); isRamp {
					e.Ramp, ok = &r, true
				} else {
					e.Colour, ok = readGlowColour(from.m[k])
				}
				if !isKey(k) || !ok {
					bad("bad palette entry")
				}
				pal.Entries = append(pal.Entries, e)
			}
			m.Palettes = append(m.Palettes, pal)
		}
	default:
		bad("bad palettes")
	}
	slices.SortFunc(m.Palettes, func(a, b Palette) int { return strings.Compare(a.Name, b.Name) })
	if s, ok := d["faction"].(string); ok && slices.ContainsFunc(m.Palettes, func(p Palette) bool { return p.Name == s }) {
		m.Faction = s
	}

	if solid {
		nparts := listLen(d["parts"], 1, maxParts, "bad parts")
		partZone := make([]string, nparts)
		for i := range nparts {
			zone, ok := at(at(d["parts"], i), 1).(string)
			if !ok || !IsName(zone) {
				bad("bad part")
			}
			partZone[i] = zone
		}
		m.Zones = slices.Clone(partZone)
		slices.Sort(m.Zones)
		m.Zones = slices.Compact(m.Zones)
		partID := make([]uint16, nparts)
		for i, z := range partZone {
			j, _ := slices.BinarySearch(m.Zones, z)
			partID[i] = uint16(j)
		}

		nglows := 0
		if d["glows"] != nil {
			nglows = listLen(d["glows"], 0, MaxGlows, "bad glows")
		}
		for i := range nglows {
			g := at(d["glows"], i)
			radius := number(at(g, 0), 0, 10000, "bad glow")
			c, ok := readGlowColour(at(g, 1))
			if !ok {
				bad("bad glow")
			}
			m.Glows = append(m.Glows, Glow{float32(radius), c})
		}

		nf := listLen(d["f"], 1, MaxFaces, "bad faces")
		faces, ok := d["f"].([]any)
		if !ok {
			bad("bad face")
		}
		m.Faces = make([]Face, nf)
		for i := range nf {
			f, ok := faces[i].([]float64) // numbers only
			if !ok || len(f) < 5 {
				bad("bad face")
			}
			part := integer(f[0], 0, nparts-1, "face part out of range")
			normal := integer(f[2], 0, nn-1, "face normal out of range")
			k := integer(f[3], 0, MaxSides, "bad face size")
			used := len(m.Corners)
			m.Faces[i] = Face{K: uint8(k), Zone: partID[part], Normal: uint16(normal), First: int32(used)}
			if used+max(k, 1) > MaxCorners {
				bad("too many corners")
			}
			if k == 0 {
				m.Faces[i].Slot = uint16(integer(f[1], 0, nglows-1, "glow out of range"))
				if len(f) != 5 {
					bad("bad glow face")
				}
				m.Corners = append(m.Corners, uint16(integer(f[4], 0, nv-1, "vertex out of range")))
				m.Codes = append(m.Codes, 0)
				continue
			}
			// the builder leaves a few faces of one or two corners (slivers); they draw as nothing much
			if len(f) != 4+2*k {
				bad("bad face length")
			}
			m.Faces[i].Slot = uint16(integer(f[1], 0, len(m.Slots)-1, "slot out of range"))
			for j := range k {
				m.Corners = append(m.Corners, uint16(integer(f[4+j], 0, nv-1, "vertex out of range")))
				m.Codes = append(m.Codes, int16(integer(f[4+k+j], -(nn+9), nn, "edge code out of range")))
			}
		}

		nt := listLen(d["bsp"], 2, 2*MaxNodes, "bad bsp")
		if nt%2 != 0 {
			bad("bad bsp")
		}
		t := numbers(d["bsp"], "bad bsp node")
		m.Tree = make([]Node, nt/2)
		for i := range m.Tree {
			m.Tree[i] = Node{int16(integer(t[2*i], -nn, nf, "bad bsp node")), uint8(integer(t[2*i+1], 0, 3, "bad bsp node"))}
		}
		checkTree(m.Tree, nn, nf)

	}

	if d["radius"] != nil {
		m.Radius = number(d["radius"], 0, maxCoord, "bad radius")
	}
	if d["line_width"] != nil {
		m.LineWidth = number(d["line_width"], 0, 10, "bad line_width")
	}
	if n, ok := d["size_m"].(float64); ok && n > 0 && n <= 1e12 {
		m.SizeM = n
	}
	if h := d["halo"]; h != nil {
		c, ok := hexColour(at(h, 1))
		if !ok {
			bad("bad halo")
		}
		m.Halo = &Halo{number(at(h, 0), 0, maxCoord, "bad halo"), c}
	}
	if g := d["globe"]; g != nil && format == 2 {
		names := make([]string, len(m.Slots))
		for i, s := range m.Slots {
			names[i] = s.Name
		}
		m.Globe = parseGlobe(g, names)
	}
	if sh := d["shading"]; sh != nil && format == 2 {
		m.Shading = parseShading(sh, m.Zones)
	}
	if x := d["vortex"]; x != nil && format == 2 {
		names := make([]string, len(m.Slots))
		for i, s := range m.Slots {
			names[i] = s.Name
		}
		m.Vortex = parseVortex(x, names)
		// the states of a vortex are zones, so a view can ask for them
		m.Zones = append(m.Zones, vortexZones(m.Vortex)...)
		slices.Sort(m.Zones)
		m.Zones = slices.Compact(m.Zones)
	}
	if x := d["field"]; x != nil && format == 2 {
		names := make([]string, len(m.Slots))
		for i, s := range m.Slots {
			names[i] = s.Name
		}
		m.Field = parseField(x, names)
	}
	if x := d["sprite"]; x != nil && format == 2 {
		names := make([]string, len(m.Slots))
		for i, s := range m.Slots {
			names[i] = s.Name
		}
		m.Sprite = parseSprite(x, names)
		m.Zones = append(m.Zones, m.Sprite.Zones...)
		slices.Sort(m.Zones)
		m.Zones = slices.Compact(m.Zones)
	}
	m.Heading, m.Elevation = 35, 28
	if a, ok := at(d["view"], 0).(float64); ok {
		if b, ok := at(d["view"], 1).(float64); ok {
			m.Heading = number(a, -360, 360, "bad view")
			m.Elevation = number(b, -90, 90, "bad view")
		}
	}
	return m
}
