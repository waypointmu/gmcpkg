package mud3d

// The globe: a ball drawn from a grid of colours instead of facets (FORMAT.md, "The globe"). A ball of facets is
// as coarse as its facets, and every facet costs about 70 bytes; a grid of slot numbers is small, and a renderer
// can draw it smooth at any size. A model that has a globe also carries a small ball of ordinary faces in the zone
// GlobeFallbackZone, so a reader that does not know the globe still draws a ball. A reader that does know it
// draws the globe and leaves those faces out.

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"io"
	"math"
	"slices"
	"sort"
)

// GlobeFallbackZone names the faces a reader that draws the globe leaves out.
const GlobeFallbackZone = "globe_fallback"

// Limits of a globe.
const (
	MaxGlobeRings = 128 // cells from pole to pole
	MaxGlobeSeg   = 256 // cells round the equator
	MaxRingBands  = 64
)

// Globe is a ball: Cells holds, row by row from the north pole, Rings x Seg slot numbers, longitude 0 to 360
// degrees left to right.
type Globe struct {
	Radius float64 // in model units
	Squash float64 // 0 to 0.5: how much shorter the polar axis is
	Tilt   float64 // degrees the polar axis leans toward the viewer's right at heading 0
	Rings  int
	Seg    int
	Cells  []uint8 // slot numbers
	Smooth float64 // 0: each cell one flat colour; 1: colours run into each other
	Warp   float64 // 0 to 1: how far the grid's edges wander, in cells, so they do not run in straight lines
	Limb   float64 // 0 to 1: how much the edge of the ball darkens
	Light  *[2]float64
	Unlit  bool // true: no light and shadow; the ball is lit all over (a star)
	Corona *GlobeCorona
	Clouds *GlobeClouds
	Ring   *GlobeRing
}

// GlobeCorona is the glow round the ball: Size is how far it reaches, in radii of the ball (over 1), Strength how
// bright it is at the edge, 0 to 1, in the colours of the slot Slot.
type GlobeCorona struct {
	Slot     uint16
	Size     float64
	Strength float64
}

// GlobeClouds is a second grid: how much of the slot Slot covers each place, 0 to 255.
type GlobeClouds struct {
	Slot  uint16
	Rings int
	Seg   int
	Cells []uint8
}

// GlobeRing is a flat ring in the equator: Inner and Outer are in radii of the ball. Bands, 1 to 64 numbers from
// the inner edge to the outer one, say how much of the slot Slot covers each; absent it is solid.
type GlobeRing struct {
	Inner, Outer float64
	Slot         uint16
	Bands        []uint8
}

func inflate(s string, want int, what string) []uint8 {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		bad(what)
	}
	out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(raw)), int64(want)+1))
	if err != nil || len(out) != want {
		bad(what)
	}
	return out
}

func deflate(b []byte) string {
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestCompression)
	w.Write(b)
	w.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// opt is a number that may be left out.
func opt(o *object, key string, low, high, def float64, what string) float64 {
	v, ok := o.m[key]
	if !ok || v == nil {
		return def
	}
	return number(v, low, high, what)
}

func slotNumber(names []string, v any, what string) uint16 {
	s, _ := v.(string)
	for i, n := range names {
		if n == s {
			return uint16(i)
		}
	}
	bad(what)
	return 0
}

func grid(o *object, names []string, maxValue int, what string) (rings, seg int, cells []uint8) {
	rings = integer(number(o.m["rings"], 1, MaxGlobeRings, what), 1, MaxGlobeRings, what)
	seg = integer(number(o.m["seg"], 1, MaxGlobeSeg, what), 1, MaxGlobeSeg, what)
	s, _ := o.m["cells"].(string)
	cells = inflate(s, rings*seg, what)
	if maxValue >= 0 {
		for _, c := range cells {
			if int(c) >= maxValue {
				bad(what)
			}
		}
	}
	return
}

// parseGlobe reads the globe of a source or a head. names are the model's slot names, in order.
func parseGlobe(v any, names []string) *Globe {
	o, _ := v.(*object)
	if o == nil {
		bad("bad globe")
	}
	g := &Globe{Radius: number(o.m["r"], 0.001, maxCoord, "bad globe")}
	g.Squash = opt(o, "squash", 0, 0.5, 0, "bad globe")
	g.Tilt = opt(o, "tilt", -90, 90, 0, "bad globe")
	g.Smooth = opt(o, "smooth", 0, 1, 0.6, "bad globe")
	g.Warp = opt(o, "warp", 0, 1, 0, "bad globe")
	g.Limb = opt(o, "limb", 0, 1, 0.6, "bad globe")
	g.Rings, g.Seg, g.Cells = grid(o, names, len(names), "bad globe")
	if v, ok := o.m["unlit"]; ok {
		b, isBool := v.(bool)
		if !isBool {
			bad("bad globe")
		}
		g.Unlit = b
	}
	if c, ok := o.m["corona"].(*object); ok {
		g.Corona = &GlobeCorona{Slot: slotNumber(names, c.m["slot"], "bad globe corona"), Size: number(c.m["size"], 1.01, 20, "bad globe corona"),
			Strength: number(c.m["strength"], 0, 1, "bad globe corona")}
	} else if o.m["corona"] != nil {
		bad("bad globe corona")
	}
	if l := o.m["light"]; l != nil {
		if listLen(l, 2, 2, "bad globe") != 2 {
			bad("bad globe")
		}
		g.Light = &[2]float64{number(at(l, 0), -360, 360, "bad globe"), number(at(l, 1), -90, 90, "bad globe")}
	}
	if c, ok := o.m["clouds"].(*object); ok {
		gc := &GlobeClouds{Slot: slotNumber(names, c.m["slot"], "bad globe clouds")}
		gc.Rings, gc.Seg, gc.Cells = grid(c, names, -1, "bad globe clouds")
		g.Clouds = gc
	} else if o.m["clouds"] != nil {
		bad("bad globe clouds")
	}
	if r, ok := o.m["ring"].(*object); ok {
		gr := &GlobeRing{Slot: slotNumber(names, r.m["slot"], "bad globe ring")}
		gr.Inner = number(r.m["inner"], 1, 20, "bad globe ring")
		gr.Outer = number(r.m["outer"], 1, 20, "bad globe ring")
		if gr.Outer <= gr.Inner {
			bad("bad globe ring")
		}
		if s, ok := r.m["bands"].(string); ok {
			raw, err := base64.StdEncoding.DecodeString(s)
			if err != nil || len(raw) < 1 || len(raw) > MaxRingBands {
				bad("bad globe ring")
			}
			gr.Bands = raw
		} else if r.m["bands"] != nil {
			bad("bad globe ring")
		}
		g.Ring = gr
	} else if o.m["ring"] != nil {
		bad("bad globe ring")
	}
	return g
}

func round(x float64) float64 { return math.Round(x*1e6) / 1e6 }

// globeHead is the globe as the head of a .m3b (and a .mud3d) writes it.
func globeHead(g *Globe, names []string) map[string]any {
	h := map[string]any{"r": round(g.Radius), "rings": g.Rings, "seg": g.Seg, "cells": deflate(g.Cells),
		"squash": round(g.Squash), "tilt": round(g.Tilt), "smooth": round(g.Smooth), "warp": round(g.Warp), "limb": round(g.Limb)}
	if g.Unlit {
		h["unlit"] = true
	}
	if c := g.Corona; c != nil {
		h["corona"] = map[string]any{"slot": names[c.Slot], "size": round(c.Size), "strength": round(c.Strength)}
	}
	if g.Light != nil {
		h["light"] = []float64{round(g.Light[0]), round(g.Light[1])}
	}
	if c := g.Clouds; c != nil {
		h["clouds"] = map[string]any{"slot": names[c.Slot], "rings": c.Rings, "seg": c.Seg, "cells": deflate(c.Cells)}
	}
	if r := g.Ring; r != nil {
		ring := map[string]any{"inner": round(r.Inner), "outer": round(r.Outer), "slot": names[r.Slot]}
		if len(r.Bands) > 0 {
			ring["bands"] = base64.StdEncoding.EncodeToString(r.Bands)
		}
		h["ring"] = ring
	}
	return h
}

// checkGlobe is what Encode asks of a model built by hand.
func checkGlobe(m *Model) bool {
	g := m.Globe
	if g == nil {
		return true
	}
	if !(g.Radius > 0) || g.Rings < 1 || g.Rings > MaxGlobeRings || g.Seg < 1 || g.Seg > MaxGlobeSeg || len(g.Cells) != g.Rings*g.Seg {
		return false
	}
	for _, c := range g.Cells {
		if int(c) >= len(m.Slots) {
			return false
		}
	}
	if c := g.Corona; c != nil && (int(c.Slot) >= len(m.Slots) || !(c.Size > 1)) {
		return false
	}
	if c := g.Clouds; c != nil && (int(c.Slot) >= len(m.Slots) || c.Rings < 1 || c.Rings > MaxGlobeRings || c.Seg < 1 || c.Seg > MaxGlobeSeg || len(c.Cells) != c.Rings*c.Seg) {
		return false
	}
	if r := g.Ring; r != nil && (int(r.Slot) >= len(m.Slots) || len(r.Bands) > MaxRingBands || !(r.Outer > r.Inner)) {
		return false
	}
	return true
}

// parseShading reads the shading of a source or a head. zones are the model's zone names, sorted.
func parseShading(v any, zones []string) *Shading {
	o, _ := v.(*object)
	if o == nil {
		bad("bad shading")
	}
	sh := &Shading{Crease: opt(o, "crease", 1, 180, 50, "bad shading")}
	switch z := o.m["smooth"].(type) {
	case string:
		if z != "all" {
			bad("bad shading")
		}
		sh.All = true
	case []any:
		for _, e := range z {
			name, _ := e.(string)
			i := -1
			for k, n := range zones {
				if n == name {
					i = k
				}
			}
			if i < 0 {
				bad("bad shading")
			}
			sh.Zones = append(sh.Zones, name)
		}
		if len(sh.Zones) == 0 {
			bad("bad shading")
		}
		sort.Strings(sh.Zones)
		sh.Zones = slices.Compact(sh.Zones)
	default:
		bad("bad shading")
	}
	return sh
}

func shadingHead(sh *Shading) map[string]any {
	h := map[string]any{"crease": round(sh.Crease)}
	if sh.All {
		h["smooth"] = "all"
	} else {
		h["smooth"] = sh.Zones
	}
	return h
}

// SmoothZone reports whether the zone with this index is shaded smoothly.
func (m *Model) SmoothZone(zone int) bool {
	if m.Shading == nil {
		return false
	}
	return m.Shading.All || (zone >= 0 && zone < len(m.Zones) && slices.Contains(m.Shading.Zones, m.Zones[zone]))
}
