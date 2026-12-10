// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import (
	"encoding/json"
	"fmt"
	"math"
)

// A planet or a star is a .mud3de with "kind":"planet" or "kind":"star" and a recipe object instead of parts. It has
// no polygons: a renderer draws it per pixel from the recipe's few numbers (terrain noise, colour stops, clouds, air,
// rings, bands, lava, craters, a star's granulation and corona), as a shader on the GPU and as the same algorithm in Go.
// Body packs the recipe into one table of 64 four-number rows, the same table in both, so the two read the same recipe the
// same way. TableRows says where each row is; the shaders and the Go renderer use these names.

// Rows of the table.
const (
	RowHead     = 0  // kind (0 planet, 1 star), seed, tilt (radians), spin (radians)
	RowTerrain  = 1  // freq, octaves, gain, ridge
	RowTerrain2 = 2  // warp, sea level, relief, moisture frequency
	RowIce      = 3  // latitude (0..1 of the pole), softness, noise, on
	RowClouds   = 4  // cover, freq, octaves, shadow
	RowClouds2  = 5  // drift speed (turns per second), stretch along the equator, on, 0
	RowAtmo     = 6  // thickness (of the radius), scatter, haze, on
	RowAtmoCol  = 7  // colour
	RowLights   = 8  // colour, density (0 off)
	RowBands    = 9  // count, turbulence, on, streaks
	RowStorm    = 10 // latitude, longitude (radians), radius along, radius across
	RowStormCol = 11 // colour, swirl
	RowRing     = 12 // inner, outer (radii), shadow, on
	RowLava     = 13 // crack width, glow, cell frequency, on
	RowLavaCol  = 14 // colour, crust contrast
	RowCrater   = 15 // density, size, depth, on
	RowCrater2  = 16 // frequency, ejecta, inclination (radians, the pole towards the viewer), 0
	RowStar     = 17 // limb darkening, granulation frequency, granulation amount, corona size
	RowStar2    = 18 // corona falloff, spots, beam (0 none), pulse (cycles per second)
	RowTex      = 19 // which painted maps the recipe names: albedo, clouds, lights, height (1 when named)
	RowWaterDp  = 20 // deep water colour
	RowWaterSh  = 21 // shallow water colour
	RowLandA    = 22 // count; stops follow in RowLandA+1 .. +6, each (position, r, g, b)
	RowLandB    = 29 // the dry ramp, the same
	RowBandRamp = 36 // count; stops RowBandRamp+1 .. +8
	RowRingRamp = 45 // count; stops RowRingRamp+1+2i = (position, r, g, b) and +2 = (alpha, 0, 0, 0), up to 8
	RowStarCore = 62 // a star's colour at its middle
	RowStarEdge = 63 // and at its limb
	Rows        = 64
)

// Limits of the recipe.
const (
	MaxLandStops = 6
	MaxBandStops = 8
	MaxRingStops = 8
	MaxOctaves   = 8
)

// Body is a parsed planet or star recipe.
type Body struct {
	Name, Title string
	Star        bool
	SizeM       float64
	Table       [Rows][4]float32
	// Maps are the files of painted maps (equirectangular pictures, webp or png or jpeg, beside the model) that the recipe names
	// in "texture": albedo, clouds, lights, height. A renderer wraps them on the body instead of working the recipe out per
	// pixel; with none named, a loader bakes them from the recipe (the recipe is the source). See FORMAT.md.
	Maps struct{ Albedo, Clouds, Lights, Height string }
	// Quad is how far the picture reaches from the body's middle, in radii: the air, a ring, a corona or a beam.
	Quad float32
	View [2]float64
}

type textureJSON struct {
	Albedo, Clouds, Lights, Height string
}

type bodyJSON struct {
	Texture *textureJSON `json:"texture"`
	Seed    *float64     `json:"seed"`
	Tilt    float64      `json:"tilt"`
	Incl    *float64     `json:"incl"`
	Spin    float64      `json:"spin"`
	Terrain *struct {
		Freq   float64 `json:"freq"`
		Oct    float64 `json:"oct"`
		Gain   float64 `json:"gain"`
		Ridge  float64 `json:"ridge"`
		Warp   float64 `json:"warp"`
		Sea    float64 `json:"sea"`
		Relief float64 `json:"relief"`
		Moist  float64 `json:"moist"`
	} `json:"terrain"`
	Water  []string                            `json:"water"`
	Land   []stop                              `json:"land"`
	Land2  []stop                              `json:"land2"`
	Ice    *struct{ Lat, Soft, Noise float64 } `json:"ice"`
	Clouds *struct {
		Cover, Freq, Oct, Shadow, Speed, Stretch float64
	} `json:"clouds"`
	Atmo *struct {
		Color   string
		Thick   float64
		Scatter float64
		Haze    float64
	} `json:"atmo"`
	Lights *struct {
		Color   string
		Density float64
	} `json:"lights"`
	Bands *struct {
		Colors []stop
		N      float64
		Turb   float64
		Streak float64
		Storm  *struct {
			Lat, Lon, Rx, Ry, Swirl float64
			Color                   string
		}
	} `json:"bands"`
	Rings *struct {
		In, Out, Shadow float64
		Colors          []ringStop
	} `json:"rings"`
	Lava *struct {
		Crack, Glow, Freq, Crust float64
		Color                    string
	} `json:"lava"`
	Craters *struct{ Density, Size, Depth, Freq, Ejecta float64 } `json:"craters"`
}

type stop struct {
	Pos float64
	Col string
}

func (s *stop) UnmarshalJSON(b []byte) error {
	var a []json.RawMessage
	if err := json.Unmarshal(b, &a); err != nil || len(a) != 2 {
		return fmt.Errorf(`a colour stop is [position, "#colour"]`)
	}
	if err := json.Unmarshal(a[0], &s.Pos); err != nil {
		return fmt.Errorf("a stop's position is a number")
	}
	if err := json.Unmarshal(a[1], &s.Col); err != nil {
		return fmt.Errorf("a stop's colour is text like #aabbcc")
	}
	return nil
}

type ringStop struct {
	Pos   float64
	Col   string
	Alpha float64
}

func (s *ringStop) UnmarshalJSON(b []byte) error {
	var a []json.RawMessage
	if err := json.Unmarshal(b, &a); err != nil || len(a) != 3 {
		return fmt.Errorf(`a ring stop is [position, "#colour", alpha]`)
	}
	if json.Unmarshal(a[0], &s.Pos) != nil || json.Unmarshal(a[1], &s.Col) != nil || json.Unmarshal(a[2], &s.Alpha) != nil {
		return fmt.Errorf(`a ring stop is [position, "#colour", alpha]`)
	}
	return nil
}

type starJSON struct {
	Texture *textureJSON                 `json:"texture"`
	Seed    *float64                     `json:"seed"`
	Tilt    float64                      `json:"tilt"`
	Spin    float64                      `json:"spin"`
	Core    string                       `json:"core"`
	Edge    string                       `json:"edge"`
	Limb    float64                      `json:"limb"`
	Gran    *struct{ Freq, Amp float64 } `json:"gran"`
	Spots   float64                      `json:"spots"`
	Corona  *struct{ Size, K float64 }   `json:"corona"`
	Beam    float64                      `json:"beam"`
	Pulse   float64                      `json:"pulse"`
	Color   string                       `json:"corona_color"`
}

func (b *Body) setTexture(t *textureJSON) {
	if t == nil {
		return
	}
	b.Maps.Albedo, b.Maps.Clouds, b.Maps.Lights, b.Maps.Height = t.Albedo, t.Clouds, t.Lights, t.Height
	for i, n := range []string{t.Albedo, t.Clouds, t.Lights, t.Height} {
		if n != "" {
			b.Table[RowTex][i] = 1
		}
	}
}

func rad(deg float64) float32 { return float32(deg * math.Pi / 180) }

func (b *Body) setColour(row int, hex string) {
	c, err := parseColour(hex)
	if err != nil {
		bad(err.Error())
	}
	b.Table[row][0], b.Table[row][1], b.Table[row][2] = float32(c[0])/255, float32(c[1])/255, float32(c[2])/255
}

func (b *Body) ramp(row, max int, what string, st []stop) {
	if len(st) == 0 {
		return
	}
	if len(st) > max {
		bad(fmt.Sprintf("%s has %d colour stops; the limit is %d", what, len(st), max))
	}
	b.Table[row][0] = float32(len(st))
	last := -1.0
	for i, s := range st {
		if s.Pos < last || s.Pos < 0 || s.Pos > 1 {
			bad(fmt.Sprintf("%s: stop positions run from 0 to 1, in order", what))
		}
		last = s.Pos
		c, err := parseColour(s.Col)
		if err != nil {
			bad(what + ": " + err.Error())
		}
		b.Table[row+1+i] = [4]float32{float32(s.Pos), float32(c[0]) / 255, float32(c[1]) / 255, float32(c[2]) / 255}
	}
}

func within(what string, v, lo, hi float64) float32 {
	if v < lo || v > hi || math.IsNaN(v) {
		bad(fmt.Sprintf("%s is %g; it runs from %g to %g", what, v, lo, hi))
	}
	return float32(v)
}

// parseBody reads the recipe of a planet or a star.
func parseBody(kind string, raw json.RawMessage, name, title string, sizeM float64, view [2]float64) *Body {
	b := &Body{Name: name, Title: title, SizeM: sizeM, Star: kind == "star", View: view, Quad: 1.08}
	if len(raw) == 0 {
		bad(fmt.Sprintf(`a model of kind %q has no %q recipe`, kind, kind))
	}
	t := &b.Table
	if b.Star {
		var s starJSON
		if err := json.Unmarshal(raw, &s); err != nil {
			bad("the star recipe is not valid: " + err.Error())
		}
		t[RowHead] = [4]float32{1, seedOf(s.Seed), rad(s.Tilt), rad(s.Spin)}
		if s.Core == "" || s.Edge == "" {
			bad(`a star needs a "core" and an "edge" colour`)
		}
		b.setColour(RowStarCore, s.Core)
		b.setColour(RowStarEdge, s.Edge)
		limb := s.Limb
		if limb == 0 {
			limb = 0.5
		}
		gf, ga := 12.0, 0.2
		if s.Gran != nil {
			gf, ga = s.Gran.Freq, s.Gran.Amp
		}
		cs, ck := 0.5, 2.5
		if s.Corona != nil {
			cs, ck = s.Corona.Size, s.Corona.K
		}
		t[RowStar] = [4]float32{within("limb", limb, 0, 1), within("granulation freq", gf, 1, 60), within("granulation amount", ga, 0, 1), within("corona size", cs, 0, 3)}
		t[RowStar2] = [4]float32{within("corona falloff", ck, 0.2, 12), within("spots", s.Spots, 0, 1), within("beam", s.Beam, 0, 1), within("pulse", s.Pulse, 0, 50)}
		ccol := s.Color
		if ccol == "" {
			ccol = s.Edge
		}
		b.setColour(RowAtmoCol, ccol)
		b.setTexture(s.Texture)
		b.Quad = float32(1.08 + 2.2*cs)
		if s.Beam > 0 {
			b.Quad = max(b.Quad, 4.5)
		}
		return b
	}
	var p bodyJSON
	if err := json.Unmarshal(raw, &p); err != nil {
		bad("the planet recipe is not valid: " + err.Error())
	}
	b.setTexture(p.Texture)
	incl := 18.0
	if p.Incl != nil {
		incl = *p.Incl
	}
	t[RowHead] = [4]float32{0, seedOf(p.Seed), rad(float64(within("tilt", p.Tilt, -90, 90))), rad(p.Spin)}
	t[RowCrater2][2] = rad(float64(within("incl", incl, -80, 80)))
	tr := p.Terrain
	if tr == nil {
		tr = &struct {
			Freq   float64 `json:"freq"`
			Oct    float64 `json:"oct"`
			Gain   float64 `json:"gain"`
			Ridge  float64 `json:"ridge"`
			Warp   float64 `json:"warp"`
			Sea    float64 `json:"sea"`
			Relief float64 `json:"relief"`
			Moist  float64 `json:"moist"`
		}{Freq: 1.7, Oct: 5, Gain: 0.5, Sea: -1}
	}
	if tr.Oct == 0 {
		tr.Oct = 5
	}
	if tr.Gain == 0 {
		tr.Gain = 0.5
	}
	if tr.Freq == 0 {
		tr.Freq = 1.7
	}
	if tr.Moist == 0 {
		tr.Moist = 2.2
	}
	t[RowTerrain] = [4]float32{within("terrain freq", tr.Freq, 0.1, 40), within("terrain octaves", tr.Oct, 1, MaxOctaves), within("terrain gain", tr.Gain, 0.1, 0.9), within("terrain ridge", tr.Ridge, 0, 1)}
	t[RowTerrain2] = [4]float32{within("terrain warp", tr.Warp, 0, 2), float32(tr.Sea), within("terrain relief", tr.Relief, 0, 3), within("moisture freq", tr.Moist, 0.1, 20)}
	if len(p.Water) == 2 {
		b.setColour(RowWaterDp, p.Water[0])
		b.setColour(RowWaterSh, p.Water[1])
	} else if len(p.Water) != 0 {
		bad(`"water" is two colours: deep and shallow`)
	}
	b.ramp(RowLandA, MaxLandStops, "land", p.Land)
	b.ramp(RowLandB, MaxLandStops, "land2", p.Land2)
	if p.Land2 == nil && p.Land != nil {
		t[RowLandB] = t[RowLandA]
		copy(t[RowLandB+1:RowLandB+1+MaxLandStops], t[RowLandA+1:RowLandA+1+MaxLandStops])
	}
	if p.Ice != nil {
		t[RowIce] = [4]float32{within("ice latitude", p.Ice.Lat, 0, 1), within("ice softness", max(p.Ice.Soft, 0.001), 0.001, 1), within("ice noise", p.Ice.Noise, 0, 1), 1}
	}
	if c := p.Clouds; c != nil {
		oct := c.Oct
		if oct == 0 {
			oct = 5
		}
		stretch := c.Stretch
		if stretch == 0 {
			stretch = 1
		}
		t[RowClouds] = [4]float32{within("cloud cover", c.Cover, 0, 1), within("cloud freq", max(c.Freq, 0.1), 0.1, 30), within("cloud octaves", oct, 1, MaxOctaves), within("cloud shadow", c.Shadow, 0, 1)}
		t[RowClouds2] = [4]float32{float32(c.Speed), within("cloud stretch", stretch, 0.2, 8), 1, 0}
	}
	if a := p.Atmo; a != nil {
		if a.Color == "" {
			a.Color = "#7fb4ff"
		}
		th := a.Thick
		if th == 0 {
			th = 0.08
		}
		t[RowAtmo] = [4]float32{within("air thickness", th, 0, 0.5), within("air scatter", a.Scatter, 0, 3), within("air haze", a.Haze, 0, 1), 1}
		b.setColour(RowAtmoCol, a.Color)
		b.Quad = max(b.Quad, float32(1+th*1.35))
	}
	if l := p.Lights; l != nil {
		if l.Color == "" {
			l.Color = "#ffd78a"
		}
		b.setColour(RowLights, l.Color)
		t[RowLights][3] = within("lights density", l.Density, 0, 1)
	}
	if bd := p.Bands; bd != nil {
		b.ramp(RowBandRamp, MaxBandStops, "bands", bd.Colors)
		n := bd.N
		if n == 0 {
			n = 12
		}
		t[RowBands] = [4]float32{within("band count", n, 1, 60), within("band turbulence", bd.Turb, 0, 3), 1, within("band streaks", bd.Streak, 0, 1)}
		if s := bd.Storm; s != nil {
			t[RowStorm] = [4]float32{rad(float64(within("storm latitude", s.Lat, -90, 90))), rad(s.Lon), rad(float64(within("storm width", s.Rx, 1, 60))), rad(float64(within("storm height", s.Ry, 1, 40)))}
			b.setColour(RowStormCol, s.Color)
			t[RowStormCol][3] = within("storm swirl", s.Swirl, 0, 8)
		}
	}
	if r := p.Rings; r != nil {
		if len(r.Colors) == 0 || len(r.Colors) > MaxRingStops {
			bad(fmt.Sprintf("rings need 1 to %d colour stops [position, colour, alpha]", MaxRingStops))
		}
		if r.In < 1.05 || r.Out <= r.In || r.Out > 6 {
			bad(`rings run from "in" (at least 1.05 radii) to "out" (more than "in", at most 6)`)
		}
		t[RowRing] = [4]float32{float32(r.In), float32(r.Out), within("ring shadow", r.Shadow, 0, 1), 1}
		t[RowRingRamp][0] = float32(len(r.Colors))
		for i, s := range r.Colors {
			c, err := parseColour(s.Col)
			if err != nil {
				bad("ring colour: " + err.Error())
			}
			t[RowRingRamp+1+2*i] = [4]float32{within("ring stop position", s.Pos, 0, 1), float32(c[0]) / 255, float32(c[1]) / 255, float32(c[2]) / 255}
			t[RowRingRamp+2+2*i] = [4]float32{within("ring stop alpha", s.Alpha, 0, 1), 0, 0, 0}
		}
		b.Quad = max(b.Quad, float32(r.Out*1.04))
	}
	if l := p.Lava; l != nil {
		if l.Color == "" {
			l.Color = "#ff6a1a"
		}
		f := l.Freq
		if f == 0 {
			f = 3
		}
		b.setColour(RowLavaCol, l.Color)
		t[RowLava] = [4]float32{within("lava crack width", l.Crack, 0.001, 0.5), within("lava glow", l.Glow, 0, 6), within("lava cell freq", f, 0.5, 30), 1}
		t[RowLavaCol][3] = within("lava crust", l.Crust, 0, 1)
	}
	if c := p.Craters; c != nil {
		f := c.Freq
		if f == 0 {
			f = 4
		}
		t[RowCrater] = [4]float32{within("crater density", c.Density, 0, 1), within("crater size", c.Size, 0.05, 1), within("crater depth", c.Depth, 0, 2), 1}
		t[RowCrater2][0] = within("crater freq", f, 0.5, 40)
		t[RowCrater2][1] = within("crater ejecta", c.Ejecta, 0, 1)
	}
	return b
}

func seedOf(s *float64) float32 {
	if s == nil {
		return 1
	}
	return float32(math.Mod(math.Abs(*s), 65536))
}
