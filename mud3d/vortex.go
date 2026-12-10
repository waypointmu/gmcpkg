package mud3d

// The vortex: a disc of swirling light seen per pixel: a wormhole, an accretion disc, a galaxy's arms, an ion storm.
// A few parameters make it: arms, winding, a colour ramp over the radius, a core, a funnel that bends the disc into a
// cone, a shockwave ring and a flash. The ring and the flash show when their zone is asked for: a reader gives them to a
// view as damage zones, which is how a state reaches a model that has no faces (FORMAT.md, "The vortex").

import "slices"

// Limits of a vortex.
const (
	MaxVortexArms  = 12
	MaxVortexStops = 16
)

// VortexStop is a place in the colour ramp: At is 0 at the centre and 1 at the rim.
type VortexStop struct {
	At   float64
	Slot uint16
}

// VortexCore is the bright heart: Size is a fraction of the radius.
type VortexCore struct {
	Slot     uint16
	Size     float64
	Strength float64
}

// VortexRing is a thin ring that runs out from the centre when shown (the shockwave of a ship entering): At is where
// it is, as a fraction of the radius, Width how thick. Zone names the state that shows it; empty: always.
type VortexRing struct {
	Slot     uint16
	At       float64
	Width    float64
	Strength float64
	Zone     string
}

// VortexFlash is a flash over the whole disc, shown when its zone is asked for; empty zone: always.
type VortexFlash struct {
	Slot     uint16
	Strength float64
	Zone     string
}

// Vortex is the disc. It lies in the model's horizontal plane; Tilt leans it toward the viewer's right.
type Vortex struct {
	Radius   float64
	Tilt     float64
	Arms     int
	Twist    float64 // radians of winding from the centre to the rim, -30 to 30
	Falloff  float64 // how fast it fades toward the rim, 0.2 to 8
	Funnel   float64 // 0 flat, 1 a deep cone (the centre sinks)
	Contrast float64 // 0 to 1: how much the arms differ from the gaps; default 0.6
	Phase    float64 // degrees the arms are turned; default 0
	Stops    []VortexStop
	Core     *VortexCore
	Ring     *VortexRing
	Flash    *VortexFlash
}

func parseVortex(v any, names []string) *Vortex {
	o, _ := v.(*object)
	if o == nil {
		bad("bad vortex")
	}
	x := &Vortex{Radius: number(o.m["r"], 0.001, maxCoord, "bad vortex")}
	x.Tilt = opt(o, "tilt", -90, 90, 0, "bad vortex")
	x.Arms = integer(opt(o, "arms", 0, MaxVortexArms, 2, "bad vortex"), 0, MaxVortexArms, "bad vortex")
	x.Twist = opt(o, "twist", -30, 30, 0, "bad vortex")
	x.Falloff = opt(o, "falloff", 0.2, 8, 1.5, "bad vortex")
	x.Funnel = opt(o, "funnel", 0, 1, 0, "bad vortex")
	x.Contrast = opt(o, "contrast", 0, 1, 0.6, "bad vortex")
	x.Phase = opt(o, "phase", -360, 360, 0, "bad vortex")
	n := listLen(o.m["ramp"], 2, MaxVortexStops, "bad vortex")
	last := -1.0
	for i := range n {
		s := at(o.m["ramp"], i)
		pos := number(at(s, 0), 0, 1, "bad vortex")
		if pos <= last {
			bad("bad vortex")
		}
		last = pos
		x.Stops = append(x.Stops, VortexStop{pos, slotNumber(names, at(s, 1), "bad vortex")})
	}
	if c, ok := o.m["core"].(*object); ok {
		x.Core = &VortexCore{slotNumber(names, c.m["slot"], "bad vortex core"), number(c.m["size"], 0.01, 1, "bad vortex core"), number(c.m["strength"], 0, 1, "bad vortex core")}
	} else if o.m["core"] != nil {
		bad("bad vortex core")
	}
	zone := func(c *object) string {
		if z, ok := c.m["zone"].(string); ok {
			if !IsName(z) {
				bad("bad vortex zone")
			}
			return z
		} else if c.m["zone"] != nil {
			bad("bad vortex zone")
		}
		return ""
	}
	if c, ok := o.m["ring"].(*object); ok {
		x.Ring = &VortexRing{slotNumber(names, c.m["slot"], "bad vortex ring"), number(c.m["at"], 0, 1.5, "bad vortex ring"),
			number(c.m["width"], 0.002, 1, "bad vortex ring"), number(c.m["strength"], 0, 1, "bad vortex ring"), zone(c)}
	} else if o.m["ring"] != nil {
		bad("bad vortex ring")
	}
	if c, ok := o.m["flash"].(*object); ok {
		x.Flash = &VortexFlash{slotNumber(names, c.m["slot"], "bad vortex flash"), number(c.m["strength"], 0, 1, "bad vortex flash"), zone(c)}
	} else if o.m["flash"] != nil {
		bad("bad vortex flash")
	}
	return x
}

func vortexHead(x *Vortex, names []string) map[string]any {
	h := map[string]any{"r": round(x.Radius), "tilt": round(x.Tilt), "arms": x.Arms, "twist": round(x.Twist), "falloff": round(x.Falloff),
		"funnel": round(x.Funnel), "contrast": round(x.Contrast), "phase": round(x.Phase)}
	var ramp [][]any
	for _, s := range x.Stops {
		ramp = append(ramp, []any{round(s.At), names[s.Slot]})
	}
	h["ramp"] = ramp
	if c := x.Core; c != nil {
		h["core"] = map[string]any{"slot": names[c.Slot], "size": round(c.Size), "strength": round(c.Strength)}
	}
	if c := x.Ring; c != nil {
		m := map[string]any{"slot": names[c.Slot], "at": round(c.At), "width": round(c.Width), "strength": round(c.Strength)}
		if c.Zone != "" {
			m["zone"] = c.Zone
		}
		h["ring"] = m
	}
	if c := x.Flash; c != nil {
		m := map[string]any{"slot": names[c.Slot], "strength": round(c.Strength)}
		if c.Zone != "" {
			m["zone"] = c.Zone
		}
		h["flash"] = m
	}
	return h
}

// vortexZones are the states a vortex has, sorted.
func vortexZones(x *Vortex) []string {
	var z []string
	if x.Ring != nil && x.Ring.Zone != "" {
		z = append(z, x.Ring.Zone)
	}
	if x.Flash != nil && x.Flash.Zone != "" {
		z = append(z, x.Flash.Zone)
	}
	slices.Sort(z)
	return slices.Compact(z)
}

func checkVortex(m *Model) bool {
	x := m.Vortex
	if x == nil {
		return true
	}
	if !(x.Radius > 0) || x.Arms < 0 || x.Arms > MaxVortexArms || len(x.Stops) < 2 || len(x.Stops) > MaxVortexStops {
		return false
	}
	for _, s := range x.Stops {
		if int(s.Slot) >= len(m.Slots) {
			return false
		}
	}
	if x.Core != nil && int(x.Core.Slot) >= len(m.Slots) || x.Ring != nil && int(x.Ring.Slot) >= len(m.Slots) || x.Flash != nil && int(x.Flash.Slot) >= len(m.Slots) {
		return false
	}
	for _, z := range vortexZones(x) {
		if _, found := slices.BinarySearch(m.Zones, z); !found {
			return false
		}
	}
	return true
}
