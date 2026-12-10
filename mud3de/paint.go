// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import (
	"fmt"
	"math"
	"strings"
)

// Marks are painted onto parts: windows, ribs, stripes, pads. A mark cuts the polygons it lies on, so the part under
// it keeps its smooth shading and only the colour changes.

// decalOps expands a decal into paint operations.
func decalOps(p Part, a args, lod int) []map[string]any {
	if lod < int(a.num("min", 0)) {
		return nil
	}
	on := a.strings("on")
	if len(on) == 0 {
		a.fail("on", "a list of part names")
	}
	slot := a.str("slot", "")
	if slot == "" {
		a.fail("slot", "a colour slot name")
	}
	targets := make([]any, len(on))
	for i, t := range on {
		targets[i] = t
	}
	base := func(part, axis string) map[string]any {
		return map[string]any{"target": targets, "slot": slot, "zone": p.Zone, "facing": a.num("facing", 0.12), "part": part, "axis": axis}
	}
	var ops []map[string]any
	toAny := func(f ...float64) []any {
		out := make([]any, len(f))
		for i, v := range f {
			out[i] = v
		}
		return out
	}
	switch a.str("kind", "") {
	case "rects":
		ax := a.str("axis", "y")
		for i, r := range a.rows("r") {
			if len(r) != 4 {
				a.fail("r", "rectangles [x0, y0, x1, y1]")
			}
			signs := []string{"+"}
			if ax == "y" {
				signs = []string{"+", "-"}
			}
			for _, sg := range signs {
				tag := "p"
				if sg == "+" {
					tag = "s"
				}
				o := base(fmt.Sprintf("%s_%s%d", p.Name, tag, i), sg+ax)
				o["rect"] = toAny(r...)
				ops = append(ops, o)
			}
		}
	case "circles":
		for i, c := range a.rows("c") {
			if len(c) != 3 {
				a.fail("c", "circles [x, y, r]")
			}
			o := base(fmt.Sprintf("%s%d", p.Name, i), a.str("axis", "+z"))
			o["circle"] = toAny(c...)
			ops = append(ops, o)
		}
	case "fan":
		origin := a.floats("origin", nil)
		if len(origin) != 2 {
			a.fail("origin", "[x, y]")
		}
		n := int(a.num("n", 0))
		a0, a1 := a.num("a0", 0), a.num("a1", 0)
		w := a.num("w", 0) / 2
		r0, r1 := a.num("r0", 0), a.num("r1", 0)
		for i := 0; i < n; i++ {
			frac := 0.0
			if n > 1 {
				frac = float64(i) / float64(n-1)
			}
			ang := (a0 + (a1-a0)*frac) * math.Pi / 180
			d := [2]float64{math.Cos(ang), math.Sin(ang)}
			nr := [2]float64{-math.Sin(ang), math.Cos(ang)}
			for _, sgn := range []float64{1, -1} {
				var poly []any
				pts := [][2]float64{{r0, -w}, {r1, -w}, {r1, w}, {r0, w}}
				if sgn < 0 {
					pts = [][2]float64{{r0, w}, {r1, w}, {r1, -w}, {r0, -w}}
				}
				for _, rs := range pts {
					poly = append(poly, toAny(origin[0]+d[0]*rs[0]+nr[0]*rs[1], sgn*(origin[1]+d[1]*rs[0]+nr[1]*rs[1])))
				}
				tag := "s"
				if sgn < 0 {
					tag = "p"
				}
				o := base(fmt.Sprintf("%s_%d%s", p.Name, i, tag), "+z")
				o["polygon"] = poly
				ops = append(ops, o)
			}
		}
	case "stripe":
		path := a.rows("path")
		signs := []float64{1}
		if a.boolean("both") {
			signs = []float64{1, -1}
		}
		for _, sgn := range signs {
			var left, right [][2]float64
			for _, q := range path {
				if len(q) != 3 {
					a.fail("path", "points [x, y, width]")
				}
				left = append(left, [2]float64{q[0], q[1] + q[2]/2})
				right = append(right, [2]float64{q[0], q[1] - q[2]/2})
			}
			pts := append([][2]float64(nil), left...)
			for i := len(right) - 1; i >= 0; i-- {
				pts = append(pts, right[i])
			}
			if sgn < 0 {
				for i, j := 0, len(pts)-1; i < j; i, j = i+1, j-1 {
					pts[i], pts[j] = pts[j], pts[i]
				}
			}
			var poly []any
			for _, q := range pts {
				poly = append(poly, toAny(q[0], sgn*q[1]))
			}
			name := p.Name
			if sgn < 0 {
				name += "_p"
			}
			o := base(name, "+z")
			o["polygon"] = poly
			ops = append(ops, o)
		}
	default:
		a.fail("kind", "rects, circles, fan or stripe")
	}
	return ops
}

// mirroredPaint is the other side of a painted shape.
func mirroredPaint(o map[string]any) map[string]any {
	m := map[string]any{}
	for k, v := range o {
		if s, ok := v.(string); ok {
			m[k] = strings.ReplaceAll(s, "starboard", "port")
		} else {
			m[k] = v
		}
	}
	ax, _ := o["axis"].(string)
	if ax == "" {
		ax = "+z"
	}
	flip := func(v any, i int) any {
		l, ok := v.([]any)
		if !ok {
			return v
		}
		out := append([]any(nil), l...)
		if i < len(out) {
			if f, ok := out[i].(float64); ok {
				out[i] = -f
			}
		}
		return out
	}
	if ax[len(ax)-1] == 'y' {
		if ax[0] == '+' {
			m["axis"] = "-y"
		} else {
			m["axis"] = "+y"
		}
		return m
	}
	i := 1
	if ax[len(ax)-1] == 'x' {
		i = 0
	}
	if pl, ok := o["polygon"].([]any); ok {
		out := make([]any, len(pl))
		for k, p := range pl {
			out[k] = flip(p, i)
		}
		m["polygon"] = out
	}
	for _, k := range []string{"circle", "ellipse"} {
		if v, ok := o[k]; ok {
			m[k] = flip(v, i)
		}
	}
	if r, ok := o["rect"].([]any); ok && len(r) == 4 {
		x0, _ := r[i].(float64)
		x1, _ := r[i+2].(float64)
		out := append([]any(nil), r...)
		out[i], out[i+2] = -x1, -x0
		m["rect"] = out
	}
	return m
}

// split cuts a polygon by a plane given as the signed distance of each corner; either piece may be nil.
func split(f poly, dist []float64) (front, back *poly) {
	var fp, bp []vec
	n := len(f.P)
	for i := 0; i < n; i++ {
		j := (i + 1) % n
		a, bb, da, db := f.P[i], f.P[j], dist[i], dist[j]
		sgn := func(d float64) int {
			if d > eps {
				return 1
			}
			if d < -eps {
				return -1
			}
			return 0
		}
		sa, sb := sgn(da), sgn(db)
		if sa >= 0 {
			fp = append(fp, a)
		}
		if sa <= 0 {
			bp = append(bp, a)
		}
		if sa*sb < 0 {
			t := da / (da - db)
			x := vec{a[0] + (bb[0]-a[0])*t, a[1] + (bb[1]-a[1])*t, a[2] + (bb[2]-a[2])*t}
			fp = append(fp, x)
			bp = append(bp, x)
		}
	}
	if len(fp) > 2 {
		g := f
		g.P = fp
		front = &g
	}
	if len(bp) > 2 {
		g := f
		g.P = bp
		back = &g
	}
	return
}

// convexPieces cuts a closed 2D shape into convex polygons.
func convexPieces(shape [][2]float64) [][][2]float64 {
	n := len(shape)
	turn := func(i int) float64 {
		a, b, c := shape[(i-1+n)%n], shape[i], shape[(i+1)%n]
		return (b[0]-a[0])*(c[1]-b[1]) - (b[1]-a[1])*(c[0]-b[0])
	}
	convex := true
	for i := 0; i < n; i++ {
		if turn(i) < -1e-9 {
			convex = false
			break
		}
	}
	if convex {
		return [][][2]float64{shape}
	}
	var fs []poly
	for _, t := range earclip(shape) {
		p := make([]vec, 3)
		for k, i := range t {
			p[k] = vec{shape[i][0], shape[i][1], 0}
		}
		fs = append(fs, poly{P: p, N: vec{0, 0, 1}})
	}
	var out [][][2]float64
	for _, f := range merge(fs) {
		piece := make([][2]float64, len(f.P))
		for i, p := range f.P {
			piece[i] = [2]float64{p[0], p[1]}
		}
		out = append(out, piece)
	}
	return out
}

func (b *builder) paint(a args) {
	targets := map[string]bool{}
	for _, t := range a.strings("target") {
		targets[t] = true
	}
	ax := a.str("axis", "+z")
	if len(ax) != 2 || (ax[0] != '+' && ax[0] != '-') || strings.IndexByte("xyz", ax[1]) < 0 {
		a.fail("axis", "+x, -x, +y, -y, +z or -z")
	}
	sign := 1.0
	if ax[0] == '-' {
		sign = -1
	}
	uvw := planeAx[ax[1]]
	u, v, w := uvw[0], uvw[1], uvw[2]
	var shape [][2]float64
	switch {
	case a.has("circle"):
		c := a.floats("circle", nil)
		if len(c) != 3 {
			a.fail("circle", "[x, y, r]")
		}
		n := int(a.num("seg", math.Max(10, math.Trunc(c[2]*1.5))))
		for k := 0; k < n; k++ {
			ang := 2 * math.Pi * float64(k) / float64(n)
			shape = append(shape, [2]float64{c[0] + c[2]*math.Cos(ang), c[1] + c[2]*math.Sin(ang)})
		}
	case a.has("ellipse"):
		c := a.floats("ellipse", nil)
		if len(c) != 4 {
			a.fail("ellipse", "[x, y, rx, ry]")
		}
		n := int(a.num("seg", 16))
		for k := 0; k < n; k++ {
			ang := 2 * math.Pi * float64(k) / float64(n)
			shape = append(shape, [2]float64{c[0] + c[2]*math.Cos(ang), c[1] + c[3]*math.Sin(ang)})
		}
	case a.has("rect"):
		r := a.floats("rect", nil)
		if len(r) != 4 {
			a.fail("rect", "[x0, y0, x1, y1]")
		}
		shape = [][2]float64{{r[0], r[1]}, {r[2], r[1]}, {r[2], r[3]}, {r[0], r[3]}}
	default:
		for _, p := range a.rows("polygon") {
			if len(p) != 2 {
				a.fail("polygon", "points [x, y]")
			}
			shape = append(shape, [2]float64{p[0], p[1]})
		}
	}
	if len(shape) < 3 {
		a.fail("polygon", "a shape of at least three points")
	}
	var area float64
	for i := range shape {
		j := (i + 1) % len(shape)
		area += shape[i][0]*shape[j][1] - shape[j][0]*shape[i][1]
	}
	if area < 0 {
		for i, j := 0, len(shape)-1; i < j; i, j = i+1, j-1 {
			shape[i], shape[j] = shape[j], shape[i]
		}
	}
	pieces := convexPieces(shape)
	part := -1
	if name := a.str("part", ""); name != "" {
		part = b.part(name, a.str("zone", "hull"))
	}
	slot := a.str("slot", "")
	facing := a.num("facing", .12)
	// the bounds of the shape: a face wholly outside them is not touched, which is nearly every face of a big surface
	sx0, sx1, sy0, sy1 := math.Inf(1), math.Inf(-1), math.Inf(1), math.Inf(-1)
	for _, p := range shape {
		sx0, sx1, sy0, sy1 = math.Min(sx0, p[0]), math.Max(sx1, p[0]), math.Min(sy0, p[1]), math.Max(sy1, p[1])
	}
	for si, fs := range b.solids {
		if !targets[b.parts[b.grpOfSolid[si]][0]] {
			continue
		}
		out := make([]poly, 0, len(fs)+len(fs)/4) // the list is about as long as the faces: no growing by doubling
		changed := false
		for _, f := range fs {
			if !targets[b.parts[f.Grp][0]] || sign*f.N[w] < facing {
				out = append(out, f)
				continue
			}
			fx0, fx1, fy0, fy1 := math.Inf(1), math.Inf(-1), math.Inf(1), math.Inf(-1)
			for _, p := range f.P {
				fx0, fx1, fy0, fy1 = math.Min(fx0, p[u]), math.Max(fx1, p[u]), math.Min(fy0, p[v]), math.Max(fy1, p[v])
			}
			if fx1 < sx0-eps || fx0 > sx1+eps || fy1 < sy0-eps || fy0 > sy1+eps {
				out = append(out, f)
				continue
			}
			rest := []poly{f}
			for _, piece := range pieces {
				var still []poly
				for _, g := range rest {
					inner := &g
					var outer []poly
					for k := 0; k < len(piece); k++ {
						x0, y0 := piece[k][0], piece[k][1]
						x1, y1 := piece[(k+1)%len(piece)][0], piece[(k+1)%len(piece)][1]
						ex, ey := x1-x0, y1-y0
						l := math.Hypot(ex, ey)
						if l == 0 {
							l = 1
						}
						dist := make([]float64, len(inner.P))
						lo, hi := math.Inf(1), math.Inf(-1)
						for i, p := range inner.P {
							dist[i] = (ex*(p[v]-y0) - ey*(p[u]-x0)) / l
							lo, hi = math.Min(lo, dist[i]), math.Max(hi, dist[i])
						}
						if lo >= -eps {
							continue
						}
						if hi <= eps {
							inner = nil
							break
						}
						front, back := split(*inner, dist)
						if back != nil {
							outer = append(outer, *back)
						}
						inner = front
						if inner == nil {
							break
						}
					}
					if inner == nil {
						still = append(still, g)
						continue
					}
					changed = true
					c := *inner
					if part >= 0 {
						c.Part = part
					}
					c.Slot = slot
					c.N = f.N
					out = append(out, c)
					still = append(still, outer...)
				}
				rest = still
			}
			out = append(out, rest...)
		}
		if changed {
			b.solids[si] = merge(out)
		}
	}
}
