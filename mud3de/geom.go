// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import "math"

// Vector helpers and the curves and solids every primitive is made from. This is a port of the prototype expander
// (mud3de.py) and of the v1 compiler's solids; it makes polygons only. There is no draw order, no hidden-face
// removal and no stored edge data: a depth buffer needs none of them.

type vec [3]float64

func (a vec) add(b vec) vec     { return vec{a[0] + b[0], a[1] + b[1], a[2] + b[2]} }
func (a vec) sub(b vec) vec     { return vec{a[0] - b[0], a[1] - b[1], a[2] - b[2]} }
func (a vec) mul(s float64) vec { return vec{a[0] * s, a[1] * s, a[2] * s} }
func (a vec) dot(b vec) float64 { return a[0]*b[0] + a[1]*b[1] + a[2]*b[2] }
func (a vec) cross(b vec) vec {
	return vec{a[1]*b[2] - a[2]*b[1], a[2]*b[0] - a[0]*b[2], a[0]*b[1] - a[1]*b[0]}
}
func (a vec) unit() vec {
	l := math.Sqrt(a.dot(a))
	if l > 1e-12 {
		return vec{a[0] / l, a[1] / l, a[2] / l}
	}
	return vec{}
}

// newell is the area-weighted normal of a polygon (twice its area in length).
func newell(p []vec) vec {
	var x, y, z float64
	for i := range p {
		a, b := p[i], p[(i+1)%len(p)]
		x += (a[1] - b[1]) * (a[2] + b[2])
		y += (a[2] - b[2]) * (a[0] + b[0])
		z += (a[0] - b[0]) * (a[1] + b[1])
	}
	return vec{x, y, z}
}

func bez(p0, p1, p2, p3 []float64, t float64) []float64 {
	u := 1 - t
	out := make([]float64, len(p0))
	for i := range p0 {
		out[i] = u*u*u*p0[i] + 3*u*u*t*p1[i] + 3*u*t*t*p2[i] + t*t*t*p3[i]
	}
	return out
}

// spline is a Catmull-Rom curve through points of any dimension, steps samples per span.
func spline(points [][]float64, steps int, tension float64, closed bool) [][]float64 {
	P, m := points, len(points)
	var out [][]float64
	spans := m - 1
	if closed {
		spans = m
	}
	dim := len(P[0])
	for i := 0; i < spans; i++ {
		p0 := P[i]
		if closed || i > 0 {
			p0 = P[((i-1)%m+m)%m]
		}
		p1, p2 := P[i], P[(i+1)%m]
		p3 := P[(i+1)%m]
		if closed || i+2 < m {
			p3 = P[(i+2)%m]
		}
		c1, c2 := make([]float64, dim), make([]float64, dim)
		for k := 0; k < dim; k++ {
			c1[k] = p1[k] + (p2[k]-p0[k])*tension/3
			c2[k] = p2[k] - (p3[k]-p1[k])*tension/3
		}
		for k := 0; k < steps; k++ {
			out = append(out, bez(p1, c1, c2, p2, float64(k)/float64(steps)))
		}
	}
	if !closed {
		out = append(out, append([]float64(nil), P[m-1]...))
	}
	return out
}

// squircle is the unit cross-section: four bezier quarters with handle k (.5523 an ellipse, .8 boxy).
func squircle(seg int, k float64) [][2]float64 {
	q := max(1, seg/4)
	quad := make([][2]float64, q)
	for j := 0; j < q; j++ {
		b := bez([]float64{1, 0}, []float64{1, k}, []float64{k, 1}, []float64{0, 1}, float64(j)/float64(q))
		quad[j] = [2]float64{b[0], b[1]}
	}
	var out [][2]float64
	for r := 0; r < 4; r++ {
		for _, uv := range quad {
			u, v := uv[0], uv[1]
			for i := 0; i < r; i++ {
				u, v = -v, u
			}
			out = append(out, [2]float64{u, v})
		}
	}
	return out
}

// ringsToFaces joins equal-length loops with quads; unless closed, the end loops are capped.
func ringsToFaces(rings [][]vec, closed bool) [][]vec {
	var faces [][]vec
	n := len(rings[0])
	for k := 0; k+1 < len(rings); k++ {
		a, b := rings[k], rings[k+1]
		for i := 0; i < n; i++ {
			j := (i + 1) % n
			faces = append(faces, []vec{a[i], a[j], b[j], b[i]})
		}
	}
	if !closed {
		first := make([]vec, n)
		for i, p := range rings[0] {
			first[n-1-i] = p
		}
		faces = append(faces, first, append([]vec(nil), rings[len(rings)-1]...))
	}
	return faces
}

func maxAbs(a, b vec) float64 {
	return math.Max(math.Abs(a[0]-b[0]), math.Max(math.Abs(a[1]-b[1]), math.Abs(a[2]-b[2])))
}

// clean drops repeated corners and polygons with no area.
func clean(poly []vec) []vec {
	var out []vec
	for _, p := range poly {
		if len(out) == 0 || maxAbs(p, out[len(out)-1]) > 1e-4 {
			out = append(out, p)
		}
	}
	if len(out) > 1 && maxAbs(out[0], out[len(out)-1]) <= 1e-4 {
		out = out[:len(out)-1]
	}
	if len(out) < 3 {
		return nil
	}
	n := newell(out)
	if math.Sqrt(n.dot(n)) < 1e-5 {
		return nil
	}
	return out
}

func planar(poly []vec) bool {
	if len(poly) == 3 {
		return true
	}
	n := newell(poly).unit()
	for _, p := range poly {
		if math.Abs(n.dot(p.sub(poly[0]))) >= 0.02 {
			return false
		}
	}
	return true
}

func volume(polys [][]vec) float64 {
	var v float64
	for _, p := range polys {
		for i := 1; i+1 < len(p); i++ {
			v += p[0].dot(p[i].cross(p[i+1]))
		}
	}
	return v
}

func reversed(p []vec) []vec {
	out := make([]vec, len(p))
	for i, v := range p {
		out[len(p)-1-i] = v
	}
	return out
}

// outward makes the normals of a closed set of polygons point outward.
func outward(polys [][]vec) [][]vec {
	if volume(polys) < 0 {
		out := make([][]vec, len(polys))
		for i, p := range polys {
			out[i] = reversed(p)
		}
		return out
	}
	return polys
}

// finish drops degenerate faces, cuts the non-planar ones into triangles and turns the normals outward.
func finish(raw [][]vec) [][]vec {
	var polys [][]vec
	for _, f := range raw {
		f = clean(f)
		if f == nil {
			continue
		}
		if planar(f) {
			polys = append(polys, f)
			continue
		}
		var parts [][]vec
		if len(f) == 4 {
			parts = [][]vec{{f[0], f[1], f[2]}, {f[0], f[2], f[3]}}
		} else {
			var c vec
			for _, p := range f {
				c = c.add(p)
			}
			c = c.mul(1 / float64(len(f)))
			for i := range f {
				parts = append(parts, []vec{f[i], f[(i+1)%len(f)], c})
			}
		}
		for _, x := range parts {
			if y := clean(x); y != nil {
				polys = append(polys, y)
			}
		}
	}
	return outward(polys)
}

func frameOf(d vec) (a, b, dd vec) {
	d = d.unit()
	h := vec{0, 0, 1}
	if math.Abs(d[2]) >= .9 {
		h = vec{1, 0, 0}
	}
	a = h.cross(d).unit()
	return a, d.cross(a), d
}

// earclip triangulates a simple 2D polygon into index triples.
func earclip(pts [][2]float64) [][3]int {
	n := len(pts)
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	var area float64
	for i := 0; i < n; i++ {
		area += pts[i][0]*pts[(i+1)%n][1] - pts[(i+1)%n][0]*pts[i][1]
	}
	if area < 0 {
		for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
			idx[i], idx[j] = idx[j], idx[i]
		}
	}
	cr := func(a, b, c [2]float64) float64 { return (b[0]-a[0])*(c[1]-a[1]) - (b[1]-a[1])*(c[0]-a[0]) }
	inside := func(p, a, b, c [2]float64) bool {
		return cr(a, b, p) > -1e-9 && cr(b, c, p) > -1e-9 && cr(c, a, p) > -1e-9
	}
	var tris [][3]int
	for guard := 0; len(idx) > 3 && guard < 10000; guard++ {
		bestQ, bestK := -1.0, -1
		var best [3]int
		for k := range idx {
			i, j, l := idx[(k-1+len(idx))%len(idx)], idx[k], idx[(k+1)%len(idx)]
			a, b, c := pts[i], pts[j], pts[l]
			area2 := cr(a, b, c)
			if area2 <= 1e-9 {
				continue
			}
			bad := false
			for _, q := range idx {
				if q != i && q != j && q != l && inside(pts[q], a, b, c) {
					bad = true
					break
				}
			}
			if bad {
				continue
			}
			longest := math.Max(math.Hypot(a[0]-b[0], a[1]-b[1]), math.Max(math.Hypot(b[0]-c[0], b[1]-c[1]), math.Hypot(c[0]-a[0], c[1]-a[1])))
			q := area2 / (longest*longest + 1e-9)
			if bestK < 0 || q > bestQ {
				bestQ, bestK, best = q, k, [3]int{i, j, l}
			}
		}
		if bestK < 0 {
			break
		}
		tris = append(tris, best)
		idx = append(idx[:bestK], idx[bestK+1:]...)
	}
	if len(idx) == 3 {
		tris = append(tris, [3]int{idx[0], idx[1], idx[2]})
	}
	return tris
}

func interp(table [][2]float64, x float64) float64 {
	if x <= table[0][0] {
		return table[0][1]
	}
	for i := 0; i+1 < len(table); i++ {
		x0, v0, x1, v1 := table[i][0], table[i][1], table[i+1][0], table[i+1][1]
		if x <= x1 {
			d := x1 - x0
			if d == 0 {
				d = 1
			}
			return v0 + (v1-v0)*(x-x0)/d
		}
	}
	return table[len(table)-1][1]
}
