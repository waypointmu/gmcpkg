// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import (
	"fmt"
	"math"
)

// The levels of detail, far to nearest: tessellation density, never extra models.
var lodTab = struct {
	seg       [4]float64
	sub, ring [4]int
	lat, lon  [4]int
}{
	seg:  [4]float64{0.5, 0.75, 1.0, 1.5},
	sub:  [4]int{1, 2, 2, 3},
	ring: [4]int{3, 4, 6, 9},
	lat:  [4]int{5, 7, 9, 12},
	lon:  [4]int{10, 14, 18, 24},
}

func segFor(a args, lod int, def float64) int {
	return max(8, int(math.RoundToEven(a.num("seg", def)*lodTab.seg[lod]/4.0))*4)
}

func v3(f []float64) vec { return vec{f[0], f[1], f[2]} }

func head3(p []float64) vec { return vec{p[0], p[1], p[2]} }

// tess makes the polygons of one solid primitive at a level of detail.
func tess(op string, a args, lod int) [][]vec {
	switch op {
	case "hull":
		return hullPolys(a, lod)
	case "shell":
		return shellPolys(a, lod)
	case "ell":
		return ellPolys(a, lod)
	case "loft":
		return loftPolys(a, lod)
	case "revolve":
		return revolvePolys(a, segFor(a, lod, 24))
	case "extrude":
		return extrudePolys(a, lod)
	case "tube":
		return tubePolys(a, segFor(a, lod, 12), lod)
	case "dome":
		return domePolys(a)
	}
	panic(refusal(fmt.Sprintf("unknown primitive %q (the primitives are hull, shell, ell, loft, revolve, extrude, tube, dome, inst, decal, glow and paint)", op)))
}

// ---------------------------------------------------------------------------------------------------- hull
func hullPolys(a args, lod int) [][]vec {
	k0 := a.num("k", 0.6)
	rows := a.rows("st")
	if len(rows) < 2 {
		a.fail("st", "a list of at least two stations")
	}
	st := make([][]float64, len(rows))
	for i, s := range rows {
		if len(s) < 5 {
			a.fail("st", "stations of [x, y, z, w, h, k, twist]")
		}
		r := make([]float64, 7)
		copy(r, s)
		if len(s) < 6 {
			r[5] = k0
		}
		st[i] = r
	}
	pts := st
	if len(st) > 2 {
		pts = spline(st, lodTab.sub[lod], a.num("tension", 0.45), false)
	}
	seg := segFor(a, lod, 16)
	up0 := a.vec3("up", vec{0, 0, 1})
	rings := make([][]vec, 0, len(pts)+8)
	sq := make(map[float64][][2]float64)
	for i, p := range pts {
		prev, next := pts[max(i-1, 0)], pts[min(i+1, len(pts)-1)]
		T := head3(next).sub(head3(prev)).unit()
		ref := up0
		if math.Abs(T.dot(up0)) >= 0.97 {
			ref = vec{0, 1, 0}
		}
		L := ref.cross(T).unit()
		U := T.cross(L)
		tw := p[6] * math.Pi / 180
		L2 := L.mul(math.Cos(tw)).add(U.mul(math.Sin(tw)))
		U2 := U.mul(math.Cos(tw)).add(L.mul(-math.Sin(tw)))
		c := head3(p)
		w, h := math.Max(p[3], 0.01), math.Max(p[4], 0.01)
		shape, ok := sq[p[5]]
		if !ok {
			shape = squircle(seg, p[5])
			sq[p[5]] = shape
		}
		ring := make([]vec, len(shape))
		for j, uv := range shape {
			ring[j] = c.add(L2.mul(uv[0] * w)).add(U2.mul(uv[1] * h))
		}
		rings = append(rings, ring)
	}
	nose := a.floats("nose", []float64{0, 0})
	addCap := func(front bool, length float64) {
		r := rings[len(rings)-1]
		i0, i1 := len(pts)-1, len(pts)-2
		if front {
			r = rings[0]
			i0, i1 = 0, 1
		}
		var c vec
		for _, q := range r {
			c = c.add(q)
		}
		c = c.mul(1 / float64(len(r)))
		T := head3(pts[i0]).sub(head3(pts[i1])).unit()
		var rad2 float64
		for _, q := range r {
			d := q.sub(c)
			rad2 = math.Max(rad2, d.dot(d))
		}
		rad := math.Max(math.Sqrt(rad2), 0.01)
		m := 2 + lodTab.sub[lod]
		ext := make([][]vec, 0, m)
		for j := 1; j <= m; j++ {
			t := float64(j) / float64(m)
			sc := math.Sqrt(math.Max(0, 1-t*t))
			ring := make([]vec, len(r))
			for k, q := range r {
				ring[k] = c.add(T.mul(rad * length * t)).add(q.sub(c).mul(sc))
			}
			ext = append(ext, ring)
		}
		if front {
			for i, j := 0, len(ext)-1; i < j; i, j = i+1, j-1 {
				ext[i], ext[j] = ext[j], ext[i]
			}
			rings = append(ext, rings...)
		} else {
			rings = append(rings, ext...)
		}
	}
	if len(nose) > 1 && nose[1] != 0 {
		addCap(false, nose[1])
	}
	if len(nose) > 0 && nose[0] != 0 {
		addCap(true, nose[0])
	}
	return finish(ringsToFaces(rings, false))
}

// ---------------------------------------------------------------------------------------------------- shell
func shellPolys(a args, lod int) [][]vec {
	z0 := a.num("z0", 0)
	toPts := func(k string) [][]float64 {
		rows := a.rows(k)
		out := make([][]float64, len(rows))
		for i, r := range rows {
			if len(r) < 2 {
				a.fail(k, "points [x, y] or [x, y, z]")
			}
			p := []float64{r[0], r[1], z0}
			if len(r) > 2 {
				p[2] = r[2]
			}
			out[i] = p
		}
		return out
	}
	mirror := func(p [][]float64) [][]float64 {
		out := append([][]float64(nil), p...)
		for i := len(p) - 1; i >= 0; i-- {
			if math.Abs(p[i][1]) > 1e-9 {
				out = append(out, []float64{p[i][0], -p[i][1], p[i][2]})
			}
		}
		return out
	}
	out := toPts("out")
	if len(out) < 3 {
		a.fail("out", "a list of at least three points")
	}
	sym := a.boolean("sym")
	if sym {
		out = mirror(out)
	}
	ring3 := spline(out, lodTab.sub[lod], a.num("tension", 0.4), true)
	var mx, my float64
	for _, p := range out {
		mx += p[0]
		my += p[1]
	}
	cxy := a.floats("c", []float64{mx / float64(len(out)), my / float64(len(out))})
	cx, cy := cxy[0], cxy[1]
	sc := a.floats("sc", []float64{1, 1})
	sx, sy := sc[0], sc[1]
	for _, p := range ring3 {
		p[0], p[1] = cx+(p[0]-cx)*sx, cy+(p[1]-cy)*sy
	}
	n := len(ring3)
	var zbar float64
	for _, p := range ring3 {
		zbar += p[2]
	}
	zbar /= float64(n)
	hole := a.has("hole") && a.m["hole"] != nil
	inner := make([][]float64, n)
	if hole {
		h := toPts("hole")
		if sym {
			h = mirror(h)
		}
		in := spline(h, max(1, n/len(h)+1), 0.4, true)
		for i := 0; i < n; i++ {
			inner[i] = in[int(float64(i)*float64(len(in))/float64(n))]
		}
	} else {
		for i := range inner {
			inner[i] = []float64{cx, cy, zbar}
		}
	}
	top := a.num("top", math.NaN())
	if math.IsNaN(top) {
		a.fail("top", "a number")
	}
	low := a.num("low", top)
	p := a.num("p", 2.0)
	var hx [][2]float64
	for _, r := range a.rows("hx") {
		if len(r) != 2 {
			a.fail("hx", "pairs [x, scale]")
		}
		hx = append(hx, [2]float64{r[0], r[1]})
	}
	R := lodTab.ring[lod]
	prof := func(s float64) float64 {
		if hole {
			s = 1 - math.Abs(2*s-1)
		}
		s = math.Min(math.Max(s, 0), 1)
		return math.Pow(1-math.Pow(1-s, p), 1/p)
	}
	var svals []float64
	if hole {
		for k := 0; k <= 2*R; k++ {
			svals = append(svals, 0.5*(1-math.Cos(math.Pi*float64(k)/float64(2*R))))
		}
	} else {
		for k := 0; k <= R; k++ {
			svals = append(svals, 1-math.Cos(math.Pi/2*float64(k)/float64(R)))
		}
	}
	surf := func(zc float64) [][]vec {
		rings := make([][]vec, 0, len(svals))
		for _, s := range svals {
			pr := prof(s)
			r := make([]vec, n)
			for i := 0; i < n; i++ {
				p0, p1 := ring3[i], inner[i]
				x, y := p0[0]+(p1[0]-p0[0])*s, p0[1]+(p1[1]-p0[1])*s
				am := 1.0
				if len(hx) > 0 {
					am = interp(hx, x)
				}
				zr := p0[2] + (p1[2]-p0[2])*s
				r[i] = vec{x, y, zr*(1-pr) + pr*(zbar+(zc-zbar)*am)}
			}
			rings = append(rings, r)
		}
		return rings
	}
	topr, lowr := surf(top), surf(low)
	rings := append([][]vec(nil), topr...)
	for i := len(lowr) - 1; i >= 0; i-- {
		rings = append(rings, lowr[i])
	}
	if hole {
		return finish(ringsToFaces(append(rings, rings[0]), true))
	}
	return finish(ringsToFaces(rings, false))
}

// ---------------------------------------------------------------------------------------------------- ellipsoid
func sgnpow(x, e float64) float64 { return math.Copysign(math.Pow(math.Abs(x), e), x) }

func rotateYPR(p vec, yaw, pitch, roll float64) vec {
	x, y, z := p[0], p[1], p[2]
	rad := math.Pi / 180
	c, s := math.Cos(roll*rad), math.Sin(roll*rad)
	y, z = y*c-z*s, y*s+z*c
	c, s = math.Cos(-pitch*rad), math.Sin(-pitch*rad)
	x, z = x*c+z*s, -x*s+z*c
	c, s = math.Cos(yaw*rad), math.Sin(yaw*rad)
	x, y = x*c-y*s, x*s+y*c
	return vec{x, y, z}
}

func ellPolys(a args, lod int) [][]vec {
	r := a.floats("r", nil)
	if len(r) != 3 {
		a.fail("r", "three radii")
	}
	e1, e2 := 2.0, 2.0
	if a.has("e") {
		switch t := a.m["e"].(type) {
		case float64:
			e1, e2 = t, t
		case []any:
			f := a.floatsOf("e", t)
			if len(f) != 2 {
				a.fail("e", "one number or two")
			}
			e1, e2 = f[0], f[1]
		default:
			a.fail("e", "one number or two")
		}
	}
	if e1 <= 0 || e2 <= 0 {
		a.fail("e", "above zero")
	}
	cut := a.floats("cut", []float64{-1, 1})
	taper := a.floats("taper", []float64{1, 1})
	at := a.vec3("at", vec{})
	rot := a.floats("rot", []float64{0, 0, 0})
	lat, lon := lodTab.lat[lod], lodTab.lon[lod]
	n1, n2 := 2.0/e1, 2.0/e2
	vof := func(xf float64) float64 {
		return math.Asin(math.Max(-1, math.Min(1, math.Copysign(math.Pow(math.Abs(xf), 1/n1), xf))))
	}
	v0, v1 := vof(cut[0]), vof(cut[1])
	rings := make([][]vec, 0, lat+1)
	for i := 0; i <= lat; i++ {
		v := v0 + (v1-v0)*float64(i)/float64(lat)
		xf := sgnpow(math.Sin(v), n1)
		cv := math.Pow(math.Abs(math.Cos(v)), n1)
		t := taper[0] + (taper[1]-taper[0])*(xf+1)/2
		ring := make([]vec, lon)
		for j := 0; j < lon; j++ {
			u := 2 * math.Pi * float64(j) / float64(lon)
			y := r[1] * cv * sgnpow(math.Cos(u), n2) * t
			z := r[2] * cv * sgnpow(math.Sin(u), n2) * t
			ring[j] = at.add(rotateYPR(vec{r[0] * xf, y, z}, rot[0], rot[1], rot[2]))
		}
		rings = append(rings, ring)
	}
	return finish(ringsToFaces(rings, false))
}

// ---------------------------------------------------------------------------------------------------- the v1 solids
func loftPolys(a args, lod int) [][]vec {
	secs := a.rows("sections")
	sub := int(a.num("sub", 3))
	if len(secs) > 2 && sub > 1 {
		secs = spline(secs, max(1, int(math.RoundToEven(float64(sub)*float64(lodTab.sub[lod])/3))), a.num("tension", .5), false)
	}
	shape := squircle(segFor(a, lod, 16), a.num("k", .5523))
	rings := make([][]vec, len(secs))
	for i, s := range secs {
		if len(s) < 5 {
			a.fail("sections", "sections [x, ry, rz, cy, cz]")
		}
		ring := make([]vec, len(shape))
		for j, uv := range shape {
			ring[j] = vec{s[0], s[3] + uv[0]*math.Max(s[1], .01), s[4] + uv[1]*math.Max(s[2], .01)}
		}
		rings[i] = ring
	}
	return finish(ringsToFaces(rings, false))
}

func axisMap(axis string) func(u, v, h float64) vec {
	switch axis {
	case "x":
		return func(u, v, h float64) vec { return vec{h, u, v} }
	case "y":
		return func(u, v, h float64) vec { return vec{v, h, u} }
	}
	return func(u, v, h float64) vec { return vec{u, v, h} }
}

func revolvePolys(a args, seg int) [][]vec {
	c := a.floats("center", nil)
	size := a.floats("size", nil)
	if len(c) != 3 || len(size) != 2 {
		a.fail("center", "a point, with size [a, b]")
	}
	cc := v3(c)
	sa, sb := size[0], size[1]
	m := axisMap(a.str("axis", "z"))
	shape := squircle(seg, a.num("k", .5523))
	prof := a.rows("profile")
	if len(prof) < 2 {
		a.fail("profile", "a list of at least two [radius, height] pairs")
	}
	var marks [][]vec
	for _, want := range a.floats("panel_at", nil) {
		for i := 0; i < len(prof)-1; i++ {
			f0, h0, f1, h1 := prof[i][0], prof[i][1], prof[i+1][0], prof[i+1][1]
			if (f0-want)*(f1-want) < 0 {
				h := h0 + (h1-h0)*(want-f0)/(f1-f0)
				prof = append(prof[:i+1], append([][]float64{{want, h}}, prof[i+1:]...)...)
				i++
				ring := make([]vec, len(shape))
				for j, uv := range shape {
					ring[j] = m(sa*want*uv[0], sb*want*uv[1], h).add(cc)
				}
				marks = append(marks, ring)
			}
		}
	}
	_ = marks // panel lines are drawn from creases and part boundaries now
	rings := make([][]vec, len(prof))
	for i, p := range prof {
		ring := make([]vec, len(shape))
		for j, uv := range shape {
			ring[j] = m(sa*p[0]*uv[0], sb*p[0]*uv[1], p[1]).add(cc)
		}
		rings[i] = ring
	}
	if a.boolean("ring") {
		return finish(ringsToFaces(append(rings, rings[0]), true))
	}
	return finish(ringsToFaces(rings, false))
}

var planeAx = map[byte][3]int{'x': {1, 2, 0}, 'y': {0, 2, 1}, 'z': {0, 1, 2}}

func extrudePolys(a args, lod int) [][]vec {
	rows := a.rows("points")
	if len(rows) < 3 {
		a.fail("points", "a list of at least three points")
	}
	if a.boolean("smooth") {
		sub := int(a.num("sub", 5))
		if a.has("sub") {
			sub = max(1, int(math.RoundToEven(float64(sub)*float64(lodTab.sub[lod])/3)))
		}
		rows = spline(rows, sub, a.num("tension", .42), true)
	}
	pts := make([]vec, len(rows))
	for i, r := range rows {
		pts[i] = v3(r)
	}
	ax := a.str("axis", "z")
	if len(ax) != 1 || planeAx[ax[0]] == [3]int{} && ax != "z" {
		a.fail("axis", "x, y or z")
	}
	uvw := planeAx[ax[0]]
	u, v, w := uvw[0], uvw[1], uvw[2]
	t := a.num("thickness", 2) / 2
	var off vec
	off[w] = t
	top, bot := make([]vec, len(pts)), make([]vec, len(pts))
	flat := make([][2]float64, len(pts))
	for i, p := range pts {
		top[i], bot[i] = p.add(off), p.sub(off)
		flat[i] = [2]float64{p[u], p[v]}
	}
	var faces [][]vec
	tris := earclip(flat)
	for _, tr := range tris {
		faces = append(faces, []vec{top[tr[0]], top[tr[1]], top[tr[2]]}, []vec{bot[tr[2]], bot[tr[1]], bot[tr[0]]})
	}
	var area float64
	for i := range pts {
		j := (i + 1) % len(pts)
		area += pts[i][u]*pts[j][v] - pts[j][u]*pts[i][v]
	}
	for i := range pts {
		j := (i + 1) % len(pts)
		q := []vec{bot[i], bot[j], top[j], top[i]}
		if area <= 0 {
			q = reversed(q)
		}
		faces = append(faces, q)
	}
	var polys [][]vec
	for _, f := range faces {
		if c := clean(f); c != nil {
			polys = append(polys, c)
		}
	}
	return outward(polys)
}

func tubePolys(a args, seg, lod int) [][]vec {
	rows := a.rows("path")
	if len(rows) < 2 {
		a.fail("path", "a list of at least two points")
	}
	path := make([]vec, len(rows))
	for i, r := range rows {
		path[i] = v3(r)
	}
	rad := make([]float64, len(path))
	// the radius is one number or one for each point of the path (the format says both)
	if l, isList := a.m["radius"].([]any); isList {
		f := a.floatsOf("radius", l)
		if len(f) != len(path) {
			a.fail("radius", "one radius, or one for each point of the path")
		}
		copy(rad, f)
	} else {
		r := a.num("radius", math.NaN())
		if math.IsNaN(r) {
			a.fail("radius", "a number")
		}
		for i := range rad {
			rad[i] = r
		}
	}
	closed := a.boolean("closed")
	m := len(path)
	rings := make([][]vec, 0, m+1)
	for i, p := range path {
		var next, prev vec
		if closed {
			next, prev = path[(i+1)%m], path[(i-1+m)%m]
		} else {
			next, prev = path[min(i+1, m-1)], path[max(i-1, 0)]
		}
		fa, fb, _ := frameOf(next.sub(prev))
		ring := make([]vec, seg)
		for k := 0; k < seg; k++ {
			ang := 2 * math.Pi * float64(k) / float64(seg)
			ring[k] = p.add(fa.mul(rad[i] * math.Cos(ang))).add(fb.mul(rad[i] * math.Sin(ang)))
		}
		rings = append(rings, ring)
	}
	if closed {
		rings = append(rings, rings[0])
	}
	return finish(ringsToFaces(rings, closed))
}

func domePolys(a args) [][]vec {
	fa, fb, d := frameOf(a.vec3("dir", vec{0, 0, 1}))
	c := a.vec3("at", vec{})
	r := a.num("r", math.NaN())
	if math.IsNaN(r) {
		a.fail("r", "a number")
	}
	h := a.num("h", r*.7)
	segDef := 8.0
	if r < 3.5 {
		segDef = 6
	}
	seg := int(a.num("seg", segDef))
	ring := func(f, y float64) []vec {
		out := make([]vec, seg)
		for k := 0; k < seg; k++ {
			ang := 2 * math.Pi * float64(k) / float64(seg)
			out[k] = c.add(d.mul(y)).add(fa.mul(r * f * math.Cos(ang))).add(fb.mul(r * f * math.Sin(ang)))
		}
		return out
	}
	return finish(ringsToFaces([][]vec{ring(1, -.25*h), ring(.74, .66*h), ring(.02, h)}, false))
}
