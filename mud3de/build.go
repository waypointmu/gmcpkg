// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
)

const eps = 0.02

// poly is a convex polygon of a solid. Part is the piece drawn (a mark painted on a part is a piece of its own),
// Grp the part it was made as, which decides its smoothing.
type poly struct {
	P    []vec
	N    vec
	Part int
	Grp  int
	Slot string
}

type glowRec struct {
	at, dir vec
	r       float64
	colour  string
	part    int
}

type builder struct {
	parts      [][2]string
	crease     map[int]float64
	solids     [][]poly
	grpOfSolid []int // the part each solid was made as
	glows      []glowRec
	grpOf      []int32
}

func (b *builder) part(name, zone string) int {
	for i, p := range b.parts {
		if p[0] == name && p[1] == zone {
			return i
		}
	}
	b.parts = append(b.parts, [2]string{name, zone})
	return len(b.parts) - 1
}

// Tessellate makes the polygons of a model at a level of detail, 0 (far) to 3 (nearest).
func (d *Doc) Tessellate(level int) (m *Mesh, err error) {
	defer guard(&err)
	if d.Kind == "planet" || d.Kind == "star" {
		bad("a " + d.Kind + " has no polygons: a renderer draws it per pixel from its recipe (Doc.Body)")
	}
	if level < 0 || level >= Levels {
		bad(fmt.Sprintf("the level of detail is 0 to %d, not %d", Levels-1, level))
	}
	b := &builder{crease: map[int]float64{}}
	b.build(d, level)
	return b.finalise(d, level), nil
}

func (b *builder) build(d *Doc, lod int) {
	defs := map[string]Part{}
	for _, p := range d.Parts {
		if solidOps[p.Op] && (args{p.args, ""}).boolean("def") {
			defs[p.Name] = p
		}
	}
	var marks []map[string]any
	for _, p := range d.Parts {
		a := args{p.args, fmt.Sprintf("%s %q", p.Op, p.Name)}
		switch {
		case p.Op == "decal":
			marks = append(marks, decalOps(p, a, lod)...)
			continue
		case p.Op == "paint":
			o := map[string]any{}
			for k, v := range p.args {
				o[k] = v
			}
			if _, ok := o["part"]; !ok {
				o["part"] = p.Name
			}
			if _, ok := o["zone"]; !ok {
				o["zone"] = p.Zone
			}
			if _, ok := o["slot"]; !ok {
				o["slot"] = p.Slot
			}
			marks = append(marks, o)
			if a.boolean("m") {
				marks = append(marks, mirroredPaint(o))
			}
			continue
		case p.Op == "glow":
			at := a.vec3("at", vec{})
			dir := a.vec3("dir", vec{-1, 0, 0})
			col := a.str("color", "#ffffff")
			r := a.num("r", 1)
			signs := []float64{1}
			if a.boolean("m") {
				signs = []float64{1, -1}
			}
			for _, s := range signs {
				name, zone := p.Name, p.Zone
				if s < 0 {
					name, zone = name+"_p", strings.ReplaceAll(zone, "starboard", "port")
				}
				b.glows = append(b.glows, glowRec{at: vec{at[0], at[1] * s, at[2]}, dir: vec{dir[0], dir[1] * s, dir[2]}, r: r, colour: col, part: b.part(name, zone)})
			}
			continue
		case a.boolean("def"):
			continue
		case p.Op == "inst":
			of := a.str("of", "")
			src, ok := defs[of]
			if !ok {
				bad(fmt.Sprintf("inst %q: %q is not a primitive marked \"def\": true", p.Name, of))
			}
			sa := args{src.args, fmt.Sprintf("%s %q", src.Op, src.Name)}
			base := tess(src.Op, sa, lod)
			slot := p.Slot
			if slot == "" {
				slot = src.Slot
			}
			for _, t := range a.rows("at") {
				if len(t) < 3 {
					a.fail("at", "placements [x, y, z, turn, scale]")
				}
				rz, sc := 0.0, 1.0
				if len(t) > 3 {
					rz = t[3]
				}
				if len(t) > 4 {
					sc = t[4]
				}
				b.solid(xform(base, &vec{t[0], t[1], t[2]}, rz, sc, false), b.part(p.Name, p.Zone), slot)
			}
			continue
		}
		type copyOf struct {
			ang float64
			mir bool
		}
		copies := []copyOf{{}}
		around := a.floats("around", nil)
		if len(around) > 0 {
			copies = nil
			for _, ang := range around {
				copies = append(copies, copyOf{ang, false})
			}
		}
		if a.boolean("m") {
			n := len(copies)
			for i := 0; i < n; i++ {
				copies = append(copies, copyOf{copies[i].ang, true})
			}
		}
		base := tess(p.Op, a, lod)
		for i, c := range copies {
			polys := base
			if c.ang != 0 || c.mir {
				polys = xform(base, nil, c.ang, 1, c.mir)
			}
			nm, zn := p.Name, p.Zone
			if c.mir {
				nm, zn = strings.ReplaceAll(nm, "starboard", "port"), strings.ReplaceAll(zn, "starboard", "port")
			}
			if len(copies) > 1 && !c.mir && len(around) > 0 {
				nm += fmt.Sprint(i + 1)
			}
			pid := b.part(nm, zn)
			if a.has("sm") {
				b.crease[pid] = a.num("sm", 46)
			}
			b.solid(polys, pid, p.Slot)
		}
	}
	for _, o := range marks {
		b.paint(args{o, "paint " + fmt.Sprint(o["part"])})
	}
}

// xform scales, mirrors (across y), turns about z and moves a set of polygons, and turns their normals outward.
func xform(polys [][]vec, at *vec, rotz, scale float64, mirror bool) [][]vec {
	c, s := math.Cos(rotz*math.Pi/180), math.Sin(rotz*math.Pi/180)
	var t vec
	if at != nil {
		t = *at
	}
	out := make([][]vec, len(polys))
	for i, poly := range polys {
		q := make([]vec, len(poly))
		for j, p := range poly {
			x, y, z := p[0]*scale, p[1]*scale, p[2]*scale
			if mirror {
				y = -y
			}
			q[j] = vec{x*c - y*s + t[0], x*s + y*c + t[1], z + t[2]}
		}
		out[i] = q
	}
	return outward(out)
}

func (b *builder) solid(polys [][]vec, part int, slot string) {
	fs := make([]poly, len(polys))
	for i, p := range polys {
		fs[i] = poly{P: p, N: newell(p).unit(), Part: part, Grp: part, Slot: slot}
	}
	b.solids = append(b.solids, merge(fs))
	b.grpOfSolid = append(b.grpOfSolid, part)
}

func round3(x float64) float64 { return math.Round(x*1000) / 1000 }

// merge joins neighbouring coplanar polygons of one piece into larger convex ones.
func merge(faces []poly) []poly {
	if len(faces) < 2 {
		return faces
	}
	type gk struct {
		grp, part     int
		slot          string
		nx, ny, nz, d float64
	}
	keys := make([]gk, len(faces))
	idx := make([]int, len(faces))
	for i, f := range faces {
		keys[i] = gk{f.Grp, f.Part, f.Slot, round3(f.N[0]), round3(f.N[1]), round3(f.N[2]), math.Round(f.N.dot(f.P[0])*10) / 10}
		idx[i] = i
	}
	cmpKey := func(a, b gk) int {
		return cmp.Or(cmp.Compare(a.grp, b.grp), cmp.Compare(a.part, b.part), cmp.Compare(a.slot, b.slot),
			cmp.Compare(a.nx, b.nx), cmp.Compare(a.ny, b.ny), cmp.Compare(a.nz, b.nz), cmp.Compare(a.d, b.d))
	}
	slices.SortStableFunc(idx, func(a, b int) int { return cmpKey(keys[a], keys[b]) })
	out := make([]poly, 0, len(faces))
	for lo := 0; lo < len(idx); {
		hi := lo + 1
		for hi < len(idx) && cmpKey(keys[idx[lo]], keys[idx[hi]]) == 0 {
			hi++
		}
		if hi-lo == 1 {
			out = append(out, faces[idx[lo]])
			lo = hi
			continue
		}
		fs := make([]poly, 0, hi-lo)
		for _, i := range idx[lo:hi] {
			fs = append(fs, faces[i])
		}
		out = append(out, mergeGroup(fs)...)
		lo = hi
	}
	return out
}

func mergeGroup(fs []poly) []poly {
	type ref struct{ f, i int }
	type ek struct{ a, b [3]int32 }
	for changed := true; changed && len(fs) > 1; {
		changed = false
		edges := make(map[ek]ref, 4*len(fs))
		seq := make([]ek, 0, 4*len(fs))
		for fi, f := range fs {
			for i := range f.P {
				k := ek{key(f.P[i]), key(f.P[(i+1)%len(f.P)])}
				if _, ok := edges[k]; !ok {
					seq = append(seq, k)
				}
				edges[k] = ref{fi, i}
			}
		}
		dead := map[int]bool{}
		for _, k := range seq {
			r := edges[k]
			o, ok := edges[ek{k.b, k.a}]
			if !ok || dead[r.f] || dead[o.f] || o.f == r.f {
				continue
			}
			A, B := fs[r.f], fs[o.f]
			m := len(B.P)
			p := make([]vec, 0, len(A.P)+m-2)
			p = append(p, A.P[:r.i+1]...)
			for q := 0; q < m-2; q++ {
				p = append(p, B.P[(o.i+2+q)%m])
			}
			p = append(p, A.P[r.i+1:]...)
			if len(p) > 24 || !convexPoly(p, A.N) {
				continue
			}
			A.P = p
			fs[r.f] = A
			dead[r.f], dead[o.f] = true, true
			fs[o.f] = poly{}
			changed = true
		}
		kept := fs[:0:0]
		for _, f := range fs {
			if f.P != nil {
				kept = append(kept, f)
			}
		}
		fs = kept
	}
	return fs
}

func convexPoly(p []vec, n vec) bool {
	for i := range p {
		a, b, c := p[(i-1+len(p))%len(p)], p[i], p[(i+1)%len(p)]
		e1, e2 := b.sub(a).unit(), c.sub(b).unit()
		if e1.cross(e2).dot(n) < -2e-3 {
			return false
		}
	}
	seen := map[[3]int32]bool{}
	for _, q := range p {
		seen[key(q)] = true
	}
	return len(seen) == len(p)
}
