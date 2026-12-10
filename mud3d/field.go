package mud3d

// The field: many small rocks (or debris, or mines) scattered by a seed in a volume: a belt, a cloud, a box. A belt of
// two hundred rocks is a few hundred bytes, because the reader places them from the seed and draws each as a lumpy
// shaded blob (FORMAT.md, "The field").

const (
	MaxFieldCount = 4096
	MaxFieldSlots = 16
)

// Field scatters Count instances in a volume of the given Shape: "ring" (a flat belt, Inner to 1 of Radius, Thickness
// of Radius high), "sphere" (a ball of Radius) or "box" (a cube of half-side Radius, Thickness of it high). Each
// instance takes a size between Size[0] and Size[1] and the next of Slots in turn by chance. Lumpy 0..1 makes the
// outlines irregular.
type Field struct {
	Shape     string
	Count     int
	Seed      uint32
	Radius    float64
	Inner     float64
	Thickness float64
	Size      [2]float64
	Lumpy     float64
	Slots     []uint16
}

var fieldShapes = []string{"ring", "sphere", "box"}

func parseField(v any, names []string) *Field {
	o, _ := v.(*object)
	if o == nil {
		bad("bad field")
	}
	f := &Field{Radius: number(o.m["r"], 0.001, maxCoord, "bad field")}
	shape, _ := o.m["shape"].(string)
	ok := false
	for _, s := range fieldShapes {
		ok = ok || s == shape
	}
	if !ok {
		bad("bad field")
	}
	f.Shape = shape
	f.Count = integer(number(o.m["count"], 1, MaxFieldCount, "bad field"), 1, MaxFieldCount, "bad field")
	f.Seed = uint32(integer(opt(o, "seed", 0, 1<<31, 1, "bad field"), 0, 1<<31, "bad field"))
	f.Inner = opt(o, "inner", 0, 0.99, 0.5, "bad field")
	f.Thickness = opt(o, "thickness", 0, 1, 0.1, "bad field")
	f.Lumpy = opt(o, "lumpy", 0, 1, 0.5, "bad field")
	if listLen(o.m["size"], 2, 2, "bad field") != 2 {
		bad("bad field")
	}
	f.Size = [2]float64{number(at(o.m["size"], 0), 0.001, maxCoord, "bad field"), number(at(o.m["size"], 1), 0.001, maxCoord, "bad field")}
	if f.Size[1] < f.Size[0] {
		bad("bad field")
	}
	n := listLen(o.m["slots"], 1, MaxFieldSlots, "bad field")
	for i := range n {
		f.Slots = append(f.Slots, slotNumber(names, at(o.m["slots"], i), "bad field"))
	}
	return f
}

func fieldHead(f *Field, names []string) map[string]any {
	var slots []string
	for _, s := range f.Slots {
		slots = append(slots, names[s])
	}
	return map[string]any{"shape": f.Shape, "count": f.Count, "seed": f.Seed, "r": round(f.Radius), "inner": round(f.Inner),
		"thickness": round(f.Thickness), "lumpy": round(f.Lumpy), "size": []float64{round(f.Size[0]), round(f.Size[1])}, "slots": slots}
}

func checkField(m *Model) bool {
	f := m.Field
	if f == nil {
		return true
	}
	if f.Count < 1 || f.Count > MaxFieldCount || !(f.Radius > 0) || len(f.Slots) < 1 || len(f.Slots) > MaxFieldSlots || f.Size[1] < f.Size[0] {
		return false
	}
	for _, s := range f.Slots {
		if int(s) >= len(m.Slots) {
			return false
		}
	}
	for _, s := range fieldShapes {
		if s == f.Shape {
			return true
		}
	}
	return false
}
