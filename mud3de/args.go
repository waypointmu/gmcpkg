// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import "fmt"

// args reads the arguments of one primitive (a JSON object). A wrong type is an error that names the primitive.
type args struct {
	m    map[string]any
	what string
}

func (a args) has(k string) bool { _, ok := a.m[k]; return ok }

func (a args) fail(k, want string) { panic(refusal(fmt.Sprintf("%s: %q is not %s", a.what, k, want))) }

func (a args) num(k string, def float64) float64 {
	v, ok := a.m[k]
	if !ok || v == nil {
		return def
	}
	f, ok := v.(float64)
	if !ok {
		a.fail(k, "a number")
	}
	return f
}

func (a args) boolean(k string) bool {
	v, ok := a.m[k]
	if !ok || v == nil {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	case float64:
		return t != 0
	}
	a.fail(k, "true or false")
	return false
}

func (a args) str(k, def string) string {
	v, ok := a.m[k]
	if !ok || v == nil {
		return def
	}
	s, ok := v.(string)
	if !ok {
		a.fail(k, "text")
	}
	return s
}

func (a args) list(k string) []any {
	v, ok := a.m[k]
	if !ok || v == nil {
		return nil
	}
	l, ok := v.([]any)
	if !ok {
		a.fail(k, "a list")
	}
	return l
}

func (a args) floats(k string, def []float64) []float64 {
	if !a.has(k) || a.m[k] == nil {
		return def
	}
	return a.floatsOf(k, a.list(k))
}

func (a args) floatsOf(k string, l []any) []float64 {
	out := make([]float64, len(l))
	for i, x := range l {
		f, ok := x.(float64)
		if !ok {
			a.fail(k, "a list of numbers")
		}
		out[i] = f
	}
	return out
}

// rows reads a list of number lists.
func (a args) rows(k string) [][]float64 {
	l := a.list(k)
	out := make([][]float64, len(l))
	for i, x := range l {
		r, ok := x.([]any)
		if !ok {
			a.fail(k, "a list of number lists")
		}
		out[i] = a.floatsOf(k, r)
	}
	return out
}

func (a args) vec3(k string, def vec) vec {
	f := a.floats(k, nil)
	if f == nil {
		return def
	}
	if len(f) != 3 {
		a.fail(k, "three numbers")
	}
	return vec{f[0], f[1], f[2]}
}

func (a args) strings(k string) []string {
	l := a.list(k)
	out := make([]string, len(l))
	for i, x := range l {
		s, ok := x.(string)
		if !ok {
			a.fail(k, "a list of names")
		}
		out[i] = s
	}
	return out
}
