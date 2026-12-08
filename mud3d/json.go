// SPDX-License-Identifier: GPL-3.0-or-later

package mud3d

// A small strict JSON reader (RFC 8259) for model files. A model is mostly long lists of numbers,
// which are kept as []float64, and the order of an object's keys matters (the colour slots).

import (
	"errors"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// maxDepth is far past what a model nests (3).
const maxDepth = 32

var errJSON = errors.New("mud3d: not JSON")

type object struct {
	keys []string
	m    map[string]any
}

type jsonReader struct {
	b []byte
	i int
}

// readJSON reads one value: nil, bool, float64, string, []float64 (a list of numbers only, or an
// empty list), []any, or *object.
func readJSON(b []byte) (any, error) {
	r := &jsonReader{b: b}
	r.space()
	v, err := r.value(0)
	if err != nil {
		return nil, err
	}
	r.space()
	if r.i != len(r.b) {
		return nil, errJSON
	}
	return v, nil
}

func (r *jsonReader) space() {
	for r.i < len(r.b) {
		switch r.b[r.i] {
		case ' ', '\t', '\n', '\r':
			r.i++
		default:
			return
		}
	}
}

func (r *jsonReader) peek() byte {
	if r.i < len(r.b) {
		return r.b[r.i]
	}
	return 0
}

func (r *jsonReader) word(w string, v any) (any, error) {
	if len(r.b)-r.i < len(w) || string(r.b[r.i:r.i+len(w)]) != w {
		return nil, errJSON
	}
	r.i += len(w)
	return v, nil
}

func (r *jsonReader) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, errJSON
	}
	switch c := r.peek(); {
	case c == '{':
		return r.object(depth)
	case c == '[':
		return r.list(depth)
	case c == '"':
		return r.string()
	case c == 't':
		return r.word("true", true)
	case c == 'f':
		return r.word("false", false)
	case c == 'n':
		return r.word("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return r.number()
	}
	return nil, errJSON
}

func (r *jsonReader) digits() int {
	n := 0
	for r.i < len(r.b) && r.b[r.i] >= '0' && r.b[r.i] <= '9' {
		r.i++
		n++
	}
	return n
}

func (r *jsonReader) number() (float64, error) {
	start := r.i
	neg := r.peek() == '-'
	if neg {
		r.i++
	}
	first := r.i
	n := r.digits()
	if n == 0 || (n > 1 && r.b[first] == '0') {
		return 0, errJSON
	}
	whole := true
	if r.peek() == '.' {
		r.i++
		whole = false
		if r.digits() == 0 {
			return 0, errJSON
		}
	}
	if c := r.peek(); c == 'e' || c == 'E' {
		r.i++
		whole = false
		if c := r.peek(); c == '+' || c == '-' {
			r.i++
		}
		if r.digits() == 0 {
			return 0, errJSON
		}
	}
	if whole && n <= 15 { // nearly every number in a model
		var v int64
		for _, d := range r.b[first:r.i] {
			v = v*10 + int64(d-'0')
		}
		if neg {
			return -float64(v), nil
		}
		return float64(v), nil
	}
	// out of range gives an infinity, which every check refuses
	v, _ := strconv.ParseFloat(string(r.b[start:r.i]), 64)
	return v, nil
}

func (r *jsonReader) hex4() (rune, bool) {
	if len(r.b)-r.i < 4 {
		return 0, false
	}
	v, err := strconv.ParseUint(string(r.b[r.i:r.i+4]), 16, 32)
	if err != nil {
		return 0, false
	}
	r.i += 4
	return rune(v), true
}

func (r *jsonReader) string() (string, error) {
	r.i++ // "
	start := r.i
	for r.i < len(r.b) {
		c := r.b[r.i]
		if c == '"' {
			s := string(r.b[start:r.i])
			r.i++
			return s, nil
		}
		if c == '\\' {
			break
		}
		if c < 0x20 {
			return "", errJSON
		}
		r.i++
	}
	out := append([]byte(nil), r.b[start:r.i]...)
	for r.i < len(r.b) {
		c := r.b[r.i]
		r.i++
		switch {
		case c == '"':
			return string(out), nil
		case c < 0x20:
			return "", errJSON
		case c != '\\':
			out = append(out, c)
			continue
		}
		e := r.peek()
		r.i++
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			u, ok := r.hex4()
			if !ok {
				return "", errJSON
			}
			if utf16.IsSurrogate(u) {
				save := r.i
				pair := utf8.RuneError
				if len(r.b)-r.i >= 6 && r.b[r.i] == '\\' && r.b[r.i+1] == 'u' {
					r.i += 2
					if lo, ok := r.hex4(); ok {
						pair = utf16.DecodeRune(u, lo)
					}
				}
				if pair == utf8.RuneError {
					r.i = save
				}
				u = pair
			}
			out = utf8.AppendRune(out, u)
		default:
			return "", errJSON
		}
	}
	return "", errJSON
}

func (r *jsonReader) list(depth int) (any, error) {
	r.i++ // [
	r.space()
	nums := []float64{}
	var other []any // set once something that is not a number turns up
	if r.peek() == ']' {
		r.i++
		return nums, nil
	}
	for {
		if c := r.peek(); other == nil && (c == '-' || (c >= '0' && c <= '9')) {
			v, err := r.number()
			if err != nil {
				return nil, err
			}
			nums = append(nums, v)
		} else {
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if other == nil {
				other = make([]any, len(nums), len(nums)+8)
				for i, n := range nums {
					other[i] = n
				}
			}
			other = append(other, v)
		}
		r.space()
		switch r.peek() {
		case ',':
			r.i++
			r.space()
		case ']':
			r.i++
			if other != nil {
				return other, nil
			}
			return nums, nil
		default:
			return nil, errJSON
		}
	}
}

func (r *jsonReader) object(depth int) (*object, error) {
	r.i++ // {
	r.space()
	o := &object{m: map[string]any{}}
	if r.peek() == '}' {
		r.i++
		return o, nil
	}
	for {
		if r.peek() != '"' {
			return nil, errJSON
		}
		k, err := r.string()
		if err != nil {
			return nil, err
		}
		r.space()
		if r.peek() != ':' {
			return nil, errJSON
		}
		r.i++
		r.space()
		v, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if _, ok := o.m[k]; !ok {
			o.keys = append(o.keys, k)
		}
		o.m[k] = v
		r.space()
		switch r.peek() {
		case ',':
			r.i++
			r.space()
		case '}':
			r.i++
			return o, nil
		default:
			return nil, errJSON
		}
	}
}
