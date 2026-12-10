// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

package mud3de

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Colour is red, green and blue.
type Colour [3]uint8

// Ramp is a colour slot: highlight, mid, shadow and the colour of its lines.
type Ramp [4]Colour

func parseColour(s string) (Colour, error) {
	s = strings.TrimPrefix(s, "#")
	if len(s) != 6 {
		return Colour{}, fmt.Errorf("%q is not a colour like #aabbcc", s)
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return Colour{}, fmt.Errorf("%q is not a colour like #aabbcc", s)
	}
	return Colour{uint8(v >> 16), uint8(v >> 8), uint8(v)}, nil
}

func parseRamp(l []string) (r Ramp, err error) {
	if len(l) != 4 {
		return r, fmt.Errorf("a colour slot has four colours: highlight, mid, shadow and line")
	}
	for i, s := range l {
		if r[i], err = parseColour(s); err != nil {
			return r, err
		}
	}
	return r, nil
}

// Palette is one faction's colours: a ramp for each slot, and single colours (the glows) by name.
type Palette struct {
	Ramps   map[string]Ramp
	Colours map[string]Colour
}

//go:embed palettes.json
var paletteJSON []byte

var factions = func() map[string]*Palette {
	var raw map[string]map[string]json.RawMessage
	if err := json.Unmarshal(paletteJSON, &raw); err != nil {
		panic(err)
	}
	out := map[string]*Palette{}
	for f, m := range raw {
		p := &Palette{Ramps: map[string]Ramp{}, Colours: map[string]Colour{}}
		for k, v := range m {
			var l []string
			var s string
			switch {
			case json.Unmarshal(v, &l) == nil:
				r, err := parseRamp(l)
				if err != nil {
					panic(err)
				}
				p.Ramps[k] = r
			case json.Unmarshal(v, &s) == nil:
				c, err := parseColour(s)
				if err != nil {
					panic(err)
				}
				p.Colours[k] = c
			}
		}
		out[f] = p
	}
	return out
}()

// Factions lists the faction palettes a model can wear.
func Factions() []string {
	var out []string
	for k := range factions {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}
