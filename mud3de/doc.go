// SPDX-License-Identifier: LicenseRef-WaypointMU-Proprietary

// Package mud3de reads .mud3de, the enhanced 3D model file (experimental, no part of any package standard), and
// tessellates it into polygons for a depth-buffer renderer.
//
// A .mud3de file holds what a model is made of (primitives with a few numbers each), not its faces: a ship is a few
// kilobytes. A loader tessellates it at a level of detail, 0 (far) to 3 (nearest), and works out normals itself. There
// is no draw order, no hidden-face removal and no stored edge data, because a depth buffer needs none of them.
//
// The format is described in art-space/models/mud3de-proto/README.md of the TyphonAccords solution. Every error
// starts "mud3de:".
package mud3de

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Limits, so a hostile or broken file costs bounded time and memory.
const (
	MaxBytes    = 1 << 20 // the largest file
	MaxParts    = 512     // primitives and marks in one model
	MaxFaces    = 60000   // polygons after tessellation, at any level of detail
	MaxVertices = 120000
	Levels      = 4 // the levels of detail, 0 (far) to 3 (nearest)
)

type refusal string

func (r refusal) Error() string { return "mud3de: " + string(r) }

func guard(err *error) {
	switch v := recover().(type) {
	case nil:
	case refusal:
		*err = v
	default:
		*err = errors.New("mud3de: the model cannot be read")
	}
}

// Part is one entry of a model: a primitive or a mark, with its damage zone and colour slot.
type Part struct {
	Op, Name, Zone, Slot string
	args                 map[string]any
}

// Doc is a parsed .mud3de file, ready to be tessellated.
type Doc struct {
	Version     int
	Kind        string // "solid" (polygons from parts), "planet" or "star" (drawn per pixel from a recipe: see Body)
	Body        *Body  // the recipe of a planet or a star
	Name, Title string
	Faction     string
	SizeM       float64
	View        [2]float64
	Slots       map[string]Ramp // the model's own colours, over the faction's
	Parts       []Part
}

var solidOps = map[string]bool{"hull": true, "shell": true, "ell": true, "loft": true, "revolve": true, "extrude": true, "tube": true, "dome": true}

// Parse reads a .mud3de file.
func Parse(b []byte) (d *Doc, err error) {
	defer guard(&err)
	if len(b) > MaxBytes {
		bad(fmt.Sprintf("the file is %d bytes; the limit is %d", len(b), MaxBytes))
	}
	var raw struct {
		V       *int                `json:"mud3de"`
		Name    string              `json:"name"`
		Title   string              `json:"title"`
		Faction string              `json:"faction"`
		SizeM   float64             `json:"size_m"`
		View    []float64           `json:"view"`
		Slots   map[string][]string `json:"slots"`
		Parts   []json.RawMessage   `json:"parts"`
		Kind    string              `json:"kind"`
		Planet  json.RawMessage     `json:"planet"`
		Star    json.RawMessage     `json:"star"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if e := dec.Decode(&raw); e != nil {
		bad("not a JSON object: " + strings.TrimPrefix(e.Error(), "json: "))
	}
	if raw.V == nil {
		bad(`not a .mud3de file: it has no "mud3de" version`)
	}
	if *raw.V != 1 {
		bad(fmt.Sprintf("this is .mud3de version %d; this reader knows version 1", *raw.V))
	}
	if raw.Name == "" {
		bad(`the model has no "name"`)
	}
	if raw.Kind == "planet" || raw.Kind == "star" {
		d = &Doc{Version: *raw.V, Kind: raw.Kind, Name: raw.Name, Title: raw.Title, SizeM: raw.SizeM, Slots: map[string]Ramp{}}
		if d.Title == "" {
			d.Title = d.Name
		}
		d.View = [2]float64{35, 28}
		if len(raw.View) == 2 {
			d.View = [2]float64{raw.View[0], raw.View[1]}
		}
		rec := raw.Planet
		if raw.Kind == "star" {
			rec = raw.Star
		}
		d.Body = parseBody(raw.Kind, rec, d.Name, d.Title, d.SizeM, d.View)
		return d, nil
	}
	if raw.Kind != "" && raw.Kind != "solid" {
		bad(fmt.Sprintf(`the kind is %q; the kinds are "solid", "planet" and "star"`, raw.Kind))
	}
	if len(raw.Parts) == 0 {
		bad(`the model has no "parts"`)
	}
	if len(raw.Parts) > MaxParts {
		bad(fmt.Sprintf("the model has %d parts; the limit is %d", len(raw.Parts), MaxParts))
	}
	d = &Doc{Version: *raw.V, Kind: "solid", Name: raw.Name, Title: raw.Title, Faction: raw.Faction, SizeM: raw.SizeM, Slots: map[string]Ramp{}}
	if d.Title == "" {
		d.Title = d.Name
	}
	d.View = [2]float64{35, 28}
	if len(raw.View) == 2 {
		d.View = [2]float64{raw.View[0], raw.View[1]}
	}
	for k, v := range raw.Slots {
		r, e := parseRamp(v)
		if e != nil {
			bad(fmt.Sprintf("slot %q: %v", k, e))
		}
		d.Slots[k] = r
	}
	ops := map[string]bool{"decal": true, "glow": true, "inst": true, "paint": true}
	for i, p := range raw.Parts {
		var row []json.RawMessage
		if e := json.Unmarshal(p, &row); e != nil || len(row) < 4 {
			bad(fmt.Sprintf("part %d is not [op, name, zone, slot, {args}]", i+1))
		}
		var pt Part
		for k, dst := range []*string{&pt.Op, &pt.Name, &pt.Zone} {
			if e := json.Unmarshal(row[k], dst); e != nil {
				bad(fmt.Sprintf("part %d: the op, name and zone are text", i+1))
			}
		}
		if string(row[3]) != "null" {
			if e := json.Unmarshal(row[3], &pt.Slot); e != nil {
				bad(fmt.Sprintf("part %d: the slot is text or null", i+1))
			}
		}
		if !solidOps[pt.Op] && !ops[pt.Op] {
			bad(fmt.Sprintf("part %d (%s): unknown primitive %q (the primitives are hull, shell, ell, loft, revolve, extrude, tube, dome, inst, decal, glow and paint)", i+1, pt.Name, pt.Op))
		}
		pt.args = map[string]any{}
		if len(row) > 4 {
			if e := json.Unmarshal(row[4], &pt.args); e != nil || pt.args == nil {
				bad(fmt.Sprintf("part %d (%s): the arguments are not an object", i+1, pt.Name))
			}
		}
		if pt.Name == "" || pt.Zone == "" {
			bad(fmt.Sprintf("part %d has no name or no zone", i+1))
		}
		if solidOps[pt.Op] && pt.Slot == "" {
			bad(fmt.Sprintf("part %d (%s): a solid primitive needs a colour slot", i+1, pt.Name))
		}
		d.Parts = append(d.Parts, pt)
	}
	return d, nil
}

func bad(what string) { panic(refusal(what)) }
