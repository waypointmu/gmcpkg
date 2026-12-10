package mud3d

// The sprite: a small bitmap of slot numbers, drawn facing the viewer: a distant ship's marker, a buoy, a beam's flare,
// the frames of an explosion (FORMAT.md, "The sprite"). A model with frames shows the first until a view asks for the
// zone of another.

import "slices"

const (
	MaxSpriteSide   = 128
	MaxSpriteFrames = 32
	// SpriteClear is the number of a transparent pixel.
	SpriteClear = 255
)

// Sprite is Frames pictures of W x H pixels one after the other; each pixel is a slot number, or SpriteClear. Size is
// the width of the picture in model units. Zones name frames 1 and on (frame 0 is shown by default).
type Sprite struct {
	W, H, Frames int
	Size         float64
	Cells        []uint8
	Zones        []string
}

func parseSprite(v any, names []string) *Sprite {
	o, _ := v.(*object)
	if o == nil {
		bad("bad sprite")
	}
	s := &Sprite{W: integer(number(o.m["w"], 1, MaxSpriteSide, "bad sprite"), 1, MaxSpriteSide, "bad sprite"),
		H:      integer(number(o.m["h"], 1, MaxSpriteSide, "bad sprite"), 1, MaxSpriteSide, "bad sprite"),
		Frames: integer(opt(o, "frames", 1, MaxSpriteFrames, 1, "bad sprite"), 1, MaxSpriteFrames, "bad sprite"),
		Size:   number(o.m["size"], 0.001, maxCoord, "bad sprite")}
	str, _ := o.m["cells"].(string)
	s.Cells = inflate(str, s.W*s.H*s.Frames, "bad sprite")
	for _, c := range s.Cells {
		if int(c) >= len(names) && c != SpriteClear {
			bad("bad sprite")
		}
	}
	if o.m["zones"] != nil {
		n := listLen(o.m["zones"], 0, MaxSpriteFrames, "bad sprite")
		for i := range n {
			z, _ := at(o.m["zones"], i).(string)
			if !IsName(z) {
				bad("bad sprite")
			}
			s.Zones = append(s.Zones, z)
		}
		if len(s.Zones) != s.Frames-1 {
			bad("bad sprite")
		}
	} else if s.Frames > 1 {
		bad("bad sprite")
	}
	return s
}

func spriteHead(s *Sprite) map[string]any {
	h := map[string]any{"w": s.W, "h": s.H, "frames": s.Frames, "size": round(s.Size), "cells": deflate(s.Cells)}
	if len(s.Zones) > 0 {
		h["zones"] = s.Zones
	}
	return h
}

func checkSprite(m *Model) bool {
	s := m.Sprite
	if s == nil {
		return true
	}
	if s.W < 1 || s.W > MaxSpriteSide || s.H < 1 || s.H > MaxSpriteSide || s.Frames < 1 || s.Frames > MaxSpriteFrames || len(s.Cells) != s.W*s.H*s.Frames || !(s.Size > 0) || len(s.Zones) != s.Frames-1 {
		return false
	}
	for _, c := range s.Cells {
		if int(c) >= len(m.Slots) && c != SpriteClear {
			return false
		}
	}
	for _, z := range s.Zones {
		if _, ok := slices.BinarySearch(m.Zones, z); !ok {
			return false
		}
	}
	return true
}
