> **Superseded for shipping.** A package no longer compiles `.mud3d` into a binary `.m3b`: `.mud3d` models ship as they
> are (checked when packed), and `.m3b` is the container of `mud3de/M3B.md`. The compiled-faces code in this package
> (`Encode`, `Decode`, `Convert`) is kept only because the engine's loader and its tests still use it.

# .m3b versions 1 and 2 (experimental)

The compiled form of a `.mud3d` model: what a package ships. Not part of the package standard.
It grew from the measuring format of the Studio's prototype (a JSON head, then 16-bit arrays),
with a version, a length and a checksum added, and the tree kept in its preorder form, which a
reader can check without being led round in circles.

All numbers are little-endian. `u8`, `u16`, `u32` unsigned; `i16`, `i32` two's complement.

## Header (20 bytes)

| Offset | Bytes | |
|---|---|---|
| 0 | 8 | `89 4D 33 42 0D 0A 1A 0A` (`"\137M3B\r\n\26\n"` in Lua) |
| 8 | u16 | version, 1 or 2 (below). A reader of version 1 only refuses a version 2 file |
| 10 | u16 | flags: 1 = vertices are i32 (else i16). A reader refuses any other bit |
| 12 | u32 | length of the body (the file's size less 20) |
| 16 | u32 | CRC-32 (IEEE) of the body. Finds damage, not tampering (the package's signature does that). A reader for which it is dear may skip it |

## Body

`u32 n`, then `n` bytes of JSON (UTF-8), the **head**, then the arrays.

### The head

One object. Colours are `"#rrggbb"`. Lists are used where order matters.

| Key | Value |
|---|---|
| `name`, `title` | strings, at most 64 and 200 bytes |
| `q` | number 1 to 10000: vertices are divided by it |
| `radius` | optional; absent or 0: the length of the largest absolute x, y and z as a vector |
| `line_width` | optional, 0 to 10; absent or 0: 0.8 |
| `size_m` | optional: the real longest dimension, metres |
| `view` | `[heading, elevation]` suggested |
| `faction` | optional: the model's own palette (one of `palettes`) |
| `halo` | optional: `[radius, colour]`; the model is a globe |
| `slots` | 1 to 64 of `[name, highlight, mid, shadow, lines]` |
| `zones` | 1 to 512 damage zone names, strictly ascending (byte order) |
| `palettes` | optional, at most 16, ascending by name: `[name, [[entry, value], ...]]`; a value is a colour, `"@name"` (a colour of the palette in use) or four colours (replacing the slot of that name) |
| `glows` | optional, at most 512: `[radius, colour or "@name"]` |
| `counts` | `[vertices, normals, faces, corners, nodes]` |

Keys a reader does not know are ignored. An optional list that is empty may be absent.

### The arrays

In this order, with no gaps, and nothing after. With the counts `nv, nn, nf, nc, nt`:

| Array | Type | Length | |
|---|---|---|---|
| vertex x, then y, then z | i16 (flag 1: i32) | nv each | integers within +-10,000,000; divide by `q` |
| normal x, then y, then z | i16 | nn each | thousandths, within +-2000 |
| face corners `k` | u8 | nf | 0 to 64; 0 is a glow |
| face slot | u16 | nf | index into `slots`; for a glow, into `glows` |
| face zone | u16 | nf | index into `zones` |
| face normal | u16 | nf | |
| corner vertex | u16 | nc | each face takes the next `max(k, 1)`; their sum is `nc` |
| corner edge code | i16 | nc | -(nn+9) to nn; 0 for a glow |
| node items | i16 | nt | faces this node holds, or -1-n for a dividing plane of normal n |
| node children | u8 | nt | 1 a front child, plus 2 a back child |

All indices count from 0.

**The tree** is in preorder: after a node comes its whole front subtree, then its back subtree.
Faces are in the tree's order: a node's `items` faces are the next ones. A node with items >= 0 and
children takes its first face's normal as its plane (if that face is not a glow); a node without a
plane draws its back child, itself, then its front child. A file is refused unless every node but
the first is someone's child, every promised child is there, and the nodes hold exactly `nf` faces.

Edge codes: 0 no line; n > 0 outline only when the neighbour (normal n-1) faces away; -2 faint
panel line; -3 painted outline; -10-n a crease that becomes an outline when normal n faces away.

## Limits (both forms)

1 MiB a file; 20,000 vertices; 12,000 normals and faces; 100,000 corners; 64 sides a face; 24,000
tree nodes; 512 zones and glows; 64 slots and palette entries; 16 palettes; slot, palette and
entry names `^[a-z_][a-z0-9_]*$`, zone names `^[A-Za-z0-9_.-]+$`, all at most 64 bytes. Counts are
checked against the file's size before anything is made that long. Every index is in range, or the
file is refused.

## What the source has that the compiled form does not

Part names (only their damage zones are kept) and `art_view`. The `.mud3d` stays the project's
source.

## In a package

`gmcpkg pack` compiles every `<name>.mud3d` to `<name>.m3b` and ships that instead. A host asked
for a `<name>.mud3d` that is not there loads `<name>.m3b`.

## Version 2: kinds and sections

Version 1 is the faceted model: ships and stations, drawn from faces. Version 2 adds **base art types**, which draw
from a few parameters instead of facets. A model is version 2 when its source says `"mud3d": 2` and a compiled model is
version 2 when its header does. Everything above is unchanged and still version 1: a model that uses nothing here is
written as before, byte for byte. A reader of version 1 only (cairn's, at the time of writing) refuses a version 2
file cleanly with "not a version 1 model", and never draws it wrong.

The head gains:

| Key | Value |
|---|---|
| `kind` | optional: `solid` (the default), `globe`, `vortex`, `field` or `sprite`: what the model mainly is. A tool may use it; a drawing reader draws every section it finds |
| `globe`, `vortex`, `field`, `sprite` | the sections (below). A model may have several (a planet is a globe with a ring; a ship is faces and sprites) and faces too: a reader draws globe, vortex, field, sprite in that order, then the faces over them |
| `shading` | optional `{smooth, crease}`: `smooth` is `"all"` or a list of zone names; faces in those zones are shaded smoothly, as a rounded surface (below). Default: flat faces |

In version 2 the counts `[vertices, normals, faces, corners, nodes]` and the list of `zones` may be 0 when the model has
a section that draws: such a model has no faces at all. A version 2 model with no section must still have faces.

### The globe

A ball drawn from a grid of colours. A ball of facets is as coarse as its facets and costs about 70 bytes a facet; a
grid is small, and a reader can sample it per pixel, so the ball is smooth at any size and can be turned.

| Key | Value |
|---|---|
| `r` | radius, model units, over 0 |
| `squash` | optional 0 to 0.5: how much shorter the polar axis is; default 0 |
| `tilt` | optional -90 to 90 degrees: the axis leans toward the viewer's right at heading 0; default 0 |
| `rings`, `seg` | cells from pole to pole (1 to 128) and round the equator (1 to 256) |
| `cells` | `rings * seg` bytes, row by row from the north pole, longitude 0 to 360 degrees left to right, each a **slot number** (index into `slots`), raw deflate, then base64. Exactly that many bytes are inflated; more or fewer refuses the file |
| `smooth` | optional 0 to 1; default 0.6: 0 draws each cell one flat colour, 1 lets neighbouring cells run into each other |
| `warp` | optional 0 to 1; default 0: how far, in cells, the edges between cells are made to wander, so they do not run in straight lines |
| `limb` | optional 0 to 1; default 0.6: how much the edge of the ball darkens |
| `light` | optional `[azimuth, elevation]` degrees: where the light is, in the model's world. Absent: from the viewer's upper left |
| `unlit` | optional `true`: the ball is lit all over and has no shadow side, as a star is; the light's direction is not used. Default `false` |
| `corona` | optional `{slot, size, strength}`: a glow round the ball in the colours of the slot, reaching `size` radii (over 1) from the centre, `strength` 0 to 1 bright at the edge |
| `clouds` | optional `{slot, rings, seg, cells}`: a second grid; each byte is how much (0 to 255) of the slot's colour covers that place |
| `ring` | optional `{inner, outer, slot, bands}`: a flat ring in the equator, `inner` and `outer` in radii of the ball (1 to 20, outer past inner); `bands` is optional base64, 1 to 64 bytes from the inner edge outward, how much of the slot's colour covers each |

A palette recolours a globe as it does a solid (a palette entry replaces the colours of a slot). The globe is lit and
shaded by the reader, from the slot's highlight, mid and shadow colours. The model's `halo` still rings its edge. A
globe is drawn first and the model's faces over it; a ring is the globe's own and passes behind and in front of the
ball as it should. A model may be a globe and have faces too (a star with a beam).

### Smooth shading

A model of faces is drawn with each face one flat shade. `shading` lets rounded parts (a saucer, a nacelle, a dome) shade
smoothly. A reader gives each corner of a face in a smooth zone the average normal of the faces of that zone that meet at
the corner's vertex and lie within `crease` degrees (1 to 180, default 50) of the face's own normal, and lets the shade run across the
face from those. Panel lines and creases of a smooth face are not drawn; its silhouette is. Edges sharper than `crease` stay sharp.
A reader that does not do smooth shading draws flat faces, which is a version 1 look and always correct.

### The vortex

A disc of swirling light, drawn per pixel: a wormhole, an accretion disc, a spiral nebula, an ion storm. The disc lies in
the model's horizontal plane (a view from above, elevation 90, faces it).

| Key | Value |
|---|---|
| `r` | radius, model units, over 0 |
| `tilt` | optional -90 to 90: leans the disc's axis toward the viewer's right at heading 0; default 0 |
| `arms` | optional 0 to 12; default 2 |
| `twist` | optional -30 to 30: radians of winding from the centre to the rim; default 0 |
| `falloff` | optional 0.2 to 8: how fast it fades toward the rim; default 1.5 |
| `funnel` | optional 0 to 1: 0 a flat disc, 1 a deep cone, the centre sinking away from the viewer and darkening; default 0 |
| `contrast` | optional 0 to 1: how much the arms differ from the gaps; default 0.6 |
| `phase` | optional degrees the arms are turned; default 0 |
| `ramp` | 2 to 16 stops `[at, slot]`, `at` 0 (centre) to 1 (rim), strictly increasing: the colour over the radius, from the slots' colours |
| `core` | optional `{slot, size, strength}`: a bright heart, `size` a fraction of the radius |
| `ring` | optional `{slot, at, width, strength, zone}`: a thin ring at `at` (fraction of the radius, 0 to 1.5): the shockwave of something entering. Shown only when the view names its `zone` (as it names a damage zone); no `zone`: always |
| `flash` | optional `{slot, strength, zone}`: a flash over the disc, shown the same way |

The `zone` names of the ring and the flash are the vortex's states: they are in the model's `zones`, so a view's damage
list reaches them. A palette recolours a vortex as it does a solid.

### The field

Many small rocks (debris, mines) placed from a seed in a volume, each drawn as a lumpy shaded blob, far to near. A belt of 300
rocks is under a kilobyte.

| Key | Value |
|---|---|
| `shape` | `ring` (a flat belt), `sphere` (a ball) or `box` (a cube) |
| `count` | 1 to 4096 |
| `seed` | optional integer, 0 to 2^31; default 1: the same field is the same everywhere |
| `r` | outer radius (ring, sphere) or half-side (box), over 0 |
| `inner` | optional 0 to 0.99: a ring's inner edge as a fraction of `r`; default 0.5 |
| `thickness` | optional 0 to 1: a ring's or box's height as a fraction of `r`; default 0.1 |
| `size` | `[least, greatest]` instance size, model units (small rocks are commoner) |
| `lumpy` | optional 0 to 1: how irregular the outlines are; default 0.5 |
| `slots` | 1 to 16 slot names; an instance takes one by chance |

A reader places instance `i` from `seed` and `i` alone; two readers draw the same belt only as far as they follow the same
placement, so a field is for atmosphere, not for finding a particular rock.

### The sprite

A small bitmap drawn facing the viewer at the model's centre: a marker, a buoy, a flare, the frames of an explosion.

| Key | Value |
|---|---|
| `w`, `h` | 1 to 128 |
| `frames` | optional 1 to 32; default 1 |
| `size` | the picture's width in model units |
| `cells` | `w * h * frames` bytes, frame after frame, each pixel a slot number or 255 (clear); raw deflate, base64 |
| `zones` | `frames - 1` names (required when `frames` is over 1): a view that names the zone shows that frame (the first named wins); otherwise frame 0 |

Each pixel takes the slot's middle colour. The picture is not lit or smoothed.
