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
| `globe` | the globe section (below) |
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
