# .m3b version 1 (experimental)

The compiled form of a `.mud3d` model: what a package ships. Not part of the package standard.
It grew from the measuring format of the Studio's prototype (a JSON head, then 16-bit arrays),
with a version, a length and a checksum added, and the tree kept in its preorder form, which a
reader can check without being led round in circles.

All numbers are little-endian. `u8`, `u16`, `u32` unsigned; `i16`, `i32` two's complement.

## Header (20 bytes)

| Offset | Bytes | |
|---|---|---|
| 0 | 8 | `89 4D 33 42 0D 0A 1A 0A` (`"\137M3B\r\n\26\n"` in Lua) |
| 8 | u16 | version, 1. A reader refuses any other |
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
