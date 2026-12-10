# .mud3de (enhanced mud3d), experimental

Status: experimental, no part of any package standard. This package reads the file and tessellates it into polygons for a depth-buffer renderer (waypointmu/ui/mud3d). The prototype expander (mud3de.py in the TyphonAccords solution) is the reference the tests are checked against.

The mesh of the D'deridex reference (`../refs3d/*.stl`) is used only to *check* the result. It is not an input of the
format, the expander or the file.

## Idea

Store what a model is made of (primitives with a few numbers each), not its faces. A loader tessellates at a level of
detail, computes normals, edge/outline data and draw order itself. LOD is a tessellation density, not extra models.

## File (version 1, JSON text, one object)

```
{"mud3de":1, "name":"dderidex", "title":"...", "faction":"vael", "size_m":700, "view":[38,26],
 "slots":{...optional own colour slots...}, "parts":[ [op, part, zone, slot, {args}], ... ]}
```

`part` names the piece, `zone` is its damage zone, `slot` its palette slot (names as in v1). Palettes come from the
faction as in v1. Coordinates: x forward, y starboard, z up. Numbers are plain JSON numbers.

On any solid primitive: `m:1` mirror across y (names with "starboard" become "port"), `around:[deg,...]` copies round z,
`sm:<deg>` the part's smoothing/crease angle: edges softer than this draw only as silhouettes, sharper ones as creases.

### Primitives

| op | what it is | main args |
|---|---|---|
| `hull` | smooth sweep of a parametric cross-section along a curved spine | `st`: stations `[x,y,z,w,h,k,twist]` (spine point, half-width, half-height, roundness k .55 ellipse..0.8 box, twist deg); `nose:[front,back]` rounded ends. Station *numbers* are interpolated (Catmull-Rom), not points, so rings never mismatch |
| `shell` | thin lens between an outline curve and a centre (or a hole): wings, saucers, shells, rings | `out`: rim `[x,y,z]` (z = rim height, so a rim can curl), `sym`, `top`/`low` (surfaces at the deepest point, absolute z), `p` edge rolling, `hx` crown shaping along x, `hole` (a ring or window), `sc`, `c` |
| `ell` | superellipsoid on a regular lat/long grid: heads, bulbs, caps, rounded boxes | `at`, `r:[rx,ry,rz]`, `e` (superquadric exponent, 2 ellipsoid, 4 rounded box; or `[length-wise, round]`), `rot:[yaw,pitch,roll]`, `cut:[x0,x1]` flats, `taper:[a,b]` |
| `revolve`, `extrude`, `tube`, `dome` | as in the v1 compiler (kept) | see `../ships/build.py` |
| `inst` | instances of a part marked `def:true` | `of`, `at:[[x,y,z,rotz,scale],...]` |
| `decal` | marks painted on parts: no geometry | `on`, `slot`, `kind`: `rects` (windows), `fan` (ribs), `circles` (pads), `stripe`; `min`: lowest LOD at which it appears |
| `glow` | light point, drawn last | `at`, `r`, `color`, `dir`, `m` |
| `paint` | raw v1 paint op (kept) | |

### Level of detail (tessellation, per tier 0..3: far, mid, near, nearest)

hull spline points per span `1,2,2,3`; cross-section sides scaled `.5,.75,1,1.5`; shell rings `3,4,6,9`;
ellipsoid grid rings x segments `5x10, 7x14, 9x18, 12x24`; decals appear at their `min` tier.

## Planets and stars (`"kind":"planet"` or `"star"`)

A body is not polygons: the file holds a **recipe** and a renderer draws it per pixel on a sphere (an orthographic disc, in radii).
Fields (all optional but the kind): `planet` has `seed`, `tilt`, `incl`, `spin` (degrees), `terrain` {freq, oct, gain, ridge, warp, sea
(-1: no sea), relief, moist}, `water` [deep, shallow], `land`/`land2` (up to 6 `[pos,"#colour"]` stops), `ice`, `clouds`, `atmo`,
`lights`, `bands` (gas giant, up to 8 stops, optional `storm` in degrees), `rings` (in, out, shadow, up to 8 `[pos,"#colour",alpha]`
stops), `lava`, `craters`. `star` has `core`, `edge`, `limb`, `gran`, `spots`, `corona`, `corona_color`, `beam`, `pulse`.
Out-of-range numbers are errors (`mud3de: lava crack width is 0.55; it runs from 0.001 to 0.5`).

**Texture mode (the default at run time).** `"texture":{"albedo":"maps/x.albedo.webp","clouds":..,"lights":..,"height":..}` names
equirectangular pictures (webp, png or jpeg, paths beside the model) that the renderer wraps on the sphere: `u = atan2(y,x)/2π+½`,
`v = asin(z)/π+½`, row 0 at the north. `albedo` is colour (for a star a grey granulation multiplier), `clouds` a cover mask, `lights`
stores `sqrt(emission/4)`, `height` the relief (below the recipe's `sea` is water). A recipe that names no albedo is baked from itself
at open (the recipe stays the source of truth; the same table drives the per-pixel path). Sizes: 1024x512, optionally 2048x1024;
all eighteen worlds in `worlds-e` come to about 1 MB in webp. A painted picture may be named in place of a baked one.

## Prototype expander (`mud3de.py`)

`python3 mud3de.py dderidex.mud3de --lod 0|1|2|3|all`. It tessellates every primitive to polygons (own code, about
350 lines), then hands them to the v1 compiler (`../ships/build.py`) for painting of decals, hidden-face culling, edge
codes, BSP draw order and encoding. That last stage is the expensive and ugly one (see the report): it is reused here only
because the v1 renderer needs it. Derived data (face normals, edge codes, order) is never stored in the `.mud3de`.

## Files

- `dderidex.mud3de` the model (the only file a package would ship)
- `port_dderidex.py` writes it (so the numbers can be read, edited and commented)
- `mud3de.py` the expander
- `dderidex.lodN.mud3d` expanded v1 models (generated; for the Studio's renderer)
- `RESEARCH.md` the research agent's notes

## Results (D'deridex, 2026-12-09)

| | bytes | faces | note |
|---|---|---|---|
| `dderidex.mud3de` | 3,721 | | 16 primitives, 5 decal groups, 5 glows |
| current `../ships/dderidex.mud3d` (v1) | about 375,000 | 5,700 | 14 parts, about 48 ops in its recipe (12.8 KB JSON) |
| expanded LOD 0 | 200,620 | 3,386 (1,186 before draw-order cutting) | |
| expanded LOD 1 | 408,382 | 6,635 (2,584) | |
| expanded LOD 2 | 559,808 | 8,658 (3,749) | the tier compared in `compare-*.png` |
| expanded LOD 3 | over 1,100,000 | over 17,000 | over the v1 limits (1 MiB, 12,000 faces): not loadable in v1 |

The shipped file is about 100 times smaller. The expanded v1 file is not smaller, because the v1 compiler's draw-order
cutting (BSP) multiplies the faces by 2.3 to 2.9 and splits regular grids into irregular triangles; see the report.
`compare-stl-current-mud3de.png`: reference (top), current model (middle), mud3de LOD 2 (bottom).
`compare-head-old-vs-ellipsoid.png`: the bow head, old loft (left) against the ellipsoid (right): 761 irregular faces
became 221 on a regular latitude/longitude grid once the head was separated from the boom by a plane.
`egg.mud3de` is one ellipsoid on its own (convex): 98 faces at LOD 1 and 288 at LOD 3, a regular grid, no splits.
