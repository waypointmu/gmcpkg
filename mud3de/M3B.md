# .m3b: the shipped 3D model

A `.m3b` is one file that holds a 3D model in every form a client can use:

- the **recipe**, the `.mud3de` itself (live 3D: GPU, the Go depth-buffer renderer, cell rendering in terminals);
- a **mesh** baked from it (the tessellated polygons, quantised), for a client that has no engine to tessellate the recipe
  and still wants any angle: a Lua or JS script, with or without WebGL;
- **views** baked from it, compiled vector art (`.mudart`, document 14 of the standard), for a client without 3D
  (Mudlet and the like), or a terminal showing the model as character art;
- a **thumbnail** (PNG), the **maps** a planet or star recipe names, and a **manifest** that says what is where.

A package source holds a `<name>.mud3de` and, beside it, `<name>.views/` (made by the Studio's `model_bake_svg` and
`model_pack_m3b`). `gmcpkg` packs both into `<name>.m3b`; the recipe and the views folder are not shipped separately.
Reference code: package `m3b` (`Write`, `Parse`, `File.Check`); every error starts `m3b:`.

The earlier compiled-faces binary that had this extension is gone, and nothing reads it. This is version 1 of the
format, minor 0. The format is built to grow: see **Versions** for how an older reader and a newer file (or the other
way round) stay readable to each other.

## Layout

All numbers are little-endian.

| bytes | |
|---|---|
| 8 | magic `89 4D 33 45 0D 0A 1A 0A` (`\x89M3E\r\n\x1a\n`) |
| 2 | version, 1: the container's **major** version (a reader refuses any other) |
| 2 | flags, 0 today: the low byte is required, the high byte advisory (see **Versions**) |
| 4 | manifest length |
| 4 | CRC-32 (IEEE) of the manifest |
| n | manifest, UTF-8 JSON |
| … | section data, each section at `offset` from here |
| 32 | SHA-256 of every byte before it |

## Manifest

```json
{ "format": "m3b", "version": 1, "minor": 0, "requires": [], "optional": ["recipe.mud3de.v1", "views.mudart.v1"],
  "render": {"3d": {"api": 1}, "mesh": {"api": 1}, "mudart": {"api": 1}},
  "styles": {"recipe": {"version": 1}, "mesh": {"version": 1, "levels": [0], "encoding": "quant16-v1"}, "views": {"version": 1, "count": 4},
             "text": {"alt": true, "thumbnail": true}},
  "name": "dderidex", "title": "…", "alt": "text for a client that shows no picture",
  "kind": "solid", "faction": "karath", "size_m": 1300, "view": [38, 26],
  "zones": ["bridge", "hull", …], "palettes": ["karath", …], "slots": ["hull", …],
  "levels": [{"level": 0, "faces": 310}, …],
  "bake": {"tool": "…", "level": 2, "size": 800, "simplify": 0.9, "shades": 5, "source_sha256": "…"},
  "sections": [ … ] }
```

`kind` is `solid`, `planet` or `star`. `zones` are the names damage can address; `palettes` the factions' colours;
`view` the heading and elevation the model is first shown from. `bake.source_sha256` is the hash of the recipe the views
were made from: when it differs from the recipe's own hash the views are stale. A section:

```json
{ "kind": "view", "version": 1, "optional": true, "name": "side", "type": "application/vnd.waypointmu.mudart+json", "codec": "zlib",
  "offset": 4439, "length": 33182, "raw": 183512, "sha256": "…",
  "heading": 90, "elevation": 0, "palette": "", "width": 800, "height": 600, "locked": false }
```

`length` is the bytes stored, `raw` the bytes once read, `sha256` is of those. `codec` (the section's encoding) is empty
(as is) or `zlib`. `version` is the version of the kind's own format (absent is 1). `optional` says a reader that does
not understand the section (its kind, its version or its codec) may skip it; when it is false such a reader refuses
the file.
Kinds: `recipe` (one, `application/vnd.waypointmu.mud3de+json`; a file made for readers of the mesh alone may hold none), `view` (`…mudart+json`), `mesh` (the baked
polygons of one level of detail, `application/vnd.waypointmu.mud3de-mesh`: see **The mesh section**), `thumbnail`
(`image/png`), `map` (`name` is the path the recipe names; `image/webp`, `png` or `jpeg`). Pictures are stored as they are.
A view's `heading` is the engine's azimuth (0 sees the model from ahead, 90 from starboard), `elevation` 90 is from
above, `palette` is "" for the model's own, `width` and `height` are the drawing's units, and `locked` means it was drawn
by hand and a rebake must not replace it.

## Reading, by what the client can do

1. **Draws 3D**: read the recipe, tessellate it (`mud3de.Parse`, `Tessellate`), draw it. Planets and stars need their maps.
2. **A script with no engine, mesh**: read the mesh (`File.Mesh(level)`), put the positions back and draw the triangles
   with the slot colours of the palette wanted; level 0 only without WebGL.
3. **Draws vector art, no 3D**: ask for the view nearest the heading, elevation and palette wanted (`File.Nearest`),
   and draw its `.mudart` as any compiled art. A zone is a layer tagged `zone:<name>`: damage recolours or hides it.
4. **Terminal**: the same view through the art's own character grids (`cells`), or the recipe by cell rendering.
5. **Neither**: show `alt` and, if the client can, the thumbnail.

## Versions

The format will change: better views, new ways to draw, new encodings. Two numbers and two lists say what a reader
must know. Nothing below needs a new reader to be installed for an old file, and an old reader never misreads a new one:
it reads it, or it refuses it by name.

**Major** is the `version` in the header (and the manifest, which must agree). It changes only when the fixed header,
the magic, the manifest's framing or the hash scheme change. A reader refuses a major it does not know:
`m3b: container version 2; this reader knows version 1`.

**Minor** is `minor` in the manifest (absent is 0). It goes up when something is *added* that an older reader can
safely ignore: a manifest field, a section kind, a feature, a render technique. A reader accepts any minor and ignores
every manifest or section field it does not know. Nothing is ever removed or changed in meaning inside a major: that is
a new major.

**Features** are names a file lists. `requires` is what a reader must understand to read the file at all; `optional`
is what it may ignore. A reader that meets a name in `requires` it does not know refuses with
`m3b: needs feature "x" (added in m3b 1.2)`; a name may be written `name@1.2` so that a reader which has never heard of
it can still say when it appeared. A feature goes in `requires` only if a reader that ignored it would misread what it
does read (the sections are all compressed a new way; a field changed its meaning). A feature about one way of showing
the model goes in `optional`, because a client that does not draw that way just does not use it. The writer in this
repository puts everything in `optional` and `requires` is empty. Registry (a name is never reused):

| feature | scope | since | |
|---|---|---|---|
| `recipe.mud3de.v1` | technique | 1.0 | the recipe section is a `.mud3de`, format 1 |
| `views.mudart.v1` | technique | 1.0 | baked views are compiled mudart (document 14) |
| `section.thumbnail` | container | 1.0 | a PNG thumbnail section |
| `maps.webp` | technique | 1.0 | a planet's or star's maps as WebP |
| `planet.recipe`, `star.recipe` | technique | 1.0 | the recipe is a body drawn per pixel |
| `bake.shades` | technique | 1.0 | views traced in bands of light |
| `mesh.baked` | technique | 1.0 | a baked triangle mesh section (`quant16-v1`), for a client that cannot tessellate a recipe |
| `sdf` | technique | planned | a signed-distance form of the model |
| `lod-streaming` | technique | planned | levels of detail as sections fetched one at a time |
| `compressed.zstd` | container | planned | zstd as a section codec |

A `planned` name is reserved: no reader implements it, so a file that lists it in `requires` is refused by every
reader today, by name.

**Sections** carry their own `kind`, `version`, `codec`, `optional` and `sha256`. A reader skips a section it does not
understand when `optional` is true and refuses the file when it is false. A skipped section is not an error: `Check`
passes over it, and `Nearest` and the other lookups never return it. A rewriter keeps every section's stored bytes as
they are, the skipped ones too, and every manifest or section field it does not know, so editing a new file with an old
tool loses nothing. Only one recipe the reader understands may be present; one it does not understand may sit beside
it as an optional section (a later format of the same model).

**Header flags** are 16 bits. The low byte is *required*: a reader that does not implement a bit set there refuses
(`m3b: needs header flag 0x0001 (body-zstd)`). The high byte is *advisory*: a reader ignores a bit it does not know. No
bit is set today. Reserved: `0x0001` every section's bytes are zstd (required), `0x0002` the sections are encrypted
(required), `0x0100` a signature section follows (advisory), `0x0200` the manifest carries a lookup index for views
(advisory). A bit that changes how any section is read is required; one that only adds something to look at is advisory.

**Render hints** are `render`, one entry per technique: `{"3d": {"api": 1}, "mudart": {"api": 1}}`. `api` is the lowest
renderer interface version that can show it (`RENDER_API_VERSION` in wp-mudart-render, and its equivalent in the
engine; `m3b.RenderAPI` is 1 here). A client whose renderer is older does not use the technique and goes down the
ladder. A file with no hints gets the ones its sections imply. Techniques are open: a file may declare `sdf` and a
reader that cannot draw it just lists it.

**The ladder** is advisory, and `Plan` (below) applies it: a client takes the first way it can do, and the file never
forces one.

1. `3d-gpu`: the recipe on a GPU, at up to level 3 (`3d` with the client's GPU renderer version);
2. `3d-go`: the recipe with the software depth-buffer renderer, up to level 3;
3. `mesh`: the baked mesh drawn by a script (Lua or JS): level 0 only without WebGL, up to level 3 with it;
4. `cells`: terminal cells, from the recipe when the client can, else the mesh, else a baked view;
5. `mudart`: the baked view nearest the heading, elevation and palette wanted;
6. `alt`: `alt` and, if the client can, the thumbnail.

Our own clients (the GUI, the TUI) have the Go engine and draw the recipe: they never use the mesh. The mesh is for
clients with no engine (Mudlet and the like) and for cairn-js without WebGL. `File.Rungs(host)` returns, for the
renderer versions a client has, the rungs it can use for the file, best first.

What changes what:

| change | bumps |
|---|---|
| a new optional field, section kind, feature or technique | minor |
| a required feature or section a reader must know (still inside the layout) | minor, listed in `requires` or not `optional` |
| the header layout, magic, manifest framing or hash scheme | major |
| a different meaning for an existing field | major |

## Choosing how to draw

A client must be able to choose how to draw a file from the **fixed header and the manifest alone**, before it opens a
section and without checking the file's hash: it can read the first `20 + manifest length` bytes of a file it is
fetching and decide what else to fetch. The manifest says, in `kind` (`solid`, `planet`, `star`), `styles`, `requires`,
`optional` and `render`:

```json
"styles": { "recipe": {"version": 1, "maps": 4},
            "mesh":   {"version": 1, "levels": [0, 2], "encoding": "quant16-v1"},
            "views":  {"version": 1, "count": 4},
            "text":   {"alt": true, "thumbnail": true} }
```

`recipe` is the `.mud3de` (a planet's or a star's too, with the number of maps it names), `mesh` the baked polygons with
the levels it holds, `views` the baked vector art with how many, `text` what a client with no pictures has. A style that is
absent is not in the file. A file without `styles` (made before they were stated) has them worked out from its section list.

`m3b.PlanFromHeader(r io.Reader, caps Caps) (Plan, error)` reads only the header and the manifest from `r`, checks the
version, the flags and the manifest's checksum, and returns the plan; `File.Plan(caps)` and `Manifest.Plan(caps)` do the
same for a file or manifest already read. The client says what it can do:

```go
Caps{ Recipe3D: true, RecipeLevel: 3,   // it has the engine; highest level of detail it draws the recipe at (0 to 3)
      Mesh: true, MeshLevel: 0,         // it draws baked meshes; highest level: 0 without WebGL, 3 with it
      Views: true, Text: true,          // baked vector art; text
      RenderAPI: map[string]int{"3d": 1, "mesh": 1, "mudart": 1}, // renderer interface per technique (nil: the current one)
      Understands: nil }                // the features it knows by name (nil: this package's registry)
```

and gets a `Plan`: `Ways`, in order of preference, each `{style, version, level, count}`, and `Unusable`, a reason for
every style the client could draw but this file does not allow, each naming what is missing and when the format added it
(`{style, feature, since, why}`). An error comes back only when nothing at all can be shown, not even text; the plan still
carries the reasons. The rules:

1. The order is `recipe` (3D from the recipe), `mesh`, `views`, `text`. `text` is last and is offered when the client can
   show text and the file has alt text or a thumbnail.
2. A feature in `requires` the client does not understand shuts every picture style: each gets the reason
   (`needs the feature "x" (added in m3b 1.2)`), and `text` remains. This is the only thing `requires` does to a plan.
3. A style whose `version` is higher than the client's, or a mesh whose `encoding` it does not know, is unusable with that reason.
4. A style whose technique needs a renderer interface newer than the client's (`render.<technique>.api`, techniques `3d`
   for the recipe, `mesh`, `mudart` for the views) is unusable, naming the api.
5. `recipe` is used at `min(client level, 3)`. `mesh` is used at the highest level the file holds that is no higher than
   the client's `MeshLevel`; if the file holds none that low it is unusable (a client with no WebGL cannot draw level 2).
   A planet or a star has no mesh.
6. A style the client does not draw at all is not listed as unusable.

Example, a solid holding a level 0 mesh and 4 views, for a script with WebGL (`Caps{Mesh: true, MeshLevel: 3, Views: true, Text: true}`):

```json
{"kind": "solid", "ways": [{"style": "mesh", "version": 1, "level": 0}, {"style": "views", "version": 1, "level": 0, "count": 4},
                           {"style": "text", "version": 1, "level": 0}], "unusable": []}
```

## The mesh section

A section of kind `mesh` (feature `mesh.baked`, optional, never in `requires`) holds the model's tessellation at one
level of detail, so a client that has no engine can draw the model from any angle: a Lua or JS script, a terminal
without ours. Our own clients, which have the Go engine, draw the recipe and never use it. A file may hold a mesh per
level (up to 4); the packer writes level 0 by default for a solid, and a flag leaves it out. In a package source the flags sit in the
model's `<name>.views/views.json`, named as the Studio's `model_pack_m3b` options are: `"noMesh": true` leaves the mesh
out, `"meshLevel": 2` picks the level (0 to 3), `"noNormals": true` stores no normals. A planet or a star has none:
the renderer draws it from its recipe, per pixel, and the views and maps are its other forms. Decals stay out of the mesh in
this version (they are in the baked views); lights are in it.

The section's descriptor in the manifest says what it is, so a reader can choose before it opens it:

```json
{ "kind": "mesh", "name": "level-0", "type": "application/vnd.waypointmu.mud3de-mesh", "version": 1, "optional": true,
  "codec": "zlib", "offset": 91000, "length": 9000, "raw": 20000, "sha256": "…",
  "mesh": { "encoding": "quant16-v1", "recipe_sha256": "…", "tessellator": "gmcpkg mud3de tessellator 1", "level": 0,
            "vertices": 1750, "triangles": 1600, "index_bits": 16, "normals": true, "crease_deg": 46, "glows": 38,
            "bounds": [-12.1, -5, -4.4, 12.1, 5, 4.4] } }
```

`recipe_sha256` is the SHA-256 of the recipe the polygons came from; `File.Check` refuses a mesh whose hash is not the
file's recipe's (the mesh is stale), and a file with no recipe is only checked against itself. `tessellator` names the
tessellator that made them. `bounds` is the box (min x, y, z, then max x, y, z) the positions are quantised in. The
`encoding` is `quant16-v1`; a later layout has a new name, and a reader that does not know the name skips the section
(optional) so the file stays readable.

The section data (after `codec`, raw or `zlib`) is little-endian and holds, in order, each array padded with zeros to a
multiple of 4 bytes:

| | |
|---|---|
| 4 | `n`, the length of the table that follows |
| n | the table, UTF-8 JSON (below), then padding |
| 6 × V | positions: for each vertex x, y, z as int16 `q`; position = `min + (q + 32768) × (max − min) / 65535` along each axis, `min` and `max` from `bounds`; a position is within one step, `(max − min) / 65535`, of the Go float tessellator's |
| V | slot: for each vertex an uint8 index into the manifest's `slots` |
| V | zone: for each vertex an uint8 index into the manifest's `zones` |
| 3 × V | normals, when `normals` is true: x, y, z as int8, n = q / 127 (renormalise); omitted otherwise, and a client shades with `crease_deg` (the angle above which two faces are a crease) |
| 6 × T or 12 × T | indices: T triangles of 3 vertex indexes each, uint16 when `index_bits` is 16, uint32 when it is 32 (more than 65535 vertices) |

`V` is `vertices` and `T` is `triangles`. A vertex is a corner of the tessellator's polygons: it is repeated where the
slot, zone or smooth normal differs. Polygons are fans from their first corner. The table is:

```json
{ "ramps": { "": {"hull": [[r,g,b], [r,g,b], [r,g,b], [r,g,b]], …}, "karath": {…} },
  "colours": { "karath": {"window": [r,g,b]} },
  "glows": [ {"at": [x, y, z], "r": 0.4, "colour": "@window", "dir": [-1, 0, 0], "zone": 3} ] }
```

`ramps[palette][slot]` is the slot's highlight, mid, shadow and line colours in a palette (`""` is the model's own; the
others are the manifest's `palettes`). A light's `colour` is `#rrggbb` or `@name`, a named colour looked up in
`colours[palette]` (then in `colours[""]`); `zone` is an index into the manifest's `zones` or -1, so damage can put it
out. The manifest's `zones` and `slots` are the lists the indexes name: the same lists the views and the damage tags use.

A reader refuses (`m3b: …`) a mesh whose data length is not what the counts make, whose indexes or slot or zone
numbers point outside the arrays and lists, whose table is not JSON, or two meshes of one level; it never allocates more
than the limits below before it has checked the lengths.

## Limits

16 MiB a file, 256 KiB manifest, 8 MiB a section as read, 256 sections, 64 views, 64 maps, 4 meshes, 256 lights in a mesh, 64 names each in `requires`
and `optional` (80 bytes a name), 16 techniques in `render`. A reader refuses a file whose hash, manifest checksum,
section bounds, version, required flags or required features are wrong or unknown, or that has a required section or
codec it does not know, with no more than the limits above allocated first; a file never causes anything but an error.

## Baked views

`model_bake_svg` renders the model with the depth-buffer renderer's id buffer, then for each damage zone traces the
regions of each colour slot and each of 5 bands of light into closed polygons with holes (corner-exact, then simplified
by Douglas-Peucker within `simplify` units). The SVG has a dark `backing` silhouette under the shapes, one group per
zone (`<g id="zone" data-zone="zone">`, paths classed by slot and `l0`..`l4`), `outline` over them, and `lights`. A view
written by hand can carry the line `<!-- locked -->`, which keeps a rebake from replacing it. The Studio compiles each SVG
with the art compiler into the `.mudart` the file stores.
