# .m3b: the shipped 3D model

A `.m3b` is one file that holds a 3D model in every form a client can use:

- the **recipe**, the `.mud3de` itself (live 3D: GPU, the Go depth-buffer renderer, cell rendering in terminals);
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
  "render": {"3d": {"api": 1}, "mudart": {"api": 1}}, "name": "dderidex", "title": "…", "alt": "text for a client that shows no picture",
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
Kinds: `recipe` (exactly one, `application/vnd.waypointmu.mud3de+json`), `view` (`…mudart+json`), `thumbnail`
(`image/png`), `map` (`name` is the path the recipe names; `image/webp`, `png` or `jpeg`). Pictures are stored as they are.
A view's `heading` is the engine's azimuth (0 sees the model from ahead, 90 from starboard), `elevation` 90 is from
above, `palette` is "" for the model's own, `width` and `height` are the drawing's units, and `locked` means it was drawn
by hand and a rebake must not replace it.

## Reading, by what the client can do

1. **Draws 3D**: read the recipe, tessellate it (`mud3de.Parse`, `Tessellate`), draw it. Planets and stars need their maps.
2. **Draws vector art, no 3D**: ask for the view nearest the heading, elevation and palette wanted (`File.Nearest`),
   and draw its `.mudart` as any compiled art. A zone is a layer tagged `zone:<name>`: damage recolours or hides it.
3. **Terminal**: the same view through the art's own character grids (`cells`), or the recipe by cell rendering.
4. **Neither**: show `alt` and, if the client can, the thumbnail.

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
| `mesh.baked` | technique | planned | a baked triangle mesh, for a client that cannot tessellate |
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

**The ladder** is advisory: a client takes the first rung it can do, and the file never forces one.

1. `3d-gpu`: the recipe on a GPU (`3d` with the client's GPU renderer version);
2. `3d-go`: the recipe with the software depth-buffer renderer;
3. `cells`: terminal cells, from the recipe when the client can and else from a baked view;
4. `mudart`: the baked view nearest the heading, elevation and palette wanted;
5. `alt`: `alt` and, if the client can, the thumbnail.

`File.Rungs(host)` returns, for the renderer versions a client has, the rungs it can use for the file, best first.

What changes what:

| change | bumps |
|---|---|
| a new optional field, section kind, feature or technique | minor |
| a required feature or section a reader must know (still inside the layout) | minor, listed in `requires` or not `optional` |
| the header layout, magic, manifest framing or hash scheme | major |
| a different meaning for an existing field | major |

## Limits

16 MiB a file, 256 KiB manifest, 8 MiB a section as read, 256 sections, 64 views, 64 maps, 64 names each in `requires`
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
