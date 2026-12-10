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
format.

## Layout

All numbers are little-endian.

| bytes | |
|---|---|
| 8 | magic `89 4D 33 45 0D 0A 1A 0A` (`\x89M3E\r\n\x1a\n`) |
| 2 | version, 1 |
| 2 | flags, 0 (a reader refuses any other value) |
| 4 | manifest length |
| 4 | CRC-32 (IEEE) of the manifest |
| n | manifest, UTF-8 JSON |
| … | section data, each section at `offset` from here |
| 32 | SHA-256 of every byte before it |

## Manifest

```json
{ "format": "m3b", "version": 1, "name": "dderidex", "title": "…", "alt": "text for a client that shows no picture",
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
{ "kind": "view", "name": "side", "type": "application/vnd.waypointmu.mudart+json", "codec": "zlib",
  "offset": 4439, "length": 33182, "raw": 183512, "sha256": "…",
  "heading": 90, "elevation": 0, "palette": "", "width": 800, "height": 600, "locked": false }
```

`length` is the bytes stored, `raw` the bytes once read, `sha256` is of those. `codec` is empty (as is) or `zlib`.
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

## Limits

16 MiB a file, 256 KiB manifest, 8 MiB a section as read, 256 sections, 64 views, 64 maps. A reader refuses a file whose
hash, manifest checksum, section bounds, codec, hashes of sections or version is wrong, with no more than the limits
above allocated first; a file never causes anything but an error.

## Baked views

`model_bake_svg` renders the model with the depth-buffer renderer's id buffer, then for each damage zone traces the
regions of each colour slot and each of 5 bands of light into closed polygons with holes (corner-exact, then simplified
by Douglas-Peucker within `simplify` units). The SVG has a dark `backing` silhouette under the shapes, one group per
zone (`<g id="zone" data-zone="zone">`, paths classed by slot and `l0`..`l4`), `outline` over them, and `lights`. A view
written by hand can carry the line `<!-- locked -->`, which keeps a rebake from replacing it. The Studio compiles each SVG
with the art compiler into the `.mudart` the file stores.
