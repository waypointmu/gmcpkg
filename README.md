# gmcpkg (private)

Go library and command-line tool for the Generic Mud Client Package Standard (spec: `gmcpkg-std`).

- **Publishing:** keys, root and sole-signer certificates, revocations, key rotation, checking a source folder, building
  and signing `.mudcpk` (and `.wpkz`), static repositories.
- **Host side:** a `Manager` that installs, updates, rolls back and removes packages under one data folder, with
  repositories over HTTPS or a folder, game-offered packages, opened files, settings, permissions and storage. A host
  supplies policy (`Config`) and the interface.
- **Management API:** JSON requests and replies for a client's package window ([docs/client-api.md](docs/client-api.md)).

A host's package manager offers only what fits that installation (`Config.Accepts`, targets, features, capabilities,
languages). An authoring tool can also open any package as a project (`Manager.OpenProject`, `gmcpkg open`), which
installs nothing.

A Mudlet package file travels in a `.mudcpk` like any other file, under an entry of `lang` `mpackage` with a `mudlet`
target; the host decides what to do with it. This module neither makes nor edits `.mpackage` files.

Parity with WaypointMU's current package system is tracked in [docs/parity.md](docs/parity.md).

## Rule for everything here

One developer must be able to publish alone: an offline root key grants a *sole signer* certificate to an everyday
key (spec part V, section 4A). Nothing may require a second person, a scanner, a log or witnesses. Adding people
later must not change the package format.

## Use

The repository root is the Go package a host imports (`github.com/waypointmu/gmcpkg`); `cmd/gmcpkg` is the
command-line tool (run it with no arguments for usage). It needs no cgo. Inside the `squat` go.work tree, build with
`GOWORK=off`. As a private module, importers need `GOPRIVATE=github.com/waypointmu/*`. The Lua package manager is in
`gmcpkg-lua`.

```sh
GOWORK=off go test ./...
scripts/conformance.sh        # needs ../gmcpkg-std, python3 and jsonschema
scripts/sync-rules.sh         # after the standard's rules.json changes
```

Publishing alone, once and then for each release:

```sh
gmcpkg keygen -out root.key && gmcpkg keygen -out everyday.key      # keep root.key offline
gmcpkg root -key root.key -namespaces 'you/*' -out root-1.json      # built into your hosts
gmcpkg certify -key root.key -root root-1.json -subject everyday.key -namespaces 'you/*' -out cert.json
gmcpkg check SRC                                                    # SRC/mudpackage.json, without "files"
gmcpkg pack -key everyday.key -cert cert.json -dir SRC -out you-thing-1.0.0.mudcpk
gmcpkg repo -key everyday.key -cert cert.json -root root-1.json -id you/main -namespaces 'you/*' -sequence 1 -out site *.mudcpk
```

**Publishing again** into the same folder keeps each listed release's `published_at`. A listed version given a
different manifest is refused (`-replace` overrides, for rehearsals only). Raise `-sequence` every time.

**What ships.** A 3D model `<name>.mud3d` ships compiled, as `<name>.m3b` ([mud3d/FORMAT.md](mud3d/FORMAT.md),
experimental). Hidden files and `signatures/` never do. By default neither do a root `README*`, `tools/`, `source/`,
`src/` (unless the manifest points into it), `node_modules/` and a few build files. A `.gmcpkgignore` adds patterns;
`!pattern` ships something after all; `-no-default-ignore` turns the defaults off. A file that would ship and whose
content is a secret key stops the pack, whatever it is named.

## Data folder

```
state.json                    sources, trust choices, pins, revocations, installed records, grants
store/<ns>/<name>/<release>/  each installed release: archive, manifest and records, files
data/<world>/<ns>/<name>/     the package's own storage; files/ is its copy-on-write data
previous/<ns>/<name>/         that data as it was before the last update, for rollback
settings/<ns>/<name>.json     the player's setting values
replaced/                     data a rollback or rename set aside, until purged
shipped/                      core libraries as shipped, to fall back to
cache/                        downloads, by origin and hash
```

Changes are made under a file lock and `state.json` is replaced atomically, so a client and the CLI may share a folder.
The version before the last change is kept as `state.json.bak` (`gmcpkg restore-state`). A second owner of one id (another
signer or a game) keeps data and settings under `<name>~<hash>`.

## Not implemented

The scanned chain (path B) and intermediate certificates; compatibility statements and installing across targets
(document 07, section 8); plain-files delivery (part I, section 8); upload (document 07, section 6); compatibility of a
revoked key's releases re-listed by another key.

## Changing over from WaypointMU's earlier packages

The `.wpk` and `.gnpk` formats and their registry are retired: nothing reads those archives. Migration of a player's data
(`gmcpkg migrate`, `Manager.Migrate`), replacing what it brings over with `.mudcpk` releases, formats the host reads
itself (`AddHost`) and provider hooks are described in [docs/client-api.md](docs/client-api.md).

## Never commit

Private keys, passphrases or tokens, even encrypted ones.
