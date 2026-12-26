# Management API

The interface a client's own package window uses (WaypointMU ships it as a built-in package, a cairn-js window). It is a
thin JSON layer over `gmcpkg.Manager`; the CLI uses it too, and `gmcpkg ... -json` prints exactly these shapes. Go
programs such as the Studio can call the `Manager` methods directly instead.

## Who may use it

**No downloaded package may ever be given this API.** It installs software and changes trust. There is no permission
name that grants it, and a host must not add one (so do not define `packages:install` or `packages:manage` as platform
permissions).

- Bind `API.Call` only into the realm of the window compiled into, or shipped inside, the client. Decide that by how the
  code was loaded, never by a package id, name or signature that a download could claim.
- Do not let that realm load other packages, evaluate text from a game or a package, or expose the binding on a global
  that another script can reach.
- Treat package titles, descriptions and settings labels as plain text. They come from strangers.
- **`API.Approve` is never bound into any script.** Only the host's native consent dialog calls it.
- A relay or remote display gets, at most, the read-only methods.

## Wiring

```go
m, err := gmcpkg.OpenManager(gmcpkg.Config{Dir: dir, Roots: builtInRoots, Platform: "waypointmu-engine",
    Version: version, Languages: []string{"lua", "js", "tf"}, Contained: []string{"lua", "js"},
    Features: features, Permissions: enginePermissions})
api := gmcpkg.NewAPI(m)
api.Runner = engineRunner // Run, Stop, Running; the manager runs no code
reply := api.Call(ctx, method, paramsJSON) // []byte in, []byte out
```

Calls may block on the network; do not make them on the UI or engine loop.

## Replies

```json
{ "ok": true,  "result": ... }
{ "ok": false, "error": { "code": "in_use", "message": "...", "details": { } } }
```

| `code` | Meaning | `details` |
|---|---|---|
| `not_approved` | No valid approval token, or the plan needs an answer that was not given | |
| `stale` | Packages changed after the plan was made; plan again | |
| `in_use` | Other packages need it | `id`, `by` |
| `key_changed` | The author key differs from the pinned one; ask, then `trust.accept_key` | `origin`, `id`, `old`, `new` |
| `missing_dependency` | Something needed cannot be found for this host | |
| `missing_library`, `missing_feature`, `abi_mismatch` | A library, a host feature or capability, or a host ABI it needs is not there | |
| `conflict` | Two things cannot be installed together, or one package would load two versions of a library | |
| `no_sources`, `unreachable`, `unknown_name`, `library_name` | Why a name asked for cannot be found; the message says what to do | |
| `blocked` | Switched off because revoked or breached; only a newer release or removal helps | |
| `core` | A core library cannot be removed or disabled | |
| `not_for_this_client` | This host does not take that kind, or it is for another platform | |
| `failed` | Anything else; show the message | |

Parameters are one JSON object. Unknown members are refused.

## Changes that add trust

Such a method does nothing. It returns a **plan**:

```json
{ "plan": "9f..", "kind": "install", "question": "Install a/b 1.0.0?", "changes": [ ... ], "warnings": [ ], "details": null }
```

1. The window shows it and asks the host to confirm (a host call of your own, outside this API).
2. The host looks the plan up with `API.Pending(id)`, shows **its own** dialog from that data (never from text the
   window passes), and collects the answers.
3. If the player agrees, the host calls `API.Approve(id, gmcpkg.Approval{...})` and gets a token.
4. The window (or host) calls `apply` with `{"plan": id, "approval": token}`.

A change may also say: `scan` (`Scanned`, `Scan failed`, `Not scanned`), `scan_answers` (the scan removes the question
for this one), `converted` (where a `cv/` package came from, what was found and what could not be converted; show all
of it and say nobody vouches for it) and `input_flow` (`used_for`, `leaves_by`, `certainty`; never word `unknown` as
staying local).

A token works for that plan only, once. A plan lasts 15 minutes. A failed `apply` uses both up: plan again.

`Approval`: `run` (ids whose code may run with full access), `grant` (id to permission names), `trust_file` (ids whose
opened file the player chooses to run), `take_over` (ids that get the data, settings and permissions of the installed
package of that id although it came from someone else, or that replace a retired-format record), `client_wide` (ids
newly allowed client-wide use), `trust_source` (sources an import adds whose code may run). Everything left out is a no.

## What the host must handle

- **Taking over.** A change with `takeover` (`from`, `version`, `data`, `settings`, `permissions`) comes from someone
  else than what is installed. Without `take_over` it installs with nothing of the other's; the other's data stays, and
  rollback returns to it. A change with `replaces` is refused without `take_over`.
- **Client-wide.** `client_wide` on a change says it will run so; `can_client_wide` that it could, and only with the
  approval.
- **Stopping.** After a call that takes rights away, the API calls `Runner.Stop` for what may no longer run. `Stop` with
  world `""` means in every world, and stopping what is not running must be harmless. After changing trust through the
  `Manager`, or calling `Updates` or `Search` there, call `API.Enforce(openWorlds...)`.
- **Rollback.** `rollback` returns a plan when stored data would be replaced. A host calling `Manager.Revert` asks
  first, using `Manager.RollbackLoss`. Replaced data is set aside (`data.leftovers`).
- **Libraries.** `Loaded.Libraries` is what one package gets. For the player's own scripts, `Manager.Require(world,
  "name" or "name@2", lang)` and `Manager.LibraryLines`. With `Config.Core`, call `Manager.Seed` with the shipped
  releases at start and `Manager.Fallback` when a core library fails to load.

Methods that return a plan: `plan.install`, `plan.update`, `plan.files`, `plan.folder`, `sources.add`; and, only when
they add trust, `sources.set` (`trust_code: true`), `trust.game`, `trust.developer`, `trust.accept_key`, `client_wide`,
`grants.set` (allow, or forgetting an answer), `rollback` (when data would be replaced), `data.purge`, `import`.

### A change in a plan

`action` is `new`, `update`, `reinstall`, `older` or `refused` (with `error`). Also: `id`, `title`, `description`,
`kind`, `version`, `from`, `world`, `source` or `file`, `dependency`, `alongside`; why code may run (`trust`:
`sole-signed`, `trusted repository`, `trusted game`, `trusted file author`, `developer mode`, `data only`), `signer`
(author key fingerprint), `old_signer`; `has_code`, `language`, `contained`, `full_access`, `needs_run_approval`,
`autorun`; `can_trust_file`, `can_trust_game`; `permissions` (`name`, `reason`, `granted`), `settings`, `attributes`,
`files`, `download_bytes`; `replaces` (the retired-format record this takes over from).

## Methods

`world` is the client's name for a world; `""` is the shared library. `id` is `namespace/name`.

| Method | Parameters | Result |
|---|---|---|
| `state` | `world` | trust choices, `installed`, `grants`, `running` |
| `list` | `world` (empty: every record; else what is active there, in load order) | records |
| `info` | `world`, `id`, `version` | the record, manifest, folder, `runs_code`, `why_not`, `libraries` |
| `search.sources` | | registered search sources: `id`, `title`, `signed` |
| `search.source` | `name`, `query` and the other `search` filters | that source's `items` |
| `details` | `id` | one search result |
| `versions` | `world`, `id` | every installed version |
| `search` | `query`, `kind`, `role`, `audience`, `category`, `all` (developer mode) | `items`, `warnings` |
| `updates` | | `items` (`from`, `to`, `pinned`, `yanked`, `gone`, `newer` with `needed_by`; for a retired-format record `replacement`, `status`), `warnings` |
| `sources.list` | | sources |
| `sources.inspect` | `location` | id, namespaces, key fingerprint, `certified` |
| `sources.add` | `config` {`name`, `location`, `fingerprint`, `trust_code`, `unverified`, `only`} | plan |
| `sources.remove` | `name` | |
| `sources.set` | `name`, `change` {`trust_code`, `disabled`, `only`, `priority`} | nothing, or a plan |
| `plan.install` | `id`, `version` (range), `source`, `world`, `no_activate`, `pin`, `side_by_side` | plan |
| `plan.update` | `world`, `id` | plan |
| `plan.files` | `paths` (files or https addresses), `world`, `unverified`, `no_activate` | plan |
| `plan.folder` | `dir`, `world`, `link` (developer mode) | plan |
| `apply` | `plan`, `approval` | the installed records, or the change's result |
| `remove` | `world`, `id`, `keep_data`, `version` | what was removed |
| `enable`, `disable` | `world`, `id`, `by` | |
| `activate` | `world`, `id`, `in`, `active`, `auto_start`, `order` | |
| `default` | `id`, `on`, `order` | |
| `autostart` | `world`, `id`, `auto_start` (omit to follow the manifest) | |
| `run`, `stop` | `world`, `id` (through the host's `Runner`) | |
| `pin` | `world`, `id`, `on` | |
| `rollback` | `world`, `id`, `keep_data` | the restored record |
| `repair` | `world`, `id` | |
| `client_wide` | `id`, `on` | nothing, or a plan |
| `settings.list` | `world`, `id` | settings with `value` and `set`; secrets have no value |
| `settings.set` | `world`, `id`, `key`, `value` (omit to reset) | |
| `data.reset` | `world`, `id` | |
| `data.leftovers` | | data no installed package uses: `id`, `world`, `path`, `bytes` |
| `data.purge` | `id` (empty: what rollbacks and renames set aside) | plan |
| `libraries` | `world` | installed library versions: `name`, `lang`, `line`, `default`, `version`, `dir`, `module` |
| `libraries.default` | `name`, `version` (a line; empty forgets) | |
| `export` (with `Config.Export`) | `location` (a file), `data` | what was written |
| `import` (with `Config.Export`) | `location` | plan |
| `grants.list` | | `where`, `id`, `signer`, `permission`, `allowed` |
| `grants.set` | `world`, `id`, `where` (a world or `*`), `name`, `allow` | nothing, or a plan |
| `trust.game` | `origin` (`host:port`), `on` | nothing, or a plan |
| `trust.developer` | `on` | nothing, or a plan |
| `trust.accept_key` | `origin`, `id`, `key` | plan |
| `trust.forget_file` | `id` | |

`search` (browse) covers only the standard's repositories. Each registered search source is **its own tab** in the
window: `search.sources` lists them (`id`, `title`, `signed`), `search.source` queries one, and results are never mixed
with browse. The installed list may show provider items alongside ours, labelled with `provider`. A result says what
stands behind it in `trust`: `certified`, `repository` (signed by a repository the player added), `unsigned`, or a
signed source's own words. A window shows that label; it never presents `unsigned` as checked.

## Providers: extending the manager

The manager knows the standard's packages. A host adds anything else (another
client's package format, a catalogue of one) with a provider: the manager raises events and the host's own extension
answers them.

**Only the host registers a provider**, from its own code or an extension compiled into or shipped inside the client
(`Manager.RegisterProvider`, `Manager.RegisterSearch`). There is no API method, permission or manifest member that does
it, and a host must not bridge these calls to any script it did not ship. A downloaded package can never become a
provider, claim a file or add a search source.

| Event | Interface method | Raised by |
|---|---|---|
| Claim a dropped or opened file | `Provider.Claims` | `plan.files`; a file from a search source, a game or a script |
| List installed | `Provider.List` | `list`, `state` |
| Describe, for consent | `Provider.Describe` | `plan.install`, `plan.files`, `plan.update` |
| Install | `Provider.Install` | `apply`, with the approval for its ids only |
| Remove | `Provider.Remove` | `remove` |
| Enable, disable | `Provider.Enable` | `enable`, `disable`, `activate` |
| Updates | `Provider.Updates` | `updates` |
| Search, browse one source | `SearchSource.Search` | `search.source` (`search.sources` lists them) |
| Item details | `SearchSource.Details` | `details` |
| Download | `SearchSource.Fetch` | `plan.install` of a search result; the file goes to the provider that claims it |
| Game offer | `Provider.Describe` with `Origin` | the host: `Manager.PrepareProvidedOffer`, then `API.Register` |
| Script request | `Provider.Describe` with `RequestedBy` | the host: `Manager.PrepareScriptRequest`, then `API.Register` |

Ids are `<provider>:<id>`, which no package of the standard can be, and records and changes carry `provider`. Installs go
through the same plan, approval and single-use token as everything else: a change with `needs_run_approval` is not
installed unless its id is in `run`. For a game offer and a script request every change needs it; a host whose own
setting accepts a game's offers gives the approval itself. Scripts can never request a package of the standard.

A provider keeps its items itself, or with `Manager.AddHost` using its name as the format; those records are then listed
only through it (`Manager.HostRecords` returns them to it). One that fails to list appears as a single entry saying why.
A plan holding both the standard's packages and a provider's installs the former first; they are not one transaction.

## Only what fits

`list`, `state`, `search` and `updates` show only what fits this installation: a kind in `Config.Accepts`, a target for
this platform and version (none fits anywhere), and features, capabilities and languages the host has or can obtain. A
`gnext` target fits only a host with `Config.Capabilities["protocol:gmcp-plus"]`. In developer mode `search` with
`all: true` lists the rest with `why`, and `list` and `state` include records marked `unfit`. Installing or opening
something that does not fit is refused with `not_for_this_client`. Dependencies follow what needs them.

`Config.Accepts` left nil takes the standard's default for the platform (`rules.json` `default_accepts`); for a platform
it does not name, only read-only content is taken.

## Authoring tools

Installing (filtered as above) is separate from opening a package as a project, which a Go tool does directly:
`Manager.Browse` lists everything the sources offer for any client, and `Manager.OpenProject` (or `gmcpkg.Unpack` for a
file) writes a release out as a source folder. Nothing is installed, run or trusted, and the original signatures are not
carried over. These are not API methods: the window has no use for them.

## What the host does itself

These are not methods, because a script must not supply them:

- **A game's offers.** The host builds the origin from the address it actually connected to (`gmcpkg.GameOrigin`) and
  calls `Manager.PrepareOffers`, then `API.Register` to show the plan in the window.
- **A dropped or opened file.** `plan.files`, or `Manager.PrepareFiles` plus `API.Register`.
- **Running.** On opening a world, `Manager.Autostart(world)`; for each, `Manager.Load`, which verifies again and says
  whether code may run. After an update, run the `upgrade` event and call `Manager.Revert` if it fails or the new version
  errors repeatedly in its first minute. Run `remove` before removing.
- **Permission checks** at run time: `Manager.Allowed(world, id, name)`. It applies the exception that a game's own
  package needs no `lines` or `send`, and covering: what is inside a granted folder; for platform permissions also
  write over read and a `gmcp:` package over its sub-packages.
- **The package's own API:** `Manager.Storage`, `Manager.SettingFor`, `Manager.SetSetting`.
- **A package's files in a world:** `Manager.Overlay(world, id)`: the shared installed files with that world's writes
  over them. A host with its own file layer uses its `Lower` and `Upper` folders (OCI whiteout markers).
- **Formats it unpacks itself:** `Manager.AddHost`, after reading the package and asking the player under its own rules.

## Changing over from the earlier package system

1. Give the manager a **new** folder, for example `~/.wpmu/gmcpkg`. It cannot be `~/.wpmu` itself: both keep a
   `state.json`.
2. `Config`: `Platform` `waypointmu-engine`, `Languages` including `lua`, `js`, `tf` as the client runs them,
   `Permissions` as in parity.md, and `Layers: {"mudlet": "<version>"}` if packages that target Mudlet are to fit. Add
   the source that publishes the `c/waypointmu/*` releases (and its root in `Roots`).
3. `Manager.Migrate` with every world's name (first with `DryRun`). The earlier files are only read, and no `.wpk` or
   `.gnpk` archive is opened: what is carried over is the folders already unpacked, with settings, activations, grants,
   pins, previous versions and per-world data. Running it again adds only what is new, and never brings back what the
   player has since removed. Stop writing the earlier files after.
4. Earlier packages are records with `foreign` set (`format` `wpk`, `gnpk`, `mudlet` or `extension`, the engine's own
   `name`), under `HostID(format, name)`. The manager keeps their activation, order, settings, data, grants, pin and
   previous version. `Allowed` judges them by grants alone, so the engine keeps its implicit grants for them. Mudlet
   items stay host (or provider) records for good.
5. `wpk` and `gnpk` records are waiting to be replaced: the formats are retired, and nothing installs or updates them.
   The replacement is the release published as `waypointmu/<name>` (`ReplacementID`). `updates` lists every such record
   with `replacement`; with `to` it is available, without `to` the `status` says why not (none is published, none fits
   this client, or the record is kept for one world only). `plan.update` on the record plans installing it, and `apply`
   (with the id in `take_over`; only a signed release whose code may run qualifies) then calls
   `Manager.Replace(oldID, newID)`: choices, settings, data and the grants the new release also asks for move over, and
   the old record is removed. Data the new package already has is not overwritten, and the old data is then kept. For a record kept for one world only, the host installs the release in that
   world and removes the record itself.
6. Per-package leftovers are in `Options`: `auto_add`, `needs`, and `world:<name>` (`priority`, `module_sync`,
   `adopted_from`, `needs`). Declined game offers are in `HostData("waypointmu/offers/<world>")`; switches for the
   engine's own libraries in `HostData("waypointmu/activations")`.

## Shared art (GMCP+ SPEC.3 3.2.24)

For the program that draws. Scripts get none of this.

| Name | What it is |
|---|---|
| `Manager.Art(world, id)` | `*Art` for a package or skin: `Aliases` (alias to pack id), `Unavailable` (report each as `missing_dependency`). |
| `Manager.ArtSkin(world, id)` | `*ArtSkin`, a skin's replacements under `art-packs/<pack id>/` (`SkinArtFolder`). |
| `Art.Draw(art, fallback, value, look, place)` | The drawing a compiled reference names now, else its fallback; whether there is one; `[]ArtReport` to report once per subject. |
| `Art.Find(ref, look, place)` | One name: `@alias/path.mudart` or a file of the package. `ErrArtMissing` or `gmcpplus.ErrArtName`. |
| `ArtFile` | `Package`, `Version`, `Path`, `Replaced`, `File()`, `Read()`, `Beside(name)` for the pictures and fonts of a drawing. |

Order for a pack name: `look` (the skin of the look the player named), then `place` (the skin of the theme suggested for
the place), then the pack. Either skin may be nil. With the `look` setting `auto`, pass nil as `look` and the theme in
use as `place`. A file of the package is never replaced. `Art` and `ArtSkin` are snapshots: take them again after
packages change.

In `gmcpplus`: `GMCP.ArtPacks`; `Layout.Drawing()` and `Def.Drawing()` (`Art` holds only a file of the package,
`ArtPack` a pack reference), `ArtFallback` on both, `Part.Art` and `Part.ArtFallback`; `ArtRef` with `Path(value)`,
which applies the name checks, and `String()`; `ParseArtRef`, `SplitArtPath`, `ValidAlias`; `ArtMissing`,
`ArtNameRefused`. `value` receives each placeholder (`Bound`, `PropRef` or `RowRef`) and returns its text with the
filters already applied.

Publisher checks: `BuildOptions.ArtPacks` (`gmcpkg check -art-pack DIR,...`), `gmcpplus.CompileWith`, `CheckWith`.

## Linked packages (gmcpkg part III 7.8, GMCP+ SPEC.3 3.2.25)

For the engine. The manager says whether two packages are linked; the host does the sharing.

| Name | What it is |
|---|---|
| `Manager.Links(world, id)` | `[]Link`, one for each package `id` requires by id, checked now. It answers even when `Load` fails for a missing or damaged dependency. |
| `Loaded.Links` | The same, filled by every `Manager.Load` (and so in `info`). |
| `Link` | `Dependent`, `ID`, `Version`, `World` (where the dependency is installed), `Optional`, `Linked`, `Reason`, `Warning`. |

Share only where `Linked` is true, and only one way: the dependent uses the dependency (and `UI`, as 3.2.25 says). Ask
again on every load and after anything changes: installs, updates, removal, switching on or off, developer mode,
revocations. Whether the dependency's code may run is a separate answer, `Load(world, link.ID).RunsCode`.

`Reason` is empty when linked, else one of these stable codes:

| `LinkReason` | Code | Meaning |
|---|---|---|
| `LinkOtherNamespace` | `other_namespace` | Never linked |
| `LinkMissing` | `missing` | Not installed where this world sees it |
| `LinkInactive` | `inactive` | One of the two is disabled or switched off in the world |
| `LinkVersion` | `version` | The installed release is outside the required range |
| `LinkBroken` | `broken` | The dependency's files do not verify |
| `LinkUnsigned` | `unsigned` | One has no author signature, or was installed unverified |
| `LinkBadSignature` | `bad_signature` | A signature or certificate is wrong, revoked or no longer valid |
| `LinkNotCertified` | `not_certified` | A certified or reserved namespace, and one is not certified for it |
| `LinkOtherPublisher` | `other_publisher` | Different keys with no hand-over between them |

**Telling the player.** `Link.Warning` is set when two packages of one namespace are not linked (not for an art library,
which is drawn from either way). Show it as plain text. Install plans carry the same sentence in `warnings` when the
publishers do not match.

**The rules applied.** The same author key, or a rotation record from one key to the other, carried by the release
signed with the **new** key. One step only. In a certified or reserved namespace, both signed under a certificate path
the chain allows for them, whatever the keys. In developer mode, two unsigned (or unverified) packages the player
opened from files or folders on this machine (`Installed.Local`) also link; never one that came from a game, a
repository or a web address, and never an unsigned one with a signed one. Hosts must therefore call `plan.files` and
`plan.folder` only with paths the player chose, not with files a game or script wrote.

**Code.** `ParseLinkedName(name)` splits what a dependent's code asks for: `@<id>` (call) or `@<id>/<path>` (load).
`Manager.LinkedCode(world, dependent, dependency)` then gives `*LinkedCode` only while the link holds, else a
`*NotLinkedError` with `Reason` (`LinkNotDeclared`, `not_declared`, when the dependent does not require it by id). It
has `ID`, `Version`, `World`, `RunsCode`, `Why`, `Entry`, `Loads`, `Lang`, `Modules` and `Module(path)`.

| | Calling (`@<id>`, and functions a layout names) | Loading (`@<id>/<path>`) |
|---|---|---|
| Allowed when | `RunsCode`; a code-free dependent too | `Loads`: both may run code and the dependent has an entry |
| Runs | In the base's running entry (`Load(world, code.ID)`), with the base's rights. Copies of data in and out; never `start`. | In the dependent's sandbox with its rights, settings and storage. `Module(path)` gives the file and source; a relative require inside it is another `Module` call. |
| Else | Fail the require; a node shows its fallback (`missing_function`) | Fail the require |

**Telling the player (a MUST).** A change in a plan has `uses_code_of`, and the API's question and the record
(`Installed.UsesCodeOf`) carry it on. A host that builds its own dialog says that the package uses that code, which runs
with the base's rights; one that installs without asking shows it where it lists the package.

**Look packages with code.** A `world` package that declares a look and is linked to the game's package is chosen like a
skin, and `Manager.ArtSkin` takes it. Starting its entry only while its look is selected is the engine's to do.

**The `linked` target feature.** Put `linked` in `Config.Features` only when the engine implements all of this, so that
packages that rely on a link fit no client that lacks it.

**Never shared.** Permissions, grants, settings, secrets, storage and files stay with their own package id: `Allowed`,
`SettingFor`, `Storage` and `Overlay` do not follow a link, and a host must not either. Do not let a package publish the
value of a secret setting.

**Publisher check.** `BuildOptions.LinkWith` (the packed releases of same-namespace dependencies) and
`BuildOptions.Signing` (`Signing{Public, Cert, Rotation, Chain, Now}`) make `CheckSource` warn with `link_unchecked`,
`link_version` or `link_<reason>`. On the command line: `gmcpkg check -with basic.mudcpk -key my.key`, and the same
`-with` on `pack`, with `-root` to check certificates.
