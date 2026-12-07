# WaypointMU package system: parity checklist

Read-only inventory of `/Users/rock/mush/squat`. Nothing was edited, built or run, so every line comes from reading source.

Path prefixes used in the tables:

| Prefix | Directory |
|---|---|
| `W/` | `/Users/rock/mush/squat/waypointmu/` |
| `M/` | `W/pkg/mpkg/` |
| `C/` | `/Users/rock/mush/squat/waypointmu-client/` |
| `F/` | `C/frontend/src/components/` |
| `T/` | `/Users/rock/mush/squat/wpmu/internal/client/` |
| `L/` | `/Users/rock/mush/squat/waypointmu-libs/` |

"U" = user facing, "A" = package-author facing. Section 18 lists what exists in code but is not wired up. Read it before treating any row as working behaviour.

## 0. Status against gmcpkg (2026-12-07)

"Covered" means the library, management API and CLI do the bookkeeping; the engine or client still has to call it and
draw it. Nothing is wired into the engine yet. "Engine/client" means it belongs in the host and the library gives it a
place to keep its choices where one is needed (`Installed.Options`, `HostData`, `Activation`). "Missing" is not
provided anywhere yet. Rows are named as in the tables below.

| Section | Covered by gmcpkg | Needs engine or client work | Missing |
|---|---|---|---|
| 1 Formats | `.mudcpk`, `.wpkz`, entries with selection, library requirements, version ranges, signing and packing tool, a Mudlet package file carried under an `mpackage` entry, migration of installed `.wpk`/`.gnpk` packages to be replaced by `.mudcpk` releases (the archives and their registry are retired), records for formats the host reads itself (`AddHost`, providers) | Mudlet `.mpackage`/`.xml`/folder reading, `config.lua`, XML; `package.xml` views, layouts, routes, sound map | `.mpackage` export or editing (on purpose: the IDE owns it) |
| 2 Settings | Declaration, types, limits, defaults, parsing, storage apart from files, per-world/global, secrets masked, kept values, removal with data, migration | `/package settings` text, GUI section, Lua/JS APIs, change callbacks, keeping secret input out of history | none |
| 3 Install and consent | By name, file, https URL, several files, library-only, client-wide, consent data, game offers with origin+port trust, per-request plans; provider events for dropped files, search sources, game offers and script `installPackage` | Prompts and dialogs, drag and drop, path paste, push policy never/ask/automatic and declined offers (use `HostData`), `Client.GUI`, the Mudlet repository as a search source | Plain `http` URLs (refused on purpose) |
| 4 Versions | Shared store, verify on load, broken and repair, update check and update, pin, rollback to the previous version (always kept, with its data), GC, uninstall with keep-data, yanked and revoked, world rename, linked folders (`AddHost` with `Link` for Mudlet modules), migration | "Here or everywhere?" question, update notices | Rollback further than one version |
| 5 Activation | Per-world and shared activation, default on/off, load order, dependency order, disable with who, per-world reason, client-wide on/off, autorun | Run/stop (`Runner`), states running/waiting/failed, event delivery and confinement, auto-add by game type (the rule is kept in `Options["auto_add"]`), adoption notice, safe start | Auto-add rules are not evaluated by the library |
| 6 Libraries and Lua runtime | Libraries as packages, resolution by provided name, ranges, features, ABI, capabilities, lock records | `libs.lock` and its libraries stay with `pkg.Libs`; needed-library lists, first-run offer, per-module Lua choice (`Options["needs"]`), `lua_mode`, `runtime.lock.json` | The engine's built-in libraries are not migrated or installed by gmcpkg; they move when republished as `.mudcpk` |
| 7 Permissions | Declared permissions with reasons, grants per world or every world and per signing key, deny, forget, `*.` net hosts, platform permissions, covering (folders; write over read and `gmcp:` parents for platform permissions), no client-wide reach or `process` for a package in a world, grant migration | Prompt wording, "once" answers, kill switch, language switches, implicit grants, command/focus/speech/placement policies, script limits | none in the library |
| 8 Runtime and scripting API | Per-package, per-world key-value storage; copy-on-write view of the installed files (`Overlay`), data reset | Everything else (ownership, events, overlays of the UI, menus, commands, gnext) | none |
| 9 Extensions | Install, global switch, per-world override, linked developer folder | `/extensions`, preferences page | none |
| 10, 11 Commands | CLI: install, remove, update, rollback, pin, enable, disable, activate, settings, grants, sources, migrate, check, build | The slash commands call the same library methods | `needs`, `autoadd`, `/lib` equivalents |
| 12 Config keys | Sources, trust, developer mode, pins, order, grants in `state.json` | All client policy keys stay in client config | none |
| 13, 14 GUI | Data for lists, browse with filters, one tab per search source, consent, details, versions (see client-api.md) | The window itself | none |
| 15 Remote worlds | Facade is JSON, so a display can be given the read-only methods | Relay rules, read-only filtering of methods | none |

### Engine capability strings as gmcpkg permissions

Standard names stay as they are: `notify`, `media`, `process`, `ui:menu`, `ui:commands`, `ui:client`, `worlds:all`,
`net:HOST`, `fs:read:DIR`, `fs:write:DIR`. `session:send` becomes `send`, `session:capture` becomes `lines`; `input` is
new. The rest become `waypointmu-engine/<name>`, listed by the host in `Config.Permissions` (a name ending in `:` takes
a value; `true` means client-wide use only):

| Per world | Client-wide only |
|---|---|
| `fetch:game-packs`, `ui:world`, `ui:window`, `ui:focus`, `session:connect:`, `gmcp:`, `store`, `speech:listen`, `speech:speak`, `clipboard:read`, `clipboard:write`, `call:` | `worlds:read`, `worlds:connect`, `ui:workspace`, `ui:all`, `keys:global`, `settings:client`, `events:global`, `tf:eval`, `lua:reflect` |

The split is a proposal; the engine's `perm/reach.go` decides. **Do not define `packages:install` or `packages:manage`**:
no downloaded package may manage packages (client-api.md).

## 1. Package formats and manifests

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| Mudlet `.mpackage` / `.zip` | M/archive.go:56 | U,A | PK magic. Root `.xml` documents required. `config.lua` at root. Max 64 MiB archive, 256 MiB unpacked, 8192 entries. Links and devices skipped; unsafe paths refused. |
| Mudlet lone `.xml` | M/archive.go:56 | U,A | Name from the file name. |
| Mudlet folder | M/archive.go:174 | U,A | For linking only. |
| `config.lua` evaluation | M/config.go:19 | A | Sandboxed Lua (base, table, string, math), 1 s limit. Every string or number global is kept. Shown: mpackage, title, version, author, description, icon, created, dependencies. A broken config.lua still installs under the file name, with a notice. |
| Name sanitising, reserved names | M/config.go:69, :96 | A | Strips `.trigger/.xml/.zip/.mpackage`. Reserved: packages, map, log, logs, current, media, mudlet-lua, translations, wpk. Max 200 chars. |
| Mudlet document contents | M/xml.go:207 | A | Trigger, Timer, Alias, Action (button), Script, Key and Variable packages. Folders, order, pattern types (substring, regex, begin, exact, Lua, line spacer, colour, prompt). |
| `.wpk` (tar+zstd, `manifest.json` first) | W/pkg/wpk.go:25, :236 | A | Fields: id, version, kind (library, extension, world-package), lang (lua, js, tf), title, entry, licence, source{repo,commit}, files[{path,size,sha256}], settings, scope, needs{engine,features,lua}, deps{id:range}, permissions[]. Every file listed and hash-checked. 16 MiB, 4096 files. |
| `package.xml` format (`.gnpk`, alias `.wpk`) | W/pkg/packagexml.go:450, :103 | A | id regex `[a-z0-9][a-z0-9._-]{0,63}`, semver version, format="1", scope, title, publisher{name,key}, requires{edition,api,feature}, subscribe pkg, widgets file, permission{name,reason}. 4 MiB archive, 16 MiB unpacked, 512 files, 2 MiB per script, ratio 20, 8 MiB zstd window. |
| Multiple entries with selection | W/pkg/packagexml.go:720 | A | entry{lang lua/js, file, requires tokens, priority}. Lowest priority wins, ties by document order. Non-optional libraries must resolve. Reasons `missing_library`, `not_implemented`; a package with only layouts is still accepted. |
| Entry library requirements | W/pkg/wpk.go:76-100 | A | library{id, version range (`^1.0` allowed), optional, feature{name,version,optional}}. |
| Views, layouts, routes | W/pkg/wpk.go:101-125; packagexml.go:676; layout.go | A | view{name,kind,reads}; layout{file, audience all/client, for, requires}; route{kind,id,view,region (default main),priority}. Layout XML format 1 with id, semver and screens. |
| Sound map | W/pkg/wpk.go:126; packagexml.go:699 | A | `sounds/map.xml`: event{name,file,priority,volume,on_stop}. A missing file is a non-fatal report. |
| Both manifests present, or neither | W/pkg/packagexml.go:80 | A | Refused. |
| Version ranges | W/pkg/semver.go:75 | A | `^ ~ >= =` exact, `*`. Prereleases match only an exact pin. |
| Extension manifest `extension.json` | M/extensions.go:352, :394 | A | id, version, kind, title, summary, permissions, settings, scope (default global), needs.libs. Example `L/cmcp-0.2/extension.json` also has delivery, lang, entry, needs{api,features}, licence. Looked up in the dir or its parent. |
| Signing and packing tool | W/cmd/wpmupkg/main.go | A | `keygen -id -out`, `pub -key`, `sign -key -id PATH`, `verify -pub PATH`, `pack -id -version -kind [-lang -licence -repo -commit] -out DIR`. Skips `.git`; non-regular files are an error. |

## 2. Package settings

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| Declaration | W/pkg/settings.go:56, :97 | A | key, type, default, label, help, choices, min, max, secret, perWorld. Checked at install; a bad schema refuses the package. |
| Types | W/pkg/settings.go:97, :241 | A | bool, int, number, string, choice (alias enum), colour (alias color). |
| Limits | W/pkg/settings.go:46-52 | A | 64 settings, key 64 (letter then `[A-Za-z0-9_.-]`, unique ignoring case), label 200, help 2000, 100 choices, string value 4096. |
| Defaults | W/pkg/settings.go:97 | A | Missing default: false, 0 (or nearest bound), "", first choice, `#000000`. |
| Typed-value parsing | W/pkg/settings.go:201, :241 | U,A | bool on/off, true/false, yes/no, 1/0. Choice case-insensitive. Colour `#rgb` or `#rrggbb`. int must be whole. Bounds enforced. |
| Storage | M/settings.go:84, :170 | U | `<data>/packages/<world>/data/<id>.settings.json`; client-wide `<data>/packages/global/<id>.settings.json`. `{schema,values}`, mode 0600. Only set values stored; empty file removed. A value a newer schema rejects reads as default but stays in the file. |
| Where a value lives | M/settings.go:130 | U,A | World package: per world. Global package: one value unless `perWorld`. |
| Schema choice | M/settings.go (settingsSchema) | A | The world's running version, else pinned, else newest. Extensions fall back to extension.json. |
| Secrets | M/settingscmd.go; C/internal/engine/pkgsettings.go | U | Never shown or sent to the window or a relay display; only "set / not set". The GUI keeps a `/package settings` line that sets a secret out of input history. |
| `/package settings` | M/settingscmd.go:54 | U | List (value, "(default)", type, range, choices, per world, label); `key`; `key value` (rest of line); `k=v k=v`; `reset [key...]`; `-w`, `-g`. |
| GUI Settings section | F/dialogs/PackageSettings.tsx | U | "Values for" world selector (plus "the whole client"). Checkbox, select, colour picker, number (min/max/step), text, password. Bool, choice and colour apply at once; text and number on blur or Enter. Label, help, "(default)", range, "kept for X / client-wide", Reset per row, Reset all, notes for Mudlet and no-settings packages. |
| Lua API | W/lang/lua/pkgsettings.go:96 | A | `wpmu.pkg.settings()` / `.all`, `.get`, `.set`, `.reset([key])`, `.schema()`, `.on(fn)`, `.off(id)`. Returns nil,err. Handlers run after the change, removed on unload. |
| JS API | W/lang/js/api_pkgsettings.go:21 | A | Same members; refused set throws. |
| Change notification | M/settings.go:382 | A | User and package changes both notify; scoped to the world. |
| Mudlet packages | M/settings.go (NoSettingsNote) | U | No schema: "keeps its settings itself". |
| Removal with data | M/manager.go:1115; M/states.go:347 | U | Settings go on uninstall here; `everywhere -k` keeps them. |

## 3. Install sources and consent

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| By name | M/manager.go:568 | U | WaypointMU registry first (signed), then Mudlet's repository. |
| By file (`~/` expanded) | M/manager.go:472 | U | Content decides: zstd or `.wpk/.gnpk` is a WaypointMU package, else Mudlet. |
| By URL (http/https) | M/manager.go:472 | U | |
| Mudlet repository | M/repo.go:21, :28, :63 | U | Index cached per world 24 h (`packages/<world>/mpkg.packages.json`), stale copy used offline, refresh forces. Search all words over name, title, author, description; name/title hits first. Icons. Page `packages.mudlet.org/packages/<slug>`. |
| Linked folder or `.xml` (Mudlet module) | M/manager.go:956 | U,A | Asks with warning; run in place; reload re-reads config.lua. Linked folder never deleted. Archives cannot be linked. Mudlet only. |
| Link client-wide | M/packagecmd.go:722 | U | `link ... -g`. |
| Script `installPackage` / `installModule` | W/lang/lua/mudlet/packages.go:400; pkgpaths.go:146 | A | Origin "script", "Asked for by: <owner>" in the prompt; module archives are unpacked into /profile then linked. |
| Game offer `Client.GUI` | W/lang/lua/mudlet/packages.go:623; M/manager.go:1369 | U,A | JSON `{version,url,sha256?}` or raw `version\nurl`. Same URL+version ignored; a declined URL+version is remembered. `never` gives one notice per world. `automatic` installs with no question. |
| Push policy never / ask / automatic | W/perm/perm.go:306; T/packages.go:124; C/internal/engine/packages.go (mudletPush) | U | Default never. World setting, else global `mudlet_push`. |
| Install to library only | M/packagecmd.go:168 (`-n`) | U | |
| Install and run client-wide | M/packagecmd.go:168 (`-g`) | U | |
| Client extension by name | M/packagecmd.go:1517 | U | `install cmcp-0.2`: asks with title, version, size, licence, URL; installs `needs.libs` (own question each); activates; `-n` only installs. |
| Drag and drop (GUI) | F/upload/FileDrop.tsx; C/internal/engine/packages.go (PackageInstallData) | U | `.mpackage .zip .xml .wpk` into the foreground world. |
| File picker, URL box, folder link (GUI) | F/dialogs/PackageDialogs.tsx:559; C/app_mudlet.go (PickPackageFile) | U | "Install into" world selector and a "where it installs" line. |
| Paste a path (terminal) | T/packages.go:167 | U | Handles quotes, `\ `, `file://`, `~/`. |
| Install consent content | M/manager.go:659, :655 | U | From, source, asked by, size, sha256, title, version, author, contents counts, "Depends on (not installed automatically)", "Replaces version X", unsigned warning. |
| Registry Mudlet package consent | M/wpk.go:90 | U | "Signed by", sha matches; no unsigned warning. |
| Signed-only `.wpk` | M/wpk.go:125, :182 | U,A | File or URL must equal the registry's current release (version and sha256), else refused. Registry install by name shows no question. |
| Text prompt | M/commands.go:40 | U | `/package yes`, `/package no`; a new question drops the old one as "no". |
| GUI consent dialog | F/dialogs/PackageDialogs.tsx:60 | U | Titles for install, game offer, remote host. Queued; pending ones refetched on window load. Closing is "No". Choice questions label buttons from the answers. |
| Per-request asker | M/manager.go:445 | U | Question goes to the display that asked. |

## 4. Library, versions, update, pin, rollback, uninstall

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| One library per machine, shared by both clients | M/library.go:93, :204 | U | `packages/library.json` + `library/<id>/<version-key>/`; file lock on every change. |
| Entry fields | M/library.go:53, :93 | U | kind (mudlet, wpk, lib, extension), scope, scopes, trust, versions, needs, suspended(+by), pinned, global_approved, auto_add. |
| Multiple versions, dedupe by sha256 | M/library.go:306 | U | Same version with different bytes gets a suffixed key. |
| Read-only copy and tree-hash verification | M/library.go:538, :603; M/states.go:740 | U | Changed copy shows "broken", will not load. Linked and libs entries not checked. |
| Trust official / user / game | M/library.go:35 | U | Game trust: world scope only, no auto-add. A user reinstall upgrades game to user. |
| Origins | M/store.go:24 | U | file, url, mudlet-repo, registry, game, script, link, rule. |
| Update one or all in a world | M/manager.go:1265, :1296 | U | Linked: reload. wpk: registry newest. Mudlet repo: version differs. File or URL/game/script: content hash differs. Mudlet updates ask again. Manual only: no automatic package update check exists. |
| Upgrade safety | M/manager.go:733, :838 | U | Same-name reinstall without update is refused. Failed new version restores the old one and its data. Grants, priority, needs carry over. Mudlet world data is reset on upgrade (backup during it). |
| Update widening scope | M/library.go:306 | U | Scope falls back and global approval is cleared. |
| Pin | M/ops.go:63 | U | `pin <pkg> [version\|off]`, no version = running one. Update skips pinned. |
| Rollback | M/ops.go:105, :135 | U | Previous installed library version in this world, then pins it. Only if still referenced. |
| Garbage collection | M/states.go:830 | U | Version removed when no world or shared activation uses it. |
| Uninstall here | M/manager.go:1115 | U | Raises uninstall events, removes everything owned, data and settings; reports what is left; excludes the world from the auto-add rule. |
| Uninstall everywhere, keep data | M/states.go:347 | U | `-k`; GUI default is keep, checkbox "also delete its data in every world". |
| "Here or everywhere?" question | M/packagecmd.go:794 | U | When used elsewhere: `/package here\|everywhere\|no`. |
| Registry, signatures | W/pkg/registry.go; sig.go:41; libs.go:27-35 | U,A | Signed `manifest.json` (+`.sig`), two pinned ed25519 keys, per-package signed owner manifest, yanked list, status pulled, `needs_api`, revoked keys. Published entries also carry owner, games, tags, homepage, builtin (ignored by clients). |
| Migrations | M/migrate.go:30; M/overlay.go:43; M/extensions.go; M/cmcppkg.go:51 | U | Old per-world installs, old data folders, extensions.json, cmcp default. Old files kept `*.pre-library`. |
| World rename | M/rename.go:24; W/perm/perm.go (RenameWorld) | U | Moves packages, data, Mudlet home, exclusions, rules, hints, grants, push/speech/scripts-off overrides. |

## 5. Activation, scope, enable/disable/suspend, load order

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| Per-world activation | M/states.go:259; M/store.go:168 | U | `packages/<world>/index.json` schema 2: id, kind, version, state, trust, origin, source, data, module_sync, grants, priority, installed, adopted_from, needs, breached; plus declined offers and push_noticed. |
| Deactivate / enable / disable | M/manager.go:1037, :1070 | U | Disable removes every trigger, alias, timer, key, button, window, handler; data kept. |
| Reload | M/manager.go:1087 | U,A | |
| Adopt another world's game package | M/states.go:243; M/packagecmd.go:520 | U | Notice first; becomes user trust there; list shows "adopted from". |
| Client-wide (global) activation | M/states.go:588; M/activations.go:38 | U | `activations.json`: state, excluded, included, version. Recorded only for packages (see section 18). |
| Global exclusions | M/states.go (SetGlobalExcluded); M/packagecmd.go:665; M/reach.go:98 | U | Excluded world cannot be acted on and its events are not delivered. |
| Client-level approval prompt | M/packagecmd.go:34, :569; F/dialogs/PackageDialogs.tsx:772 | U | Once, stored time. GUI: no default button, acknowledgement checkbox, worded capabilities, signed/unsigned, "can run programs" for TF, "Run in worlds instead". |
| Scope change | M/reach.go:203; M/states.go:552 | U | To global: stops in worlds, keeps data. To world: drops global activation, optionally adds `-w` world. |
| Manifest scope | W/pkg/scope.go:20 | A | String or list; first is default. Mudlet: world or global. TF wpk forced global in GUI. |
| Confinement | M/reach.go:35, :47 | U,A | World package cannot send, echo or listen across worlds, whatever it asks. |
| Auto-add rules | M/states.go:50; M/packagecmd.go:1111, :1133 | U | off, all, game types or families; per-world exclusions (`-x/-i`); confirm lists worlds; new matching worlds get it; type change never removes; no rules for game trust. |
| Suspend / resume everywhere | M/states.go:427 | U | Activations kept; `suspended_by` user, registry or revoked. |
| Breach switch-off and re-enable | M/states.go:470 | U | State "breached"; GUI Re-enable button. |
| Library states | M/states.go:27 | U | installed, active, suspended, broken. |
| Activation states with reason | M/states.go:35, :668 | U | running, waiting, failed, breached, stopped, excluded, inactive. |
| World load order | M/states.go:502; M/packagecmd.go:852 | U | `order <pkg> n\|first\|last\|before p\|after p`; applies at next load. |
| Dependency ordering | M/runtime.go:303 | A | Resolver order for Lua: wpk `deps` hard (waits), Mudlet config dependencies soft (order only). |
| Module priority | M/manager.go:1027 | A | `get/setModulePriority`, stored and returned. No ordering effect found. |
| Auto-start on connect | T/packages.go:137; C/internal/engine/packages.go (packagesConnect) | U | World with enabled packages gets its Lua state. |
| cmcp-0.2 as user-activated package | M/cmcppkg.go:36, :98, :110 | U | Off until activated; every-world or per-world; one-time hint for CobraMUSH worlds. |

## 6. Libraries and Lua runtime resolution

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| Needed libraries and ranges | T/libs.go:42; C/internal/engine/libs.go:47 | U | tf-lib ^5.0.8, cairn-tf ^0.1.3, help; on demand cmcp-0.2 ^0.4.0, wpmu-ui ^0.1.0, mudlet-lua ^5.1.2. |
| Lookup order | W/pkg/libs.go:145; T/mudletmode.go:89 | U | Bundled next to binary, libs.lock; overrides `$WPMU_SCRIPTLIBS`, `$WPMU_LIBDIR`, `$WPMU_MUDLET_LUA`, `/set mudlet_lua_dir`. |
| `libs.lock` and integrity check | W/pkg/libs.go:266, :315 | U | Size/mtime then rehash; reports at start (T/libs.go:437). |
| On-demand consent | W/lang/tf/boot/ondemand.go:48 | U | Shows version, size, licence, URL. "No" remembered; headless gets "deferred" and one notice. |
| First-run library offer | T/libs.go:391; F/dialogs/LibrariesDialog.tsx | U | GUI dialog with purpose, size, licence, URL, Not now / Download; "Not in the registry yet" list. |
| Update check and install | W/lang/tf/boot/boot.go:636, :694 | U | At most every 24 h; decline skips that version. |
| Decisions and update policy | W/ledger/ledger.go:326; C/internal/engine/boot.go:226 | U | `state.json`: decision installed/declined/ask, declinedRange, autoUpdate ask/on/off (per library and default), latest, skip, lastCheck, lastOffered. |
| Preferences > Scripting > Built-in libraries | F/dialogs/prefs/scripting.tsx:106 | U | Columns Library, Version (needs range), Loaded from, Signature, Decision, Updates, Newest. Check, Install updates, Libraries..., Show folder. |
| Which Lua library for a Mudlet package | M/lualib.go:170, :109 | U | Asked once at install (Mudlet's recommended, or cairn + mudlet-compat); stored as needs mode; follows world's other packages; non-interactive defaults to Mudlet without download. |
| Runtime needs override | M/packagecmd.go:957 | U,A | `module=wpmu\|mudlet\|any\|a\|b[@range]`, `mudlet`, `wpmu`, `isolate`, `reset`; library-wide or `-w`. |
| Manifest needs | W/pkg/wpk.go:138; W/pkg/resolve/resolve.go | A | Modules: Inspect, StringUtils, TableUtils, DebugTools, DateTime, DB, Geyser, GUIUtils, Other, GMCP, KeyCodes, CursorShapes, TTSValues, IDManager; plus `mudlet-compat/abi`, `cairn[.x]`. |
| World resolution file | M/runtime.go:41, :240 | U | `runtime.lock.json`: states (main and isolated), per-module implementation, reasons, who constrained, load order, waiting, notes. |
| `lua_force_mudlet` | T/mudletmode.go:53; F/dialogs/WorldManager.tsx:1216 | U | Module list or `all`; world then global. |
| Lua dialect `lua_mode` | T/mudletmode.go:40; F/dialogs/prefs/scripting.tsx:442 | U | native, mudlet, automatic. Installing a Mudlet package switches the world unless native was chosen. |

## 7. Permissions

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| Principals | W/perm/perm.go:15; M/reach.go:47 | U | user, world package, extension, game; "Pushed" flag. |
| Capability strings | W/perm/perm.go:35-75; W/perm/reach.go:40-130 | A | fetch:game-packs, worlds:{all,read,connect}, ui:{client,world,workspace,window,all,commands,menu,focus}, session:{capture,send,connect:HOST}, gmcp:PKG, gmcp:supports, store, process, notify, media, speech:{listen,speak}, packages:{install,manage}, keys:global, settings:client, tf:eval, clipboard:{read,write}, events:global, lua:reflect, fs:read:, fs:write:, net:HOST, call:PKG/NAME. |
| Declarable in package.xml | W/pkg/packagexml.go:368 | A | notify, media, process, ui:menu, ui:commands, ui:client, worlds:all, net:, fs:read:, fs:write:, with reason. |
| Reach classes | W/perm/reach.go:14, :86 | U,A | world / client / outside / never. World package may not declare cross-world or process (refused at install, M/reach.go:160). |
| Implicit grants | W/perm/perm.go:411 | A | ui:world, store, media, fetch:game-packs, session:send, session:capture, gmcp:*. |
| Hard denials | W/perm/perm.go:456, :559 | U | process and cross-world to world packages; speech:listen to pushed packages; session:connect never remembered. |
| Covering rules | W/perm/perm.go (Covers) | A | Parent gmcp covers children; path covers subtree; write covers read; ui:menu = ui:commands. |
| Answers / grant scopes | W/perm/perm.go:339, :544 | U | once (session), always (world), every world where active (`*`, not pushed), deny (session). Keyed by world, package, signer or hash. |
| Prompt wording | W/perm/reach.go:130 | U | Plain sentence plus capability string. |
| GUI prompt | F/dialogs/PermissionPrompt.tsx | U | World, package/extension, signer or unsigned, capability, why; Deny, Allow once, Always, Allow in every world; queue. |
| Terminal prompt | T/scope.go:141 | U | Keys 1, 2, 3, n. Headless refuses (T/jsstage.go:670). cmcp-0.2 gets its game's gmcp packages automatically. |
| Granted-permissions table and Revoke | F/dialogs/prefs/tabs.tsx:176 | U | World, Package or extension, Permission, Signer, Since, Revoke; filtered per world. |
| Grant files | W/perm/file.go:21, :93; C/app.go:159 | U | GUI `client-grants.json` (`{version,grants[]}`). `grants.tf` format exists for wpmu (section 18). |
| Folder grants per package | M/manager.go:1199, :1242; W/lang/lua/mudlet/packages.go:353 | U | `/package grants\|grant\|revoke`; only `fs:read:/profile...` or `fs:write:...`; own folder always allowed. A separate store from the permission manager. |
| Kill switch | T/luastage.go:268; C/internal/engine/scripts.go:676; W/perm/perm.go:653 | U | `/scripts [on\|off] [-w world]`, session only; stops Lua and JS; denies all package capabilities. |
| Language switches | C/internal/config/types.go:224; F/dialogs/prefs/scripting.tsx | U | Lua and JavaScript off globally or per world. |
| Safe start | T/boot.go:386 | U | `--safe`, `--no-ext`, `--no-stdlib`, `--no-rc`, `--stdlib=`; `$WPMU_BOOTMODE`, `$WPMU_STDLIB`. GUI Help > Restart in Safe Mode. |
| `commands_user/installed/world` | W/perm/perm.go:137, :163; T/addoncmds.go:35; F/dialogs/prefs/scripting.tsx:332 | U | allow/ask/deny; defaults allow, ask, ask; global and per world; also governs menus. |
| `focus_user/installed` | W/perm/perm.go:213 | U | allow, ask, never for game; extensions must declare ui:focus. |
| `speech_packages` | W/perm/perm.go:714; T/scope.go:76 | U | Default allow; pushed packages always ask. |
| `lua_debug_reflection` | W/perm/reach.go:215 | U | off, on, ask. |
| `ui_place` (game panels) | W/ui/wm/place.go; F/dialogs/prefs/tabs.tsx:1363; C/frontend/src/model/ModelWindows.tsx:614 | U | allow/ask/deny; pending notice Show, Always for this package (`uiPlaceAllow`), Not now. |
| Script limits | W/core/limits.go:22; F/dialogs/prefs/scripting.tsx:278 | U | 17 limits (deadlines, memory, instructions, send rate, breach max/window, Mudlet windows/nodes/UI rate, wait limits, reflection); global and per world; Reset to default. |

## 8. Runtime behaviour and scripting API for authors

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| Ownership and clean unload | M/manager.go:28; W/lang/lua/mudlet/packages.go:171 | A | Everything owned by `pkg:<name>`. |
| Install events | W/lang/lua/mudlet/packages.go:77, :171 | A | sysInstall, sysInstallPackage, sysUninstall, sysUninstallPackage; sysLoadEvent replayed to just that package on enable/reload. Partial load errors keep the rest. |
| Items in a folder named after the package; toolbars | W/lang/lua/mudlet/packages.go:77, :663 | A | Button groups become docked toolbars; push-down buttons. |
| Per-world copy-on-write `/profile/<name>` | M/overlay.go:30 | A | Also `/profile/packages/<name>`. Data in `packages/<world>/data/<id>/`. |
| Data: size, open folder, reset | M/overlay.go:228; C/internal/engine/packagedata.go; F/dialogs/PackageDialogs.tsx:855 | U | Reset confirms and reloads. GUI only; no command. |
| Mudlet package functions | W/lang/lua/mudlet/packages.go:400; modsync.go; modprio.go | A | getPackages, getModules, get/setPackageInfo, get/setModuleInfo, install/uninstall Package/Module, reloadModule, getModulePath, enable/disable/getModuleSync, get/setModulePriority. |
| Module sync | M/overlay.go:314 | A | Item edits saved back to the shared file; other synced worlds reload. |
| wpk Lua entry | W/lang/lua/mudlet/packages.go (LoadWPK, nativeTarget) | A | Own environment; runs in native or Mudlet mode; `start(gnext)`. |
| gnext object | W/lang/lua/gnext.go:49 | A | Subscribe only to manifest `<subscribe>`; timers at least 50 ms; 3 errors in 10 s disables a listener. |
| Menus | W/lang/lua/menu.go:73; C/app_menus.go; F/menu/MenuBar.tsx:137 | U,A | `wpmu.ui.menu.add/update/remove/list`; Tools > world > package or world top menu; shortcut clash notice; user can remove a package's items. |
| Addon commands | C/app_mudlet.go; F/AddonCommandsBar.tsx; T/addoncmds.go:115 | U,A | GUI toolbar with remove; terminal `/commands [text]`, `/command <id\|name>`, `remove`, `allow\|deny <pkg>`. |
| `wpmu.settings` | W/world/scriptsettings.go:32 | A | Own `scriptvar_` values and `kecho` only. |

## 9. Extensions

| Capability | Where | U/A | Notes needed to reproduce |
|---|---|---|---|
| `/extensions` | M/extensions.go:221, :224 | U | list; `on\|off <id> [-g]`; `default <id>`; `reload <id>`; `dev <id> <folder\|off>`. Aliases enable/disable/ls. |
| Global switch, per-world override | M/extensions.go:55; activations.json | U | |
| Development folder | M/extensions.go:182 | A | Unsigned; manifest checked; GUI confirmation. |
| Preferences > Extensions | F/dialogs/prefs/extensions.tsx:45, :211 | U | Card: id, version, signed/unsigned/development badge, running in world, description, source and folder, declared permissions, held grants, switch (All/world: As all, On, Off), Reload, Show folder, Load from a folder / Use installed copy, note. Panel: Check for updates, Install, Show folder. |
| Auto-add for cmcp | M/packagecmd.go:1629 | U | all or off only. |

## 10. Slash commands

All of `/package` also answers to `/pkg` (W/lang/tf/packages.go; dispatch M/packagecmd.go:168; usage M/commands.go:37). Quoted names allowed. `-w <world>`, `-g`, `-l`, `-n`, `-k`, `-e`, `-d`, `-x`, `-i`; `-r` and `-a` are rejected with explanations. `/package` in an attached world acts on this computer.

| Command | Where | U/A | Notes |
|---|---|---|---|
| (none) / `list`, `ls` `[-w\|-g\|-l]` | M/packagecmd.go:1231, :1268, :1303 | U | World list: position, name, version, kind, state+reason, origin tags, client-wide acting here. Library: id, version, kind, scope, state, where, tags (game, built-in, pinned, rule). |
| `-e\|-d <pkg>` (`-g`) | :520, :602 | U | |
| `-x\|-i <world> <pkg>` (`-g`) | :665 | U | Global exclusion, else rule exclusion. |
| `install`, `add` `<name\|file\|url>` `[-w\|-g\|-n]` | :168 | U | |
| `link <folder\|file> [-w\|-g]` | M/manager.go:956 | U,A | |
| `enable`, `disable`, `reload` | :168 | U | |
| `uninstall`, `remove`, `rm` `<pkg> [-k] [here\|everywhere]` | :794 | U | |
| `here`, `everywhere`, `yes`/`y`, `no`/`n`, `help` | :168 | U | |
| `info <pkg>` | :1351 | U | scope, trust, library state, versions, active in, client-wide, auto-add, pinned, suspended, needs, settings keys; in world: title, version, author, from, folder, sha256, signer/unsigned, state, adopted, installed, grants, needs, depends, repo page, running counts, 12 lines of description. |
| `update`, `upgrade` `[<pkg>]` | M/manager.go:1265 | U | |
| `pin`, `rollback` | M/ops.go | U | |
| `suspend`, `resume` | M/states.go:427 | U | |
| `order` | :852 | U | |
| `scope <pkg> [world\|global\|client\|client-wide]` | :746 | U | |
| `needs <pkg> [...]` | :957 | U,A | |
| `grants [<pkg>]`, `grant\|revoke <pkg> <cap>` | :1071 | U | |
| `settings` | M/settingscmd.go:54 | U | Section 2. |
| `autoadd <pkg> [off\|all\|types]` | :1133 | U | Aliases none, *, every, everywhere. |
| `/mudletrepo [list] \| search\|find \| info \| install \| refresh \| <words>` | M/commands.go:119 | U | |
| `/extensions` | M/extensions.go:224 | U | Section 9. |
| `/lib list\|status \| offer\|install [-c<macro>] <id>\|missing \| check [-f] \| update [-a] [id] \| decide \| autoupdate` | W/lang/tf/boot/commands.go:90 | U,A | TF functions lib_needs, lib_missing, lib_state, lib_dir, lib_version, lib_decision, lib_autoupdate, lib_check_due. |
| `/wpstate [list]\|get\|set\|unset [-s]`, `/wpask`, `/ext activate-enabled` | W/lang/tf/boot/commands.go:272 | U,A | `%wpstate_*` overrides for a session. |
| `/fetch_libs [--all \| <lib>...]` (GUI) | C/internal/engine/libs.go:414 | U | |
| `/scripts` | section 7 | U | |
| `/commands`, `/command` (wpmu) | T/addoncmds.go:115 | U | |
| `/worldset`, `/set` | section 12 | U | |

## 11. Command line

| Command | Where | U/A | Notes |
|---|---|---|---|
| `wpmu --fetch-libs [-y\|--yes] [--all \| <id>...]` | T/libs.go:266 | U | Default: start needs. |
| `wpmu --libs` | T/libs.go:323 | U | Exit 1 if a start library is missing. |
| `wpmu --safe` etc. | T/boot.go:386 | U | |
| `wpmupkg` | W/cmd/wpmupkg | A | Section 1. |

wpmu has no command-line flag that installs or lists packages.

## 12. Configuration keys and files

| Key | Where | U/A | Notes |
|---|---|---|---|
| `mudlet_push` / `mudletPush` | T/packages.go:124; C/internal/config/types.go:71, :232 | U | Global and per world (also `/addworld`). |
| `lua_mode` / `luaMode` | types.go:64; T/mudletmode.go:40 | U | Per world. |
| `lua_force_mudlet` / `luaForceMudlet` | types.go:67 | U | |
| `mudlet_lua_dir` | T/mudletmode.go:89 | U | wpmu variable. |
| `commands_*` / `addonCommands` | types.go:74, :234 | U | |
| `focus_user`, `focus_installed` | T/addoncmds.go | U | |
| `speech_packages`, `lua_debug_reflection` | section 7 | U | |
| `ui_place` / `uiPlace`, `uiPlaceAllow` | types.go:77-82, :238 | U | |
| `script_*`, `mudlet_max_*` / `scriptLimits` | types.go:54, :218 | U | |
| `lua`, `js` per world; `luaOff`, `jsOff` | types.go:224 | U | |
| `scriptErrors`, `scriptStackTraces` | types.go:228; F/dialogs/prefs/scripting.tsx:499 | U | output, log, both; Script log window. |
| `scriptsDir`, `libDirs` | types.go:167 | U | |
| `$WPMU_HOME`, `$WPMU_SCRIPTLIBS`, `$WPMU_LIBDIR`, `$WPMU_MUDLET_LUA`, `$WPMU_HELP` | T/libs.go, mudletmode.go | U,A | |

| File under `<data>` (`~/.wpmu`) | Holds |
|---|---|
| `packages/library.json`, `packages/library/` | library |
| `packages/activations.json` | global and every-world activations, exclusions, inclusions |
| `packages/<world>/index.json` | world activations and order |
| `packages/<world>/runtime.lock.json` | Lua resolution |
| `packages/<world>/data/<id>/`, `<id>.settings.json` | data and settings |
| `packages/global/` | client-wide data and settings |
| `packages/<world>/mpkg.packages.json` | repository cache |
| `packages/hints.json`, `migrate*`, `cmcp-0.2.migrated` | one-time hints, migration |
| `mudlet/<world>/` (`window-layout.json`) | Mudlet home, saved layout |
| `libs/`, `libs.lock`, `state.json` | libraries and decisions |
| `cache/fetch/`, `cache/js/` | downloads |
| `client.json`, `client-grants.json` | GUI settings and grants |
| `worldsets.tf` | wpmu per-world settings |
| `extensions.json` | legacy, migrated |

## 13. GUI: menus and entry points

| Capability | Where | Notes |
|---|---|---|
| Tools > Packages..., Mudlet Repository..., Libraries... | C/menu.go:75; F/menu/MenuBar.tsx:116 | Keys P, M, L in the web menu. |
| View > Script Log | C/menu.go:60 | |
| World manager > Packages section | F/dialogs/WorldManager.tsx:1007 | |
| World manager world settings | F/dialogs/WorldManager.tsx:1201-1270 | Lua dialect, force Mudlet, push, game panels, script limits. |
| Preferences: Scripting, Extensions, Security | F/dialogs/prefs/ | Searchable rows with keys. |

## 14. GUI: Package Manager and its pages

| Capability | Where (F/dialogs/PackageDialogs.tsx) | Notes |
|---|---|---|
| List columns | :505-516 | Name (title (id)), Version, Kind (with language), Scope (world / CLIENT), Active in, State, Trust. Includes extensions and libraries. |
| Badges | :386 | built-in, game, linked. |
| Search | :418 | All words over id, title, description, kind, where. |
| Filters | :449-502 | All, Client-wide, World (selector), Problems (count: broken, failed, breached, waiting). |
| Install bar | :559 | World selector, file, repository, link folder, URL. |
| Relay packages section | :664 | Read only; "Install on this computer"; old-name packages from earlier versions. |
| Overview | :1037 | Kind, State, Active, Trust+signer, Delivered by, From, Files, SHA-256, Installed, Versions, note. |
| Extension activation | :1096 | Run client-wide / every world, exclude checkboxes, capabilities. |
| Package activation | :1139 | Scope with Run client-wide... / Run in worlds instead (with reason when not offered); per world: active checkbox, state, position n of m, rule/adopted tags, up/down, Re-enable, Remove from world (confirm), Include again. |
| Add automatically | :1299 | Off / every world / game types, Apply. |
| Suspend everywhere / Resume | :1357 | |
| Settings, Data, Uninstall | :1371-1396 | Data: size, Open data folder, Reset this world's data. |
| Live refresh | :323 | on `packages` and `extensions` events. |

| Capability | Where (F/dialogs/WorldPackagesSection.tsx) | Notes |
|---|---|---|
| World table | whole file | #, Package (rule / adopted), Version, Kind, State; up, down, Activate/Deactivate, Remove, Data..., Details... |
| Every world and Client-wide extensions lists | | Exclude / Include this world. |
| Add a package from library | | With adoption notice, "Add it anyway". Install a new one... |
| Attached world hint | | |

| Capability | Where (F/dialogs/PackageDialogs.tsx:1437) | Notes |
|---|---|---|
| Repository browser | | Search, Refresh, icon, title, version, author, description, page link (confirm before opening), Install / Reinstall, "installed x", "n of m · index date". |

## 15. Remote and attached worlds

| Capability | Where | U/A | Notes |
|---|---|---|---|
| Packages run on the rendering computer | M/relayworld.go; C/internal/engine/packages.go; T/relayworld.go | U | Key `host:port @relay`; `-w` with TF names rewritten. |
| Relay packages read-only to displays | W/front/remote/pkg.go:79, :102; pkglib.go | U | list, info, library, needs, grants, settings (secrets masked), scope, autoadd, repo, icon; every change refused "Runs on <relay>: manage it there"; `pkg.changed` refresh. |
| Install relay package here | C/app_mudlet.go (InstallRelayPackageHere) | U | From its original source. |

## 16. Notices users see (keep equivalents)

Mudlet mode switched; package waits (with the command that fixes it); added by rule; "your library copy stays: another world uses it"; "Nothing it made is left / Still left: ..."; game offers an interface while Never; broken copy; migration lines; refused permission log lines. Sources: M/manager.go, M/states.go, M/runtime.go, W/perm/perm.go.

## 17. Author documentation

`L/help/files/topics/`: packages.md, packages-wpmu.md, cmd-package.md, cmd-mudletrepo.md, cmd-extensions.md, cmd-lib.md, libraries.md, extensions.md, mudlet.md, security.md. packages.md is stale (says the GUI cannot install, and describes the pre-library folder layout).

## 18. Present in code but not (fully) wired today

Decide for each: finish, or drop on purpose. Checked by grep across the three repositories.

| Item | Evidence |
|---|---|
| JavaScript `.wpk` packages do not run | Neither client sets `mpkg.Options.JS` (`lang/js` Target exists). |
| `package.xml` packages run no entry | Neither client sets `Options.Host`. Views, routes, sounds, widgets are parsed; no consumer seen in the package manager. |
| TF packages do not run | Lua and JS targets refuse other languages. |
| Client-wide packages never execute | Recorded; state "waiting: client-level context, not built yet". |
| wpmu omits `GameType`, `Worlds`, `Stopped`, `LibraryChanged` options | Game-type rules cannot match in wpmu; "stopped" never shows; any `-w` name accepted. |
| wpmu does not persist permission grants | `perm.ReadTF/WriteTF` have no callers; "always" lasts one run. No `/grant` command. |
| Breach state never set by clients | `MarkBreached` has no caller (JS realm disables itself in memory only). |
| Suspension by registry or revoked key | No caller; no yank/revocation sweep of installed packages. |
| Dry-run conflict preview | `DryActivate/DryNeeds` unused. |
| `needs.engine`, `needs.features`, permission `reason` | Parsed; no enforcement or display found in mpkg. Neither client sets `Options.API`, so `needs_api` is unchecked for packages. |
| `perm.SetManifest` | No caller: extension manifest permissions are not pre-approved through the permission manager. |
| GUI has no Update, Reload, Pin, Rollback, needs, folder grant controls | `PackageAction` and LibraryOp `update`/`reload` exist but no screen calls them. Command only. |
| `.gnpk` | Accepted by `/package install`, not by GUI drop/picker or terminal paste. |
| `wpmupkg pack` cannot write entry, title, settings, scope, permissions, needs, deps | A runnable world package needs `entry`; the tool cannot set it. |
| Older `.wpk` release from file | Code comment says allowed; the check refuses anything but the current release. |

## Capabilities most likely to be lost in a rewrite

1. Per-world copy-on-write data over a shared read-only library, with data reset, keep-data uninstall, and restore on failed upgrade.
2. Settings details: secrets (masked everywhere, kept out of history), `perWorld` on global packages, change callbacks, keeping values a newer schema rejects.
3. "Here or everywhere" uninstall; rule exclusion remembered when removed from one world.
4. Game-delivered trust rules: never client-wide, no auto-add, no listening, adoption notice, declined offers remembered.
5. Waiting/failed states with a reason and the fixing command.
6. Clean unload by owner, and Mudlet event semantics (sysInstall order, replayed sysLoadEvent).
7. Mudlet modules: link, reload, sync back to file, priority, script-initiated install.
8. Lua library choice and per-module needs overrides, including isolate and force-Mudlet.
9. Command-only features with no GUI (pin, rollback, needs, folder grants, update).
10. Terminal parity: text consent prompts, path paste, headless deferral without download.
11. Per-world and global layering for every policy key, including script limits and panel placement.
12. Development workflows: linked folders, extension dev folder, safe start flags.
13. Relay behaviour: local execution, read-only remote view, consent routed to the asking display.
14. Migration of existing `library.json`, `index.json`, settings, grants and `state.json`.
