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

A token works for that plan only, once. A plan lasts 15 minutes. A failed `apply` uses both up: plan again.

`Approval`: `run` (ids whose code may run with full access), `grant` (id to permission names), `trust_file` (ids whose
opened file the player chooses to run). Everything left out is a no.

Methods that return a plan: `plan.install`, `plan.update`, `plan.files`, `plan.folder`, `sources.add`; and, only when
they add trust, `sources.set` (`trust_code: true`), `trust.game`, `trust.developer`, `trust.accept_key`, `client_wide`,
`grants.set` (allow, or forgetting an answer).

### A change in a plan

`action` is `new`, `update`, `reinstall`, `older` or `refused` (with `error`). Also: `id`, `title`, `description`,
`kind`, `version`, `from`, `world`, `source` or `file`, `dependency`, `alongside`; why code may run (`trust`:
`sole-signed`, `trusted repository`, `trusted game`, `trusted file author`, `developer mode`, `data only`), `signer`
(author key fingerprint), `old_signer`; `has_code`, `language`, `contained`, `full_access`, `needs_run_approval`,
`autorun`; `can_trust_file`, `can_trust_game`; `permissions` (`name`, `reason`, `granted`), `settings`, `attributes`,
`files`, `download_bytes`.

## Methods

`world` is the client's name for a world; `""` is the shared library. `id` is `namespace/name`.

| Method | Parameters | Result |
|---|---|---|
| `state` | `world` | trust choices, `installed`, `grants`, `running` |
| `list` | `world` (empty: every record; else what is active there, in load order) | records |
| `info` | `world`, `id`, `version` | the record, manifest, folder, `runs_code`, `why_not`, `libraries` |
| `versions` | `world`, `id` | every installed version |
| `search` | `query`, `kind`, `role`, `audience`, `category`, `all` (developer mode) | `items`, `warnings` |
| `updates` | | `items` (`from`, `to`, `pinned`, `yanked`), `warnings` |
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
| `grants.list` | | `where`, `id`, `signer`, `permission`, `allowed` |
| `grants.set` | `world`, `id`, `where` (a world or `*`), `name`, `allow` | nothing, or a plan |
| `trust.game` | `origin` (`host:port`), `on` | nothing, or a plan |
| `trust.developer` | `on` | nothing, or a plan |
| `trust.accept_key` | `origin`, `id`, `key` | plan |
| `trust.forget_file` | `id` | |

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
- **Permission checks** at run time: `Manager.Allowed(world, id, name)`. For a package from a game (`from_game`), the
  host also applies the standard's exception that such a package needs no `lines` or `send`.
- **The package's own API:** `Manager.Storage`, `Manager.SettingFor`, `Manager.SetSetting`.
