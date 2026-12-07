# How the WaypointMU clients use packages

These are WaypointMU's own choices (owner, 2026-12-07), not part of the package standard (`gmcpkg-std`). They apply to
the desktop client, `wpmu` and the IDE.

## cairn is a core library

- cairn ships with every client and underpins many of its features. Anything may use it: packages and the player's own
  scripts.
- `require("cairn")` (or `import … from "cairn"`) from a script that declares no version gets the **default line**: the
  one the client was built against, unless the player changes it. `require("cairn@2")` asks for a line.
- Contained code gets a cairn limited to what that code is permitted; what it creates is removed when it stops.

## Base libraries

- The installer carries signed releases of the base libraries and installs them through the package manager into the
  client's library store, so a new installation works offline. It never replaces a newer installed version.
- The package manager updates them afterwards.
- Core libraries cannot be removed or disabled. If an update fails to load, the client returns to the previous version,
  or the one it shipped with.

## Export and import

- One file holding sources, installed packages and versions, pins, per-world activation and order, autorun choices,
  settings and optionally package data.
- Never secrets, trust decisions, permission grants or keys: import asks again.
- Import installs by the normal checks; what cannot be found is listed, never substituted.

## Opening and dropping packages

Dragging a `.mudcpk` onto the client, or opening one, shows the package manager's install view for it (title, author and
how it is trusted, what it asks for, what it needs, and whether it is new, an update, a reinstall or older). Several are
confirmed together. One that fails verification says why and cannot be installed.
