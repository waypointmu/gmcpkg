# Shared layers

A shared layer is a folder of installed packages that every program of a host family reads in place, instead of each
account keeping its own copy. An administrator (or the installer a person ran) puts packages there once.

```
<layer>/packages.json            the index: what is installed here, and what each package is for
<layer>/pkgs/<name>/<version>/   the package's files, and its manifest as mudpackage.json
```

## The index

`packages.json` is `{"format": 1, "packages": [entry...]}`. An entry holds the package's basic metadata (`id`, `version`,
`kind`, `title`, `targets` (the platforms it is for), `provides`, `requires`), where its files are (`dir`, under the
layer), its identity (`manifest_sha256`, `archive_sha256`), why its code may run (`trust`, `signer`, `origin`, `source`),
and the signed `manifest` and `signatures` records themselves, so a program can verify a package without opening
anything else.

The index records what is installed and what it is for. It says nothing about what is switched on: that, the permissions
granted and the settings belong to each account and stay in its own state.

## Writing: `Manager.PublishShared(layer, name, archive)`

Checks that the release is signed by a signer the built-in root certifies, writes the files (readable by everyone) and the
manifest into `pkgs/<name>/<version>/`, then replaces the index as a whole, under a lock. A reader sees the old state or
the new one. Nothing in the layer is private: there is no store of the administrator's own.

## Reading: `Config.Shared` and `Manager.AdoptShared`

A host lists the layers it may trust (a system layer only if root owns the files and nobody else can write them). Then
`AdoptShared` brings what is for this host into the account's state:

- an entry whose targets do not name this platform (or whose kind the host does not accept) is passed over in silence;
- an entry becomes a record that points at the files in the layer (`Installed.Shared` names the layer; there is no `Dir`);
  nothing is copied;
- the account's own copy of the same id wins when it is as new; otherwise the newest version across the layers wins, the
  first layer listed on a tie;
- the account's choices (on or off, grants, settings, order) carry across versions;
- a record whose entry has gone is dropped, with its data kept as for any removal.

Every load still verifies the signature records against the built-in root and the account's revocations, and checks the
files against the manifest. A folder may hold extra files (the manifest is one); every listed file is hashed.

Such a package belongs to whoever installed it: `Uninstall`, `Repair` and `PrepareUpdate` refuse it with `ErrShared`.
An account can still switch it off.

## One state, two programs: `Installed.Off`

Two programs (a terminal client and a desktop client) can share one state folder. `SetPlatformOff(world, id, platform, off)`
switches a package off for one platform only, for this account; `ForThisHost` then says no on that platform, so the
package can be on in the desktop client and off in the terminal one. A package that does not name a platform is not that
platform's and is never started there, whatever the switches say.
