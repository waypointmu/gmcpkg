# gmcpkg (private)

Code for the Generic Mud Client Package Standard (spec: `gmcpkg-std`).

1. **Signing and repository management**: keys, certificates, packing `.mudcpk`, signing, verifying, and
   generating a static package repository.
2. **Online code signing server**. Requirements are being gathered; no code yet.

## Rule for everything here

One developer must be able to publish alone: an offline root key grants a *sole signer* certificate to an everyday
key (spec part V, section 4A). Nothing may require a second person, a scanner, a log or witnesses. Adding people
later must not change the package format.

## Use

The repository root is the Go package a host imports (`github.com/waypointmu/gmcpkg`); `cmd/gmcpkg` is the
command-line tool (run it with no arguments for usage). Inside the `squat` go.work tree, build with `GOWORK=off`. As a
private module, importers need `GOPRIVATE=github.com/waypointmu/*`. The Lua package manager is in `gmcpkg-lua`.

```sh
GOWORK=off go test ./...
scripts/conformance.sh        # needs ../gmcpkg-std, python3 and jsonschema
```

Not implemented yet: the scanned chain (path B), intermediate certificates, key-rotation records, game-offered
packages (path D), `.wpkz`, fetching over HTTPS, and saving client state to disk.

## Never commit

Private keys, passphrases or tokens, even encrypted ones.
