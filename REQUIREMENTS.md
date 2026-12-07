# Requirements

Collected 2026-12-07. "Decided" is what the owner said. "Proposed" has not been approved.
Spec references are to `gmcpkg-std`.

## Both parts

Decided
- One developer works alone today. Nothing may require a second person. Others can be brought on later.
- Right now we own everything; nobody else has adopted the standard.
- Repositories set their own admission rules. We do not dictate what another repository accepts.
- The root key is a plain key file. No hardware token or second factor required.
- Package management lives apart from the main repositories (engine, clients, libraries), so that the spec and its
  rules can change with as little code as possible elsewhere. Main repositories only call it.
- Unfinished specs and package-management code are private. General libraries and wpmu stay public.
- A Lua package manager for Mudlet (later MUSHclient and QMud if possible), built on cairn-lua.

## 1. Signer and package manager

Decided
- Written in Go.
- Public tool eventually; this repository is private for now.

Existing
- `wpmupkg` in the engine (keygen, pub, sign, verify, pack) still writes `.wpk`.

Needed (from spec parts I, V and VI)
- keygen; root version; sole-signer certificate; revocation.
- pack `.mudcpk` (and the optional `.wpkz`); sign; verify.
- generate and verify a static repository.

## 2. Trust server

Decided
- A central service where issuers of signing keys log in, see the keys they issued and revoke them.
- Language is not decided.

Asked about, not yet decided
- A signer requests a signing token online, signs, and the server logs it; logs shared among peer servers.
- Who owns the log when signers are independent organisations.

Proposed
- The server holds no root or issuer keys. A login is not authority: every issue or revoke carries the issuer's own
  signature, which clients check (part V, section 11A).
- Release, scan, index and revocation subkeys may be online in protected CI.
- A signing token is bound to one request hash, single use, and lasts at most an hour (document 10).
- One log per trust root, one sequencer; peers replicate and check.
- Static publishing and CI where possible. Go for the server, since it holds no keys.

## Order

The trust server is **not needed to publish**: a sole signer (part V, section 4A) signs offline with a key file.
Build part 1 first.
