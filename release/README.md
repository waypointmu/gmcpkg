# release

**Not used now.** Releases are published without a signature of ours; this is kept for if that changes.

Public material the release workflow uses to sign and verify a release of the gmcpkg tool. Nothing here is secret.

- `root-1.json`: the project's software root (authority `gmcp`). Check it against the fingerprint published in the keyring
  (`waypointmu-packages/keyring/gmcp/FINGERPRINTS.txt`) before trusting it.
- `gmcp-release.cert.json`: the certificate the root issued to the tool release key. Scope: the single id `gmcp/gmcpkg-tool`.
  It lasts six months and is renewed from the key vault.

The private release key never lives in this repository. CI reads it from the `release` environment secrets, and only after the
owner approves the run. See `.github/workflows/release.yml`.
