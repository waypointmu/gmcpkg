# Contract notes

Where `16-trust-contract.md` was silent, ambiguous or looser than seemed safe, this is what the code does. Each is the
stricter reading unless it says otherwise. The contract itself was not changed.

## Certificates

- A child's origins must be inside every ancestor's non-empty origins, not only its signer's. Section 2 does not list
  origins among the things that narrow.
- The name exception: a reserved name only when both the signer and the intermediate cover it; an unreserved name
  outside the signer's own only for a signer with an approve right, and only when a names file shows it is free.
- Anything signed by a staff or device key counts only when it is on the trust list with a first_seen no later than
  that signer's valid_until.
- game and author may be certified by the root (section 2).

## Names

- `srv/` and `c/` names "held by communities": every certificate that publishes (staff, device, author, sole signer,
  delegate) may name one only if an intermediate tops its path and holds that name. So the root cannot certify a sole
  signer, a release key or an author for a `c/` or `srv/` name directly; it certifies the community first. A repository
  certificate is exempt: it serves names and holds none.
- A game's origin vouch (origin staff delegations) names `mu/` names only.
- Root `reserved_namespaces` are name patterns like any other; a root with another form is refused.
- A host package's id (`_<format>/<name>`) is not a package id and keeps two parts.

## Expiry, revocation and the list

- An expired list is not a refusal (section 8): every new install asks, `approved` installs as data only, installed
  packages keep running, unattended single fetches are refused. A list accepted earlier that can no longer be loaded
  counts as expired.
- An expired, un-notarized certificate gets the usual prompt (section 8). An installed package keeps running only if the
  player had said yes to running it; a contained sole-signed install stops at expiry unless notarized.
- Installed releases (section 8): only `compromised` or `distrusted` reaches them. Compromised still needs a notarization
  (section 8). Any other reason stops signing and new installs without a notarization, never what is installed, the
  uncertified key and game-origin revocations included. A release is installed when it is the current copy: rolling
  back to a previous copy is judged as a new install (stricter).

## Records the contract does not define

- Scan and audit: `{"format":1,"manifest_sha256","verdict":"pass"|"fail","languages","permissions","findings","time",
  "path","sigs"}`, signature types `scan` and `audit`. Any verdict but pass cancels the attestation.
- A game's certificate travels in the package as `signatures/game.json`, `{"path":[...]}`, and counts only for that
  game's own offer.
- An approval reply is `{"format":1,"nonce","key_id","path"}`.
- `trust/revoked/<sha256>.json` is named by the canonical hash of the revocation object.
- Only the list-key holder writes `names.json`.

## Delegates (section 9)

- A delegation fits inside its signer's validity. Revoking the signer's key revokes the delegation.
- For names and pins a delegate is the key it acts for. A game key's delegate is bound to the game's origins.
- A delegate certificate with any attestation is refused (section 9), whoever signed it. No delegate is a sole signer, so none
  runs without asking on its certificate alone. Whether a delegate may act for an existing sole signer is undecided and
  not supported. Releases signed by a 30-day delegate need a notarization to keep running unasked after it ends.
- "Only a delegate key may be stored without a password": the library cannot know a key's role when it stores it. So an
  unprotected key signs only package, repository, tool-release, request and login records, never a certificate,
  revocation, list or notarization. A tool release needs the right `sign-release`, for a sole signer as for a delegate; so a
  `sole-signer` certificate may hold it (it is not given by default: `-rights publish,sign-release`).
  `gmcpkg trust certify`, which sees only a public key, cannot tell how its owner stores it.
- The host's pinned-trust list matches the delegate's own key, not the key it acts for.

## A client with no list

- A client with no usable list for its root (never accepted one, the repository carries none, the saved one is
  missing or does not verify) behaves as with an expired list (stricter than section 8's words). `sole-signed`, `scanned`,
  `audited` and `approved` paths do not run without asking; `approved` is offered as data only. A repository or game
  the player added by hand, developer mode and files the player trusts work as before. An expired list now follows the
  same rule (before, it also asked about hand-added sources).
- With no list there is no names file, so a certificate that needs the name exception is refused (`scope`), and one
  signed by a staff or device key is refused (`unlisted`).
- `host verify` (`HostVerify`) only reports whose signature a file carries: it takes no trust list, and its `sole`
  label is not leave to run it.
- The host's shipped packages (`Seed`) and a shared layer's administrator (`PublishShared`) vouch for what they
  install, with or without a list.

## Memory is per root

- **The same root** means the same lineage: two chains share a root version document, by the hash `previous_sha256`
  names (canonical JSON of the whole document, `sigs` included). Sharing a key does not count, since anyone can list
  another's public key in a root of their own. A `previous_sha256` alone does not count either: a host that wants its
  memory to survive a renewal keeps building in the earlier version, or has walked to the new one before dropping it.
- Kept per root: the list floor, first_seen times, name holders, revocations and the sequence floors of certified
  repositories. With no root built in, a game's own revocations are kept apart too.
- `ForgetRoot` drops all of these, and so gives up the refusal of older lists for that root: only the player may ask.
- A moved name is shown, and asks, until the player accepts the holder now shown. A name that moves twice still says
  whom it was first taken from; one that moves back is no longer shown.
- A verified saved list is reused for at most an hour, and verified again when the file, the root, the floor or the
  revocations change, or it expires.

## Revocation reasons

- Only `rotated`, `expired`, `retired`, `compromised` and `distrusted` are made or accepted, game-origin revocations
  included. An entry with another reason is an error, so a trust list carrying one is refused (`list_invalid`) and
  nothing runs unasked on it. The origin-revocation schema still allows any string.
- A repository's `revocations.json` takes back releases only; `repo` refuses `-revocations` and a `-withdraw` value
  that is not a manifest hash.

## A list key that was stolen

- When the root revokes a list key as `compromised` or `distrusted`, what its lists set is dropped: floor, `generated_at`,
  first_seen and name memory. Only a root entry counts (only the root certifies list keys), so whoever holds the stolen
  key cannot cause the drop. A `rotated` or `retired` key keeps its floor.
- What other list keys set stays: the floor is remembered per list key, and the highest remaining one applies.
- No list generated before the revocation's `effective_time` is accepted afterwards, so an old list cannot be replayed
  into the gap. A date ahead of now sets no such bound. Revocations are never dropped, and lists still expire.
- Limits: honest lists the stolen key signed before the theft are dropped with the rest, so a name only they showed is
  no longer remembered, and a move of it is not flagged. A client that only ever saw that key starts with just the
  date bound. Repository sequences are not learned from lists and are untouched.

## Stricter readings of the list and repositories

- A list not already accepted needs a signer certificate that is good now, not only when the list was made. The list
  already accepted stays good until its own expiry.
- A notarization, or a passing scan or audit, counts only when first listed inside its signer certificate's validity.
  A failing one always counts.
- A certified repository's certificate covers each whole namespace pattern. Its `repo.id` names its pins only when it
  is inside those namespaces; otherwise the repository is known by its key.
- With the accepted list not to hand, the names it showed held are still held, and no name exception is allowed.

## Other vectors

`cases.json`, beyond paths, lists, requests and logins:

- `client`: load `previous` and then `trust` (either may be absent) into a new client and open `file` with no source.
  `package_path` is the path offered to a new install, `ask` whether it must ask first. With `list_lost`, start again
  after `previous` with only what was remembered.
- `repo`: load `trust`, add the repository folder `file`; `pin` is what its releases and author keys are kept under.
- `roots`: `file` holds two chains; `same` says whether what is remembered under `a` serves `b`.
- `previous_now`: when `previous` was accepted.
- `list` with `then`: after `previous`, accept each bundle of `then` in order (at `now`), carrying the floor along.
- `path` with `present`: the release is installed now.
- `tool`: whether the path's key may sign the tool release `id`.
