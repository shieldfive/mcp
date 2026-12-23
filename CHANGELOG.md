# Changelog

All notable changes to `@shieldfive/mcp` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

## 0.8.2 - 2026-12-23

### Fixed

- The folders you choose for a connection show their names again. Connections
  made since 15 December showed "[name unavailable]" for them, and with
  whole-vault access for everything at the top level. A name made for another
  folder is still hidden. No new connection is needed.

## 0.8.1 - 2026-12-23

### Security

- A folder key made for another folder is refused: nothing is uploaded, created,
  renamed or moved under it. Files in it can still be read. Folders this server
  creates or moves now carry their id in the sealed key; other clients open them
  as before.
- Update `@modelcontextprotocol/sdk`, `zod` and their dependencies to versions
  without known issues. This server talks over stdio, so the HTTP ones did not
  reach it.

## 0.8.0 - 2026-12-23

### Changed

- Every tool that changes something now asks the user through MCP elicitation,
  not only the destructive ones, and a client that cannot show the prompt is
  refused instead of falling back to the preview-and-token flow. Read-only tools
  and previews still never ask.
- Every tool that changes something is now marked `destructiveHint: true`.
- The approval prompt is a short plain summary: what happens, how many files and
  bytes, and the path of every item. Control, bidi and other invisible
  characters in names are written out, long paths keep both ends, and anything
  not shown is counted.

### Added

- `vault_upload` and `vault_move_in` refuse hidden files and files named like
  keys or password stores. `--allow-sensitive-uploads` at startup turns this off.
- `--approve-in-client` (also `SHIELDFIVE_MCP_APPROVE_IN_CLIENT=on`, and a
  setting in the Claude Desktop extension): off by default. For a client that
  cannot show the prompt, it relies on that client's own tool permissions. The
  README lists what that gives up.

## 0.7.1 - 2026-10-12

0.7.0 was tagged but never published to npm: the release workflow passed
`dist/<name>.tgz` to `npm publish`, which npm read as a GitHub repo shorthand.
The tarball path is now `./dist/...`. 0.7.1 contains the same changes as 0.7.0
below.

## 0.7.0 - 2026-10-12

### Added

- Destructive tools (`vault_trash`, `vault_move_in`, `move_local`,
  `trash_local`) ask the user through MCP elicitation before a confirmed call
  runs, showing the approved plan; declining changes nothing. Clients without
  elicitation keep the preview-and-token flow.
- `--no-contents` / `SHIELDFIVE_MCP_CONTENTS=off`: list and search only. The
  tools that decrypt contents (`vault_read_file`, `vault_find_duplicates`) are
  not registered. Both also refuse a connection without the "read" permission,
  ready for list-only connections.

### Fixed

- Uploads open the local file with `O_NOFOLLOW` and `fstat` the descriptor
  against the planned file, instead of checking by path and then opening by
  path (a check-then-use race).

## 0.6.6 - 2026-10-01

### Fixed

- `vault_connect` with `reconnect: true` (or after a restart that lost the
  connection) now revokes the connection it replaces, using that connection's
  own credentials (`POST /api/agent/v1/grant/revoke`), so the owner's Settings
  no longer fills with live duplicates. The revoke is best-effort and never
  blocks the new connection. When it fails, the tool says the old connection is
  still live and where to revoke it. A connection from `SHIELDFIVE_GRANT` is
  left alone and reported, because the user configured it.
- The Claude Desktop bundle (`.mcpb`) now carries the keychain binary for
  macOS (arm64, x64), Windows (x64, arm64) and Linux (x64, arm64 glibc). It was
  built on Linux with a plain `npm ci`, which installs only the build machine's
  binary, so on macOS and Windows the connection was never saved and every
  restart created a new 7-day connection until ShieldFive refused more. The
  build adds each binary from the tarball `package-lock.json` pins (integrity
  checked) and fails if one is missing; CI builds the bundle on every PR.
- Where no keychain is usable, `vault_connect` and `login` save the connection
  to a file only the user can read (0600) and say where, instead of keeping it
  in memory until the next restart. `logout` removes it; a later keychain save
  deletes it.

### Changed

- The bundle build pins the MCPB packer (`@anthropic-ai/mcpb@2.1.2`) and runs
  `npm ci --ignore-scripts`.

## 0.6.5 — unreleased

### Security

- `@shieldfive/crypto` is pinned to `1.0.1` (was `1.0.0-rc.6`). That release
  stops a server-rewritten name envelope (`kdf: "moderate"`) from raising the
  Argon2id cost of every name this server opens, rejects non-canonical
  connection strings, and keeps malformed envelopes inside the library's error
  contract.
- Legacy v0 files (`cipher_version` 1) are checked against the ciphertext size
  ShieldFive recorded for them before they are decrypted. v0 has no length
  binding, so a server that dropped whole trailing chunks could hand back a
  shorter file that still decrypted. The web app already made this check.

### Changed

- Install snippets in the README and `mcp.json` name an exact version.

## 0.6.4 — 2026-09-21

### Changed

- Licensed under MIT instead of Apache-2.0. Earlier versions keep the licence
  they were published under.

## 0.6.3 — 2026-09-21

### Changed

- The Claude Desktop bundle's `author.url` points at the ShieldFive GitHub
  organisation, as Anthropic's extension directory asks.

## 0.6.2 — 2026-09-21

### Changed

- Package, registry and Claude Desktop bundle descriptions and the README
  introduction now lead with moving files into the vault, and no longer
  describe the server as tidy-only.

### Added

- A Privacy Policy section in the README (what the server sends, what it never
  sends, what ShieldFive keeps), and `privacy_policies` plus an icon in the
  Claude Desktop bundle manifest, as the Claude extension directory requires.
- `glama.json` and a Dockerfile, so directory inspectors can start the server
  and list its tools.

## 0.6.1 — 2026-09-21

### Fixed

- Authorizing a connection after `login` (or `vault_connect`) had stopped
  waiting created a live connection that nobody received, and the browser
  showed "This site can't be reached". The link now carries the listener's
  deadline (`exp`), and ShieldFive stops offering to create the connection
  shortly before it, saying to run the command again.

## 0.6.0 — 2026-09-21

### Added

- `vault_move_in`: the "free up space" move in one approval. Up to 50 local
  files go into a vault folder; each is encrypted here, uploaded, **read back
  and compared byte for byte**, and only then is its original moved to this
  server's local trash, with a manifest naming the vault file that holds its
  copy. Nothing is deleted — the space comes back when the user empties that
  trash. The first failure stops the batch and leaves that file and every file
  after it where they are; a file changed after it was read is not trashed.
  The preview refuses a batch that cannot fit the connection's upload
  allowance, and two files that would share a name in the folder.

### Fixed

- An uploaded copy that would not decrypt at all surfaced as a decryption
  error; it is now `verify_failed`, which says the copy is in the vault but not
  verified and the original must stay.
- README said uploads were not available yet.

## 0.5.1 — 2026-09-21

### Fixed

- `vault_upload` failed at the last step on every real upload: finalize
  answered 400 because the request did not carry the SHA-1 of the uploaded
  ciphertext, which ShieldFive uses as the one-part upload manifest (the app's
  own uploads always send it). Nothing was stored as a finished file and
  nothing was charged, but no upload could complete. Found by the first
  production smoke test; the test double now enforces the same rule.

## 0.5.0 — 2026-09-21

Uploads. An assistant can now move a file from this machine INTO the vault —
the direction people actually want when a laptop or a phone backup is full.

### Added

- `vault_upload`: encrypts a file from the allowed local folders here, uploads
  the ciphertext, then **reads it back out of the vault, decrypts it and
  compares the SHA-256 to the file on disk** before reporting success. "The
  server returned 200" is not evidence that a file is safe to delete from
  someone's laptop; a verified round trip is.
- It never removes the local original. After verification it tells the model it
  may offer `trash_local`, which asks for its own confirmation — an upload the
  user approved is not also approval to delete from their machine.
- Needs the new `write` scope and the per-connection upload allowance the owner
  sets when authorizing. Both are enforced by ShieldFive on every request.

### Security

- The file is encrypted to the owner's **public** ML-KEM key, which is checked
  against the fingerprint pinned in this machine's own connection string. A
  server that serves a different key gets nothing uploaded.
- The presigned storage URL is the one request that does not go to ShieldFive,
  and the vault credential is never sent with it. The test fixture fails the
  upload outright if an Authorization header appears on it.
- The upload proof is built by `@shieldfive/crypto` (`buildUploadProofV3`, new
  in 1.0.0-rc.6), so this server and the web app produce the same frame the
  server verifies, rather than two hand-written implementations.

## 0.4.1 — 2026-09-20

### Added

- The server suggests a name for the connection, taken from the AI client's own
  name, so ShieldFive's settings list says "Claude Code" rather than "Other MCP
  client". `login` suggests "ShieldFive MCP (command line)". The suggestion is
  printable ASCII, collapsed and capped at 48 characters; the page sanitizes it
  again and the owner can change it before authorizing.

### Fixed

- 0.4.0 opened `/files/settings/agents`, which is not a route: ShieldFive's
  settings are an overlay on `/files`. The authorize page now opens correctly.
  (Also in the 0.4.0 npm release, which shipped after that fix.)

## 0.4.0 — 2026-09-20

Connecting a vault no longer involves copying anything. Ask the assistant to
tidy your vault, authorize it in the ShieldFive tab that opens, and carry on.

### Added

- `vault_connect`: opens ShieldFive in the user's browser, where the owner
  chooses folders, permissions and expiry as before, and receives the new
  connection over `127.0.0.1`. It is stored in the system keychain. The tool
  reports back while the owner is still deciding and picks up the result on the
  next call, because a tool call cannot wait ten minutes.
- `npx @shieldfive/mcp login` now opens that same page; `login --paste` keeps
  the old behaviour for a machine with no browser.
- `SHIELDFIVE_GRANT=none` keeps one client local-only on a machine whose
  keychain holds a connection for another.

### Changed

- The vault tools are registered as soon as a connection exists, including one
  made mid-conversation, which the server announces with
  `notifications/tools/list_changed`. Until then only `vault_connect` is
  registered: a tool that cannot work is still not offered.
- A revoked or expired connection now tells the assistant to call
  `vault_connect`, instead of sending the user to the terminal.

### Security

- The hand-off is the only inbound socket in this package and the only
  subprocess it starts. The listener binds a random loopback port, accepts one
  POST to `/callback` with the loopback `Host`, no `Origin` other than
  ShieldFive's and a 256-bit state compared in constant time, then closes. It
  opens no connection of its own, and the browser is launched with a fixed
  command and no shell.
- The ShieldFive page builds the callback address from a port number and
  accepts no callback URL, so a crafted link cannot deliver a connection
  anywhere but the machine the browser runs on. The connection string is sent
  in a form body, never in a URL, so it does not reach browser history.

## 0.3.0 — 2026-09-19

Vault tools. The server can now work on a ShieldFive vault through an **agent
grant**: a connection the user creates in ShieldFive → Settings → AI
assistants, limited to chosen folders and permissions, expiring (at most 90
days), revocable, audited, and enforced by the server on every request.

### Added

- `vault_list_files`, `vault_search_files`, `vault_storage_stats`,
  `vault_find_duplicates` and `vault_read_file` (read), and `vault_rename`,
  `vault_move`, `vault_create_folder` and `vault_trash` (organize). They are
  registered only when a connection is configured.
- `npx @shieldfive/mcp login | logout | status`. The connection string is
  stored in the OS keychain through `@napi-rs/keyring`, with `SHIELDFIVE_GRANT`
  as the fallback for headless use.
- Decryption of all three vault formats (post-quantum hybrid, AES-GCM v1 and
  legacy v0) in memory, through `@shieldfive/crypto`. Names are decrypted on a
  worker pool and cached in memory.
- Progress notifications for name decryption and duplicate hashing.
- Every vault result is marked as data rather than instructions. File contents
  are fenced with a random marker the file cannot close.

### Changed

- **The security boundary is restated, not removed.** 0.2.0 held no credential
  and made no network request. That still holds for the local tools, which
  import nothing from the vault half, so a server with no connection behaves as
  before. The vault half talks to one https origin with one scoped credential.
  `test/boundary.test.mjs` asserts the new lines: network access only in
  `vault/api.mjs`, no filesystem access in any vault module, no cipher outside
  `@shieldfive/crypto`, no account credential anywhere.
- A server started with a connection and no roots registers only the vault
  tools.

## 0.6.6 - 2026-10-01

## 0.2.0 - 2026-09-16

The first version published to npm. 0.1.0 below was tagged in this changelog
and never published; nothing depends on its behaviour, but its contract did
change here — a confirmed call now needs the `plan_token` its preview returned —
so the version moves a minor step rather than a patch, as semver asks of a 0.x
release that breaks callers.

Fixes from a second review before the first publish. Each item has a test that
failed before its fix.

### Security

- A confirmed call was not bound to the preview the user approved. `confirm:
  true` planned the operation again from scratch, so a directory that had grown,
  a destination that had appeared, or a path that now pointed at a different file
  was acted on without the user ever being shown it. Each preview now returns a
  `plan_token`; a confirmed call must carry it, and the tool refuses
  (`plan_changed`) when the plan it builds differs from the one approved, naming
  what changed. Tokens are single use and expire after ten minutes.
- The trash directory was never resolved or `lstat`'d. With
  `<root>/.shieldfive-mcp-trash` a symlink out of the root, `trash_local` and an
  overwriting `move_local` moved the user's files and the manifest out of the
  root. The directory is now checked while planning, created without following
  links and checked again before anything moves in; a link or a non-directory
  there is refused (`trash_unsafe`).
- A dangling symlink read as a free path. A move onto one previewed
  `replaces_existing: false`; on the same device the link was replaced with no
  trash entry, and across devices the copy wrote through it, outside the root,
  before removing the source. At a destination it is now an existing entry, and
  anywhere a write would pass through it the write is refused
  (`dangling_symlink`).
- The cross-device move fallback deleted data. It `rm -rf`'d whatever was at
  `<destination>.shieldfive-mcp-incoming`, dropped FIFOs, sockets and device
  files and then removed the source tree, and removed a file's source without
  flushing or checking the copy. A cross-device move now copies under a fresh,
  exclusively created name, refuses symlinks and special files in the tree
  (`symlink_in_tree`, `special_file_in_tree`), flushes and verifies every file by
  size and SHA-256 against a source that has not changed
  (`copy_verification_failed`, `source_changed`), and removes the source entry by
  entry, only what is unchanged since it was copied (`source_left_in_place`).
- The trash lived per root rather than per volume, so for a root such as
  `/Volumes`, trashing from an external drive copied the tree onto the boot
  volume. An item's trash is now on its own volume, in the highest directory
  between it and its root on that device; a move into the trash is always a
  rename; a mount point cannot be trashed (`trash_no_same_volume`).
- `trash_local` on a symlink trashed the tree it pointed to, and `rename_local`
  renamed the file behind a link. `move_local`, `rename_local` and `trash_local`
  now act on a link itself, never on its target.
- `rename_local`'s "never replaces" was a check followed by `rename(2)`. Renames
  and moves now use operations that fail when the destination exists: a hard link
  then an unlink for files, a recreated symlink, a rename over an empty
  placeholder for directories. Special files, filesystems without hard links and
  directories on Windows still fall back to checking and then renaming;
  SECURITY.md records the window that leaves.

### Fixed

- `find_duplicates` spent its hashing budget all-or-nothing per size group, so
  the most valuable group was skipped when its worst case did not fit and the
  smaller groups behind it were hashed instead. The budget is now spent per file,
  largest group first, hashing a group in part when it must
  (`groups_partially_hashed`, `files_not_hashed`).
- The copy nominated to keep was chosen by modification time, with ties left to
  directory order. A tie now goes to the shorter path, then to the path in
  code-unit order (`compareKeeper`).
- Hardlinks counted as reclaimable space. Names of one file are now one copy,
  listed under `hardlinked_names`, and `reclaimable_bytes` counts files on disk.
- A trash batch that failed after moving something could report the moved item
  as recorded "in no manifest (nothing moved)", and the structured detail never
  reached the client. The error now names each moved item and its manifest, and
  the detail is returned as a second content block.
- Manifest updates raced: concurrent calls in the same millisecond shared a batch
  and lost entries, and a corrupt manifest was silently reset. Each call now has
  its own exclusively created batch directory; its manifest is written before
  anything moves, atomically and one write at a time, and no manifest this
  server did not write is read or replaced.
- Path arguments and `new_name` were trimmed, so `"report "` acted on
  `"report"`. They are used exactly as given.
- `limit`, `max_files`, `max_files_hashed`, `paths` and `new_name` had no upper
  bound, and a refusal echoed its input whole. They are capped — 10,000 rows;
  1,000,000 files; 1,000,000 hash reads; 1,000 paths; 255 bytes — at the MCP
  schema and again in the handlers, and echoed values are cut short.
- `trash_local` counted a path given twice twice, and given a folder and
  something inside it, moved the folder and then failed on the file. A repeated
  path is taken once and an overlap is refused before anything moves
  (`overlapping_paths`).
- The mutating tools ignored cancellation. Nothing starts once a request is
  cancelled (`cancelled`); a trash batch stops between items
  (`cancelled_partially_applied`); a move is rolled back until its source starts
  being removed. The SDK sends no response to a cancelled request, so the server
  logs what happened.
- `scanned` listed roots the file budget never reached. Payloads carry
  `scanned` and `not_scanned`, and the warning names the roots never reached.

### Changed

- A symlink given as the destination of `move_local` is an entry that
  `overwrite` can replace, not a directory to move into. Give the real path of a
  directory to move into it.
- The server version is read from `package.json` rather than kept as a second
  copy.
- The README said scans stop at "64 directory levels"; they walk the root and
  64 levels of subdirectories below it.
- Removed a scratch script committed at the repository root, a `.npmrc` and
  `.gitignore` entries left over from other projects, and renamed a test whose
  name contradicted its assertion.

### Not covered

- The cross-device tests need a RAM disk and run only on macOS; elsewhere they
  are skipped, visibly. Windows remains untested.

## 0.1.0 - 2026-09-14

Initial release.

### Added

- Nine local file-management tools over MCP stdio: `list_local`,
  `find_duplicates`, `find_large_files`, `find_old_files`, `storage_summary`,
  `move_local`, `rename_local`, `create_local_folder`, `trash_local`.
- Root-based containment. Every path is `realpath`-resolved, following symlinks,
  and must land inside a directory the user named at startup. No default root,
  no override.
- Content-based duplicate detection: grouped by size, then by a hash of the
  first 64 KiB, then confirmed by a full SHA-256. Filenames are never used to
  decide identity.
- `confirm: true` gating on every tool that changes the filesystem. Without it,
  each returns the plan its real code path produced and changes nothing.
- `trash_local` moves rather than deletes, into a `.shieldfive-mcp-trash`
  directory inside the item's own root, with a `manifest.json` recording the
  original location.

### Security

- Path containment was attacked across four independent lenses before release.
  Two data-loss paths in `move_local` were found and closed: an overwriting move
  called `rm(destination, {recursive: true, force: true})`, which destroyed every
  file under an overwritten directory while the README claimed the server deletes
  nothing; and a directory moved onto its own parent resolved its final path to
  the source itself, so the same branch deleted the source outright. Overwriting
  now moves the displaced item to the trash, and the self-move case is refused.
- `walkRoots` threw `RangeError` on any root over roughly 125,000 files — below
  the 200,000-file cap the schema advertises — because it spread the per-root
  array into `push()`. It appends in a loop, and `max_files` is now a budget
  across all roots rather than per root.
- The hidden-entry check ran on the dirent before `lstat`, so a dot-named symlink
  was counted as hidden and never reached the symlink branch.
- Files with a link count above one are counted and reported in scan warnings.
  `realpath` resolves symlinks but not hardlinks, so containment cannot see a
  second name for the same inode outside the roots.
- Request cancellation is plumbed through to the walk and to hashing. A cancelled
  scan previously ran to completion.
- A cross-device directory move is transactional. It stages the copy beside the
  target and renames it into place only once the whole tree has landed, so a
  failure mid-walk leaves the source untouched and nothing at the destination.
  Previously an interleaved copy+remove tore the source in half while the
  already-removed destination was gone for good. A move that would both displace
  an existing destination and carry a symlink in its tree is now refused before
  anything is displaced, and if the replacement fails after a displacement the
  displaced item is put back.
- Path arguments are capped at 4096 characters. An oversized path was reflected
  verbatim into the error message and into the model's context.

### Notes

- **This version cannot see a ShieldFive vault.** The vault API accepts only a
  full account JWT, which also opens the wrapped-root-key route and every
  content download, and cannot be scoped down. Holding one would make the
  content boundary a matter of restraint instead of capability. Vault tools wait
  for a scoped, metadata-only key. The reasoning is set out in
  `docs/mcp-v1-step0-discovery.md` in `shieldfive/web`.
- No network module is imported, `fetch` is never called, no subprocess is
  spawned, and `SHIELDFIVE_MCP_ROOTS` is the only environment variable read.
  Each of those is asserted by a test rather than only claimed here. The
  assertion covers this package's source, not its dependency tree, and
  SECURITY.md says so.
- Reporting was corrected in several places where a result was quietly
  incomplete: `storage_summary` omitted hidden files and build directories from
  its totals with no warning at all; `find_old_files` was the one tool that kept
  its warnings out of the summary line; the duplicate-hashing budget counted only
  the 64 KiB head pass, leaving the whole-file pass unbounded, and abandoned
  entire same-size groups when they did not fit — biased against the groups worth
  the most, since a group is large precisely because it has many copies.
- `formatBytes` promoted units before rounding, so 999,999 bytes rendered as
  "1000 KB".
- `storage_summary` credited each file only to its immediate parent, so a large
  tree split across subfolders never appeared in `largest_directories`.
- Windows is untested. The code uses no POSIX-only API and paths go through
  `node:path`, but nobody has run it there.
