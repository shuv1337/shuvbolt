# Syncing upstream into Shuvbolt

Review upstream on a regular cadence (weekly when active, and promptly for
security fixes). Keep `dev` an exact mirror of `upstream/dev`; never develop on
it. The fork base was `anomalyco/deadbolt` at `9e76cf2`; preserve `74b0257` in
fork ancestry even if upstream later takes an equivalent fix.

Latest synced upstream `dev`: `c67d347fd0fee728a179563f541003cfe674fce7`
(#491, #499, #503, #507).

Shuvbolt's daemon and browser schemas reserve protocol versions starting at
1,000,000. Continue bumping them independently when their respective schemas
change. The first reserved versions are 1,000,047 and 1,000,007, based on
upstream 46 and 6 plus the fork's schema changes. Use matching fork clients
and daemon when switching, per the fork contract.
Daemon 1,000,048 adds `AccountList`/`Accounts`, `AutoLinkPasskeys`/`PasskeyLinks`
and the optional `ItemRemove.delete_linked_passkeys` list.
Daemon 1,000,049 adds `BrowserSetPassword`, its probe/prepare/fill exchange,
and support for `SiteLink` without a provider account. Browser 1,000,008
adds diagnostic notices, the password exchange and an optional `EntrySignIn`
account. Daemon 1,000,050 and browser 1,000,009 add the enrolled native
`browser-passkey` approval flow, including pending-ceremony discovery,
single-use redemption and a terminal browser report.
Daemon 1,000,051 adds `ChangePassphrase` for the unlocked device only.
The browser protocol stays at 1,000,009. Run
`python3 scripts/test-proto-drift.py` when changing the allowlist.

Start with the pre-flight, which fetches, checks the `dev` mirror can
fast-forward (`--push-mirror` pushes it), forecasts conflicts with
`git merge-tree` and tiers the run, writing `.sync/report.md`:

```sh
scripts/sync-preflight.sh --push-mirror
```

| Tier | Meaning | Who resolves | Review |
| --- | --- | --- | --- |
| T0 | No conflicts; no updater, workflow, proto or Retry-path changes | the script; merge as is | none: `check:sync` and CI |
| T1 | Only manifests, tests, README or rename hunks conflict | a fast model (DeepSeek Flash) | one quick read |
| T2 | Logic conflicts outside the app UI | Sol | one cross-family review |
| T3 | Conflicts in the panel, keys, sheet, settings or view code | Sol, with Opus for UI semantics | Opus and Neon, with `snap.sh` stills |

Give resolvers `.sync/report.md` and `weave explain <file>` for their own
files, not the whole upstream diff. After the merge, `bun run check:sync`
checks the invariants that need no build.

Then, with ordinary Git. `upstream` points to `anomalyco/deadbolt`,
`origin` to `shuv1337/shuvbolt`:

```sh
git fetch upstream dev
git fetch origin shuv/dev
git switch dev
git merge --ff-only upstream/dev
test "$(git rev-parse dev)" = "$(git rev-parse upstream/dev)"
git switch -c "sync/upstream-$(TZ=America/Los_Angeles date +%Y%m%d)" origin/shuv/dev
git merge --no-ff dev
git merge-base --is-ancestor 74b0257 HEAD
```

Stop on a failed fast-forward or mirror check. Resolve conflicts against
[FORK_CONTRACT.md](FORK_CONTRACT.md): preserve protocol, vault, and native
messaging identifiers; keep the fork display/trust identities and no-release
policy; review conflicts in the Retry fix rather than blindly choosing a side.
Check changed identifiers with `git grep`, and re-review any changes to
upstream release/install workflows or updater entry points.
Recheck the fork's restricted-token Windows DACL tests in `os` and `pack` (#25/#29) when syncing upstream hardening changes.
Pairing diverges in `crates/net` (#42): upstream bounds the whole dialer exchange,
the welcome's transfer included, by `find_timeout`; the fork ends that deadline at
the proof of the code and bounds what follows by `PairingOptions::idle_timeout`
(`progress.rs`), reporting a stall as `Error::PairingStalled`. Keep the fork's
split in `pair.rs` conflicts unless upstream fixes it the same way. No wire change.
The fork also bounds the inviter's wait for `RESULT` (#45): `answer` in `pair.rs`
waits for `SendStream::stopped` within one idle bound, then for the answer within
four more, so a proven joiner gone quiet with its connection alive is
`Error::PairingStalled` instead of holding the code's slot. No wire change.
A joiner that isn't set up keeps its key across attempts (#44): `JoinKey` in
`crates/ext-core/src/pair.rs` (the worker's `Device::join_key`) and
`crates/cli/src/daemon/pairing.rs` (`Daemon::join_key`), dropped on setup, erase
or `application::RemovedKey` (exact `REMOVED` words), never beside an initialized
store (`Daemon::end_join_key`). The inviter's `left_behind` (both files) names a
device admitted that didn't finish joining, and the daemon records it with
`activity::unjoined` (`Outcome::Failed`, shown as "Added, didn’t join"). No
membership rule or wire change; keep these unless upstream does the same.
`scripts/wasm.{sh,ts}` resolve the pinned `wasm-bindgen` in order: `$WASM_BINDGEN` (hard-fail on mismatch), `.tools/wasm-bindgen-<ver>/bin`, `${XDG_CACHE_HOME:-$HOME/.cache}/shuvbolt/wasm-bindgen-<ver>/bin`, `wasm-bindgen-<ver>` on `PATH`, then `wasm-bindgen` on `PATH` (#46).
The `deadbolt-ext-core` Wasm build alone keeps Argon2 and the frame-signature crypto crates at `opt-level = 3`; other release builds retain their own profiles.
The standalone extension keeps validated, numbers-only last-unlock and last-join breakdowns in trusted-context session storage for Settings; their coalesced best-effort writes never change unlock or join and erase serializes their removal. The post-unlock minute adds popup/request/worker/durability maxima and aggregate sync counts without identities; join adds total time, received bytes, wait turns and the longest gap without bytes. A page unlock owns its one post-unlock hello so the popup does not load and render twice. Browser requests wait only for writes they made, while every acknowledged save, passkey mutation and other write remains durable through its own watermark (#54).
Upstream #488 (`65d57e5f`) is now merged. Keep unchanged status replies from
triggering another popup load, alongside the fork's timing and durability rules.
Keep the fork's disabled updater and loopback fixtures: #493's mixed macOS
app/CLI replacement path requires upstream distribution and signing. #496's
moved-app recovery uses Shuvbolt's bundle, helper and signing identifiers.
The fork uses GitHub-hosted `macos-latest` for CI; #498's Blacksmith runners
are unavailable here.
Linux GUI hardening diverges in `deadbolt-os`: after suppressing core dumps with a kernel-enforced file pattern or the verified canonical `systemd-coredump` handler, a GUI under Yama `ptrace_scope >= 1` stays dumpable so XDG desktop portals can identify it through `/proc/<pid>/root`. Yama still blocks unrelated same-UID attach-class access, but readable `/proc` metadata is exposed and an ancestor can attach; non-GUI processes, unknown pipe/socket handlers and systems without restrictive Yama remain non-dumpable.

```sh
bun run check:fork
bun run check:proto
bun run check
cargo +stable clippy -p deadbolt-cli --features upstream-update-fixtures --all-targets --locked -- -D warnings
cargo +stable test -p deadbolt-cli --features upstream-update-fixtures --test cli --locked -- updates
cargo +stable check -p deadbolt-net --features private-relay-fixture --locked
cargo +stable test -p deadbolt-net --test net a_handshake_raced_over_two_paths_connects --locked
gh workflow list --all --repo shuv1337/shuvbolt
```

Verify **Deploy site (dev)** (`431984918`) and **Release** (`431984919`) are
disabled in the fork as well as guarded in YAML. Run the fork smoke tests in
disposable XDG and `DEADBOLT_HOME` directories; never use a live vault or daemon.
Push only the sync branch for a PR to `shuv/dev` on `shuv1337/shuvbolt`. Merge
with a merge commit after review, not by squashing or rebasing. Never push to
`upstream`.
