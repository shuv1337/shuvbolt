# Offline vault reseed

Use this bridge once when a newer build cannot read an old membership log.
Keep the original home and its backup. Stop the source daemon and use an
offline copy of the home for export. Opening a home runs normal disk recovery,
including rollback-anchor updates and interrupted deletion cleanup.

Use the **old** binary for export and the **new** binary for import. In each
command, connect standard input to a private pipe supplying the same nonempty
passphrase on one line. The commands refuse terminal input. Use release
builds for real data.

```sh
old/shuvbolt reseed export --home /path/to/copy --vault personal \
  --out /private/move.bundle --passphrase-stdin
new/shuvbolt reseed import --bundle /private/move.bundle \
  --target-home /path/to/empty-home --device-name laptop \
  --recovery-out /private/new-kit --passphrase-stdin
```

The name or ID selects exactly one vault. Its name is visible in the
authenticated bundle header. Argon2id derives a new encryption key with a
random salt. XChaCha20-Poly1305 authenticates the version, KDF header and
name, and encrypts the live items with a random nonce. The bundle and
recovery file must be new. Both are private (0600 on Unix). **The recovery
file is plaintext.** Store it securely. Omitting the option discards the new
kit. The old kit cannot recover the new vault.

The target must be absent or empty. The new device, vault ID, recovery root
and epochs are fresh. The initial membership log contains a Create and an Add
for the first device. Item IDs and links stay intact. The bridge copies live
items including their full typed fields and files, labels, provenance, tags,
favorites, password dates and health ignores. Password frame hashes change.
A current ignore follows the replacement frame. Deleted items, frame history
and timestamps, other devices, activity, settings and sync configuration
stay behind. Re-pair other devices separately.

Import reopens the vault and compares all live items before reporting success.
If a write or verification fails, keep the bundle, set aside the partial
target and retry in a different empty directory. If the source state cannot
be represented by the current item rules, import fails instead of dropping
data. The bridge holds the snapshot in memory, including attachments.

Optional `--wipe-bundle` overwrites the bundle with zeros, syncs and unlinks
it only after verification and any requested recovery file write. This cannot
guarantee physical erasure on SSDs, copy-on-write storage or backups.
