# 1Password

Deadbolt reads 1Password once, from an export:

```sh
shuvbolt import ~/Downloads/1PasswordExport.1pux   # File › Export › (account) › 1PUX
shuvbolt import --dry-run ~/Downloads/1PasswordExport.1pux
```

Categories map to Deadbolt's item types, documents and attachments come along
(up to 10 MiB each), and items already in the vault are skipped, so importing
the same export again adds only what's new. Each imported item records which
1Password item it came from in its hidden `source` register. Delete the
export afterwards: it isn't encrypted.

1Password's `.1pux` and CSV exports omit passkey keys, and `op` does not
return them either. The login can come over; create a new passkey for the
site in Shuvbolt.

The live one-way mirror (`deadbolt sync 1password`, through the 1Password
CLI) was removed: the one-shot import is the only 1Password path left.
