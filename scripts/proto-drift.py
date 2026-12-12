"""Report unexpected fork protocol additions in a zero-context Git diff."""

import re
import sys
from pathlib import Path

allowed = {
    "MAX_REQUEST", "MAX_PASSKEY_VERIFY_GRACE_SECS", "DAEMON_PROTOCOL_VERSION",
    "BROWSER_PROTOCOL_VERSION", "TouchIdWatchEnable", "touch_id_biometrics_available",
    "apple_watch_available", "touch_id_watch", "passkey_verify_grace_secs",
    "fresh_verification", "verified",
}

# Match complete additions, never individual words such as `vault` or `query`.
accounts = {
    "daemon.rs": {"pub mod accounts;"},
    "daemon/command.rs": {
        "AccountList { vault: Option<String>, query: Vec<String>, tags: Vec<String>, favorites: bool, }, "
        "AutoLinkPasskeys { vault: Option<String>, apply: bool, },",
        '#[serde(default, skip_serializing_if = "Vec::is_empty")] delete_linked_passkeys: Vec<String>,',
        "| Self::AccountList { .. } | Self::AutoLinkPasskeys { .. }",
        'Self::AccountList { .. } => "account-list", Self::AutoLinkPasskeys { .. } => "auto-link-passkeys",',
    },
    "daemon/wire.rs": {
        "Accounts(super::accounts::Accounts), PasskeyLinks { decisions: Vec<super::accounts::PasskeyDecision>, },",
    },
    "daemon/accounts.rs": {
        "use std::collections::BTreeMap; use serde::{Deserialize, Serialize}; use super::ItemInfo; "
        "#[derive(Debug, Serialize, Deserialize)] pub struct Accounts { pub vault: String, pub heads: Vec<ItemInfo>, "
        "pub children: BTreeMap<String, Vec<LinkedPasskey>>, } "
        "#[derive(Debug, Serialize, Deserialize)] pub struct LinkedPasskey { pub item: ItemInfo, pub rp_id: String, "
        "pub created: Option<String>, pub credential_short: String, } "
        "#[derive(Debug, Serialize, Deserialize)] pub struct PasskeyDecision { pub passkey: String, pub decision: LinkDecision, } "
        '#[derive(Debug, Serialize, Deserialize)] #[serde(rename_all = "kebab-case")] pub enum LinkDecision { '
        "Unique(String), Ambiguous(Vec<String>), Unmatched, AlreadyLinked, Unresolved, }",
    },
}


def drift(diff, command):
    # Zero-context hunks don't name the enclosing variant. Check the postimage.
    source = re.sub(r"//.*", "", command)
    field = r"\bdelete_linked_passkeys\s*:"
    if len(re.findall(field, source)) != 1 or not re.search(r"\bItemRemove\s*\{[^{}]*" + field, source):
        yield "expected exactly one delete_linked_passkeys declaration, inside ItemRemove"
    path = ""
    removed, added = [], []
    for raw in diff:
        line = raw.rstrip("\n")
        if line.startswith(("diff ", "--- ", "+++ ", "@@ ")):
            yield from unexpected(path, removed, added)
            removed.clear()
            added.clear()
            if line.startswith("+++ "):
                path = line.partition("crates/proto/src/")[2]
        elif line.startswith("-"):
            removed.append(line[1:])
        elif line.startswith("+"):
            added.append(line[1:])
    yield from unexpected(path, removed, added)


def unexpected(path, removed, added):
    code = [line.partition("//")[0].strip() for line in added]
    if not removed and " ".join(filter(None, code)) in accounts.get(path, ()):
        return
    del_words = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", "\n".join(removed)))
    for line in code:
        if not line or line.startswith("#["):
            continue
        words = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", line))
        if (words & allowed) or (words and words <= del_words):
            continue
        yield line


if __name__ == "__main__":
    command = Path("crates/proto/src/daemon/command.rs").read_text()
    print("\n".join(drift(sys.stdin, command)))
