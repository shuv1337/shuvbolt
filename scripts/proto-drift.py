"""Report unexpected fork protocol additions in a zero-context Git diff."""

import hashlib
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


# Reviewed passkey additions matched as complete hunks, never by field name.
passkeys = {
    "browser.rs": {
        'pub const CAPABILITIES: [&str; 16] = [',
        '"agent-passkey",',
        'PasskeyRedeem(daemon::PasskeyRedeem),',
    },
    "daemon.rs": {
        'mod agent_passkey;',
        'pub mod accounts; mod agent_passkey;',
        'pub use agent_passkey::*;',
    },
    "daemon/command.rs": {
        'BrowserPasskey { origin: String, rp_id: Option<String>, vault: Option<String>, purpose: '
        'String, }, BrowserPasskeyRedeem(crate::daemon::PasskeyRedeem),',
        'Self::BrowserPasskeyRedeem(_) => Policy { client_secret: true, ..P::QUIET }, '
        'Self::BrowserPasskey { .. } => P::USE,',
        'Self::BrowserPasskey { .. } => "browser-passkey", Self::BrowserPasskeyRedeem(_) => "browser-'
        'passkey-redeem",',
    },
    "daemon/login.rs": {
        'PasskeyProbe { request: String, origin: String, rp_id: Option<String>, watcher: '
        'super::Secret, }, PasskeyGo { request: String, pin: Box<super::PasskeyPin>, nonce: '
        'super::Secret, selected: String, grant: super::Secret, },',
        'PasskeyCandidate { watcher: super::Secret, candidate: super::PasskeyCandidate, }, '
        'PasskeyResult { watcher: super::Secret, state: super::PasskeyState, },',
    },
    "daemon/wire.rs": {
        'BrowserPasskey { status: super::PasskeyStatus, },',
    },
    "typescript.rs": {
        'types.add::<crate::daemon::PasskeyPin>(); types.add::<crate::daemon::PasskeyOptions>(); '
        'types.add::<crate::daemon::PasskeyContext>(); '
        'types.add::<crate::daemon::PasskeyCandidate>(); types.add::<crate::daemon::PasskeyState>(); '
        'types.add::<crate::daemon::PasskeyRedeem>();',
    },
}

# Only the complete daemon command, its secret policy arm and wire name.
passphrase_hunks = {
    "ChangePassphrase { current: Secret, new_passphrase: Secret, },",
    "| Self::ChangePassphrase { .. }",
    'Self::ChangePassphrase { .. } => "change-passphrase",',
}

# Reviewed standalone passkey wire schema, including serialization attributes.
passkey_schema = "f170dd9915b66157f5aa4eb329ca89185b242f38fd5f43df81399cff3d2dd4ba"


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
    if path == "daemon/agent_passkey.rs" and not removed:
        if hashlib.sha256(" ".join(" ".join(added).split()).encode()).hexdigest() == passkey_schema:
            return
    if " ".join(line for line in code if line and not line.startswith("#[")) in passkeys.get(path, ()):
        return
    addition = " ".join(filter(None, code))
    if not removed and path == "daemon/command.rs" and addition in passphrase_hunks:
        return
    if not removed and addition in accounts.get(path, ()):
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
