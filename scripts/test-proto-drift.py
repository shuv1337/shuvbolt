"""PR #15: account payloads must not excuse any unrelated wire drift."""

from pathlib import Path
import runpy

drift = runpy.run_path(str(Path(__file__).with_name("proto-drift.py")))["drift"]
declaration = "delete_linked_passkeys: Vec<String>,"
remove = "ItemRemove { " + declaration + " },"


def check(path, body, source=remove):
    diff = f"+++ b/crates/proto/src/{path}\n@@ -0,0 +1 @@\n{body}\n"
    return list(drift(diff.splitlines(), source))


command = "daemon/command.rs"
field = '+#[serde(default, skip_serializing_if = "Vec::is_empty")]\n+delete_linked_passkeys: Vec<String>,'
assert not check(command, field)
for variant in ["ItemGet", "ItemRestore"]:
    misplaced = remove.replace("ItemRemove", variant)
    assert check(command, field, "ItemRemove {}, " + misplaced)
    assert check(command, field, remove + misplaced)
assert check(command, field, remove.replace(declaration, declaration * 2))
assert check(command, field, "ItemRemove {},")
assert check("browser.rs", field)
assert check(command, "+vault: Option<String>,")
assert check(command, "+AccountList {\n+    password: String,\n+},")
assert check(command, field + "\n+unrelated: bool,")
assert check("daemon/accounts.rs", "+pub password: String,")
assert check("daemon/wire.rs", "+Accounts(super::accounts::Other),")

passkey_cmd = (
    "+BrowserPasskey {\n+ origin: String,\n+ rp_id: Option<String>,\n"
    "+ vault: Option<String>,\n+ purpose: String,\n+},\n"
    "+BrowserPasskeyRedeem(crate::daemon::PasskeyRedeem),"
)
assert not check(command, passkey_cmd)
assert check(command, passkey_cmd + "\n+vault: Option<String>,")
assert check("daemon/wire.rs", passkey_cmd)
assert check(command, passkey_cmd.replace("purpose: String", "item: String"))

change = "+ChangePassphrase {\n+ current: Secret,\n+ new_passphrase: Secret,\n+},"
assert not check(command, change)
assert not check(command, "+| Self::ChangePassphrase { .. }")
assert not check(command, '+Self::ChangePassphrase { .. } => "change-passphrase",')
assert check(command, change.replace("Secret", "String", 1))
assert check(command, change.replace("new_passphrase: Secret", "new_passphrase: String"))
assert check(command, change + "\n+unrelated: bool,")
assert check("browser.rs", change)
