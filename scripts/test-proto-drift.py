"""PR #15: account payloads must not excuse any unrelated wire drift."""

from pathlib import Path
import subprocess
import sys


def check(path, body):
    diff = f"+++ b/crates/proto/src/{path}\n@@ -0,0 +1 @@\n{body}\n"
    return subprocess.check_output(
        [sys.executable, Path(__file__).with_name("proto-drift.py")], input=diff, text=True
    ).strip()


command = "daemon/command.rs"
field = '+#[serde(default, skip_serializing_if = "Vec::is_empty")]\n+delete_linked_passkeys: Vec<String>,'
assert not check(command, field)
assert check("browser.rs", field)
assert check(command, "+vault: Option<String>,")
assert check(command, "+AccountList {\n+    password: String,\n+},")
assert check(command, field + "\n+unrelated: bool,")
assert check("daemon/accounts.rs", "+pub password: String,")
assert check("daemon/wire.rs", "+Accounts(super::accounts::Other),")
