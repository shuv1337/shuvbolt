#!/usr/bin/env python3
"""Check the Shuvbolt shipping boundary without building the workspace."""

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.9/3.10 on release machines.
    tomllib = None

ROOT = Path(__file__).resolve().parents[1]
APP_ID = "dev.shuv.shuvbolt"
EXTENSION_ID = "jhocodkhpifjndffenppfmdkmiolngal"
REPOSITORY_GUARD = ["github.repository", "==", "'anomalyco/deadbolt'"]
STATUS_FUNCTIONS = {"always", "cancelled", "failure", "success"}


def parse_toml_fallback(text):
    """Parse the small TOML subset Cargo manifests use without tomllib."""
    length = len(text)
    pos = 0
    line = 1

    def error(message):
        raise ValueError(f"TOML parse error at line {line}: {message}")

    def peek():
        return text[pos] if pos < length else ""

    def advance(count=1):
        nonlocal pos, line
        for _ in range(count):
            if pos < length:
                if text[pos] == "\n":
                    line += 1
                pos += 1

    def skip_inline_space():
        while pos < length and text[pos] in " \t":
            advance()

    def forbidden_control(ch):
        return (ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F

    def skip_comment():
        if peek() == "#":
            advance()
            while pos < length:
                ch = text[pos]
                if ch in "\r\n":
                    break
                if forbidden_control(ch):
                    error("control character in comment")
                advance()

    def skip_line_break():
        nonlocal pos, line
        if peek() == "\r":
            if pos + 1 < length and text[pos + 1] == "\n":
                advance(2)
                return True
            error("bare carriage return")
        if peek() == "\n":
            advance()
            return True
        return False

    def skip_document_space():
        while pos < length:
            if text[pos] in " \t":
                advance()
            elif text[pos] in "\r\n":
                skip_line_break()
            elif text[pos] == "#":
                skip_comment()
            else:
                break

    def skip_array_space():
        while pos < length:
            if text[pos] in " \t":
                advance()
            elif text[pos] in "\r\n":
                skip_line_break()
            elif text[pos] == "#":
                skip_comment()
            else:
                break

    escapes = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}

    def append_escape(out):
        advance()
        if pos >= length:
            error("unterminated escape")
        esc = text[pos]
        if esc in escapes:
            out.append(escapes[esc])
            advance()
        elif esc in ("u", "U"):
            digits = 4 if esc == "u" else 8
            advance()
            chunk = text[pos:pos + digits]
            if len(chunk) != digits or any(c not in "0123456789abcdefABCDEF" for c in chunk):
                error("invalid unicode escape")
            codepoint = int(chunk, 16)
            if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                error("invalid unicode scalar")
            out.append(chr(codepoint))
            advance(digits)
        else:
            error(f"invalid escape \\{esc}")

    def parse_basic_string():
        if text.startswith('"""', pos):
            advance(3)
            if text.startswith("\r\n", pos):
                advance(2)
            elif peek() == "\n":
                advance()
            out = []
            while pos < length:
                ch = text[pos]
                if ch == '"':
                    run = 1
                    while pos + run < length and text[pos + run] == '"':
                        run += 1
                    if run >= 3:
                        if run > 5:
                            error("too many quotation marks")
                        out.append('"' * (run - 3))
                        advance(run)
                        return "".join(out)
                    out.append('"' * run)
                    advance(run)
                    continue
                if ch == "\\":
                    scan = pos + 1
                    while scan < length and text[scan] in " \t":
                        scan += 1
                    if scan < length and text[scan] in "\r\n":
                        advance(scan - pos)
                        if peek() == "\r":
                            if pos + 1 < length and text[pos + 1] == "\n":
                                advance(2)
                            else:
                                error("bare carriage return")
                        else:
                            advance()
                        while pos < length and text[pos] in " \t\r\n":
                            if text[pos] == "\r":
                                if pos + 1 < length and text[pos + 1] == "\n":
                                    advance(2)
                                else:
                                    error("bare carriage return")
                            else:
                                advance()
                        continue
                    append_escape(out)
                    continue
                if ch == "\r":
                    if pos + 1 < length and text[pos + 1] == "\n":
                        out.append("\n")
                        advance(2)
                        continue
                    error("bare carriage return")
                if ch == "\n":
                    out.append("\n")
                    advance()
                    continue
                if forbidden_control(ch):
                    error("control character in string")
                out.append(ch)
                advance()
            error("unterminated string")
        advance()
        out = []
        while pos < length:
            ch = text[pos]
            if ch == '"':
                advance()
                return "".join(out)
            if ch in "\r\n":
                error("newline in single-line string")
            if ch == "\\":
                append_escape(out)
            else:
                if forbidden_control(ch):
                    error("control character in string")
                out.append(ch)
                advance()
        error("unterminated string")

    def parse_literal_string():
        if text.startswith("'''", pos):
            advance(3)
            if text.startswith("\r\n", pos):
                advance(2)
            elif peek() == "\n":
                advance()
            out = []
            while pos < length:
                ch = text[pos]
                if ch == "'":
                    run = 1
                    while pos + run < length and text[pos + run] == "'":
                        run += 1
                    if run >= 3:
                        if run > 5:
                            error("too many quotation marks")
                        out.append("'" * (run - 3))
                        advance(run)
                        return "".join(out)
                    out.append("'" * run)
                    advance(run)
                    continue
                if ch == "\r":
                    if pos + 1 < length and text[pos + 1] == "\n":
                        out.append("\n")
                        advance(2)
                        continue
                    error("bare carriage return")
                if ch == "\n":
                    out.append("\n")
                    advance()
                    continue
                if forbidden_control(ch):
                    error("control character in string")
                out.append(ch)
                advance()
            error("unterminated string")
        advance()
        out = []
        while pos < length:
            ch = text[pos]
            if ch == "'":
                advance()
                return "".join(out)
            if ch in "\r\n":
                error("newline in single-line string")
            if forbidden_control(ch):
                error("control character in string")
            out.append(ch)
            advance()
        error("unterminated string")

    def parse_key_part():
        ch = peek()
        if ch == '"':
            if text.startswith('"""', pos):
                error("multiline string in key")
            return parse_basic_string()
        if ch == "'":
            if text.startswith("'''", pos):
                error("multiline string in key")
            return parse_literal_string()
        start = pos
        while pos < length and (text[pos].isascii() and (text[pos].isalnum() or text[pos] in "_-")):
            advance()
        if pos == start:
            error("expected key")
        return text[start:pos]

    def parse_key_path():
        parts = [parse_key_part()]
        while True:
            skip_inline_space()
            if peek() != ".":
                return parts
            advance()
            skip_inline_space()
            parts.append(parse_key_part())

    table_kinds = {}
    array_kinds = {}

    def new_table(kind):
        table = {}
        table_kinds[id(table)] = kind
        return table

    def new_array(kind):
        items = []
        array_kinds[id(items)] = kind
        return items

    def assign(target, key_path, value):
        table = target
        for key in key_path[:-1]:
            if key not in table:
                table[key] = new_table("dotted")
            else:
                existing = table[key]
                if not isinstance(existing, dict):
                    error(f"key {key!r} is not a table")
                if table_kinds.get(id(existing)) != "dotted":
                    error(f"cannot redefine namespace {key!r}")
            table = table[key]
        last = key_path[-1]
        if last in table:
            error(f"duplicate key {last!r}")
        table[last] = value

    def parse_value():
        skip_inline_space()
        ch = peek()
        if ch == '"':
            return parse_basic_string()
        if ch == "'":
            return parse_literal_string()
        if ch == "[":
            advance()
            items = new_array("static")
            while True:
                skip_array_space()
                if peek() == "]":
                    advance()
                    return items
                if pos >= length:
                    error("unterminated array")
                items.append(parse_value())
                skip_array_space()
                if peek() == ",":
                    advance()
                    continue
                if peek() == "]":
                    advance()
                    return items
                error("expected ',' or ']' in array")
        if ch == "{":
            advance()
            table = new_table("inline")
            skip_inline_space()
            if peek() == "}":
                advance()
                return table
            while True:
                skip_inline_space()
                key_path = parse_key_path()
                skip_inline_space()
                if peek() != "=":
                    error("expected '=' in inline table")
                advance()
                value = parse_value()
                assign(table, key_path, value)
                skip_inline_space()
                if peek() == ",":
                    advance()
                    skip_inline_space()
                    if peek() == "}":
                        error("trailing comma in inline table")
                    continue
                if peek() == "}":
                    advance()
                    return table
                error("expected ',' or '}' in inline table")
        if text.startswith("true", pos):
            advance(4)
            return True
        if text.startswith("false", pos):
            advance(5)
            return False
        match = re.match(r"[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?", text[pos:])
        if match:
            token = match.group(0)
            end = pos + len(token)
            if end < length and (text[end].isalnum() or text[end] in "_"):
                error("invalid value")
            advance(len(token))
            if "." in token or "e" in token.lower():
                return float(token.replace("_", ""))
            return int(token.replace("_", ""))
        error("invalid value")

    def finish_line():
        skip_inline_space()
        if peek() == "#":
            skip_comment()
        if pos < length:
            if not skip_line_break():
                error("unexpected trailing characters")

    def descend_header(root, path):
        table = root
        for key in path:
            if key not in table:
                table[key] = new_table("implicit")
            value = table[key]
            if isinstance(value, dict):
                if table_kinds.get(id(value)) == "inline":
                    error(f"cannot declare table through inline table {key!r}")
                table = value
            elif isinstance(value, list):
                if array_kinds.get(id(value)) != "tables":
                    error(f"key {key!r} is not a table")
                if not value:
                    error(f"array table {key!r} has no entry")
                table = value[-1]
            else:
                error(f"key {key!r} is not a table")
        return table

    def open_table(root, path):
        table = descend_header(root, path[:-1])
        key = path[-1]
        if key not in table:
            table[key] = new_table("explicit")
            return table[key]
        value = table[key]
        if isinstance(value, dict):
            if table_kinds.get(id(value)) == "implicit":
                table_kinds[id(value)] = "explicit"
                return value
            error(f"cannot declare table {key!r} twice")
        if isinstance(value, list):
            if array_kinds.get(id(value)) == "tables":
                error(f"cannot declare table {key!r} twice")
            error(f"cannot overwrite static array {key!r} with a table")
        error(f"cannot overwrite value {key!r} with a table")

    def open_array_table(root, path):
        table = descend_header(root, path[:-1])
        key = path[-1]
        if key not in table:
            table[key] = new_array("tables")
        else:
            value = table[key]
            if not isinstance(value, list):
                error(f"cannot overwrite non-array {key!r} with an array of tables")
            if array_kinds.get(id(value)) != "tables":
                error(f"cannot mutate static array {key!r} as an array of tables")
        entry = new_table("explicit")
        table[key].append(entry)
        return entry

    root = new_table("root")
    current = root
    while True:
        skip_document_space()
        if pos >= length:
            return root
        if peek() == "[":
            if text.startswith("[[", pos):
                advance(2)
                skip_inline_space()
                path = parse_key_path()
                skip_inline_space()
                if not text.startswith("]]", pos):
                    error("unterminated array table header")
                advance(2)
                current = open_array_table(root, path)
            else:
                advance()
                skip_inline_space()
                path = parse_key_path()
                skip_inline_space()
                if peek() != "]":
                    error("unterminated table header")
                advance()
                current = open_table(root, path)
            finish_line()
        else:
            key_path = parse_key_path()
            skip_inline_space()
            if peek() != "=":
                error("expected '='")
            advance()
            assign(current, key_path, parse_value())
            finish_line()


def load_toml(text):
    if tomllib is not None:
        return tomllib.loads(text)
    return parse_toml_fallback(text)


def job_field(body, key):
    match = re.search(rf"^    {key}:[ \t]*([^\n]*(?:\n {{6,}}[^\n]*)*)", body, re.M)
    return match[1].strip() if match else ""


def job_condition(body):
    condition = job_field(body, "if")
    if re.match(r"^[>|][-+]?\s+", condition):
        condition = re.sub(r"^[>|][-+]?\s+", "", condition)
    elif len(condition) >= 2 and condition[0] == "'" and condition[-1] == "'":
        condition = condition[1:-1].replace("''", "'")
    elif len(condition) >= 2 and condition[0] == '"' and condition[-1] == '"':
        try:
            condition = json.loads(condition)
        except json.JSONDecodeError:
            return ["always", "(", ")"]
    condition = condition.removeprefix("${{").removesuffix("}}").strip()
    # Keep quoted strings whole: parentheses and || inside them are not operators.
    return re.findall(r"'(?:[^']|'')*'|==|&&|\|\||[\w.-]+|[^\s]", condition)


def repository_guarded(tokens):
    if tokens[:3] != REPOSITORY_GUARD or (len(tokens) > 3 and tokens[3] != "&&"):
        return False
    depth = 0
    for token in tokens[3:]:
        if token == "(":
            depth += 1
        elif token == ")":
            depth -= 1
        if depth < 0 or (depth == 0 and token == "||"):
            return False
    return depth == 0


def job_needs(body):
    needs = job_field(body, "needs")
    if needs.startswith("[") and needs.endswith("]"):
        return set(re.findall(r"[\w-]+", needs[1:-1]))
    if needs.startswith("- "):
        return set(re.findall(r"^- ([\w-]+)$", "\n".join(line.strip() for line in needs.splitlines()), re.M))
    return {needs} if needs else set()


class Check:
    def __init__(self):
        self.errors = []

    def require(self, ok, path, message):
        if not ok:
            self.errors.append(f"{path}: {message}")

    def tokens(self, path, *required, forbidden=()):
        text = (ROOT / path).read_text()
        for token in required:
            self.require(token in text, path, f"missing {token!r}")
        for token in forbidden:
            self.require(token not in text, path, f"retired identity {token!r}")

    def pattern(self, path, pattern, message):
        self.require(re.search(pattern, (ROOT / path).read_text()) is not None, path, message)

    def binary(self, path, package, expected):
        manifest = load_toml((ROOT / path).read_text())
        self.require(manifest["package"]["name"] == package, path, f"keep package {package}")
        self.require(
            [target["name"] for target in manifest["bin"]] == [expected],
            path,
            f"expected only the {expected} executable",
        )

    def extension(self, path, key, *, built=False):
        manifest = json.loads(path.read_text())
        for field in ("name", "short_name"):
            self.require(manifest.get(field) == "Shuvbolt", path, f"{field} must be Shuvbolt")
        self.require(
            manifest["action"].get("default_title") == "Shuvbolt",
            path,
            "action.default_title must be Shuvbolt",
        )
        self.require("update_url" not in manifest, path, "must not set update_url")
        if built:
            self.require("nativeMessaging" not in manifest["permissions"], path, "standalone Chromium build must not have nativeMessaging")
            self.require(manifest.get("key") == key, path, "must use the checked-in manifest key")

    def guarded_jobs(self, path, required):
        # Check the block mapping used by these workflows. Reject unsupported
        # job declarations rather than silently missing a publishing root.
        text = (ROOT / path).read_text()
        jobs = re.split(r"^\w[\w-]*:", text.split("\njobs:\n", 1)[1], maxsplit=1, flags=re.M)[0]
        parts = re.split(r"^  ([^#\s][^\n]*)$", jobs, flags=re.M)
        dependencies, safe = {}, set()
        for header, body in zip(parts[1::2], parts[2::2]):
            job = re.fullmatch(r"([\w-]+):\s*(?:#.*)?", header)
            if not job:
                self.require(False, path, f"unsupported job declaration: {header}")
                continue
            name = job[1]
            self.require(name not in dependencies, path, f"duplicate job {name}")
            needs = dependencies[name] = job_needs(body)
            condition = job_condition(body)
            override = any(
                name.lower() in STATUS_FUNCTIONS and paren == "("
                for name, paren in zip(condition, condition[1:])
            )
            guarded = repository_guarded(condition)
            if not needs or name in required or override:
                self.require(
                    guarded,
                    path,
                    f"{name}: job must require the upstream repository without an OR bypass",
                )
            if not needs and guarded:
                safe.add(name)
        self.require(required <= dependencies.keys(), path, f"missing jobs: {', '.join(sorted(required - dependencies.keys()))}")
        # Every dependency must itself reach a guarded root. An unknown job
        # or a cycle will leave that chain unresolved.
        while True:
            connected = {job for job, needs in dependencies.items() if needs and needs <= safe} - safe
            if not connected:
                break
            safe.update(connected)
        for job in sorted(dependencies.keys() - safe):
            self.require(False, path, f"{job}: dependency chain does not reach a guarded root")


def canonical(c):
    c.binary("crates/cli/Cargo.toml", "deadbolt-cli", "shuvbolt")
    c.binary("crates/app/Cargo.toml", "deadbolt-app", "shuvbolt-ui")
    c.tokens("package.json", '"@shuvbolt/root"', "--bin shuvbolt --")
    c.tokens("crates/cli/src/main.rs", 'name = "shuvbolt"', '"warn,shuvbolt=info,deadbolt_net=info"')
    c.tokens(
        "crates/cli/src/app.rs", 'UI_PROGRAM: &str = "shuvbolt-ui"', f'BUNDLE_ID: &str = "{APP_ID}"',
        "Shuvbolt.app", "Contents/MacOS/Shuvbolt",
        forbidden=("anomalyco/tap/deadbolt", "deadbolt.pw/install"),
    )
    c.tokens("crates/app/src/binary.rs", '"Helpers/shuvbolt"', '"shuvbolt.exe"', 'dir.join(DAEMON_BIN)')
    c.tokens("crates/app/build.rs", f'name="{APP_ID}"', 'rustc-link-arg-bin=shuvbolt-ui=')
    c.tokens("crates/cli/src/daemon/caller.rs", '"MacOS/Shuvbolt"', 'CallerClass::App => return "Shuvbolt"')
    c.tokens("crates/cli/src/desktop.rs", f'ID: &str = "{APP_ID}"', "Name=Shuvbolt")
    c.tokens("crates/app/src/lib.rs", f'APP_ID: &str = "{APP_ID}"', 'title: "Shuvbolt"')
    c.tokens("crates/app/src/panel.rs", 'title: "Shuvbolt"')
    c.tokens(
        "crates/client/src/peer.rs", f'APP_ID: &str = "{APP_ID}"',
        f'DAEMON_ID: &str = "{APP_ID}.cli"', f'AUTOFILL_ID: &str = "{APP_ID}.autofill"',
        f'APP_GROUP_SUFFIX: &str = "{APP_ID}"',
    )
    c.tokens("crates/app/scripts/bundle.sh", "Shuvbolt.app", APP_ID, "--bin shuvbolt --bin shuvbolt-ui")
    c.tokens("crates/app/scripts/build-autofill.sh", f"{APP_ID}.autofill", "${team_id}." + APP_ID)
    c.tokens("crates/app/autofill/Client.swift", '"Helpers/shuvbolt"')
    c.tokens("crates/app/autofill/Info.plist.in", f"<string>{APP_ID}.autofill</string>")
    c.tokens("crates/enclave/swift/Info.plist", f"<string>{APP_ID}.enclave</string>")
    c.tokens(
        "ios/project.yml",
        f"PRODUCT_BUNDLE_IDENTIFIER: {APP_ID}.ios",
        f"PRODUCT_BUNDLE_IDENTIFIER: {APP_ID}.ios.autofill",
        f"PRODUCT_BUNDLE_IDENTIFIER: {APP_ID}.ios.safari",
        f"PRODUCT_BUNDLE_IDENTIFIER: {APP_ID}.ios.controls",
        f"AppGroupIdentifier: group.{APP_ID}.ios",
        "DEVELOPMENT_TEAM: 7H54B326YZ",
        "ITSAppUsesNonExemptEncryption: false",
        "CFBundleDisplayName: Shuvbolt",
        "PRODUCT_NAME: Shuvbolt",
        "ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon",
        forbidden=("anomaly.deadbolt.ios",),
    )
    c.tokens("ios/Shared/KeychainStore.swift", f"{APP_ID}.ios", forbidden=("anomaly.deadbolt.ios",))
    c.tokens("ios/Shared/AppGroup.swift", f"group.{APP_ID}.ios", forbidden=("anomaly.deadbolt.ios",))
    c.tokens("android/app/build.gradle.kts", f'applicationId = "{APP_ID}.android"')
    c.tokens("android/app/src/main/res/values/strings.xml", '<string name="app_name">Shuvbolt</string>')
    for page in ("popup", "menu", "vault"):
        c.tokens(f"extension/static/{page}.html", "<title>Shuvbolt</title>")
        # Markup the extension shows: no Deadbolt text outside comments.
        text = re.sub(r"<!--.*?-->", "", (ROOT / f"extension/static/{page}.html").read_text(), flags=re.S)
        c.require(">Deadbolt" not in text and "Deadbolt<" not in text, f"extension/static/{page}.html", "shows Deadbolt")


def compatibility(c):
    paths = "crates/client/src/paths.rs"
    c.tokens(paths, '"deadbolt{suffix}"')
    c.pattern(
        paths,
        r'let data = var\("DEADBOLT_HOME"\)\s*\.unwrap_or_else\(\|\|\s*'
        r'xdg\("XDG_DATA_HOME", &\["\.local", "share"\]\)\s*\.join\("deadbolt"\)\s*\)',
        'data must use DEADBOLT_HOME or XDG_DATA_HOME joined with "deadbolt"',
    )
    for field, directory, filename in (
        ("socket", "runtime", "daemon.sock"),
        ("lock", "runtime", "daemon.lock"),
        ("log", "state", "daemon.log"),
    ):
        c.pattern(
            paths,
            rf'\b{field}:\s*{directory}\s*\.join\("{re.escape(filename)}"\)',
            f'{field} must use {directory}.join("{filename}")',
        )
    c.tokens("crates/cli/tests/cli/migrate_v1.rs", r'b"deadbolt join consent v2\0"')
    c.tokens("crates/net/src/lib.rs", 'b"deadbolt/sync/1"', 'concat!("deadbolt/pair/", pair_version!())')
    c.pattern("crates/net/src/lib.rs", r'macro_rules!\s*pair_version\s*\{\s*\(\)\s*=>\s*\{\s*"4"\s*\};?\s*\}', "pair_version!() must match upstream \"4\"")
    c.tokens("crates/net/src/pair.rs", 'assert_eq!(PAIR_ALPN, b"deadbolt/pair/4");')
    c.tokens("crates/send/src/lib.rs", 'b"deadbolt/send/1"')
    c.tokens("crates/proto/src/browser.rs", 'NATIVE_HOST: &str = "anomaly.deadbolt.browser"')
    c.tokens("crates/cli/src/browser.rs", f'EXTENSION_ID: &str = "{EXTENSION_ID}"')
    c.tokens("crates/proto/src/daemon/reference.rs", 'SCHEME: &str = "deadbolt://"')
    c.tokens(
        "crates/core/src/v2/crypto.rs",
        *(f'"deadbolt/v2 {label}"' for label in (
            "vault id", "frame id", "recovery sign", "recovery kem", "device sign",
            "device kem", "device net", "epoch data", "epoch back", "epoch state",
            "epoch commit", "x25519 wrap", "recovery wrap kem", "wrap",
        )),
    )
    c.tokens("crates/cli/src/disk.rs", 'b"deadbolt/v2 passphrase slot"', 'b"deadbolt/v2 biometric slot"')
    c.tokens("crates/cli/src/mcp.rs", '"name": "deadbolt"', '"title": "Shuvbolt"')
    c.tokens(
        "crates/cli/src/mcp/tools.rs",
        *(f'name: "deadbolt_{tool}"' for tool in (
            "status", "list_vaults", "list_items", "health_summary", "ask",
        )),
    )
    c.tokens(
        "crates/net/src/node.rs",
        "const RETRY_ABOVE_HANDSHAKES: usize = MAX_INBOUND_HANDSHAKES / 2;",
        "!validated && MAX_INBOUND_HANDSHAKES - free_handshakes >= RETRY_ABOVE_HANDSHAKES",
        "if should_retry(incoming.remote_addr_validated(), handshakes.available_permits())",
    )


def release_boundary(c):
    feature = "upstream-update-fixtures"
    cargo = "crates/cli/Cargo.toml"
    features = load_toml((ROOT / cargo).read_text())["features"]
    c.require(feature in features and feature not in features["default"], cargo, "fixture must be opt-in")
    c.tokens(
        "crates/cli/src/main.rs",
        f'#[cfg(all(feature = "{feature}", not(debug_assertions)))]',
        f'compile_error!("{feature} is debug-only");',
        f'let notice = cfg!(feature = "{feature}")',
    )
    c.tokens(
        "crates/cli/src/update/service.rs",
        "SERVICE: Option<&str> = None;", "REGISTRY: Option<&str> = None;",
        f'cfg!(all(debug_assertions, feature = "{feature}"))',
        forbidden=("anoma.ly/release", "registry.npmjs.org"),
    )
    c.tokens("crates/cli/src/update/method.rs", forbidden=("anomalyco/tap/deadbolt",))
    c.tokens(
        "crates/app/update-requirement.txt", f'identifier "{APP_ID}"', "SHUVBOLT_UNSET_TEAM_ID",
        forbidden=("5NZ4Q7NXJ4", '"anomaly.deadbolt"'),
    )
    gate = rf'if\s+!cfg!\(\s*feature\s*=\s*"{feature}"\s*\)\s*\{{'
    c.tokens(
        "crates/cli/src/update/install.rs",
        '"status": "disabled"', '"reason": "no_fork_release_channel"', '"DEADBOLT_FIXTURE_MANAGER"',
    )
    c.pattern(
        "crates/cli/src/update/install.rs",
        rf"\bpub async fn run\([^)]*\)\s*->\s*Result<ExitCode>\s*\{{\s*{gate}",
        "CLI updater must gate on the fixture feature before doing any work",
    )
    c.pattern(
        "crates/cli/src/daemon/updates.rs",
        rf"\bpub async fn run\([^)]*\)\s*\{{\s*{gate}\s*return;",
        "daemon updater must return immediately without the fixture feature",
    )
    c.pattern(
        "crates/app/src/settings/view.rs",
        r"\bif\s+s\.daemon\.is_live\(\)\s*\{\s*return\s+None;",
        "Settings must hide notices from a live daemon",
    )
    c.guarded_jobs(".github/workflows/release.yml", {"plan"})
    c.guarded_jobs(".github/workflows/deploy-site.yml", {"build", "deploy"})
    c.pattern("ios/ci_scripts/ci_post_clone.sh", r'^#!/bin/sh\nset -eu\n\necho "Xcode Cloud distribution is disabled for Shuvbolt\." >&2\nexit 1', "Xcode Cloud hook must refuse before preparing a device build")
    c.pattern("site/public/install.ps1", r"(?m)^if \(\[string\]::IsNullOrWhiteSpace\(\$ArchivePath\)\) \{\n    throw 'Shuvbolt has no Windows installer release channel\.", "Windows installer must refuse without an explicit local test archive")
    installer = "site/public/install"
    start = (ROOT / installer).read_text().splitlines()[:3]
    c.require(
        len(start) == 3 and start[0] == "#!/bin/sh" and start[1].startswith("printf ")
        and "https://github.com/shuv1337/shuvbolt" in start[1] and start[2] == "exit 1",
        installer, "must refuse installation before the upstream script runs",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, help="also check the built browser extension")
    args = parser.parse_args()
    c = Check()
    try:
        canonical(c)
        compatibility(c)
        release_boundary(c)
        for path in ("FORK_CONTRACT.md", "UPSTREAM_SYNC.md"):
            c.tokens(path, "anomalyco/deadbolt", "9e76cf2", "74b0257")
        c.tokens("Cargo.toml", 'license = "MIT"')
        c.tokens(
            "README.md", "Shuvbolt", "`shuvbolt", "anomalyco/deadbolt",
            forbidden=("deadbolt.pw/install", "anomalyco/tap/deadbolt", "@deadbolt/cli"),
        )
        key_path = "extension/manifest-key.txt"
        key = (ROOT / key_path).read_text().strip()
        digest = hashlib.sha256(base64.b64decode(key, validate=True)).hexdigest()
        extension_id = "".join(chr(ord("a") + int(digit, 16)) for digit in digest[:32])
        c.require(extension_id == EXTENSION_ID, key_path, f"key must derive {EXTENSION_ID}")
        c.extension(ROOT / "extension/static/manifest.json", key)
        if args.dist is not None:
            c.extension(args.dist / "manifest.json", key, built=True)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        c.errors.append(str(error))
    if c.errors:
        for error in c.errors:
            print(f"fork boundary: {error}", file=sys.stderr)
        return 1
    print("ok: Shuvbolt fork boundary" + (f" (including {args.dist})" if args.dist else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
