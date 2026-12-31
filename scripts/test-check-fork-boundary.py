"""PR #87: check-fork-boundary.py must work on Python 3.9 without tomllib."""

import ast
import subprocess
import sys
from pathlib import Path
import runpy

try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None

root = Path(__file__).resolve().parents[1]
script = root / "scripts" / "check-fork-boundary.py"
module = runpy.run_path(str(script))
parse = module["parse_toml_fallback"]


def projected(manifest):
    return {
        "package": manifest["package"]["name"],
        "bins": [target["name"] for target in manifest.get("bin", [])],
        "features": manifest.get("features", {}),
    }


for cargo in ("crates/cli/Cargo.toml", "crates/app/Cargo.toml"):
    text = (root / cargo).read_text()
    fallback = parse(text)
    if tomllib is not None:
        assert projected(fallback) == projected(tomllib.loads(text)), cargo

    assert fallback["package"]["name"] in ("deadbolt-cli", "deadbolt-app"), cargo
    assert fallback["bin"], cargo

edge_cases = """
[package]
name = "demo" # comment with " quote
description = 'literal # hash not comment'
extra = "value # still string" # trailing comment

[[bin]]
name = "one"

# between bins
[[bin]]
name = 'two' # trailing

[features]
default = [
    "alpha", # first
    'beta', # single quoted
]
empty = []
"quoted-key" = [ 'x', "y", ]
"""

expected_edge_cases = {
    "package": {
        "name": "demo",
        "description": "literal # hash not comment",
        "extra": "value # still string",
    },
    "bin": [{"name": "one"}, {"name": "two"}],
    "features": {
        "default": ["alpha", "beta"],
        "empty": [],
        "quoted-key": ["x", "y"],
    },
}
assert parse(edge_cases) == expected_edge_cases
if tomllib is not None:
    assert parse(edge_cases) == tomllib.loads(edge_cases)

valid_redeclarations = """
[a.b]
x = 1
[a]
y = 2
[a.c]
z = 3
[[bin]]
name = "one"
[bin.meta]
value = 1
[[bin]]
name = "two"
[bin.meta]
value = 2
[features]
default = ["alpha"]
nested.one = ["beta"]
nested.two = ["gamma"]
"""
expected_redeclarations = {
    "a": {"b": {"x": 1}, "y": 2, "c": {"z": 3}},
    "bin": [
        {"name": "one", "meta": {"value": 1}},
        {"name": "two", "meta": {"value": 2}},
    ],
    "features": {
        "default": ["alpha"],
        "nested": {"one": ["beta"], "two": ["gamma"]},
    },
}
assert parse(valid_redeclarations) == expected_redeclarations
if tomllib is not None:
    assert parse(valid_redeclarations) == tomllib.loads(valid_redeclarations)

control_valid = '# tab\tcomment\n[package]\nname = "tab\tok"\nliteral = \'tab\tok\'\nescaped = "\\u007f"\n'
expected_control_valid = {"package": {"name": "tab\tok", "literal": "tab\tok", "escaped": "\x7f"}}
assert parse(control_valid) == expected_control_valid
if tomllib is not None:
    assert parse(control_valid) == tomllib.loads(control_valid)

multiline_strings = (
    'basic = """\nhello\nworld"""\n'
    'escaped = """a\\tb\\nc\\u0041"""\n'
    'quotes = """a " b "" c""""\n'
    'continued = """a\\\n    b\\\n\n   c"""\n'
    "literal = '''\nhello\\nworld'''\n"
    "literal_quotes = '''a ' b '' c''''\n"
)
expected_multiline_strings = {
    "basic": "hello\nworld",
    "escaped": "a\tb\ncA",
    "quotes": 'a " b "" c"',
    "continued": "abc",
    "literal": "hello\\nworld",
    "literal_quotes": "a ' b '' c'",
}
assert parse(multiline_strings) == expected_multiline_strings
if tomllib is not None:
    assert parse(multiline_strings) == tomllib.loads(multiline_strings)

multiline_crlf = 'basic = """a\r\nb"""\r\nliteral = \'\'\'a\r\nb\'\'\'\r\n'
expected_multiline_crlf = {"basic": "a\nb", "literal": "a\nb"}
assert parse(multiline_crlf) == expected_multiline_crlf
if tomllib is not None:
    assert parse(multiline_crlf) == tomllib.loads(multiline_crlf)

malformed = [
    '[package]\nname = "unterminated',
    '[package]\nname = \'unterminated',
    '[features]\ndefault = ["a",\n',
    '[package]\nname = "a"\nname = "b"\n',
    '[package]\nname = "a" trailing\n',
    '[package\nname = "a"\n',
    '[package]\nname "a"\n',
    '[features]\ndefault = ["a" "b"]\n',
    '[features]\ndefault = ["a",,]\n',
    '[package]\nname = @\n',
    '[[bin]]\nname = "a"\n[[bin]\nname = "b"\n',
    '[dependencies]\nfoo = { bar = 1\n',
    '[dependencies]\nfoo = { bar = }\n',
    '[package]\nname = """unterminated\n',
    "[package]\nname = '''unterminated\n",
    '[package]\nname = "a"\n[package]\nname = "b"\n',
    '[features]\ndefault = []\n[features]\nother = []\n',
    'bin = []\n[[bin]]\nname = "a"\n',
    '[dependencies]\nanyhow = { workspace = true }\n[dependencies.anyhow]\nversion = "1"\n',
    '[a.b]\nx = 1\n[a.b]\ny = 2\n',
    '[a]\nb.c = 1\n[a.b]\ny = 2\n',
    '[[bin]]\nname = "a"\n[bin]\nx = 1\n',
]
for codepoint in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F):
    ch = chr(codepoint)
    malformed.extend([
        f'[package]\nname = "bad{ch}"\n',
        f"[package]\nname = 'bad{ch}'\n",
        f'[package]\nname = """bad{ch}"""\n',
        f"[package]\nname = '''bad{ch}'''\n",
        f'# bad{ch}\n[package]\nname = "a"\n',
    ])
for case in malformed:
    for parser, label in [(parse, "fallback")] + ([(tomllib.loads, "tomllib")] if tomllib is not None else []):
        try:
            parser(case)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{label} accepted malformed TOML: {case!r}")

if sys.version_info >= (3, 10):
    ast.parse(script.read_text(), feature_version=(3, 9))

blocker = (
    "import runpy, sys\n"
    "sys.modules['tomllib'] = None\n"
    "script = sys.argv[1]\n"
    "sys.argv = [script]\n"
    "runpy.run_path(script, run_name='__main__')\n"
)
result = subprocess.run(
    [sys.executable, "-c", blocker, str(script)],
    cwd=str(root),
    capture_output=True,
    text=True,
)
assert result.returncode == 0, result.stderr
assert "ok: Shuvbolt fork boundary" in result.stdout, result.stdout
