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
    '[dependencies]\nfoo = { bar = 1, }\n',
]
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
