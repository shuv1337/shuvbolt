#!/usr/bin/env python3
"""Shuvbolt Blood fork safety & boundary guard (`check:fork`).

Verifies without building the workspace that:
1. `.github/workflows/release.yml` (and any publish/deploy workflow) gates every
   job with `if: false` so tags/dispatches can never publish upstream artifacts.
2. `apps/deadbolt/update_ops.blood` and `apps/deadbolt/feature_ops.blood` hard-disable
   self-update with zero network capabilities, zero live upstream release URLs in
   active code, and unconditional refusal on update entry points.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

WORKFLOW_PUBLISH_MARKERS = (
    "release-service.sh",
    "publish-npm.sh",
    "push-homebrew.sh",
    "environment: release",
    "gh release create",
    "gh release upload",
    "https://anoma.ly/release",
)

FORBIDDEN_ACTIVE_UPDATER_TOKENS = (
    "anoma.ly/release",
    "https://anoma.ly",
    "http://anoma.ly",
    "UP_DEFAULT_BASE_URL",
    "hc_get(",
    "hc_get_with_headers(",
    "hc_request(",
    "hc_request_ex(",
    "std.sys.Net",
    "std.sys.Dns",
    "std.sys.TlsRoots",
    "up_fetch(",
    "up_download(",
    "up_rollout_bucket(",
    "rollout-bucket",
)


def strip_blood_comments(text: str) -> str:
    """Strip // line comments and /* ... */ block comments while preserving strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_yaml_comment(value: str) -> str:
    """Remove trailing unquoted # comment from a single-line YAML scalar."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(value):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].strip()
    return value.strip()


def parse_workflow_jobs(text: str) -> dict[str, list[str]]:
    """Return {job_id: [normalized if-expressions]} from a GitHub Actions workflow."""
    lines = text.splitlines()
    jobs: dict[str, list[str]] = {}
    in_jobs = False
    jobs_indent = -1
    job_indent: int | None = None
    prop_indent: int | None = None
    current_job: str | None = None

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if raw.startswith("\t"):
            raise ValueError("Tab indentation is invalid in YAML workflows")

        if not in_jobs:
            if indent == 0 and re.match(r"^jobs\s*:\s*(#.*)?$", stripped):
                in_jobs = True
                jobs_indent = indent
            continue

        if indent <= jobs_indent:
            in_jobs = False
            current_job = None
            continue

        if job_indent is None:
            job_indent = indent

        if indent == job_indent:
            m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(#.*)?$", stripped)
            if not m:
                raise ValueError(f"Malformed job header under jobs:: {raw!r}")
            current_job = m.group(1)
            if current_job in jobs:
                raise ValueError(f"Duplicate job id in workflow: {current_job}")
            jobs[current_job] = []
            prop_indent = None
            continue

        if current_job is None or indent < job_indent:
            continue

        if prop_indent is None:
            prop_indent = indent

        if indent == prop_indent:
            m = re.match(r"^if\s*:\s*(.*)$", stripped)
            if m:
                val = strip_yaml_comment(m.group(1))
                jobs[current_job].append(val)

    return jobs


def is_if_false(expr: str) -> bool:
    """Only literal `false` (or `${{ false }}`) is accepted as a hard job gate."""
    norm = expr.strip()
    if norm == "false":
        return True
    m = re.fullmatch(r"\$\{\{\s*false\s*\}\}", norm)
    return m is not None


def check_workflows(root: Path) -> list[str]:
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    release_wf = wf_dir / "release.yml"
    if not release_wf.is_file():
        return [f"missing required release workflow: {release_wf.relative_to(root)}"]

    targets: list[Path] = []
    for path in sorted(wf_dir.iterdir()):
        if path.suffix not in (".yml", ".yaml") or not path.is_file():
            continue
        name = path.name.lower()
        text = path.read_text(encoding="utf-8")
        is_publish = (
            path == release_wf
            or "release" in name
            or "deploy" in name
            or "publish" in name
            or any(marker in text for marker in WORKFLOW_PUBLISH_MARKERS)
        )
        if is_publish:
            targets.append(path)

    for path in targets:
        rel = path.relative_to(root)
        text = path.read_text(encoding="utf-8")
        try:
            jobs = parse_workflow_jobs(text)
        except ValueError as exc:
            errors.append(f"{rel}: {exc}")
            continue
        if not jobs:
            errors.append(f"{rel}: no jobs found under jobs:")
            continue
        for job_id, ifs in jobs.items():
            if len(ifs) != 1 or not is_if_false(ifs[0]):
                errors.append(
                    f"{rel}: job '{job_id}' must be gated with 'if: false' (found {ifs!r})"
                )
    return errors


def extract_fn_block(active_code: str, fn_name: str) -> str | None:
    """Extract a top-level function signature + body by balanced braces."""
    pattern = re.compile(rf"\b(?:pub\s+|priv\s+)?fn\s+{re.escape(fn_name)}\s*\(")
    m = pattern.search(active_code)
    if not m:
        return None
    start = m.start()
    brace = active_code.find("{", m.end())
    if brace == -1:
        return None
    # Skip `needs { ... }` and `fails { ... }` brace groups in the signature.
    pos = m.end()
    body_start = -1
    in_str = False
    while pos < len(active_code):
        ch = active_code[pos]
        if in_str:
            if ch == "\\" and pos + 1 < len(active_code):
                pos += 2
                continue
            if ch == '"':
                in_str = False
            pos += 1
            continue
        if ch == '"':
            in_str = True
            pos += 1
            continue
        if ch == "{":
            prefix = active_code[max(start, pos - 20):pos].rstrip()
            if prefix.endswith("needs") or prefix.endswith("fails"):
                close = active_code.find("}", pos + 1)
                if close == -1:
                    return None
                pos = close + 1
                continue
            body_start = pos
            break
        pos += 1
    if body_start == -1:
        return None

    depth = 0
    pos = body_start
    in_str = False
    while pos < len(active_code):
        ch = active_code[pos]
        if in_str:
            if ch == "\\" and pos + 1 < len(active_code):
                pos += 2
                continue
            if ch == '"':
                in_str = False
            pos += 1
            continue
        if ch == '"':
            in_str = True
            pos += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return active_code[start:pos + 1]
        pos += 1
    return None


def check_updater(root: Path) -> list[str]:
    errors: list[str] = []
    up_path = root / "apps" / "deadbolt" / "update_ops.blood"
    if not up_path.is_file():
        return ["missing apps/deadbolt/update_ops.blood"]

    raw_up = up_path.read_text(encoding="utf-8")
    active_up = strip_blood_comments(raw_up)

    for token in FORBIDDEN_ACTIVE_UPDATER_TOKENS:
        if token in active_up:
            errors.append(
                f"apps/deadbolt/update_ops.blood: forbidden active updater token {token!r}"
            )

    if "Shuvbolt" not in active_up:
        errors.append(
            "apps/deadbolt/update_ops.blood: missing Shuvbolt disabled-updater message"
        )

    for fn_name in ("up_run", "up_run_to"):
        block = extract_fn_block(active_up, fn_name)
        if block is None:
            errors.append(f"apps/deadbolt/update_ops.blood: missing function '{fn_name}'")
            continue
        sig = block.split("{", 1)[0]
        # Re-read full signature up to body brace.
        needs_matches = re.findall(r"\bneeds\s*\{([^}]*)\}", block)
        if needs_matches != [" std.sys.Stdio "] and [m.strip() for m in needs_matches] != ["std.sys.Stdio"]:
            errors.append(
                f"apps/deadbolt/update_ops.blood: '{fn_name}' must only need std.sys.Stdio (found {needs_matches!r})"
            )
        if fn_name == "up_run_to":
            if "fail .NotFound" not in block and "fail CliError.NotFound" not in block:
                errors.append(
                    "apps/deadbolt/update_ops.blood: 'up_run_to' must unconditionally fail closed"
                )
            if "eprintln(" not in block:
                errors.append(
                    "apps/deadbolt/update_ops.blood: 'up_run_to' must print disabled message to stderr"
                )
        elif fn_name == "up_run":
            if "up_run_to(" not in block and "fail " not in block:
                errors.append(
                    "apps/deadbolt/update_ops.blood: 'up_run' must delegate to 'up_run_to' or fail closed"
                )
        _ = sig

    fo_path = root / "apps" / "deadbolt" / "feature_ops.blood"
    if not fo_path.is_file():
        errors.append("missing apps/deadbolt/feature_ops.blood")
    else:
        active_fo = strip_blood_comments(fo_path.read_text(encoding="utf-8"))
        fo_block = extract_fn_block(active_fo, "fo_update_cli")
        if fo_block is None:
            errors.append("apps/deadbolt/feature_ops.blood: missing function 'fo_update_cli'")
        else:
            needs_matches = [m.strip() for m in re.findall(r"\bneeds\s*\{([^}]*)\}", fo_block)]
            if needs_matches != ["std.sys.Stdio"]:
                errors.append(
                    f"apps/deadbolt/feature_ops.blood: 'fo_update_cli' must only need std.sys.Stdio (found {needs_matches!r})"
                )
            if "up_run_to(" not in fo_block and "up_run(" not in fo_block:
                errors.append(
                    "apps/deadbolt/feature_ops.blood: 'fo_update_cli' must delegate to disabled updater"
                )
            if "anoma.ly/release" in fo_block:
                errors.append(
                    "apps/deadbolt/feature_ops.blood: 'fo_update_cli' references upstream release URL"
                )

    return errors


def check_repo(root: Path) -> list[str]:
    errors: list[str] = []
    errors.extend(check_workflows(root))
    errors.extend(check_updater(root))
    return errors


def _write_fixture(root: Path, rel: str, content: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def run_self_test() -> int:
    valid_release = """name: Release
on:
  push:
    tags: ["v*"]
jobs:
  plan:
    if: false
    runs-on: ubuntu-24.04
    steps:
      - run: echo ok
  publish:
    needs: [plan]
    if: false
    runs-on: ubuntu-24.04
    steps:
      - run: bash .github/release/release-service.sh publish
"""
    valid_update_ops = """/// Self-update disabled in Shuvbolt.
namespace deadbolt
pub const UP_DISABLED_MESSAGE: str = "update: self-update is disabled in Shuvbolt builds"
pub fn up_run(check_only: bool, channel: str, base_url: str) needs { std.sys.Stdio } fails { CliError } {
    up_run_to(check_only, channel, base_url, Option.None)?
}
pub fn up_run_to(_c: bool, _ch: str, _b: str, _t: Option<str>) needs { std.sys.Stdio } fails { CliError } {
    std.sys.Stdio.eprintln(UP_DISABLED_MESSAGE)
    fail .NotFound
}
"""
    valid_feature_ops = """namespace deadbolt
pub fn fo_update_cli(_args: Vec<str>) needs { std.sys.Stdio } fails { CliError } {
    up_run_to(false, "", "", Option.None)?
}
"""

    def make_base(td: Path) -> None:
        _write_fixture(td, ".github/workflows/release.yml", valid_release)
        _write_fixture(td, "apps/deadbolt/update_ops.blood", valid_update_ops)
        _write_fixture(td, "apps/deadbolt/feature_ops.blood", valid_feature_ops)

    # 1. Valid fixture passes.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-ok-") as d:
        td = Path(d)
        make_base(td)
        errs = check_repo(td)
        assert errs == [], f"expected valid fixture to pass, got: {errs}"

    # 2. Ungated job in release.yml fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-wf-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            ".github/workflows/release.yml",
            valid_release.replace("    if: false\n    runs-on: ubuntu-24.04\n    steps:\n      - run: bash", "    if: needs.plan.outputs.channel != 'check'\n    runs-on: ubuntu-24.04\n    steps:\n      - run: bash"),
        )
        errs = check_repo(td)
        assert any("job 'publish'" in e for e in errs), f"expected publish job failure, got: {errs}"

    # 3. Extra deploy workflow without `if: false` fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-deploy-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            ".github/workflows/deploy-site.yml",
            "name: Deploy\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
        )
        errs = check_repo(td)
        assert any("deploy-site.yml" in e and "deploy" in e for e in errs), f"expected deploy-site failure, got: {errs}"

    # 4. Upstream release URL in active code fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-url-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            "apps/deadbolt/update_ops.blood",
            valid_update_ops + '\npub const LEAK: str = "https://anoma.ly/release/deadbolt"\n',
        )
        errs = check_repo(td)
        assert any("anoma.ly/release" in e for e in errs), f"expected URL leak failure, got: {errs}"

    # 5. Re-introducing std.sys.Net into up_run_to fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-net-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            "apps/deadbolt/update_ops.blood",
            valid_update_ops.replace("needs { std.sys.Stdio }", "needs { std.sys.Net, std.sys.Stdio }"),
        )
        errs = check_repo(td)
        assert any("std.sys.Net" in e for e in errs), f"expected Net capability failure, got: {errs}"

    # 6. Removing fail-closed refusal in up_run_to fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-nofail-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            "apps/deadbolt/update_ops.blood",
            valid_update_ops.replace("fail .NotFound", "()"),
        )
        errs = check_repo(td)
        assert any("unconditionally fail closed" in e for e in errs), f"expected fail-closed failure, got: {errs}"

    # 7. Network capability in fo_update_cli fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-fo-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            "apps/deadbolt/feature_ops.blood",
            valid_feature_ops.replace("needs { std.sys.Stdio }", "needs { std.sys.Net, std.sys.Stdio }"),
        )
        errs = check_repo(td)
        assert any("fo_update_cli" in e for e in errs), f"expected fo_update_cli failure, got: {errs}"

    print("ok: check-fork-blood self-test (7/7 cases passed)")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Shuvbolt Blood fork boundary guard")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to inspect")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit tests")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    errors = check_repo(args.root)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print("ok: check-fork-blood (workflows gated, self-updater disabled)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
