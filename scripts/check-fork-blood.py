#!/usr/bin/env python3
"""Shuvbolt Blood fork safety & boundary guard (`check:fork`).

Verifies without building the workspace that:
1. `.github/workflows/release.yml` (and any release/deploy/publish workflow) gates
   every job with a single-line literal `if: false`, and any job in any workflow
   containing publishing commands or actions is likewise gated `if: false`.
2. `apps/deadbolt/update_ops.blood` and `apps/deadbolt/feature_ops.blood` hard-disable
   self-update with `needs { std.sys.Stdio }` only, zero live upstream release URLs
   in active code, and exact minimal fail-closed stub bodies (no internal `provide`,
   conditionals, loops, or extra statements).
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Publishing commands/actions that must never run ungated in ANY workflow job.
JOB_PUBLISH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("release-service.sh", re.compile(r"\brelease-service\.sh\b")),
    ("publish-npm.sh", re.compile(r"\bpublish-npm\.sh\b")),
    ("push-homebrew.sh", re.compile(r"\bpush-homebrew\.sh\b")),
    ("anoma.ly/release", re.compile(r"anoma\.ly/release")),
    ("environment: release", re.compile(r"^\s*environment\s*:\s*.*release\b", re.IGNORECASE)),
    ("softprops/action-gh-release", re.compile(r"softprops/action-gh-release\b", re.IGNORECASE)),
    ("cloudflare/wrangler-action", re.compile(r"cloudflare/wrangler-action\b", re.IGNORECASE)),
    ("actions/attest-build-provenance", re.compile(r"actions/attest-build-provenance\b", re.IGNORECASE)),
    ("ncipollo/release-action", re.compile(r"ncipollo/release-action\b", re.IGNORECASE)),
    ("JS-DevTools/npm-publish", re.compile(r"JS-DevTools/npm-publish\b", re.IGNORECASE)),
    ("aws-actions/configure-aws-credentials", re.compile(r"aws-actions/configure-aws-credentials\b", re.IGNORECASE)),
    ("homebrew-tap", re.compile(r"\bhomebrew-tap\b")),
)

# Command-segment patterns matched after YAML folding, `\` continuation joining, and shell splitting.
JOB_CMD_PUBLISH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("npm/pnpm/yarn/bun publish", re.compile(r"\b(?:npm|pnpm|yarn|bun)\b.*\bpublish\b")),
    ("gh release", re.compile(r"\bgh\b.*\brelease\s+(?:create|upload|edit|delete)\b")),
    ("wrangler deploy/publish", re.compile(r"\bwrangler\b.*\b(?:deploy|publish)\b")),
    ("brew bump", re.compile(r"\bbrew\b.*\bbump(?:-[a-z0-9-]+)?\b")),
    ("cargo publish", re.compile(r"\bcargo\b.*\bpublish\b")),
    ("twine upload", re.compile(r"\btwine\b.*\bupload\b")),
    ("docker/gem push", re.compile(r"\b(?:docker|gem)\b.*\bpush\b")),
    ("poetry/uv publish", re.compile(r"\b(?:poetry|uv)\b.*\bpublish\b")),
    ("xcrun notarytool", re.compile(r"\bxcrun\b.*\bnotarytool\b")),
    ("fastlane release/deploy", re.compile(r"\bfastlane\b.*\b(?:release|pilot|deliver|deploy)\b")),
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

FORBIDDEN_STUB_KEYWORDS_RE = re.compile(
    r"\b(?:provide|if|else|match|while|for|loop|try|catch|return|scope|fork)\b"
)
SIMPLE_DELEGATE_ARG_RE = re.compile(
    r"^(?:true|false|\"\"|Option\.None|\.None|[A-Za-z_][A-Za-z0-9_]*)$"
)
YAML_MAPPING_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+\s*:")


@dataclass
class WorkflowJob:
    ifs: list[str]
    body_lines: list[str]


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


def parse_workflow_jobs(text: str) -> dict[str, WorkflowJob]:
    """Return {job_id: WorkflowJob(ifs, body_lines)} from a GitHub Actions workflow.

    Captures multiline `if:` continuations (any subsequent non-empty, non-comment
    line more-indented than `if:`, or at the same indent without a mapping key) so
    YAML constructs like `if: false\\n  || true` cannot bypass `is_if_false`.
    """
    lines = text.splitlines()
    jobs: dict[str, WorkflowJob] = {}
    in_jobs = False
    jobs_indent = -1
    job_indent: int | None = None
    prop_indent: int | None = None
    current_job: str | None = None
    in_if = False

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw.startswith("\t") or "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise ValueError("Tab indentation is invalid in YAML workflows")
        indent = len(raw) - len(raw.lstrip(" "))

        if not in_jobs:
            if indent == 0 and re.match(r"^jobs\s*:\s*(#.*)?$", stripped):
                in_jobs = True
                jobs_indent = indent
            continue

        if indent <= jobs_indent:
            in_jobs = False
            current_job = None
            in_if = False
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
            jobs[current_job] = WorkflowJob(ifs=[], body_lines=[])
            prop_indent = None
            in_if = False
            continue

        if current_job is None or indent < job_indent:
            continue

        jobs[current_job].body_lines.append(raw)

        if prop_indent is None:
            prop_indent = indent

        if in_if:
            if indent > prop_indent or (
                indent == prop_indent and not YAML_MAPPING_KEY_RE.match(stripped)
            ):
                cont = strip_yaml_comment(stripped)
                if cont:
                    jobs[current_job].ifs[-1] = f"{jobs[current_job].ifs[-1]}\n{cont}"
                continue
            in_if = False

        if indent == prop_indent:
            m = re.match(r"^if\s*:\s*(.*)$", stripped)
            if m:
                val = strip_yaml_comment(m.group(1))
                jobs[current_job].ifs.append(val)
                in_if = True

    return jobs


def is_if_false(expr: str) -> bool:
    """Only single-line literal `false` (or `${{ false }}`) is accepted."""
    if "\n" in expr or "\r" in expr:
        return False
    norm = expr.strip()
    if norm == "false":
        return True
    return re.fullmatch(r"\$\{\{\s*false\s*\}\}", norm) is not None


def _extract_cmd_segments(body_lines: list[str]) -> list[str]:
    """Normalize YAML folded/block scalars and shell `\\` continuations into command segments."""
    chunks: list[str] = []
    cur: list[str] = []
    cur_folded = False
    run_indent: int | None = None

    def flush() -> None:
        nonlocal cur, cur_folded, run_indent
        if not cur:
            return
        if cur_folded:
            text = " ".join(cur)
        else:
            joined: list[str] = []
            for ln in cur:
                if joined and joined[-1].endswith("\\"):
                    joined[-1] = joined[-1][:-1].rstrip() + " " + ln
                else:
                    joined.append(ln)
            text = "\n".join(joined)
        chunks.append(text)
        cur = []
        cur_folded = False
        run_indent = None

    for raw in body_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        m_run = re.match(r"^(?:-\s+)?run\s*:\s*(.*)$", stripped)
        if m_run and (run_indent is None or indent <= run_indent):
            flush()
            run_indent = indent + (2 if stripped.startswith("-") else 0)
            val = strip_yaml_comment(m_run.group(1))
            if re.fullmatch(r">[+-]?\d*", val):
                cur_folded = True
            elif re.fullmatch(r"\|[+-]?\d*", val):
                cur_folded = False
            else:
                cur_folded = True
                if val:
                    cur.append(val)
            continue
        if run_indent is not None:
            if indent > run_indent:
                cur.append(stripped)
                continue
            flush()
        chunks.append(stripped)
    flush()

    segments: list[str] = []
    for chunk in chunks:
        for seg in re.split(r"&&|\|\||[;|\n]", chunk):
            s = re.sub(r"\s+", " ", seg).strip()
            if s and not s.startswith("#"):
                segments.append(s)
    return segments


def find_publish_hits(body_lines: list[str]) -> list[str]:
    """Return names of publishing patterns matched by active lines or commands of a job."""
    hits: list[str] = []
    seen: set[str] = set()
    for raw in body_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for label, pat in JOB_PUBLISH_PATTERNS:
            if label not in seen and pat.search(raw):
                seen.add(label)
                hits.append(label)
    for seg in _extract_cmd_segments(body_lines):
        for label, pat in JOB_CMD_PUBLISH_PATTERNS:
            if label not in seen and pat.search(seg):
                seen.add(label)
                hits.append(label)
    return hits


def check_workflows(root: Path) -> list[str]:
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    release_wf = wf_dir / "release.yml"
    if not release_wf.is_file():
        return [f"missing required release workflow: {release_wf.relative_to(root)}"]

    for path in sorted(wf_dir.iterdir()):
        if path.suffix not in (".yml", ".yaml") or not path.is_file():
            continue
        rel = path.relative_to(root)
        name = path.name.lower()
        text = path.read_text(encoding="utf-8")
        is_release_named = (
            path == release_wf
            or "release" in name
            or "deploy" in name
            or "publish" in name
        )
        try:
            jobs = parse_workflow_jobs(text)
        except ValueError as exc:
            errors.append(f"{rel}: {exc}")
            continue
        if not jobs:
            errors.append(f"{rel}: no jobs found under jobs:")
            continue
        for job_id, job in jobs.items():
            pub_hits = find_publish_hits(job.body_lines)
            if not is_release_named and not pub_hits:
                continue
            if len(job.ifs) != 1 or not is_if_false(job.ifs[0]):
                reason = (
                    "in release/deploy/publish workflow"
                    if is_release_named
                    else f"contains publishing step(s) {pub_hits!r}"
                )
                errors.append(
                    f"{rel}: job '{job_id}' ({reason}) must be gated with single-line 'if: false' (found {job.ifs!r})"
                )
    return errors


def extract_fn_parts(active_code: str, fn_name: str) -> tuple[str, str] | None:
    """Extract `(signature, body_inner)` for a single top-level function definition."""
    pattern = re.compile(rf"\b(?:pub\s+|priv\s+)?fn\s+{re.escape(fn_name)}\s*\(")
    matches = list(pattern.finditer(active_code))
    if len(matches) != 1:
        return None
    m = matches[0]
    start = m.start()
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
                return active_code[start:body_start], active_code[body_start + 1 : pos]
        pos += 1
    return None


def _split_stub_statements(body_inner: str) -> list[str]:
    stmts: list[str] = []
    for line in body_inner.splitlines():
        for part in line.split(";"):
            s = part.strip()
            if s:
                stmts.append(s)
    return stmts


def _is_delegation_call(stmt: str, allowed_targets: tuple[str, ...]) -> bool:
    targets_pat = "|".join(re.escape(t) for t in allowed_targets)
    m = re.fullmatch(rf"(?:{targets_pat})\(\s*([^()]*)\s*\)\?", stmt)
    if not m:
        return False
    args_str = m.group(1).strip()
    if not args_str:
        return False
    args = [a.strip() for a in args_str.split(",")]
    return all(SIMPLE_DELEGATE_ARG_RE.fullmatch(a) is not None for a in args)


def _check_disabled_stub(
    file_label: str,
    active_code: str,
    fn_name: str,
    mode: str,
) -> list[str]:
    errors: list[str] = []
    parts = extract_fn_parts(active_code, fn_name)
    if parts is None:
        return [f"{file_label}: missing or duplicate function '{fn_name}'"]
    sig, body_inner = parts

    needs_matches = [m.strip() for m in re.findall(r"\bneeds\s*\{([^}]*)\}", sig)]
    if needs_matches != ["std.sys.Stdio"]:
        errors.append(
            f"{file_label}: '{fn_name}' must only need std.sys.Stdio (found {needs_matches!r})"
        )
    fails_matches = [m.strip() for m in re.findall(r"\bfails\s*\{([^}]*)\}", sig)]
    if fails_matches != ["CliError"]:
        errors.append(
            f"{file_label}: '{fn_name}' must declare fails {{ CliError }} (found {fails_matches!r})"
        )

    if "{" in body_inner or "}" in body_inner:
        errors.append(
            f"{file_label}: '{fn_name}' body must not contain nested blocks (e.g. provide/if/match)"
        )
    kw = FORBIDDEN_STUB_KEYWORDS_RE.search(body_inner)
    if kw:
        errors.append(
            f"{file_label}: '{fn_name}' body contains forbidden control-flow/capability keyword {kw.group(0)!r}"
        )

    stmts = _split_stub_statements(body_inner)
    if mode == "fail_closed":
        eprintln_ok = (
            len(stmts) == 2
            and re.fullmatch(
                r'std\.sys\.Stdio\.eprintln\(\s*(?:UP_DISABLED_MESSAGE|"[^"$]*Shuvbolt[^"$]*")\s*\)',
                stmts[0],
            )
            is not None
        )
        fail_ok = (
            len(stmts) == 2
            and re.fullmatch(r"fail\s+(?:CliError)?\.NotFound", stmts[1]) is not None
        )
        if not (eprintln_ok and fail_ok):
            errors.append(
                f"{file_label}: '{fn_name}' must be the exact 2-statement disabled stub (eprintln + unconditional fail .NotFound); found {stmts!r}"
            )
    elif mode == "delegate":
        if len(stmts) != 1 or not _is_delegation_call(stmts[0], ("up_run_to",)):
            errors.append(
                f"{file_label}: '{fn_name}' must be a single-statement delegation to up_run_to(...)?; found {stmts!r}"
            )
    else:
        raise ValueError(f"unknown stub mode: {mode}")

    return errors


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

    msg_match = re.search(
        r'\bpub\s+const\s+UP_DISABLED_MESSAGE\s*:\s*str\s*=\s*"([^"$]*)"', active_up
    )
    if not msg_match or "Shuvbolt" not in msg_match.group(1):
        errors.append(
            "apps/deadbolt/update_ops.blood: missing plain UP_DISABLED_MESSAGE constant mentioning Shuvbolt"
        )

    errors.extend(
        _check_disabled_stub("apps/deadbolt/update_ops.blood", active_up, "up_run_to", "fail_closed")
    )
    errors.extend(
        _check_disabled_stub("apps/deadbolt/update_ops.blood", active_up, "up_run", "delegate")
    )

    fo_path = root / "apps" / "deadbolt" / "feature_ops.blood"
    if not fo_path.is_file():
        errors.append("missing apps/deadbolt/feature_ops.blood")
    else:
        active_fo = strip_blood_comments(fo_path.read_text(encoding="utf-8"))
        errors.extend(
            _check_disabled_stub(
                "apps/deadbolt/feature_ops.blood", active_fo, "fo_update_cli", "delegate"
            )
        )
        parts = extract_fn_parts(active_fo, "fo_update_cli")
        if parts and "anoma.ly/release" in (parts[0] + parts[1]):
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
    valid_ci = """name: CI
on:
  push:
    branches: [shuv/blood]
jobs:
  # Same static wgpu-native as release.yml (comment only, not a publish step).
  test:
    runs-on: ubuntu-latest
    steps:
      - run: blood test --engine native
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
        _write_fixture(td, ".github/workflows/ci.yml", valid_ci)
        _write_fixture(td, "apps/deadbolt/update_ops.blood", valid_update_ops)
        _write_fixture(td, "apps/deadbolt/feature_ops.blood", valid_feature_ops)

    # 1. Valid fixture passes (including normal non-publishing ci.yml).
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
            valid_release.replace(
                "    if: false\n    runs-on: ubuntu-24.04\n    steps:\n      - run: bash",
                "    if: needs.plan.outputs.channel != 'check'\n    runs-on: ubuntu-24.04\n    steps:\n      - run: bash",
            ),
        )
        errs = check_repo(td)
        assert any("job 'publish'" in e for e in errs), f"expected publish job failure, got: {errs}"

    # 3. Multiline YAML `if: false\n  || true` bypass fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-multiline-if-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            ".github/workflows/release.yml",
            valid_release.replace(
                "  plan:\n    if: false\n",
                "  plan:\n    if: false\n      || true\n",
            ),
        )
        errs = check_repo(td)
        assert any("job 'plan'" in e for e in errs), f"expected multiline if bypass failure, got: {errs}"

    # 4. Extra deploy workflow without `if: false` fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-deploy-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            ".github/workflows/deploy-site.yml",
            "name: Deploy\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
        )
        errs = check_repo(td)
        assert any(
            "deploy-site.yml" in e and "deploy" in e for e in errs
        ), f"expected deploy-site failure, got: {errs}"

    # 5. Non-release workflow (ci.yml) with an ungated `npm publish` job fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-ci-publish-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            ".github/workflows/ci.yml",
            valid_ci
            + """
  sneaky-publish:
    runs-on: ubuntu-latest
    steps:
      - run: npm publish --access public
""",
        )
        errs = check_repo(td)
        assert any(
            "ci.yml" in e and "sneaky-publish" in e and "npm/pnpm/yarn/bun publish" in e
            for e in errs
        ), f"expected ci.yml npm publish failure, got: {errs}"

    # 6. Non-release workflow (ci.yml) with an ungated wrangler/gh-release action fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-ci-action-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            ".github/workflows/ci.yml",
            valid_ci
            + """
  edge-deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: cloudflare/wrangler-action@v3
""",
        )
        errs = check_repo(td)
        assert any(
            "ci.yml" in e and "edge-deploy" in e and "cloudflare/wrangler-action" in e
            for e in errs
        ), f"expected ci.yml wrangler-action failure, got: {errs}"

    # 7. Upstream release URL in active code fails.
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

    # 8. Re-introducing std.sys.Net into up_run_to fails.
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

    # 9. Removing fail-closed refusal in up_run_to fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-nofail-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            "apps/deadbolt/update_ops.blood",
            valid_update_ops.replace("fail .NotFound", "()"),
        )
        errs = check_repo(td)
        assert any("exact 2-statement disabled stub" in e for e in errs), f"expected fail-closed failure, got: {errs}"

    # 10. Local `provide { std.sys.SystemFs } { ... }` inside up_run_to fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-provide-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            "apps/deadbolt/update_ops.blood",
            valid_update_ops.replace(
                "    std.sys.Stdio.eprintln(UP_DISABLED_MESSAGE)\n    fail .NotFound",
                "    provide { std.sys.SystemFs } { std.sys.Stdio.eprintln(UP_DISABLED_MESSAGE) }\n    fail .NotFound",
            ),
        )
        errs = check_repo(td)
        assert any("provide" in e for e in errs), f"expected internal provide failure, got: {errs}"

    # 11. Conditional `if _check_only { fail .NotFound }` inside up_run_to fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-cond-fail-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            "apps/deadbolt/update_ops.blood",
            valid_update_ops.replace(
                "    fail .NotFound",
                "    if _c { fail .NotFound }",
            ),
        )
        errs = check_repo(td)
        assert any("'if'" in e or "nested blocks" in e for e in errs), f"expected conditional fail failure, got: {errs}"

    # 12. Network capability or call-in-arg bypass in fo_update_cli fails.
    with tempfile.TemporaryDirectory(prefix="check-fork-blood-fo-") as d:
        td = Path(d)
        make_base(td)
        _write_fixture(
            td,
            "apps/deadbolt/feature_ops.blood",
            valid_feature_ops.replace(
                'up_run_to(false, "", "", Option.None)?',
                'up_run_to(do_network(), "", "", Option.None)?',
            ),
        )
        errs = check_repo(td)
        assert any("fo_update_cli" in e for e in errs), f"expected fo_update_cli call-in-arg failure, got: {errs}"

    # 13. Quoted `"jobs":` and flow-style `jobs: { ... }` in non-release workflow fail closed.
    for wf_body in (
        'name: CI\n"jobs":\n  sneaky:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm publish\n',
        'name: CI\njobs: { sneaky: { runs-on: ubuntu-latest, steps: [{ run: npm publish }] } }\n',
    ):
        with tempfile.TemporaryDirectory(prefix="check-fork-blood-empty-jobs-") as d:
            td = Path(d)
            make_base(td)
            _write_fixture(td, ".github/workflows/ci.yml", wf_body)
            errs = check_repo(td)
            assert any("ci.yml: no jobs found" in e for e in errs), f"expected empty-jobs failure, got: {errs}"

    # 14. Folded YAML `run: >-`, shell `\` continuation, and flag-bearing `npm --registry ... publish` fail in ci.yml.
    for snippet in (
        "      - run: >-\n          npm\n          publish\n",
        "      - run: |\n          npm \\\n            publish\n",
        "      - run: npm --registry https://registry.npmjs.org publish --access public\n",
    ):
        with tempfile.TemporaryDirectory(prefix="check-fork-blood-folded-pub-") as d:
            td = Path(d)
            make_base(td)
            _write_fixture(
                td,
                ".github/workflows/ci.yml",
                valid_ci + "\n  sneaky:\n    runs-on: ubuntu-latest\n    steps:\n" + snippet,
            )
            errs = check_repo(td)
            assert any(
                "ci.yml" in e and "sneaky" in e and "npm/pnpm/yarn/bun publish" in e
                for e in errs
            ), f"expected folded/flag publish failure for {snippet!r}, got: {errs}"

    print("ok: check-fork-blood self-test (14/14 cases passed)")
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
