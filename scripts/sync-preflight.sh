#!/usr/bin/env bash
# Upstream sync pre-flight and invariant checks for the Shuvbolt fork.
#
#   scripts/sync-preflight.sh [forecast] [--push-mirror] [--target <rev>]
#       Fetch, report how far shuv/dev is behind, check the `dev` mirror can
#       fast-forward (and push it with --push-mirror), forecast conflicts with
#       `git merge-tree`, and tier the run (T0 clean .. T3 UI semantics).
#       Writes .sync/report.md and .sync/report.json; nothing else changes.
#   scripts/sync-preflight.sh check [--target <rev>]
#       After a merge: the fork invariants from UPSTREAM_SYNC.md that need no
#       build (ancestry, allowed proto deltas, Retry fix, Rune pin, branding
#       copy, fork boundary). Exits non-zero on the first failed group.
#
# See UPSTREAM_SYNC.md for the full procedure and model routing per tier.
set -euo pipefail

mode=forecast
push_mirror=false
target=""
while (($#)); do
  case $1 in
    forecast | check) mode=$1 ;;
    --push-mirror) push_mirror=true ;;
    --target) target=$2; shift ;;
    -h | --help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [[ -z $target ]]; then
  [[ $mode == check ]] && target=dev || target=upstream/dev
fi

root=$(git rev-parse --show-toplevel)
cd "$root"

RETRY_FIX=74b0257
RUNE_REV=bf6616fc3af46630df484c61aa16000740ae1e15
FORK=origin/shuv/dev

fail=0
ok() { printf '  ok    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }

if [[ $mode == check ]]; then
  [[ $target == upstream/dev ]] && git fetch -q upstream dev
  up=$(git rev-parse --verify "$target^{commit}")
  echo "invariants against $(git rev-parse --short=10 "$up")"
  git merge-base --is-ancestor "$RETRY_FIX" HEAD && ok "$RETRY_FIX in ancestry" || bad "$RETRY_FIX missing from ancestry"
  git merge-base --is-ancestor "$up" HEAD && ok "upstream target merged" || bad "upstream target not merged"
  # crates/proto may only diverge from upstream for the kept fork deltas
  # (#11 touch_id_watch, #12 passkey_verify_grace/verified/fresh_verification,
  # #9/#14/#16/#17 MAX_REQUEST, and the protocol version bumps).
  proto_drift=$(git diff -U0 "$up" -- crates/proto/src ':!*tests.rs' | python3 -c '
import re, sys
allowed = {
    "MAX_REQUEST", "MAX_PASSKEY_VERIFY_GRACE_SECS", "DAEMON_PROTOCOL_VERSION",
    "BROWSER_PROTOCOL_VERSION", "TouchIdWatchEnable", "touch_id_biometrics_available",
    "apple_watch_available", "touch_id_watch", "passkey_verify_grace_secs",
    "fresh_verification", "verified",
}
hunk_del, hunk_add = [], []
bad = []
def flush():
    del_words = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", "\n".join(hunk_del)))
    for line in hunk_add:
        code = re.sub(r"//.*", "", line).strip()
        if not code or code.startswith("#["):
            continue
        words = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", code))
        if (words & allowed) or (words and words <= del_words):
            continue
        bad.append(line)
for raw in sys.stdin:
    line = raw.rstrip("\n")
    if line.startswith(("diff ", "--- ", "+++ ", "@@ ")):
        flush(); hunk_del.clear(); hunk_add.clear()
    elif line.startswith("-"):
        hunk_del.append(line[1:])
    elif line.startswith("+"):
        hunk_add.append(line[1:])
flush()
print("\n".join(bad))
')
  [[ -z $proto_drift ]] && ok "crates/proto only carries allowed fork deltas" || bad "unexpected crates/proto diff: $proto_drift"
  grep -q 'fn should_retry' crates/net/src/node.rs && grep -q 'if should_retry(' crates/net/src/node.rs &&
    ok "node.rs keeps the Retry-under-pressure fix" || bad "node.rs lost the Retry fix"
  revs=$(git grep -h -o 'anomalyco/rune[^}]*rev = "[0-9a-f]*"' -- '*Cargo.toml' | grep -o '[0-9a-f]\{40\}' | sort -u || true)
  [[ $revs == "$RUNE_REV" ]] && ok "every Rune pin is ${RUNE_REV:0:8}" || bad "Rune pins: $(echo $revs | tr '\n' ' ')"
  # Upstream copy merges in cleanly and still says Deadbolt; user-facing
  # strings in the CLI and app must say Shuvbolt (updater fixtures excepted).
  copy=$(git grep -nE '"[^"]*\b(Deadbolt|deadbolt (ask|app|browser|debug|init|join|approve|unlock|lock|sync|status|run|recover|update))\b' -- \
    crates/cli/src crates/app/src ':!crates/cli/src/update*' ':!*/tests/*' ':!*tests.rs' |
    grep -vE '^[^:]+:[0-9]+:\s*(//|///|#\[)' || true)
  [[ -z $copy ]] && ok "no Deadbolt copy in CLI and app strings" || bad "Deadbolt copy: $copy"
  python3 scripts/check-fork-boundary.py >/dev/null && ok "fork boundary" || bad "fork boundary (run bun run check:fork)"
  if command -v gh >/dev/null; then
    states=$(gh workflow list --all --repo shuv1337/shuvbolt 2>/dev/null | awk -F'\t' '$1 ~ /^(Release|Deploy site)/ {print $1": "$2}')
    if (($(grep -c . <<<"$states") == 2)) && ! grep -qv 'disabled' <<<"$states"; then
      ok "Release and Deploy site disabled"
    else
      bad "workflow state: ${states:-unknown}"
    fi
  else
    bad "gh not installed: can't check Release and Deploy site are disabled"
  fi
  exit $fail
fi

git fetch -q upstream dev
git fetch -q origin dev shuv/dev
up=$(git rev-parse --verify "$target^{commit}")
mirror=$(git rev-parse origin/dev)
behind=$(git rev-list --count "$FORK..$up")
ahead=$(git rev-list --count "$up..$FORK")
mkdir -p .sync

if git merge-base --is-ancestor "$mirror" "$up"; then
  mirror_state=fast-forward
  if $push_mirror && [[ $mirror != "$up" ]]; then
    git push -q origin "$up:refs/heads/dev"
    mirror_state=pushed
  fi
else
  mirror_state=DIVERGED
fi

base=$(git merge-base "$FORK" "$up")
changed=$(git diff --name-only "$base" "$up")
# Persisted and wire encodings. A change that adds, drops or reorders a field
# breaks stored frames unless it keeps a fallback (#317's checkpoint
# `meta_mac` left every older checkpoint unreadable). Every production change
# to the files that encode them counts, plus (heuristically) any field read or
# write elsewhere in core v2, pack and proto; serde schemas in crates/proto are
# already sensitive above.
encodings='^crates/core/src/v2/(checkpoint|codec|crypto|data|frame|member|pack|wire|epoch|wrap)[a-z_]*(\.rs$|/)|^crates/(pack|remote|viewer|send)/src/|^crates/cli/src/disk'
wire=$( {
  grep -E "$encodings" <<<"$changed" || true
  git diff --name-only -G'(^|[^a-z_])(r|w|reader|writer|out|buf)\.(u8|u16|u32|u64|bytes|array|count|count_bounded|device|frame_id|str|item|take|remaining|finish|extend_from_slice|push)[(:<]' \
    "$base" "$up" -- crates/core/src/v2 crates/pack/src crates/proto/src
} | awk '!/(^|\/)tests?(\/|\.rs$)|_tests\.rs$/' | sort -u)
set +e
forecast=$(git merge-tree --write-tree --name-only "$FORK" "$up" 2>.sync/merge-tree.err)
clean=$?
set -e
# 0 is clean and 1 has conflicts; anything else is git failing (an old git,
# a bad ref), which must not read as a clean merge.
if ((clean > 1)); then
  echo "git merge-tree failed ($clean):" >&2
  cat .sync/merge-tree.err >&2
  exit 2
fi
conflicts=$( ((clean == 0)) || sed -n '2,/^$/p' <<<"$forecast" | sed '/^$/d')
n_conflicts=$(grep -c . <<<"$conflicts" || true)

ui='^crates/app/src/(panel/|keys|sheet\.rs|settings\.rs|view(\.rs|/)|vault(\.rs|/)|edit(\.rs|/)|health(\.rs|/)|trash\.rs|palette(\.rs|/)|shortcut\.rs|appearance\.rs)'
sensitive='^(\.github/|crates/proto/|crates/cli/src/update|crates/cli/src/daemon/updates\.rs|crates/net/src/node\.rs)'
mechanical='(Cargo\.toml|Cargo\.lock|README\.md|^extension/test/|/tests?/|\.test\.ts$)'
# Fork deltas reach past the conflicted hunks: upstream code that merges cleanly
# into the UI, the Ask approval path or user-facing copy still needs a pass
# for keycaps, names and program checks, so those changes are never T0.
touchy="$ui|^crates/cli/src/|^extension/static/"
if ((n_conflicts == 0)) && [[ -z $wire ]] && ! grep -qE "$sensitive|$touchy" <<<"$changed"; then
  tier=T0
elif grep -qE "$ui" <<<"$conflicts"; then
  tier=T3
elif ((n_conflicts > 0)) && ! grep -vqE "$mechanical" <<<"$conflicts" && [[ -z $wire ]] && ! grep -qE "$sensitive|$touchy" <<<"$changed"; then
  tier=T1
else
  tier=T2
fi

{
  echo "# Upstream sync pre-flight"
  echo
  echo "- target: \`$(git rev-parse --short=10 "$up")\` ($target)"
  echo "- shuv/dev: \`$(git rev-parse --short=10 "$FORK")\`, $behind behind, $ahead fork commits ahead"
  echo "- mirror origin/dev: \`$(git rev-parse --short=10 "$mirror")\` ($mirror_state)"
  echo "- tier: **$tier** ($n_conflicts conflicted files)"
  echo "- upstream PRs: $(git log --format=%s "$FORK..$up" | grep -o '(#[0-9]*)' | tr -d '()' | sort -t'#' -k2 -n | tr '\n' ' ')"
  echo
  echo "## Sensitive paths changed upstream"
  grep -E "$sensitive" <<<"$changed" | sed 's/^/- /' || echo "- none"
  echo
  echo "## Encoding changes (check old data still decodes)"
  [[ -n $wire ]] && sed 's/^/- /' <<<"$wire" || echo "- none"
  echo
  echo "## Conflicted files"
  [[ -n $conflicts ]] && sed 's/^/- /' <<<"$conflicts" || echo "- none"
} >.sync/report.md

CONFLICTS=$conflicts python3 - "$tier" "$n_conflicts" "$behind" "$ahead" "$mirror_state" "$(git rev-parse "$up")" >.sync/report.json <<'PY'
import json, os, sys
tier, n, behind, ahead, mirror, target = sys.argv[1:7]
files = [l for l in os.environ["CONFLICTS"].splitlines() if l]
print(json.dumps({"tier": tier, "conflicts": files, "conflict_count": int(n), "behind": int(behind),
                  "ahead": int(ahead), "mirror": mirror, "target": target}, indent=2))
PY
cat .sync/report.md
