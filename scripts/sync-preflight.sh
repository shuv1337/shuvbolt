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
#       build (ancestry, proto drift, Retry fix, Rune pin, chords, theme,
#       fork boundary). Exits non-zero on the first failed group.
#
# See UPSTREAM_SYNC.md for the full procedure and model routing per tier.
set -euo pipefail

mode=forecast
push_mirror=false
target=upstream/dev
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

root=$(git rev-parse --show-toplevel)
cd "$root"

RETRY_FIX=74b0257
RUNE_REV=f1b079ccad541008073e73d0987b876f4c99c322
FORK=origin/shuv/dev

fail=0
ok() { printf '  ok    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }

if [[ $mode == check ]]; then
  git fetch -q upstream dev
  up=$(git rev-parse --verify "$target^{commit}")
  echo "invariants against $(git rev-parse --short=10 "$up")"
  git merge-base --is-ancestor "$RETRY_FIX" HEAD && ok "$RETRY_FIX in ancestry" || bad "$RETRY_FIX missing from ancestry"
  git merge-base --is-ancestor "$up" HEAD && ok "upstream target merged" || bad "upstream target not merged"
  [[ -z $(git diff "$up" HEAD -- crates/proto) ]] && ok "crates/proto matches upstream" || bad "crates/proto differs from upstream"
  grep -q 'fn should_retry' crates/net/src/node.rs && grep -q 'if should_retry(' crates/net/src/node.rs &&
    ok "node.rs keeps the Retry-under-pressure fix" || bad "node.rs lost the Retry fix"
  revs=$(git grep -h -o 'anomalyco/rune[^}]*rev = "[0-9a-f]*"' HEAD -- '*Cargo.toml' | grep -o '[0-9a-f]\{40\}' | sort -u)
  [[ $revs == "$RUNE_REV" ]] && ok "every Rune pin is ${RUNE_REV:0:8}" || bad "Rune pins: $(echo $revs | tr '\n' ' ')"
  # keys::unmodified is the one helper allowed to name Control directly.
  raw=$(git grep -n '!ev\.mods\.ctrl' -- crates/app/src | grep -v '!ev.mods.cmd && !ev.mods.ctrl && !ev.mods.logo' || true)
  [[ -z $raw ]] && ok "no raw ctrl guards outside keys::unmodified" || bad "raw !ev.mods.ctrl guards: $raw"
  grep -q '#\[default\]' crates/app/src/appearance.rs && grep -A1 '#\[default\]' crates/app/src/appearance.rs | grep -q 'S2Dark' &&
    ok "S2Code Dark is the default theme" || bad "S2Code Dark is not the default theme"
  python3 scripts/check-fork-boundary.py >/dev/null && ok "fork boundary" || bad "fork boundary (run bun run check:fork)"
  if command -v gh >/dev/null; then
    states=$(gh workflow list --all --repo shuv1337/shuvbolt 2>/dev/null | awk -F'\t' '$1 ~ /^(Release|Deploy site)/ {print $1": "$2}')
    if [[ -n $states ]] && ! grep -qv 'disabled' <<<"$states"; then ok "Release and Deploy site disabled"; else bad "workflow state: ${states:-unknown}"; fi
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
set +e
forecast=$(GIT_MERGE_AUTOEDIT=no git merge-tree --write-tree --name-only "$FORK" "$up" 2>/dev/null)
clean=$?
set -e
conflicts=$( ((clean == 0)) || sed -n '2,/^$/p' <<<"$forecast" | sed '/^$/d')
n_conflicts=$(grep -c . <<<"$conflicts" || true)

ui='^crates/app/src/(panel/|keys|sheet\.rs|settings\.rs|view/|appearance\.rs)'
sensitive='^(\.github/|crates/proto/|crates/cli/src/update|crates/cli/src/daemon/updates\.rs|crates/net/src/node\.rs)'
mechanical='(Cargo\.toml|Cargo\.lock|README\.md|^extension/test/|/tests?/|\.test\.ts$)'
if ((n_conflicts == 0)) && ! grep -qE "$sensitive" <<<"$changed"; then
  tier=T0
elif grep -qE "$ui" <<<"$conflicts"; then
  tier=T3
elif ((n_conflicts > 0)) && ! grep -vqE "$mechanical" <<<"$conflicts"; then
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
