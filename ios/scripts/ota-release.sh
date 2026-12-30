#!/bin/bash
set +x
set -euo pipefail
umask 077

usage() {
  cat <<'USAGE'
Usage: ios/scripts/ota-release.sh --devices FILE --previous-build N
       (--archive APP.xcarchive --profiles FILE | --ipa APP.ipa)
       [--git-sha 40_HEX_DIGITS] [--dry-run]
       ios/scripts/ota-release.sh --help

Omitting --dry-run publishes to https://ota.shuv.app. Use 0 for the first build.
Pass the artifact's build SHA. Omit it only for a build of the current clean HEAD.
Devices and IOS_OTA_R2_ENV (default ~/.config/shuv-secrets/ios-ota-r2.env)
must be private 0600 files. See docs/ios-ota.md.
USAGE
}

fail() { echo "ota-release: $1" >&2; exit 1; }

private_file() {
  local mode
  [[ -f $1 && ! -L $1 && -r $1 ]] || fail "$2 must be a readable regular file"
  if [[ $OSTYPE == darwin* ]]; then
    mode=$(/usr/bin/stat -f '%Lp' -- "$1")
  else
    mode=$(/usr/bin/stat -c '%a' -- "$1")
  fi
  [[ $mode == 600 ]] || fail "$2 must have mode 0600"
}

devices="" profiles="" archive="" ipa="" previous="" sha="" dry_run=false
while (( $# )); do
  case $1 in
    --help|-h) usage; exit 0 ;;
    --dry-run) dry_run=true; shift; continue ;;
    --devices|--profiles|--archive|--ipa|--previous-build|--git-sha)
      [[ -n ${2:-} && $2 != -* ]] || fail "missing value for $1" ;;
    *) usage >&2; exit 1 ;;
  esac
  case $1 in
    --devices) devices=$2 ;;
    --profiles) profiles=$2 ;;
    --archive) archive=$2 ;;
    --ipa) ipa=$2 ;;
    --previous-build) previous=$2 ;;
    --git-sha) sha=$2 ;;
  esac
  shift 2
done

[[ $previous =~ ^(0|[1-9][0-9]*)$ ]] || fail "expected --previous-build N (nonnegative integer)"
[[ -n $devices ]] || fail "missing --devices"
r2_env=${IOS_OTA_R2_ENV:-"${HOME:?}/.config/shuv-secrets/ios-ota-r2.env"}
private_file "$devices" "devices JSON"
private_file "$r2_env" "R2 env file"

if [[ -n $archive ]]; then
  archive=${archive%/}
  [[ -z $ipa && $archive == *.xcarchive && -d $archive ]] || fail "expected one .xcarchive or .ipa"
  [[ -f $profiles && -r $profiles ]] || fail "archive requires a readable --profiles file"
  lock="${HOME:?}/.local/bin/shuvbot-build-lock"
  [[ -x $lock ]] || fail "missing shuvbot-build-lock"
  args=(--archive "$archive" --profiles "$profiles" --build-lock "$lock")
else
  [[ -z $profiles && $ipa == *.ipa && -f $ipa && -r $ipa ]] || fail "expected --ipa FILE.ipa or --archive DIR.xcarchive --profiles FILE"
  args=(--ipa "$ipa")
fi
if $dry_run; then args+=(--dry-run); fi

root=$(cd "$(dirname "$0")/../.." && pwd)
manifest="$root/ios/ota-manifest.json"
if [[ -z $sha ]]; then
  changes=$(git -C "$root" status --porcelain)
  [[ -z $changes ]] || fail "dirty checkout. Supply the artifact's build revision with --git-sha"
  sha=$(git -C "$root" rev-parse --verify HEAD)
fi
[[ $sha =~ ^[0-9a-fA-F]{40}$ ]] || fail "expected a full 40-hex-digit --git-sha"

# Resolve the CLI and its Node interpreter before restricting PATH to Apple tools.
cli=$(command -v ios-ota-release) || fail "missing ios-ota-release"
ota=("$cli")
if [[ $(head -n 1 "$cli") == '#!/usr/bin/env node' ]]; then
  node=$(command -v node) || fail "missing Node.js"
  ota=("$node" "$cli")
fi
export IOS_OTA_EXECUTOR_BIN=${IOS_OTA_EXECUTOR_BIN:-"$HOME/.local/bin/executor-v2"}
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export DEVELOPER_DIR=${DEVELOPER_DIR:-/Applications/Xcode-27.1.0.app/Contents/Developer}

# The CLI owns private scratch space and cleanup. Keep both output streams private.
"${ota[@]}" validate "$manifest" >/dev/null 2>&1 || fail "manifest validation failed"
"${ota[@]}" publish --manifest "$manifest" --git-sha "$sha" \
  --display-name Shuvbolt --filename Shuvbolt.ipa --devices "$devices" \
  --r2-env "$r2_env" --previous-build "$previous" "${args[@]}" >/dev/null 2>&1 ||
  fail "publish step failed. Check signing, build number and OTA state before retrying."
if $dry_run; then
  echo "Shuvbolt dry run passed. No upload or publish."
else
  echo "Shuvbolt published. OTA smoke check passed."
fi
