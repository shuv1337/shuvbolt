#!/bin/sh
# Builds a browser crate to WebAssembly and its JS glue:
#   scripts/wasm.sh <crate dir> <out dir>
# e.g. `scripts/wasm.sh crates/send-web site/src/receive/wasm` (the site's
# receive page). Paths are relative to the repository root. Needs the
# wasm32-unknown-unknown target and wasm-bindgen-cli of the exact version the
# crate pins:
#   rustup target add wasm32-unknown-unknown
#   cargo install wasm-bindgen-cli --version <pinned> --locked \
#     --root "${XDG_CACHE_HOME:-$HOME/.cache}/shuvbolt/wasm-bindgen-<pinned>"
set -eu
if [ $# -ne 2 ]; then
  echo "usage: scripts/wasm.sh <crate dir> <out dir>" >&2
  exit 2
fi
crate=$1
out=$2
caller_pwd=$(pwd)
cd "$(dirname "$0")/.."
repo_root=$(pwd)
manifest="$crate/Cargo.toml"
if [ ! -f "$manifest" ]; then
  echo "$manifest does not exist" >&2
  exit 1
fi
if [ -n "${CARGO_HOME:-}" ]; then
  cargo_bin="$CARGO_HOME/bin"
elif [ -n "${HOME:-}" ]; then
  cargo_bin="$HOME/.cargo/bin"
else
  cargo_bin=""
fi
if [ -n "$cargo_bin" ]; then
  PATH="${PATH:+$PATH:}$cargo_bin"
fi
export PATH
package=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$manifest" | head -n 1)
want=$(sed -n 's/^wasm-bindgen = "=\(.*\)"$/\1/p' "$manifest")
if [ -z "$package" ] || [ -z "$want" ]; then
  echo "$manifest needs a package name and an exact wasm-bindgen pin (wasm-bindgen = \"=x.y.z\")" >&2
  exit 1
fi

probe_version() {
  _probe_out=$("$1" --version 2>/dev/null) || return 1
  printf '%s\n' "$_probe_out" | awk 'NR == 1 { sub(/\r$/, ""); if (index($0, "\r") == 0 && $1 == "wasm-bindgen") print $2; exit }'
}

wasm_bindgen=""
found_ver=""
found_path=""

try_candidate() {
  _cand=$1
  [ -n "$_cand" ] || return 1
  [ -f "$_cand" ] && [ -x "$_cand" ] || return 1
  if _ver=$(probe_version "$_cand"); then
    if [ "$_ver" = "$want" ]; then
      wasm_bindgen=$_cand
      return 0
    fi
    if [ -n "$_ver" ] && [ -z "$found_ver" ]; then
      found_ver=$_ver
      found_path=$_cand
    fi
  fi
  return 1
}

# Resolve pinned wasm-bindgen in strict priority order:
#   1. $WASM_BINDGEN (fail immediately if set and invalid/mismatched)
#   2. <repo>/.tools/wasm-bindgen-<want>/bin/wasm-bindgen
#   3. ${XDG_CACHE_HOME:-$HOME/.cache}/shuvbolt/wasm-bindgen-<want>/bin/wasm-bindgen
#   4. wasm-bindgen-<want> on PATH (with cargo bin appended)
#   5. wasm-bindgen on PATH (with cargo bin appended)
if [ -n "${WASM_BINDGEN:-}" ]; then
  case "$WASM_BINDGEN" in
    /*) wb_override=$WASM_BINDGEN ;;
    */*) wb_override="$caller_pwd/$WASM_BINDGEN" ;;
    *)
      wb_override=$(command -v "$WASM_BINDGEN" 2>/dev/null || true)
      case "$wb_override" in */*) ;; *) wb_override="" ;; esac
      ;;
  esac
  if [ -z "$wb_override" ] || [ ! -f "$wb_override" ] || [ ! -x "$wb_override" ]; then
    echo "WASM_BINDGEN=$WASM_BINDGEN is missing or not executable (need wasm-bindgen $want)" >&2
    exit 1
  fi
  if wb_ver=$(probe_version "$wb_override") && [ "$wb_ver" = "$want" ]; then
    wasm_bindgen=$wb_override
  else
    echo "WASM_BINDGEN=$WASM_BINDGEN reported version ${wb_ver:-none}, expected $want" >&2
    exit 1
  fi
else
  repo_bin="$repo_root/.tools/wasm-bindgen-$want/bin/wasm-bindgen"
  if [ -n "${XDG_CACHE_HOME:-}" ]; then
    cache_bin="$XDG_CACHE_HOME/shuvbolt/wasm-bindgen-$want/bin/wasm-bindgen"
  elif [ -n "${HOME:-}" ]; then
    cache_bin="$HOME/.cache/shuvbolt/wasm-bindgen-$want/bin/wasm-bindgen"
  else
    cache_bin=""
  fi
  suffixed_bin=$(command -v "wasm-bindgen-$want" 2>/dev/null || true)
  case "$suffixed_bin" in */*) ;; *) suffixed_bin="" ;; esac
  path_bin=$(command -v wasm-bindgen 2>/dev/null || true)
  case "$path_bin" in */*) ;; *) path_bin="" ;; esac

  try_candidate "$repo_bin" \
    || try_candidate "$cache_bin" \
    || try_candidate "$suffixed_bin" \
    || try_candidate "$path_bin" \
    || true
fi

if [ -z "$wasm_bindgen" ]; then
  if [ -n "$found_ver" ]; then
    echo "wasm-bindgen $want is needed (found: $found_ver at $found_path):" >&2
  else
    echo "wasm-bindgen $want is needed (found: none):" >&2
  fi
  echo "  # side-by-side in user cache (shared across worktrees):" >&2
  echo "  cargo install wasm-bindgen-cli --version $want --locked --root \"\${XDG_CACHE_HOME:-\$HOME/.cache}/shuvbolt/wasm-bindgen-$want\"" >&2
  echo "  # or repo-local:" >&2
  echo "  cargo install wasm-bindgen-cli --version $want --locked --root .tools/wasm-bindgen-$want" >&2
  echo "  # or point directly at a matching binary:" >&2
  echo "  WASM_BINDGEN=/path/to/wasm-bindgen scripts/wasm.sh $crate $out" >&2
  echo "  # or install globally:" >&2
  echo "  cargo install wasm-bindgen-cli --version $want --locked" >&2
  exit 1
fi
# Browser downloads favour size; keep the native release profile unchanged.
# Apply this to dependencies too, including the public-suffix lookup tables.
set -- cargo build -p "$package" --target wasm32-unknown-unknown --release --locked
if [ "$package" = deadbolt-ext-core ]; then
  # Unlock derives a key and verifies every stored frame. Keep only this
  # extension build's crypto fast inside the otherwise size-first Wasm build.
  for dependency in curve25519-dalek ed25519-dalek sha2 argon2 blake2; do
    set -- "$@" --config "profile.release.package.$dependency.opt-level=3"
  done
fi
CARGO_PROFILE_RELEASE_OPT_LEVEL=z "$@"
# Wherever cargo put it: CARGO_TARGET_DIR, a config's build.target-dir, or target/.
target=$(cargo metadata --format-version 1 --no-deps --locked | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
"$wasm_bindgen" --target web --out-dir "$out" \
  "$target/wasm32-unknown-unknown/release/$(echo "$package" | tr - _).wasm"
