#!/usr/bin/env bun
// Builds a browser crate to WebAssembly and its JS glue (cross-platform twin of
// scripts/wasm.sh, safe with Windows paths and CRLF output):
//   bun scripts/wasm.ts <crate dir> <out dir>
// e.g. `bun scripts/wasm.ts crates/send-web site/src/receive/wasm`.
// Paths are relative to the repository root. Needs the wasm32-unknown-unknown
// target and wasm-bindgen-cli of the exact version the crate pins:
//   rustup target add wasm32-unknown-unknown
//   cargo install wasm-bindgen-cli --version <pinned> --locked \
//     --root "${XDG_CACHE_HOME:-$HOME/.cache}/shuvbolt/wasm-bindgen-<pinned>"

import fs from "node:fs"
import os from "node:os"
import path from "node:path"

function fail(message: string, code = 1): never {
  console.error(message)
  process.exit(code)
}

function isExecutableFile(filePath: string): boolean {
  try {
    const stat = fs.statSync(filePath)
    if (!stat.isFile()) return false
    if (process.platform !== "win32") {
      fs.accessSync(filePath, fs.constants.X_OK)
    }
    return true
  } catch {
    return false
  }
}

function resolveExplicitFile(raw: string): string | null {
  const resolved = path.resolve(raw)
  if (isExecutableFile(resolved)) return resolved
  if (process.platform === "win32" && !resolved.toLowerCase().endsWith(".exe")) {
    const withExe = `${resolved}.exe`
    if (isExecutableFile(withExe)) return withExe
  }
  return null
}

function probeVersion(bin: string, cwd: string, env: Record<string, string | undefined>): string | null {
  try {
    const versionCheck = Bun.spawnSync([bin, "--version"], {
      cwd,
      env,
      stdout: "pipe",
      stderr: "pipe",
    })
    if (versionCheck.exitCode !== 0) return null
    const rawFirstLine = new TextDecoder().decode(versionCheck.stdout).split(/\r?\n/)[0] ?? ""
    if (!rawFirstLine || rawFirstLine.includes("\r")) return null
    const parts = rawFirstLine.trim().split(/[ \t]+/)
    if (parts[0] !== "wasm-bindgen") return null
    const token = parts[1] ?? ""
    return token || null
  } catch {
    return null
  }
}

const args = process.argv.slice(2)
if (args.length !== 2) {
  fail("usage: bun scripts/wasm.ts <crate dir> <out dir>", 2)
}

const [crateDir, outDir] = args
const repoRoot = path.resolve(import.meta.dir, "..")
const manifestPath = path.resolve(repoRoot, crateDir, "Cargo.toml")

if (!fs.existsSync(manifestPath)) {
  fail(`${path.join(crateDir, "Cargo.toml")} does not exist`)
}

const manifestText = fs.readFileSync(manifestPath, "utf8")
const pkgMatch = manifestText.match(/^name\s*=\s*"([^"\r\n]+)"/m)
const bindgenMatch = manifestText.match(/^wasm-bindgen\s*=\s*"=([^"\r\n]+)"/m)
const pkgName = pkgMatch?.[1]?.trim() ?? ""
const wantVersion = bindgenMatch?.[1]?.trim() ?? ""

if (!pkgName || !wantVersion) {
  fail(
    `${path.join(crateDir, "Cargo.toml")} needs a package name and an exact wasm-bindgen pin (wasm-bindgen = "=x.y.z")`,
  )
}

const homeDir =
  process.platform === "win32"
    ? os.homedir()
    : process.env.HOME !== undefined
      ? process.env.HOME
      : os.homedir()
const cargoHome = process.env.CARGO_HOME || (homeDir ? path.join(homeDir, ".cargo") : "")
const cargoBin = cargoHome ? path.join(cargoHome, "bin") : ""
const pathKey =
  Object.keys(process.env).find((key) => key.toLowerCase() === "path") ?? "PATH"
const currentPath = process.env[pathKey] ?? ""
const effectivePath = cargoBin
  ? currentPath
    ? `${currentPath}${path.delimiter}${cargoBin}`
    : cargoBin
  : currentPath
const env: Record<string, string | undefined> = {
  ...process.env,
  [pathKey]: effectivePath,
}

const exe = process.platform === "win32" ? ".exe" : ""
const cacheBase =
  process.env.XDG_CACHE_HOME ||
  (process.platform === "win32"
    ? process.env.LOCALAPPDATA || (homeDir ? path.join(homeDir, "AppData", "Local") : "")
    : homeDir
      ? path.join(homeDir, ".cache")
      : "")
const cacheRoot = cacheBase ? path.join(cacheBase, "shuvbolt", `wasm-bindgen-${wantVersion}`) : ""

let wasmBindgenBin = ""
let foundVer = ""
let foundPath = ""

function tryCandidate(candidate: string | null): boolean {
  if (!candidate || !isExecutableFile(candidate)) return false
  const ver = probeVersion(candidate, repoRoot, env)
  if (ver === wantVersion) {
    wasmBindgenBin = candidate
    return true
  }
  if (ver && !foundVer) {
    foundVer = ver
    foundPath = candidate
  }
  return false
}

// Resolve pinned wasm-bindgen in strict priority order:
//   1. $WASM_BINDGEN (fail immediately if set and invalid/mismatched)
//   2. <repo>/.tools/wasm-bindgen-<want>/bin/wasm-bindgen(.exe)
//   3. <cache>/shuvbolt/wasm-bindgen-<want>/bin/wasm-bindgen(.exe)
//   4. wasm-bindgen-<want> on PATH (with cargo bin appended)
//   5. wasm-bindgen on PATH (with cargo bin appended)
const envOverride = process.env.WASM_BINDGEN ?? ""
if (envOverride !== "") {
  const resolvedOverride =
    envOverride.includes("/") || envOverride.includes("\\")
      ? resolveExplicitFile(envOverride)
      : (() => {
          const found = Bun.which(envOverride, { PATH: effectivePath, cwd: repoRoot })
          return found && isExecutableFile(found) ? found : null
        })()
  if (!resolvedOverride) {
    fail(`WASM_BINDGEN=${envOverride} is missing or not executable (need wasm-bindgen ${wantVersion})`)
  }
  const overrideVer = probeVersion(resolvedOverride, repoRoot, env)
  if (overrideVer !== wantVersion) {
    fail(
      `WASM_BINDGEN=${envOverride} reported version ${overrideVer || "none"}, expected ${wantVersion}`,
    )
  }
  wasmBindgenBin = resolvedOverride
} else {
  const repoBin = path.join(
    repoRoot,
    ".tools",
    `wasm-bindgen-${wantVersion}`,
    "bin",
    `wasm-bindgen${exe}`,
  )
  const cacheBin = cacheRoot ? path.join(cacheRoot, "bin", `wasm-bindgen${exe}`) : null
  const suffixedBin = Bun.which(`wasm-bindgen-${wantVersion}`, { PATH: effectivePath, cwd: repoRoot })
  const pathBin = Bun.which("wasm-bindgen", { PATH: effectivePath, cwd: repoRoot })

  tryCandidate(repoBin) ||
    tryCandidate(cacheBin) ||
    tryCandidate(suffixedBin) ||
    tryCandidate(pathBin)
}

if (!wasmBindgenBin) {
  const foundDesc = foundVer ? `${foundVer} at ${foundPath}` : "none"
  const cacheInstallRoot =
    process.platform === "win32"
      ? cacheRoot || path.join("%LOCALAPPDATA%", "shuvbolt", `wasm-bindgen-${wantVersion}`)
      : `\${XDG_CACHE_HOME:-$HOME/.cache}/shuvbolt/wasm-bindgen-${wantVersion}`
  console.error(`wasm-bindgen ${wantVersion} is needed (found: ${foundDesc}):`)
  console.error(`  # side-by-side in user cache (shared across worktrees):`)
  console.error(
    `  cargo install wasm-bindgen-cli --version ${wantVersion} --locked --root "${cacheInstallRoot}"`,
  )
  console.error(`  # or repo-local:`)
  console.error(
    `  cargo install wasm-bindgen-cli --version ${wantVersion} --locked --root .tools/wasm-bindgen-${wantVersion}`,
  )
  console.error(`  # or point directly at a matching binary:`)
  console.error(`  WASM_BINDGEN=/path/to/wasm-bindgen bun scripts/wasm.ts ${crateDir} ${outDir}`)
  console.error(`  # or install globally:`)
  console.error(`  cargo install wasm-bindgen-cli --version ${wantVersion} --locked`)
  process.exit(1)
}

// Browser downloads favour size; keep the native release profile unchanged.
// Apply this to dependencies too, including the public-suffix lookup tables.
const buildCommand = ["cargo", "build", "-p", pkgName, "--target", "wasm32-unknown-unknown", "--release", "--locked"]
if (pkgName === "deadbolt-ext-core") {
  // Unlock derives a key and verifies every stored frame. Keep only this
  // extension build's crypto fast inside the otherwise size-first Wasm build.
  for (const dependency of ["curve25519-dalek", "ed25519-dalek", "sha2", "argon2", "blake2"]) {
    buildCommand.push("--config", `profile.release.package.${dependency}.opt-level=3`)
  }
}
const build = Bun.spawnSync(
  buildCommand,
  {
    cwd: repoRoot,
    env: { ...env, CARGO_PROFILE_RELEASE_OPT_LEVEL: "z" },
    stdio: ["inherit", "inherit", "inherit"],
  },
)
if (build.exitCode !== 0) {
  process.exit(build.exitCode ?? 1)
}

// Parse cargo metadata as JSON so Windows backslash escapes and custom
// CARGO_TARGET_DIR / build.target-dir paths decode cleanly.
const metadataRun = Bun.spawnSync(
  ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
  {
    cwd: repoRoot,
    env,
    stdout: "pipe",
    stderr: "inherit",
  },
)
if (metadataRun.exitCode !== 0) {
  process.exit(metadataRun.exitCode ?? 1)
}

let targetDir = ""
try {
  const metadata = JSON.parse(new TextDecoder().decode(metadataRun.stdout)) as {
    target_directory?: string
  }
  targetDir = metadata.target_directory?.trim() ?? ""
} catch (error) {
  fail(`failed to parse cargo metadata JSON: ${error instanceof Error ? error.message : String(error)}`)
}
if (!targetDir) {
  fail("cargo metadata did not return target_directory")
}

const wasmFile = path.join(
  targetDir,
  "wasm32-unknown-unknown",
  "release",
  `${pkgName.replaceAll("-", "_")}.wasm`,
)
const resolvedOut = path.resolve(repoRoot, outDir)

const bindgen = Bun.spawnSync(
  [wasmBindgenBin, "--target", "web", "--out-dir", resolvedOut, wasmFile],
  {
    cwd: repoRoot,
    env,
    stdio: ["inherit", "inherit", "inherit"],
  },
)
process.exit(bindgen.exitCode ?? 1)
