import { describe, expect, test } from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

const REPO_ROOT = path.resolve(import.meta.dir, "..", "..")
const WANT_VERSION = "0.2.129"
const WRONG_VERSION = "0.2.130"
const CRATE_DIR = "crates/fake-wasm"
const OUT_DIR = "out-wasm"
const SPEED_CRATES = ["curve25519-dalek", "ed25519-dalek", "sha2", "argon2", "blake2"]

test("every speed override is still in ext-core's wasm32 dependency graph", () => {
  const run = Bun.spawnSync(
    ["cargo", "metadata", "--format-version", "1", "--filter-platform", "wasm32-unknown-unknown", "--locked"],
    { cwd: REPO_ROOT, stdout: "pipe", stderr: "pipe" },
  )
  expect(run.exitCode).toBe(0)
  const metadata = JSON.parse(new TextDecoder().decode(run.stdout)) as {
    packages: Array<{ id: string; name: string }>
    resolve: { nodes: Array<{ id: string; dependencies: string[] }> }
  }
  const root = metadata.packages.find((pkg) => pkg.name === "deadbolt-ext-core")!
  const nodes = new Map(metadata.resolve.nodes.map((node) => [node.id, node.dependencies]))
  const seen = new Set<string>()
  const pending = [root.id]
  while (pending.length) {
    const id = pending.pop()!
    if (seen.has(id)) continue
    seen.add(id)
    pending.push(...(nodes.get(id) ?? []))
  }
  const names = new Set(metadata.packages.filter((pkg) => seen.has(pkg.id)).map((pkg) => pkg.name))
  for (const dependency of SPEED_CRATES) expect(names.has(dependency), dependency).toBe(true)
}, 120_000)

type ScriptRunner = {
  readonly name: "wasm.sh" | "wasm.ts"
  readonly cmd: (repoRoot: string) => [string, ...string[]]
}

const RUNNERS: readonly ScriptRunner[] = [
  {
    name: "wasm.sh",
    cmd: (repoRoot) => ["sh", path.join(repoRoot, "scripts", "wasm.sh"), CRATE_DIR, OUT_DIR],
  },
  {
    name: "wasm.ts",
    cmd: (repoRoot) => [process.execPath, path.join(repoRoot, "scripts", "wasm.ts"), CRATE_DIR, OUT_DIR],
  },
]

function writeExecutable(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  fs.writeFileSync(filePath, content, { mode: 0o755 })
  fs.chmodSync(filePath, 0o755)
}

function makeWasmBindgenStub(
  filePath: string,
  opts: {
    readonly id: string
    readonly version?: string
    readonly rawVersionPrintf?: string
    readonly versionExitCode?: number
  },
): void {
  const exitCode = opts.versionExitCode ?? 0
  const versionLine =
    opts.rawVersionPrintf !== undefined
      ? `  printf '${opts.rawVersionPrintf}'`
      : `  printf 'wasm-bindgen %s\\n' '${opts.version ?? ""}'`
  const script = [
    "#!/bin/sh",
    "set -eu",
    'if [ "${1:-}" = "--version" ]; then',
    versionLine,
    `  exit ${exitCode}`,
    "fi",
    'out_dir=""',
    'prev=""',
    'for arg in "$@"; do',
    '  if [ "$prev" = "--out-dir" ]; then',
    '    out_dir="$arg"',
    "    break",
    "  fi",
    '  prev="$arg"',
    "done",
    'if [ -n "$out_dir" ]; then',
    '  mkdir -p "$out_dir"',
    `  printf '%s\\n%s\\n' '${opts.id}' "$*" > "$out_dir/selected.txt"`,
    "fi",
    "exit 0",
    "",
  ].join("\n")
  writeExecutable(filePath, script)
}

function makeCargoStub(filePath: string, targetDir: string, buildLog: string): void {
  const script = [
    "#!/bin/sh",
    "set -eu",
    'case "${1:-}" in',
    "  build)",
    `    printf '%s\\n%s\\n' "$*" "\${CARGO_PROFILE_RELEASE_OPT_LEVEL:-}" > '${buildLog}'`,
    `    mkdir -p '${targetDir}/wasm32-unknown-unknown/release'`,
    `    : > '${targetDir}/wasm32-unknown-unknown/release/fake_wasm.wasm'`,
    "    exit 0",
    "    ;;",
    "  metadata)",
    `    printf '{"target_directory":"%s"}\\n' '${targetDir}'`,
    "    exit 0",
    "    ;;",
    "  *)",
    '    echo "unexpected cargo subcommand: ${1:-}" >&2',
    "    exit 1",
    "    ;;",
    "esac",
    "",
  ].join("\n")
  writeExecutable(filePath, script)
}

function makeIsolatedSysBin(sysBinDir: string): void {
  fs.mkdirSync(sysBinDir, { recursive: true })
  const tools = ["sh", "sed", "head", "awk", "tr", "dirname", "mkdir", "cat"]
  for (const tool of tools) {
    const resolved = Bun.which(tool)
    if (!resolved) {
      throw new Error(`required POSIX tool not found on PATH: ${tool}`)
    }
    fs.symlinkSync(resolved, path.join(sysBinDir, tool))
  }
}

type Fixture = {
  readonly tmpRoot: string
  readonly repoRoot: string
  readonly fakeBin: string
  readonly sysBin: string
  readonly fakeHome: string
  readonly fakeCargoHome: string
  readonly fakeXdgCache: string
  readonly outDir: string
  readonly run: (
    runner: ScriptRunner,
    extraEnv?: Record<string, string | undefined>,
    opts?: { readonly cwd?: string },
  ) => { readonly exitCode: number; readonly stdout: string; readonly stderr: string; readonly selected: string | null; readonly build: string }
  readonly cleanup: () => void
}

function createFixture(packageName = "fake-wasm"): Fixture {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "shuvbolt-wasm-test-"))
  try {
    const repoRoot = path.join(tmpRoot, "repo")
    const fakeBin = path.join(tmpRoot, "fake-bin")
    const sysBin = path.join(tmpRoot, "sys-bin")
    const fakeHome = path.join(tmpRoot, "home")
    const fakeCargoHome = path.join(tmpRoot, "cargo-home")
    const fakeXdgCache = path.join(tmpRoot, "xdg-cache")
    const targetDir = path.join(tmpRoot, "target")
    const buildLog = path.join(tmpRoot, "cargo-build.txt")
    const outDir = path.join(repoRoot, OUT_DIR)

    fs.mkdirSync(path.join(repoRoot, "scripts"), { recursive: true })
    fs.mkdirSync(path.join(repoRoot, CRATE_DIR), { recursive: true })
    fs.mkdirSync(fakeBin, { recursive: true })
    fs.mkdirSync(fakeHome, { recursive: true })
    fs.mkdirSync(path.join(fakeCargoHome, "bin"), { recursive: true })
    fs.mkdirSync(fakeXdgCache, { recursive: true })
    makeIsolatedSysBin(sysBin)

    fs.copyFileSync(path.join(REPO_ROOT, "scripts", "wasm.sh"), path.join(repoRoot, "scripts", "wasm.sh"))
    fs.chmodSync(path.join(repoRoot, "scripts", "wasm.sh"), 0o755)
    fs.copyFileSync(path.join(REPO_ROOT, "scripts", "wasm.ts"), path.join(repoRoot, "scripts", "wasm.ts"))
    fs.chmodSync(path.join(repoRoot, "scripts", "wasm.ts"), 0o755)

    fs.writeFileSync(
      path.join(repoRoot, CRATE_DIR, "Cargo.toml"),
      [
        "[package]",
        `name = "${packageName}"`,
        'version = "0.1.0"',
        "",
        "[dependencies]",
        `wasm-bindgen = "=${WANT_VERSION}"`,
        "",
      ].join("\n"),
    )

    makeCargoStub(path.join(fakeBin, "cargo"), targetDir, buildLog)

    const run: Fixture["run"] = (runner, extraEnv = {}, opts = {}) => {
      fs.rmSync(outDir, { recursive: true, force: true })
      const env: Record<string, string> = {
        PATH: `${fakeBin}:${sysBin}`,
        HOME: fakeHome,
        CARGO_HOME: fakeCargoHome,
        XDG_CACHE_HOME: fakeXdgCache,
      }
      for (const [key, value] of Object.entries(extraEnv)) {
        if (value === undefined) {
          delete env[key]
        } else {
          env[key] = value
        }
      }
      const res = Bun.spawnSync(runner.cmd(repoRoot), {
        cwd: opts.cwd ?? repoRoot,
        env,
        stdout: "pipe",
        stderr: "pipe",
      })
      const selectedFile = path.join(outDir, "selected.txt")
      const selected = fs.existsSync(selectedFile) ? fs.readFileSync(selectedFile, "utf8").split("\n")[0] ?? null : null
      return {
        exitCode: res.exitCode ?? 1,
        stdout: new TextDecoder().decode(res.stdout),
        stderr: new TextDecoder().decode(res.stderr),
        selected,
        build: fs.existsSync(buildLog) ? fs.readFileSync(buildLog, "utf8") : "",
      }
    }

    return {
      tmpRoot,
      repoRoot,
      fakeBin,
      sysBin,
      fakeHome,
      fakeCargoHome,
      fakeXdgCache,
      outDir,
      run,
      cleanup: () => fs.rmSync(tmpRoot, { recursive: true, force: true }),
    }
  } catch (err) {
    fs.rmSync(tmpRoot, { recursive: true, force: true })
    throw err
  }
}

describe.skipIf(process.platform === "win32")("scripts/wasm.{sh,ts} pinned wasm-bindgen resolution", () => {
  for (const runner of RUNNERS) {
    describe(runner.name, () => {
      test("speed overrides apply to ext-core's Wasm build only", () => {
        for (const [packageName, optimized] of [["deadbolt-ext-core", true], ["deadbolt-send-web", false]] as const) {
          const fx = createFixture(packageName)
          try {
            makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), { id: "path", version: WANT_VERSION })
            const res = fx.run(runner)
            expect(res.exitCode).toBe(0)
            expect(res.build).toContain("--release")
            expect(res.build.split("\n")[1]).toBe("z")
            for (const dependency of SPEED_CRATES) {
              const config = `--config profile.release.package.${dependency}.opt-level=3`
              expect(res.build.includes(config)).toBe(optimized)
            }
          } finally {
            fx.cleanup()
          }
        }
      })

      test("$WASM_BINDGEN matching want wins over wrong-version wasm-bindgen on PATH", () => {
        const fx = createFixture()
        try {
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-wrong",
            version: WRONG_VERSION,
          })
          const overrideBin = path.join(fx.tmpRoot, "custom", "my-wasm-bindgen")
          makeWasmBindgenStub(overrideBin, {
            id: "env-override",
            version: WANT_VERSION,
          })

          const res = fx.run(runner, { WASM_BINDGEN: overrideBin })
          expect(res.exitCode).toBe(0)
          expect(res.selected).toBe("env-override")
        } finally {
          fx.cleanup()
        }
      })

      test("$WASM_BINDGEN set to wrong version fails hard without falling back to valid candidates", () => {
        const fx = createFixture()
        try {
          // Put valid matching binaries in every fallback slot to prove zero fallback.
          makeWasmBindgenStub(
            path.join(fx.repoRoot, ".tools", `wasm-bindgen-${WANT_VERSION}`, "bin", "wasm-bindgen"),
            { id: "repo-local", version: WANT_VERSION },
          )
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-valid",
            version: WANT_VERSION,
          })
          const badOverride = path.join(fx.tmpRoot, "custom", "bad-wasm-bindgen")
          makeWasmBindgenStub(badOverride, {
            id: "env-wrong",
            version: WRONG_VERSION,
          })

          const res = fx.run(runner, { WASM_BINDGEN: badOverride })
          expect(res.exitCode).not.toBe(0)
          expect(res.stderr).toContain("WASM_BINDGEN")
          expect(res.stderr).toContain(WRONG_VERSION)
          expect(res.selected).toBeNull()
        } finally {
          fx.cleanup()
        }
      })

      test("$WASM_BINDGEN set to missing or non-executable file fails hard without falling back", () => {
        const fx = createFixture()
        try {
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-valid",
            version: WANT_VERSION,
          })

          const missingPath = path.join(fx.tmpRoot, "does-not-exist")
          const missingRes = fx.run(runner, { WASM_BINDGEN: missingPath })
          expect(missingRes.exitCode).not.toBe(0)
          expect(missingRes.stderr).toContain("WASM_BINDGEN")
          expect(missingRes.selected).toBeNull()

          const nonExecPath = path.join(fx.tmpRoot, "not-executable")
          fs.writeFileSync(nonExecPath, "#!/bin/sh\necho wasm-bindgen 0.2.129\n", { mode: 0o644 })
          fs.chmodSync(nonExecPath, 0o644)
          const nonExecRes = fx.run(runner, { WASM_BINDGEN: nonExecPath })
          expect(nonExecRes.exitCode).not.toBe(0)
          expect(nonExecRes.stderr).toContain("WASM_BINDGEN")
          expect(nonExecRes.selected).toBeNull()
        } finally {
          fx.cleanup()
        }
      })

      test("repo-local .tools/wasm-bindgen-<want>/bin/wasm-bindgen wins over cache and wrong-version PATH", () => {
        const fx = createFixture()
        try {
          makeWasmBindgenStub(
            path.join(fx.repoRoot, ".tools", `wasm-bindgen-${WANT_VERSION}`, "bin", "wasm-bindgen"),
            { id: "repo-local", version: WANT_VERSION },
          )
          makeWasmBindgenStub(
            path.join(fx.fakeXdgCache, "shuvbolt", `wasm-bindgen-${WANT_VERSION}`, "bin", "wasm-bindgen"),
            { id: "xdg-cache", version: WANT_VERSION },
          )
          makeWasmBindgenStub(path.join(fx.fakeBin, `wasm-bindgen-${WANT_VERSION}`), {
            id: "path-suffixed",
            version: WANT_VERSION,
          })
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-wrong",
            version: WRONG_VERSION,
          })

          const res = fx.run(runner)
          expect(res.exitCode).toBe(0)
          expect(res.selected).toBe("repo-local")
        } finally {
          fx.cleanup()
        }
      })

      test("$XDG_CACHE_HOME/shuvbolt/wasm-bindgen-<want>/bin/wasm-bindgen wins over suffixed and wrong-version PATH", () => {
        const fx = createFixture()
        try {
          makeWasmBindgenStub(
            path.join(fx.fakeXdgCache, "shuvbolt", `wasm-bindgen-${WANT_VERSION}`, "bin", "wasm-bindgen"),
            { id: "xdg-cache", version: WANT_VERSION },
          )
          makeWasmBindgenStub(path.join(fx.fakeBin, `wasm-bindgen-${WANT_VERSION}`), {
            id: "path-suffixed",
            version: WANT_VERSION,
          })
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-wrong",
            version: WRONG_VERSION,
          })

          const res = fx.run(runner)
          expect(res.exitCode).toBe(0)
          expect(res.selected).toBe("xdg-cache")
        } finally {
          fx.cleanup()
        }
      })

      test("$HOME/.cache/shuvbolt/wasm-bindgen-<want>/bin/wasm-bindgen is used when XDG_CACHE_HOME is unset", () => {
        const fx = createFixture()
        try {
          makeWasmBindgenStub(
            path.join(fx.fakeHome, ".cache", "shuvbolt", `wasm-bindgen-${WANT_VERSION}`, "bin", "wasm-bindgen"),
            { id: "home-cache", version: WANT_VERSION },
          )
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-wrong",
            version: WRONG_VERSION,
          })

          const res = fx.run(runner, { XDG_CACHE_HOME: undefined })
          expect(res.exitCode).toBe(0)
          expect(res.selected).toBe("home-cache")
        } finally {
          fx.cleanup()
        }
      })

      test("wasm-bindgen-<want> on PATH wins over wrong-version wasm-bindgen on PATH", () => {
        const fx = createFixture()
        try {
          makeWasmBindgenStub(path.join(fx.fakeCargoHome, "bin", `wasm-bindgen-${WANT_VERSION}`), {
            id: "cargo-suffixed",
            version: WANT_VERSION,
          })
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-wrong",
            version: WRONG_VERSION,
          })

          const res = fx.run(runner)
          expect(res.exitCode).toBe(0)
          expect(res.selected).toBe("cargo-suffixed")
        } finally {
          fx.cleanup()
        }
      })

      test("default wasm-bindgen on PATH (and CARGO_HOME/bin) works when it matches want", () => {
        const fx = createFixture()
        try {
          makeWasmBindgenStub(path.join(fx.fakeCargoHome, "bin", "wasm-bindgen"), {
            id: "cargo-default",
            version: WANT_VERSION,
          })

          const res = fx.run(runner)
          expect(res.exitCode).toBe(0)
          expect(res.selected).toBe("cargo-default")
        } finally {
          fx.cleanup()
        }
      })

      test("candidate whose --version exits non-zero is rejected even with matching stdout", () => {
        const fx = createFixture()
        try {
          makeWasmBindgenStub(
            path.join(fx.repoRoot, ".tools", `wasm-bindgen-${WANT_VERSION}`, "bin", "wasm-bindgen"),
            { id: "broken-repo-local", version: WANT_VERSION, versionExitCode: 1 },
          )
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-valid",
            version: WANT_VERSION,
          })

          const res = fx.run(runner)
          expect(res.exitCode).toBe(0)
          expect(res.selected).toBe("path-valid")
        } finally {
          fx.cleanup()
        }
      })

      test("relative CARGO_HOME resolves against repoRoot when invoked from a subdirectory", () => {
        const fx = createFixture()
        try {
          const siteDir = path.join(fx.repoRoot, "site")
          fs.mkdirSync(siteDir, { recursive: true })
          makeWasmBindgenStub(path.join(fx.repoRoot, ".cargo", "bin", "wasm-bindgen"), {
            id: "relative-cargo-home",
            version: WANT_VERSION,
          })

          const res = fx.run(runner, { CARGO_HOME: ".cargo" }, { cwd: siteDir })
          expect(res.exitCode).toBe(0)
          expect(res.selected).toBe("relative-cargo-home")
        } finally {
          fx.cleanup()
        }
      })

      test("rejects malformed --version output with embedded CR or wrong tool name while accepting CRLF", () => {
        const fx = createFixture()
        try {
          const embeddedCrBin = path.join(fx.tmpRoot, "custom", "embedded-cr")
          makeWasmBindgenStub(embeddedCrBin, {
            id: "embedded-cr",
            rawVersionPrintf: "wasm-bindgen 0.2.12\\r9\\n",
          })
          const embeddedRes = fx.run(runner, { WASM_BINDGEN: embeddedCrBin })
          expect(embeddedRes.exitCode).not.toBe(0)
          expect(embeddedRes.selected).toBeNull()

          const otherToolBin = path.join(fx.tmpRoot, "custom", "other-tool")
          makeWasmBindgenStub(otherToolBin, {
            id: "other-tool",
            rawVersionPrintf: `other-tool ${WANT_VERSION}\\n`,
          })
          const otherRes = fx.run(runner, { WASM_BINDGEN: otherToolBin })
          expect(otherRes.exitCode).not.toBe(0)
          expect(otherRes.selected).toBeNull()

          // Also verify candidate fallback rejects both malformed outputs and accepts valid CRLF.
          makeWasmBindgenStub(
            path.join(fx.repoRoot, ".tools", `wasm-bindgen-${WANT_VERSION}`, "bin", "wasm-bindgen"),
            { id: "bad-cr-repo", rawVersionPrintf: "wasm-bindgen 0.2.12\\r9\\n" },
          )
          makeWasmBindgenStub(
            path.join(fx.fakeXdgCache, "shuvbolt", `wasm-bindgen-${WANT_VERSION}`, "bin", "wasm-bindgen"),
            { id: "bad-tool-cache", rawVersionPrintf: `other-tool ${WANT_VERSION}\\n` },
          )
          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "crlf-valid",
            rawVersionPrintf: `wasm-bindgen ${WANT_VERSION}\\r\\n`,
          })

          const crlfRes = fx.run(runner)
          expect(crlfRes.exitCode).toBe(0)
          expect(crlfRes.selected).toBe("crlf-valid")
        } finally {
          fx.cleanup()
        }
      })

      test("missing or mismatched everywhere exits 1 and prints side-by-side --root install guidance", () => {
        const fx = createFixture()
        try {
          const noneRes = fx.run(runner)
          expect(noneRes.exitCode).toBe(1)
          expect(noneRes.stderr).toContain(`wasm-bindgen ${WANT_VERSION} is needed`)
          expect(noneRes.stderr).toContain("found: none")
          expect(noneRes.stderr).toContain(
            `cargo install wasm-bindgen-cli --version ${WANT_VERSION} --locked --root`,
          )
          expect(noneRes.stderr).toContain(`shuvbolt/wasm-bindgen-${WANT_VERSION}`)
          expect(noneRes.stderr).toContain(`.tools/wasm-bindgen-${WANT_VERSION}`)
          expect(noneRes.stderr).toContain("WASM_BINDGEN=")

          makeWasmBindgenStub(path.join(fx.fakeBin, "wasm-bindgen"), {
            id: "path-wrong",
            version: WRONG_VERSION,
          })
          const mismatchRes = fx.run(runner)
          expect(mismatchRes.exitCode).toBe(1)
          expect(mismatchRes.stderr).toContain(`found: ${WRONG_VERSION}`)
          expect(mismatchRes.stderr).toContain(
            `cargo install wasm-bindgen-cli --version ${WANT_VERSION} --locked --root`,
          )
          expect(mismatchRes.selected).toBeNull()
        } finally {
          fx.cleanup()
        }
      })
    })
  }
})
