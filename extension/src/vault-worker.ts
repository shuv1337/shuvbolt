// The vault's worker, owned by the offscreen document: it loads the Rust
// device (crates/ext-core, built into wasm/ by scripts/wasm.sh), reads its
// files from IndexedDB, writes each batch of changes back in one
// transaction, and answers requests. The unlocked vault lives in this
// worker's memory and nowhere else: ending the worker locks it.

import type { UnlockTiming, WorkerDiagnostics, WorkerRequest, WorkerResponse } from "./bg/vault-messages"
import { openStore, persist, readChunks } from "./vault/idb"

declare const DEADBOLT_E2E: boolean

interface Core {
  page(json: string): Promise<string>
  browser(json: string): Promise<string>
  lock(): void
  lastUnlockTiming(): string | undefined
  diagnostics(): string | undefined
}
interface Loader {
  add(path: string, at: number, bytes: Uint8Array): void
  start(persist: (ops: unknown[]) => Promise<void>, onEvent: (event: string) => void, version: string, fast: boolean): Core
}
interface Glue {
  default(init: { module_or_path: URL }): Promise<unknown>
  Loader: new () => Loader
}

const scope = self as unknown as {
  location: Location
  postMessage(message: WorkerResponse): void
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null
}

const GLUE = new URL("wasm/deadbolt_ext_core.js", scope.location.href)
interface RunningCore {
  device: Core
  startup: Pick<UnlockTiming, "startupMs" | "wasmMs" | "idbMs" | "storeBytes" | "walBytes" | "packBytes" | "chunks">
}

function unlockTiming(request: WorkerRequest, json: string, running: RunningCore, coldStart: boolean): UnlockTiming | undefined {
  try {
    if (request.kind !== "page" || JSON.parse(request.json)?.type !== "unlock" || JSON.parse(json)?.ok !== true) return
    const rust = running.device.lastUnlockTiming()
    if (!rust) return
    type RustTiming = Omit<UnlockTiming, "coldStart" | keyof RunningCore["startup"] | "totalMs" | "workerMs"> & { totalMs: number }
    const { totalMs: workerMs, ...stages } = JSON.parse(rust) as RustTiming
    return { ...running.startup, coldStart: Number(coldStart), ...stages, workerMs }
  } catch {
    return undefined
  }
}

let core: Promise<RunningCore> | null = null
/** Set once the engine trapped: its memory is unusable, so nothing more runs here. */
let dead: string | null = null
let workerStallMs = 0
let monitorUntil = 0
let monitorTimer: ReturnType<typeof setTimeout> | undefined

function monitorFirstMinute() {
  monitorUntil = performance.now() + 60_000
  workerStallMs = 0
  let last = performance.now()
  clearTimeout(monitorTimer)
  const tick = () => {
    const now = performance.now()
    workerStallMs = Math.max(workerStallMs, now - last - 50)
    last = now
    if (now < monitorUntil) monitorTimer = setTimeout(tick, 50)
  }
  monitorTimer = setTimeout(tick, 50)
}

function diagnostics(running: RunningCore): WorkerDiagnostics | undefined {
  try {
    const value = JSON.parse(running.device.diagnostics() ?? "null") as Omit<WorkerDiagnostics, "workerStallMs"> | null
    return value ? { ...value, workerStallMs } : undefined
  } catch {
    return undefined
  }
}

function start(): Promise<RunningCore> {
  core ??= (async () => {
    const workerAt = performance.now()
    const glue = (await import(GLUE.href)) as Glue
    const wasmAt = performance.now()
    await glue.default({ module_or_path: new URL("deadbolt_ext_core_bg.wasm", GLUE) })
    const wasmMs = performance.now() - wasmAt
    // An offscreen document's worker can't read the manifest through chrome.runtime.
    const manifest = (await (await fetch(new URL("manifest.json", scope.location.href))).json()) as { version: string; version_name?: string }
    const idbAt = performance.now()
    const db = await openStore()
    const chunks = await readChunks(db)
    const idbMs = performance.now() - idbAt
    const storeBytes = chunks.reduce((sum, [, , bytes]) => sum + bytes.byteLength, 0)
    const walBytes = chunks.filter(([path]) => /(?:^|\/)wal-\d+\.log$/.test(path)).reduce((sum, [, , bytes]) => sum + bytes.byteLength, 0)
    const packBytes = chunks.filter(([path]) => /(?:^|\/)gen-\d+\.pack$/.test(path)).reduce((sum, [, , bytes]) => sum + bytes.byteLength, 0)
    const loader = new glue.Loader()
    for (const [path, at, bytes] of chunks) loader.add(path, at, bytes)
    const device = loader.start(
      (ops) => persist(db, ops as Parameters<typeof persist>[1]),
      (event) => scope.postMessage({ event: event as "locked" }),
      manifest.version_name ?? manifest.version,
      DEADBOLT_E2E,
    )
    return {
      device,
      startup: {
        startupMs: performance.now() - workerAt,
        wasmMs,
        idbMs,
        storeBytes,
        walBytes,
        packBytes,
        chunks: chunks.length,
      },
    }
  })()
  // A failed start is tried again on the next request.
  core.catch(() => (core = null))
  return core
}

/** Background wasm tasks can trap outside any request's promise. */
function fatal(error: unknown, id?: number): boolean {
  if (!(error instanceof WebAssembly.RuntimeError)) return false
  dead = "Shuvbolt's vault stopped. Unlock it again."
  scope.postMessage({ id, error: dead, fatal: true })
  return true
}

self.addEventListener("unhandledrejection", (event: PromiseRejectionEvent) => {
  if (fatal(event.reason)) event.preventDefault()
})
self.addEventListener("error", (event: ErrorEvent) => {
  if (fatal(event.error)) event.preventDefault()
})

scope.onmessage = async (event) => {
  const request = event.data
  if (dead) return scope.postMessage({ id: request.id, error: dead, fatal: true })
  const coldStart = core === null
  let running: RunningCore
  try {
    running = await start()
  } catch (err) {
    if (fatal(err, request.id)) return
    console.error("Shuvbolt: the vault didn't start", err)
    return scope.postMessage({ id: request.id, error: "Shuvbolt's vault didn't start. Reload the extension and try again." })
  }
  const { device } = running
  try {
    if (request.kind === "lock") {
      device.lock()
      return scope.postMessage({ id: request.id, json: "null" })
    }
    const json = request.kind === "page" ? await device.page(request.json) : await device.browser(request.json)
    const timing = unlockTiming(request, json, running, coldStart)
    if (timing) monitorFirstMinute()
    const diagnostic = diagnostics(running)
    scope.postMessage({ id: request.id, json, ...(timing ? { unlockTiming: timing } : {}), ...(diagnostic ? { diagnostics: diagnostic } : {}) })
  } catch (err) {
    // A trap (a Rust panic is one) leaves the engine's memory half-changed.
    if (fatal(err, request.id)) return
    scope.postMessage({ id: request.id, error: String((err as Error)?.message ?? err) })
  }
}
