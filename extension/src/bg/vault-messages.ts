// Messages between the service worker (bg/local.ts), the offscreen document
// (offscreen.ts) and its vault worker (vault-worker.ts). They start with
// `db-vault:`, which the background's `db:` listener and the extension's
// pages ignore; each side checks the sender's exact URL.

export const VAULT_REQUEST = "db-vault:request"
export const VAULT_LOCK = "db-vault:lock"
export const VAULT_EVENT = "db-vault:event"

/** What the vault says on its own. `stopped`: its worker failed, and with it the unlocked vault. */
export type VaultEvent = "locked" | "unlocked" | "items" | "devices" | "stopped"

/** One turn of a pairing wait (`join-start`, `device-add-wait`): `id` identifies the attempt; `resume` only rejoins it. */
export interface WaitTurn {
  id: string
  resume: boolean
}

/**
 * Service worker to offscreen: one request. `browser`: a page's request
 * (`deadbolt_proto::browser`); `page`: one of the extension's own pages'
 * (crates/ext-core's `Page`). Both are JSON text, answered as JSON text.
 */
export interface VaultRequest {
  type: typeof VAULT_REQUEST
  kind: "browser" | "page"
  json: string
  /**
   * A pairing wait, which may run for minutes: answered `pending` after
   * `WAIT_MS` if it's still running, and continuation turns (`resume: true`)
   * rejoin it by `id` without starting another. Chrome ends a service worker
   * whose one request takes five minutes, so no request through it may last
   * as long as a vault's transfer.
   */
  wait?: WaitTurn
}
/** How long one turn of a pairing wait is held: well inside the service worker's 30 idle seconds. */
export const WAIT_MS = 20_000
export type WaitTiming = { totalMs: number; turns: number }
/** Service worker to offscreen: lock now, and end the worker holding the keys. Answered with true. */
export interface VaultLock {
  type: typeof VAULT_LOCK
}
/** Offscreen to service worker. */
export interface VaultEventMessage {
  type: typeof VAULT_EVENT
  event: VaultEvent
}

/** Numbers-only timings for one successful unlock. */
export type UnlockTiming = Record<
  "coldStart" | "startupMs" | "wasmMs" | "idbMs" | "storeBytes" | "walBytes" | "packBytes" | "chunks" |
  "workerMs" | "kdfMs" | "localMs" | "engineMs" | "durableMs" | "publishMs" |
  "firstPopupMs" | "requestWaitMs" | "workerStallMs" | "durableWaitMs" |
  "syncPeersTried" | "syncPeersReached" | "syncFramesIn" | "syncFramesOut" | "syncBytesIn" | "syncBytesOut", number
> & { totalMs?: number }
export const UNLOCK_TIMING_KEY = "deadbolt.lastUnlockTiming"
export type JoinTiming = Record<"totalMs" | "bytesReceived" | "waitTurns" | "longestGapMs", number>
export const JOIN_TIMING_KEY = "deadbolt.lastJoinTiming"

export type WorkerDiagnostics = Pick<UnlockTiming,
  "workerStallMs" | "durableWaitMs" | "syncPeersTried" | "syncPeersReached" |
  "syncFramesIn" | "syncFramesOut" | "syncBytesIn" | "syncBytesOut">

/** The vault's answer, or why there is none. `pending`: a `wait` still running; `lost`: a continuation missed its wait. */
export type VaultResponse = ({ json: string; unlockTiming?: UnlockTiming; diagnostics?: WorkerDiagnostics } | { error: string } | { pending: true } | { lost: true }) & { waitTiming?: WaitTiming }

/** Offscreen document to its worker. */
export type WorkerRequest = { id: number; kind: "browser" | "page"; json: string } | { id: number; kind: "lock" }
/**
 * Worker to offscreen. `fatal`: the engine itself failed (a WebAssembly
 * trap, such as a Rust panic), so its memory can't be trusted: the worker is
 * ended, and the next request starts a fresh, locked one.
 */
export type WorkerResponse = { id: number; json: string; unlockTiming?: UnlockTiming; diagnostics?: WorkerDiagnostics } | { id?: number; error: string; fatal?: true } | { event: VaultEvent }
