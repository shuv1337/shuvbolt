// The extension as a Deadbolt device of its own: no CLI, app or native host.
// The Rust device (crates/ext-core, compiled to wasm) runs in a worker that
// an offscreen document owns, because the service worker sleeps after ~30 s
// and the unlocked vault, its sync and its pairing have to outlive that. This
// class is the service worker's side: it keeps the offscreen document open,
// sends it the background's requests and the extension pages', follows the
// device's status, and locks it on the lock setting's rules (bg/auto-lock.ts).
//
// Record's logs (`learn`) never reach the vault: they're kept here, in
// IndexedDB (bg/learn-log.ts), locked or not, as the native host keeps them
// outside the daemon.

import type { Status } from "../messages"
import { isRef, parseHostMessage, PROTOCOL, REPLY_TYPE, type Capability, type Change, type ErrorCode, type Reply, type ReplyFor, type RequestBody, type UnlockPromptReply } from "../protocol"
import { cancelled, HostError, type Listener, type SendOptions, type VaultBackend } from "./backend"
import { appendLearnLine, deleteLearnLog, learnLog, learnSession } from "./learn-log"
import { JOIN_TIMING_KEY, UNLOCK_TIMING_KEY, VAULT_EVENT, VAULT_LOCK, VAULT_REQUEST, type JoinTiming, type UnlockTiming, type VaultEventMessage, type VaultRequest, type VaultResponse, type WaitTiming, type WaitTurn, type WorkerDiagnostics } from "./vault-messages"

export const OFFSCREEN_PAGE = "offscreen.html"
export const VAULT_PAGE = "vault.html"
const TIMEOUT_MS = 30_000
/** Optional grouping gets a short deadline; a KDF needs longer. */
const PAGE_TIMEOUT_MS: Partial<Record<string, number>> = {
  "menu-links": 500,
  create: 120_000,
  unlock: 120_000,
  "join-finish": 120_000,
  "change-passphrase": 120_000,
  forget: 120_000,
  "device-add": 60_000,
}
/**
 * Pairing's two waits have no deadline here. A vault's history takes as long
 * as its size and the relay need, and the device itself gives up a transfer
 * that stands still (crates/net's `idle_timeout`) or a code nobody used. A
 * deadline here would only stop the page waiting while the device went on
 * and joined. They end with the device's answer or the page's cancel
 * (`join-cancel`, `device-add-cancel`), and are asked in turns (`WAIT_MS`).
 */
const WAITS = new Set(["join-start", "device-add-wait"])
/** Requests whose passkey ceremony may check the passphrase. */
const CEREMONY_MS = 120_000
const DIAGNOSTIC_WRITE_MS = 1_000

/** What the vault answers a page: its value, or why not. `pending`: a pairing wait still running; ask again. */
export type PageReply<T = unknown> = { ok: T } | { error: { code: ErrorCode | "not-initialized" | "wait-lost" | null; message: string } } | { pending: true }

/**
 * Wrong passphrases in a row, and until when another try is refused: after
 * three, 1 s, then 2, 4, … up to a minute. In chrome.storage.session so a
 * restarted service worker keeps counting.
 */
const TRIES_KEY = "deadbolt.passphraseTries"
const FREE_TRIES = 3
const MAX_WAIT_MS = 60_000
export const backoff = (fails: number) => (fails < FREE_TRIES ? 0 : Math.min(MAX_WAIT_MS, 1000 * 2 ** (fails - FREE_TRIES)))

/** Only a checked passphrase settles a guess. Unlock returns false if already open. */
function guessResult(reply: Reply | PageReply) {
  if ("pending" in reply) return undefined
  if ("ok" in reply) return reply.ok === true ? "right" : undefined
  if ("type" in reply && (reply.type === "passkey-created" || reply.type === "passkey-assertion")) return reply.verified ? "right" : undefined
  const error = "error" in reply ? reply.error : reply.type === "error" ? reply : undefined
  return error?.code === "wrong_passphrase" ? "wrong" : undefined
}

/** The offscreen document's side, as the service worker reaches it (a fake in tests). */
export interface Offscreen {
  request(message: VaultRequest): Promise<VaultResponse>
  lock(): Promise<void>
}

let creating: Promise<void> | null = null
type UnlockHello = { hello?: Promise<void> }

async function ensureDocument() {
  const url = chrome.runtime.getURL(OFFSCREEN_PAGE)
  const found = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT], documentUrls: [url] })
  if (found.length) return
  creating ??= chrome.offscreen
    .createDocument({ url: OFFSCREEN_PAGE, reasons: [chrome.offscreen.Reason.WORKERS], justification: "Shuvbolt's vault runs in a worker that outlives the service worker." })
    .catch((err: Error) => {
      // Another call made it first.
      if (!/single offscreen/i.test(err.message)) throw err
    })
    .finally(() => (creating = null))
  await creating
}

export const chromeOffscreen: Offscreen = {
  async request(message) {
    await ensureDocument()
    return chrome.runtime.sendMessage(message) as Promise<VaultResponse>
  },
  async lock() {
    const url = chrome.runtime.getURL(OFFSCREEN_PAGE)
    const found = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT], documentUrls: [url] })
    if (found.length) await chrome.runtime.sendMessage({ type: VAULT_LOCK })
  },
}

/** A page's request that counts as using Deadbolt, for the idle lock. */
const USES = new Set<string>(["fill", "save", "fill-form", "save-form", "generate", "passkey-create", "passkey-get"])

export class LocalVault implements VaultBackend {
  status: Status = { state: "connecting" }
  capabilities: Capability[] = []
  /** Bumped by every status change: an answer older than the newest word says nothing when it lands. */
  private seq = 0
  private statusAt = 0
  private listeners = new Set<Listener>()
  private ready: Promise<void> | null = null
  private nextId = 1
  private checking = false
  private pageUnlock: UnlockHello | null = null
  private unlockedAt = 0
  private unlockDiagnostic: UnlockTiming | undefined
  private unlockRecord: UnlockTiming | undefined
  private joinRecord: JoinTiming | undefined
  private diagnosticWrite: Promise<void> = Promise.resolve()
  private diagnosticTimer: ReturnType<typeof setTimeout> | undefined
  /** Hears each use, for the idle lock. */
  used: () => void = () => {}

  constructor(
    private offscreen: Offscreen = chromeOffscreen,
    private openUnlock: () => Promise<void> = openUnlockPage,
  ) {
    void chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {})
  }

  /** Follows the offscreen document's events. Call once, in the service worker. */
  listen() {
    const OFFSCREEN = chrome.runtime.getURL(OFFSCREEN_PAGE)
    chrome.runtime.onMessage.addListener((message: { type?: unknown }, sender) => {
      if (message?.type !== VAULT_EVENT || sender.id !== chrome.runtime.id || sender.url !== OFFSCREEN) return
      this.heard((message as VaultEventMessage).event)
    })
  }

  /** What the device said on its own. */
  heard(event: VaultEventMessage["event"]) {
    switch (event) {
      case "locked":
        this.unlockDiagnostic = undefined
        this.setStatus({ state: "locked", detail: "Unlock Shuvbolt to fill passwords", device: true }, "locked")
        break
      case "unlocked":
        if (this.status.state === "ready" || this.pageUnlock?.hello) break
        if (this.pageUnlock) this.pageUnlock.hello = this.hello("unlocked")
        else void this.hello("unlocked")
        break
      case "stopped":
        void this.hello()
        break
      case "items":
      case "devices":
        this.notify(this.status, "items")
        break
    }
  }

  onChange(listener: Listener): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  private setStatus(status: Status, change?: Change, at = ++this.seq) {
    this.statusAt = at
    // A popup load asks for a fresh hello. Echoing it as a change would
    // make the popup load again, even when the vault hasn't changed.
    if (!change && JSON.stringify(this.status) === JSON.stringify(status)) return
    this.status = status
    this.notify(status, change)
  }

  private notify(status: Status, change?: Change) {
    for (const listener of this.listeners) listener(status, change)
  }

  connect(): Promise<void> {
    this.ready ??= this.hello()
    return this.ready
  }

  reconnectNow(): Promise<void> {
    return this.ready ? this.ready.then(() => this.hello()) : this.connect()
  }

  async hello(change?: Change): Promise<void> {
    const at = ++this.seq
    try {
      const reply = await this.send({ type: "hello" })
      if (at < this.statusAt) return
      this.capabilities = [...reply.capabilities, "learn", "learn-files"]
      if (reply.protocol !== PROTOCOL) this.setStatus({ state: "unavailable", detail: "Shuvbolt's vault speaks another protocol. Reload the extension.", device: true }, change, at)
      else if (reply.status === "ready") this.setStatus({ state: "ready", version: reply.version, device: true }, change, at)
      else if (reply.status === "locked") this.setStatus({ state: "locked", detail: "Unlock Shuvbolt to fill passwords", device: true }, change, at)
      else this.setStatus({ state: reply.status, ...(reply.detail ? { detail: reply.detail } : {}), device: true }, change, at)
    } catch (err) {
      if (at < this.statusAt) return
      this.setStatus({ state: "unavailable", detail: (err as Error).message, device: true }, change, at)
    }
  }

  /** `timeout` null: a pairing wait, answered `pending` while it runs and never timed out here. */
  private async ask<T extends Reply | PageReply>(
    kind: "browser" | "page", body: Record<string, unknown>, timeout: number | null,
    decode: (json: string) => T, checks: boolean, signal?: AbortSignal, wait?: WaitTurn,
    timing?: (value: UnlockTiming) => void,
    waitTiming?: (value: WaitTiming) => void,
  ): Promise<T | { pending: true } | { lost: true }> {
    const started = performance.now()
    if (signal?.aborted) throw cancelled()
    let timer: ReturnType<typeof setTimeout> | undefined
    const request = async () => {
      if (signal?.aborted) throw cancelled()
      const response = await this.offscreen.request({ type: VAULT_REQUEST, kind, json: JSON.stringify(body), ...(wait ? { wait } : {}) })
      if (!response) throw new HostError("failed", "Shuvbolt's vault isn't running.")
      if ("error" in response) throw new HostError("failed", response.error)
      if ("lost" in response) {
        if (!wait) throw new HostError("failed", "The pairing wait was interrupted. Try again.")
        return response
      }
      if ("unlockTiming" in response && response.unlockTiming) timing?.(response.unlockTiming)
      if (response.waitTiming) waitTiming?.(response.waitTiming)
      if ("diagnostics" in response) this.recordDiagnostics(response.diagnostics, performance.now() - started)
      return "pending" in response ? response : decode(response.json)
    }
    // Cancelling the prompt stops waiting, not the worker's KDF or its accounting.
    const answer = checks ? this.guess(request as () => Promise<T>) : request()
    const waited = new Promise<never>((_, reject) => {
      if (timeout !== null) timer = setTimeout(() => reject(new HostError("timeout", "Shuvbolt didn't answer in time.")), timeout)
      signal?.addEventListener("abort", () => reject(cancelled()), { once: true })
    })
    try {
      return await Promise.race([answer, waited])
    } finally {
      clearTimeout(timer)
    }
  }

  private recordDiagnostics(worker: WorkerDiagnostics | undefined, requestWaitMs: number) {
    const timing = this.unlockDiagnostic
    if (!timing || performance.now() - this.unlockedAt > 60_000) {
      this.unlockDiagnostic = undefined
      return
    }
    let changed = false
    if (Number.isFinite(requestWaitMs) && requestWaitMs > timing.requestWaitMs) {
      timing.requestWaitMs = requestWaitMs
      changed = true
    }
    if (worker) {
      for (const field of ["workerStallMs", "durableWaitMs", "syncPeersTried", "syncPeersReached", "syncFramesIn", "syncFramesOut", "syncBytesIn", "syncBytesOut"] as const) {
        if (Number.isFinite(worker[field]) && worker[field] > timing[field]) {
          timing[field] = worker[field]
          changed = true
        }
      }
    }
    if (changed) this.queueDiagnostics()
  }

  private queueDiagnostics() {
    this.diagnosticTimer ??= setTimeout(() => {
      this.diagnosticTimer = undefined
      const unlock = this.unlockRecord
      const join = this.joinRecord
      this.diagnosticWrite = this.diagnosticWrite.then(async () => {
        const values: Record<string, unknown> = {}
        if (unlock && this.unlockRecord === unlock) values[UNLOCK_TIMING_KEY] = { ...unlock }
        if (join && this.joinRecord === join) values[JOIN_TIMING_KEY] = { ...join }
        if (Object.keys(values).length) await chrome.storage.session.set(values).catch(() => {})
      })
    }, DIAGNOSTIC_WRITE_MS)
  }

  private eraseDiagnostics(): Promise<void> {
    this.unlockDiagnostic = this.unlockRecord = this.joinRecord = undefined
    clearTimeout(this.diagnosticTimer)
    this.diagnosticTimer = undefined
    this.diagnosticWrite = this.diagnosticWrite.then(() => chrome.storage.session.remove([UNLOCK_TIMING_KEY, JOIN_TIMING_KEY]).catch(() => {}))
    return this.diagnosticWrite
  }

  /** The popup's whole load, including its hello and account queries. */
  popupLoaded(started: number) {
    const timing = this.unlockDiagnostic
    if (!timing || this.status.state !== "ready" || performance.now() - this.unlockedAt > 60_000) return
    const waited = performance.now() - started
    if (timing.firstPopupMs === 0) timing.firstPopupMs = performance.now() - this.unlockedAt
    if (Number.isFinite(waited) && waited > timing.requestWaitMs) timing.requestWaitMs = waited
    this.queueDiagnostics()
  }

  private decode(json: string, id: number, expected: Reply["type"]): Reply {
    let raw: unknown
    try {
      raw = JSON.parse(json)
    } catch {
      throw new HostError("failed", "Shuvbolt's vault gave an answer it couldn't read.")
    }
    const message = parseHostMessage({ ...(raw as object), id })
    if (!message || message.kind !== "reply") throw new HostError("failed", "Shuvbolt's vault gave an answer it couldn't read.")
    const reply = message.reply
    if (reply.type !== "error" && reply.type !== expected) throw new HostError("failed", `Expected a ${expected} reply, got ${reply.type}.`)
    return reply
  }

  async send<T extends keyof ReplyFor>(body: Extract<RequestBody, { type: T }>, { timeout, onId, signal }: SendOptions = {}): Promise<ReplyFor[T]> {
    const id = this.nextId++
    onId?.(id)
    const request = body as RequestBody
    if (request.type === "learn" || request.type === "learn-read" || request.type === "learn-delete") return (await this.learn(request)) as ReplyFor[T]
    const ceremony = request.type === "passkey-create" || request.type === "passkey-get"
    const checks = ceremony && request.passphrase !== undefined && request.userVerification !== "discouraged"
    const expected = REPLY_TYPE[body.type as T]
    const reply = (await this.ask("browser", body, timeout ?? (ceremony ? CEREMONY_MS : TIMEOUT_MS), (json) => this.decode(json, id, expected), checks, signal)) as Reply
    if (reply.type === "error") {
      // The vault locked under us: follow it.
      if (reply.code === "locked" && this.status.state === "ready") void this.hello()
      throw new HostError(reply.code, reply.message)
    }
    if (USES.has(body.type)) this.used()
    return reply as ReplyFor[T]
  }

  /** Record's logs, kept here rather than in the vault. */
  private async learn(body: Extract<RequestBody, { type: "learn" | "learn-read" | "learn-delete" }>): Promise<unknown> {
    if (!learnSession(body.session)) throw new HostError("bad_request", "session is a lowercase UUID")
    if (body.type === "learn") {
      const why = await appendLearnLine(body.session, body.line)
      if (why) throw new HostError("bad_request", why)
      return { type: "learned" }
    }
    if (body.type === "learn-delete") return { type: "learn-deleted", found: await deleteLearnLog(body.session) }
    const log = await learnLog(body.session)
    if (!log) throw new HostError("not_found", "no such recording")
    const text = log.lines.map((line) => line + "\n").join("")
    return { type: "learn-text", text: text.slice(body.offset ?? 0), next: null }
  }

  /**
   * "Unlock Shuvbolt" in a page's menu: the passphrase is typed in the
   * extension's own popup (or, where that can't open, its vault page), never
   * beside a page's fields. `app`: the unlock happens there, and the status
   * says when it has.
   */
  async unlockPrompt(): Promise<UnlockPromptReply> {
    if (this.status.state === "ready") return { type: "unlock-prompt", app: false }
    await this.openUnlock()
    return { type: "unlock-prompt", app: true }
  }

  /** One of the extension's own pages' requests (crates/ext-core's `Page`). */
  async page<T = unknown>(body: { type: string; [key: string]: unknown }, wait?: WaitTurn): Promise<PageReply<T>> {
    const unlock = body.type === "unlock" && !this.pageUnlock ? (this.pageUnlock = {}) : undefined
    try {
      return await this.pageRequest<T>(body, wait, unlock)
    } finally {
      if (unlock && this.pageUnlock === unlock) this.pageUnlock = null
    }
  }

  private async pageRequest<T>(body: { type: string; [key: string]: unknown }, wait?: WaitTurn, unlock?: UnlockHello): Promise<PageReply<T>> {
    const started = performance.now()
    let workerTiming: UnlockTiming | undefined
    let workerWaitTiming: WaitTiming | undefined
    let reply: PageReply<T> | { lost: true }
    try {
      const isWait = WAITS.has(body.type)
      const timeout = isWait ? null : (PAGE_TIMEOUT_MS[body.type] ?? TIMEOUT_MS)
      const turn = isWait ? (wait ?? { id: crypto.randomUUID(), resume: false }) : undefined
      reply = await this.ask("page", body, timeout, (json) => JSON.parse(json) as PageReply<T>, body.type === "unlock", undefined, turn, (value) => (workerTiming = value), (value) => (workerWaitTiming = value))
    } catch (err) {
      if (err instanceof HostError && err.code === "rate_limited") return { error: { code: err.code, message: err.message } }
      return { error: { code: null, message: (err as Error).message } }
    }
    if ("lost" in reply) return { error: { code: "wait-lost", message: "The pairing wait was interrupted. Try again." } }
    if ("pending" in reply) return reply
    // Invalidate queued snapshots as soon as the vault accepts the erase. The
    // status hello below must not leave a window for an older write to land.
    const diagnosticErase = body.type === "forget" && "ok" in reply ? this.eraseDiagnostics() : undefined
    if (!("error" in reply) && body.type !== "clear-passkey-grace" && body.type !== "menu-links") this.used()
    if (body.type === "unlock") {
      const owner = unlock ?? this.pageUnlock ?? undefined
      const hello = owner?.hello ?? this.hello("ok" in reply && reply.ok === true ? "unlocked" : undefined)
      if (owner) owner.hello = hello
      await hello
    } else if (["create", "join-finish", "lock", "forget"].includes(body.type)) await this.hello()
    if (body.type === "unlock" && "ok" in reply && reply.ok === true && workerTiming) {
      const timing: UnlockTiming = {
        ...workerTiming,
        totalMs: performance.now() - started,
        firstPopupMs: 0,
        requestWaitMs: 0,
        workerStallMs: 0,
        durableWaitMs: 0,
        syncPeersTried: 0,
        syncPeersReached: 0,
        syncFramesIn: 0,
        syncFramesOut: 0,
        syncBytesIn: 0,
        syncBytesOut: 0,
      }
      this.unlockedAt = performance.now()
      this.unlockRecord = this.unlockDiagnostic = timing
      this.queueDiagnostics()
    }
    if (body.type === "join-start" && "ok" in reply && workerWaitTiming) {
      const arrived = reply.ok as Record<string, unknown>
      const values = [workerWaitTiming.totalMs, workerWaitTiming.turns, arrived.joinBytes, arrived.joinGapMs]
      if (values.every((value) => typeof value === "number" && Number.isFinite(value) && value >= 0) && Number.isInteger(workerWaitTiming.turns)) {
        this.joinRecord = { totalMs: workerWaitTiming.totalMs, waitTurns: workerWaitTiming.turns, bytesReceived: arrived.joinBytes as number, longestGapMs: arrived.joinGapMs as number }
        this.queueDiagnostics()
      }
    }
    await diagnosticErase
    return reply
  }

  async menuLinks(origin: string, rpId: string, refs: string[]): Promise<Map<string, string>> {
    const reply = await this.page<Record<string, unknown>>({ type: "menu-links", origin, rpId, refs })
    const links = new Map<string, string>()
    if ("ok" in reply) for (const ref of refs) {
      const parent = reply.ok?.[ref]
      if (isRef(parent) && parent !== ref && parent.split(":")[0] === ref.split(":")[0]) links.set(ref, parent)
    }
    return links
  }

  async clearPasskeyGrace(): Promise<void> {
    const reply = await this.page({ type: "clear-passkey-grace" })
    if ("error" in reply && reply.error.code !== "locked" && reply.error.code !== "not-initialized") {
      throw new HostError(reply.error.code === "wait-lost" || reply.error.code === null ? "failed" : reply.error.code, reply.error.message)
    }
  }

  /** Locks now: the vault's worker ends, and its keys with it. */
  async lock(): Promise<void> {
    this.unlockDiagnostic = undefined
    await this.offscreen.lock().catch(() => {})
    if (this.status.state === "ready") this.setStatus({ state: "locked", detail: "Unlock Shuvbolt to fill passwords", device: true }, "locked")
  }

  /** One turn across unlock and passkey verification, including the session storage update. */
  private async guess<T extends Reply | PageReply>(request: () => Promise<T>): Promise<T> {
    if (this.checking) throw new HostError("rate_limited", "Another passphrase is being checked. Try again in a moment.")
    this.checking = true
    try {
      const tries = ((await chrome.storage.session.get(TRIES_KEY))[TRIES_KEY] as { fails: number; at: number } | undefined) ?? { fails: 0, at: 0 }
      const wait = tries.at + backoff(tries.fails) - Date.now()
      if (wait > 0) throw new HostError("rate_limited", `Too many wrong passphrases. Try again in ${Math.ceil(wait / 1000)} s.`)
      const reply = await request()
      const result = guessResult(reply)
      if (result === "wrong") await chrome.storage.session.set({ [TRIES_KEY]: { fails: tries.fails + 1, at: Date.now() } })
      else if (result === "right") await chrome.storage.session.set({ [TRIES_KEY]: { fails: 0, at: 0 } })
      return reply
    } finally {
      this.checking = false
    }
  }
}

/** The popup, where the passphrase is typed; the vault page where it can't open. */
async function openUnlockPage() {
  try {
    await chrome.action.openPopup()
  } catch {
    await chrome.tabs.create({ url: chrome.runtime.getURL(`${VAULT_PAGE}#unlock`) })
  }
}
