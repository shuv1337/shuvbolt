// Unlocking from the locked menu in one click. "Unlock Shuvbolt" asks
// `shuvbolt browser-host` for Touch ID, or, when that can't unlock it, to
// bring Shuvbolt's own window forward for the passphrase. The passphrase is
// never typed in the browser: a passphrase box beside a page's own fields is
// what a phishing page copies. The menu stays open meanwhile, and once the
// vault is ready it lists the site's logins in place (Autofill.resumeUnlock).
//
// An unlock that didn't happen says why (unlockFailure), and asks the host
// how Deadbolt stands now: a menu that still says "locked" over a daemon
// that has gone, or one this helper can't talk to, is put right at once.

import type { UnlockReply } from "../messages"
import { HostError, type VaultBackend } from "./backend"

/** How long the menu waits for the vault to unlock (the passphrase, typed in Shuvbolt's window) before it stops waiting. */
export const UNLOCK_WAIT_MS = 2 * 60_000
/** How long a menu just told why its unlock failed stays up for the reading, whatever the status turns out to be. */
export const TOLD_MS = 8_000

/** The open menu that asked to unlock: the tab it's in and its token. */
export interface PendingUnlock {
  tabId: number
  token: string
  at: number
}

const GENERIC = "Couldn't unlock here. Open Shuvbolt to unlock it."

/**
 * Why an unlock asked from the browser didn't happen, as it is. The host's
 * codes say most of it; a daemon this helper can't talk to and an app that
 * wouldn't open both come as `failed`, told apart by the daemon's own words
 * (crates/client's errors, crates/cli's `unlock::open`).
 */
export function unlockFailure(err: unknown): string {
  if (!(err instanceof HostError)) return GENERIC
  switch (err.code) {
    case "cancelled":
      // Connecting this profile asks on Touch ID or Shuvbolt's card (crates/cli's browser/host/unlock.rs).
      if (/turned down/i.test(err.message)) return "Connecting this browser was turned down. Try again in a minute."
      if (/Connecting this browser/i.test(err.message)) return "Connecting this browser was cancelled."
      return "Touch ID was cancelled."
    case "rate_limited":
      return "Too many tries. Wait a moment, then try again."
    case "disconnected":
      return "Shuvbolt's browser helper isn't connected. Reconnecting…"
    case "timeout":
      return "Shuvbolt didn't answer in time. Try again."
    case "locked":
      if (/set up/i.test(err.message)) return "Shuvbolt isn't set up yet. Open Shuvbolt to set it up."
      return /isn't running/i.test(err.message) ? "Shuvbolt isn't running. Open Shuvbolt, then unlock it there." : GENERIC
  }
  if (/newer (?:Deadbolt|Shuvbolt) daemon/i.test(err.message)) return "A newer Shuvbolt is running than this browser helper. Update Shuvbolt, then try again."
  if (/daemon of another build/i.test(err.message)) return "Another build of Shuvbolt is running. Quit it, then try again."
  // A daemon that isn't this helper's own (another copy of the program), or one serving another vault's store.
  if (/not talking to the daemon/i.test(err.message)) return "Another copy of Shuvbolt is running. Quit it, then try again."
  if (/serves another store/i.test(err.message)) return "Shuvbolt is running for another vault here. Quit it, then try again."
  if (/daemon did not start|starting the daemon/i.test(err.message)) return "Shuvbolt couldn't start. Open Shuvbolt, then try again."
  if (/couldn't open (?:Deadbolt|Shuvbolt)/i.test(err.message)) return "Couldn't open Shuvbolt. Open it yourself, then unlock it there."
  return GENERIC
}

/**
 * After an unlock that failed for any reason but the user's own cancel: the
 * status the menus go by may be stale, so the host is asked again (hello), or
 * connected to again when its port has gone.
 */
export function reconcile(host: VaultBackend, err: unknown) {
  if (err instanceof HostError && err.code === "cancelled") return
  if (err instanceof HostError && err.code === "disconnected") void host.reconnectNow().catch(() => {})
  else void host.hello().catch(() => {})
}

export class Unlocker {
  /** The menu waiting on the unlock it asked for; the latest ask wins. */
  pending: PendingUnlock | null = null
  private inFlight = new Map<string, Promise<UnlockReply>>()
  /** The menu last told why its unlock failed, and when. */
  private said: { token: string; at: number } | null = null
  /** Ends the reading time of the menu last told (see `over`). */
  private reading: ReturnType<typeof setTimeout> | undefined

  constructor(
    private host: VaultBackend,
    /** The vault is ready for the menu that asked: it lists the site's logins. */
    private resume: (pending: PendingUnlock) => Promise<void>,
    /**
     * Menu `token`'s time to be read is up (TOLD_MS after it was told): its
     * owner closes it now if the status it was kept through would have
     * closed it, so it never sits open, holding a reload, until its token expires.
     */
    private over: (token: string) => void = () => {},
  ) {
    host.onChange((status) => {
      if (status.state === "ready") this.clear()
      const p = this.pending
      if (!p) return
      if (Date.now() - p.at > UNLOCK_WAIT_MS) {
        this.pending = null
        return
      }
      // Keep waiting across transient disconnected/connecting/locked states until ready or UNLOCK_WAIT_MS.
      if (status.state !== "ready") return
      this.pending = null
      void this.resume(p)
    })
  }

  /** Clears any active post-failure reading window and its timer. */
  clear() {
    this.said = null
    clearTimeout(this.reading)
    this.reading = undefined
  }

  /** Whether an unlock prompt is still active within its wait window (optionally for one menu token). */
  waiting(token?: string): boolean {
    if (this.pending && Date.now() - this.pending.at > UNLOCK_WAIT_MS) this.pending = null
    return this.pending !== null && (token === undefined || this.pending.token === token)
  }

  /** Whether menu `token` was just told why its unlock failed: it stays to be read while the status settles (see reconcile). */
  told(token: string): boolean {
    return this.said?.token === token && Date.now() - this.said.at <= TOLD_MS
  }

  /** Asks the host to unlock for the menu `target`, deduplicating concurrent clicks on the same token. */
  async prompt(target: Omit<PendingUnlock, "at">): Promise<UnlockReply> {
    if (!this.host.capabilities.includes("unlock-prompt")) return { ok: false, message: "Unlock Shuvbolt in its app, then come back." }
    const existing = this.inFlight.get(target.token)
    if (existing) return existing
    this.pending = { ...target, at: Date.now() }
    this.said = null
    clearTimeout(this.reading)
    const req = (async (): Promise<UnlockReply> => {
      try {
        const reply = await this.host.unlockPrompt()
        return { ok: true, app: reply.app }
      } catch (err) {
        if (this.pending?.token === target.token) this.pending = null
        // Before the status moves: the menu that hears why is kept through it.
        this.said = { token: target.token, at: Date.now() }
        clearTimeout(this.reading)
        this.reading = setTimeout(() => {
          if (this.said?.token !== target.token) return
          this.said = null
          this.over(target.token)
        }, TOLD_MS + 1)
        reconcile(this.host, err)
        return { ok: false, message: unlockFailure(err) }
      } finally {
        this.inFlight.delete(target.token)
      }
    })()
    this.inFlight.set(target.token, req)
    return req
  }
}
