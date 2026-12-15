// Pairing's waits (`join-start`, `device-add-wait`), as the offscreen
// document holds them. One runs for as long as a vault's history takes
// through a relay, which no single request through the service worker may:
// Chrome ends a worker whose one request takes five minutes. So a wait is
// asked in turns. A turn answers `pending` after `WAIT_MS`, and continuation
// turns (`resume: true`) rejoin it by `id` rather than starting another.

import { WAIT_MS, type VaultResponse, type WaitTurn } from "./vault-messages"

export class Waits {
  private running = new Map<string, { answer: Promise<VaultResponse>; started: number; turns: number }>()

  constructor(
    private start: (json: string) => Promise<VaultResponse>,
    private ms = WAIT_MS,
  ) {}

  /** One turn of the wait `wait` names: its answer, `pending` while it runs, or `lost` if a continuation missed it. */
  async turn(wait: WaitTurn, json: string): Promise<VaultResponse> {
    let running = this.running.get(wait.id)
    if (!running) {
      if (wait.resume) return { lost: true }
      const answer = this.start(json)
      running = { answer, started: performance.now(), turns: 0 }
      this.running.set(wait.id, running)
      // An answer nobody came back for (its page closed) isn't kept forever.
      void answer.then(() => setTimeout(() => this.forget(wait.id, running!), this.ms))
    }
    running.turns++
    let timer: ReturnType<typeof setTimeout> | undefined
    const response = await Promise.race([running.answer, new Promise<VaultResponse>((r) => (timer = setTimeout(() => r({ pending: true }), this.ms)))])
    clearTimeout(timer)
    if (!("pending" in response)) this.forget(wait.id, running)
    return "pending" in response ? response : { ...response, waitTiming: { totalMs: performance.now() - running.started, turns: running.turns } }
  }

  private forget(id: string, running: { answer: Promise<VaultResponse> }) {
    if (this.running.get(id) === running) this.running.delete(id)
  }

  /** The worker ended, and every wait with it. */
  clear() {
    this.running.clear()
  }
}
