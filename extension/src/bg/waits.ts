// Pairing's waits (`join-start`, `device-add-wait`), as the offscreen
// document holds them. One runs for as long as a vault's history takes
// through a relay, which no single request through the service worker may:
// Chrome ends a worker whose one request takes five minutes. So a wait is
// asked in turns. A turn answers `pending` after `WAIT_MS`, and the same
// request asked again rejoins the wait rather than starting another.

import { WAIT_MS, type VaultResponse } from "./vault-messages"

export class Waits {
  private running = new Map<string, Promise<VaultResponse>>()

  constructor(
    private start: (json: string) => Promise<VaultResponse>,
    private ms = WAIT_MS,
  ) {}

  /** One turn of the wait `json` asks for: its answer, or `pending` while it still runs. */
  async turn(json: string): Promise<VaultResponse> {
    let wait = this.running.get(json)
    if (!wait) {
      const started = (wait = this.start(json))
      this.running.set(json, started)
      // An answer nobody came back for (its page closed) isn't the next wait's.
      void started.then(() => setTimeout(() => this.forget(json, started), this.ms))
    }
    let timer: ReturnType<typeof setTimeout> | undefined
    const response = await Promise.race([wait, new Promise<VaultResponse>((r) => (timer = setTimeout(() => r({ pending: true }), this.ms)))])
    clearTimeout(timer)
    if (!("pending" in response)) this.forget(json, wait)
    return response
  }

  private forget(json: string, wait: Promise<VaultResponse>) {
    if (this.running.get(json) === wait) this.running.delete(json)
  }

  /** The worker ended, and every wait with it. */
  clear() {
    this.running.clear()
  }
}
