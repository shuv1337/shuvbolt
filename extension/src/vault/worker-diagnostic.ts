// The worker's first post-unlock minute, sampled only at request boundaries.
// This adds no wake-ups of its own and stops reading Rust once the minute ends.

export class WorkerDiagnosticWindow {
  private until = 0
  private longest = 0

  start(now = performance.now()) {
    this.until = now + 60_000
    this.longest = 0
  }

  stop() {
    this.until = 0
  }

  sample<T extends object>(started: number, read: () => T, now = performance.now()): (T & { workerStallMs: number }) | undefined {
    if (now >= this.until) {
      this.stop()
      return
    }
    this.longest = Math.max(this.longest, now - started)
    return { ...read(), workerStallMs: this.longest }
  }
}
