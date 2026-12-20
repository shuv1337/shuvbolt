import Foundation

/// First run's joining key (`MobilePendingJoin`, the desktop's `JoinKey`)
/// and the attempt running on it. The key outlives Cancel and Back, since a
/// cancelled attempt may already be a member and a new key would leave that
/// member behind; `AppModel` drops it once this iPhone is set up or locks
/// behind its lock screen. Rust replaces it when a four-word inviter refuses
/// it as removed.
@MainActor
final class FirstJoinKey {
    private(set) var pending: MobilePendingJoin?
    /// The attempt whose vault may still show; nil once cancelled.
    private(set) var attempt: UInt64?

    /// Begins an attempt on the kept key, or a new one, before any work is
    /// dispatched: Rust ends the attempt before it at once. Never blocks.
    func begin(deviceName: String) throws -> (MobilePendingJoin, UInt64) {
        let pending = try pending ?? MobilePendingJoin(deviceName: deviceName)
        self.pending = pending
        let attempt = pending.beginAttempt()
        self.attempt = attempt
        return (pending, attempt)
    }

    /// Whether `attempt` on `pending` is still the one to show.
    func isCurrent(_ pending: MobilePendingJoin, _ attempt: UInt64) -> Bool {
        self.pending === pending && self.attempt == attempt
    }

    /// Whether no attempt other than `attempt` began since it did.
    func isLatest(_ pending: MobilePendingJoin, _ attempt: UInt64) -> Bool {
        self.attempt == nil || isCurrent(pending, attempt)
    }

    /// Ends the running attempt and what it brought, keeping the key. Rust
    /// hears of it on a background queue; it ends only that attempt, so a
    /// cancel that lands late never ends a newer one.
    func cancel() {
        defer { attempt = nil }
        guard let pending, let attempt else { return }
        BlockingWork.enqueue(.userInitiated) { pending.cancelAttempt(attempt: attempt) }
    }

    /// Gives the key up, with the attempt on it.
    func drop() {
        cancel()
        pending = nil
    }
}
