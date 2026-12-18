import Dispatch

/// Synchronous Rust and disk calls can block a thread for seconds. Keep
/// interactive work and background network work off Swift's cooperative pool.
enum BlockingWork {
    enum Priority: Sendable {
        case userInitiated
        case utility

        fileprivate var queue: DispatchQueue {
            switch self {
            case .userInitiated: BlockingWork.interactive
            case .utility: BlockingWork.utility
            }
        }
    }

    private static let interactive = DispatchQueue(
        label: "dev.shuv.shuvbolt.blocking.interactive", qos: .userInitiated, attributes: .concurrent
    )
    private static let utility = DispatchQueue(
        label: "dev.shuv.shuvbolt.blocking.utility", qos: .utility, attributes: .concurrent
    )

    static func enqueue(_ priority: Priority, _ work: @escaping @Sendable () -> Void) {
        priority.queue.async(execute: work)
    }

    // Like awaiting a detached task, cancellation of the caller does not
    // interrupt a synchronous call or resume the caller before it finishes.
    static func run<T: Sendable>(
        _ priority: Priority = .userInitiated, _ work: @escaping @Sendable () -> T
    ) async -> T {
        await withCheckedContinuation { continuation in
            enqueue(priority) { continuation.resume(returning: work()) }
        }
    }

    static func throwing<T: Sendable>(
        _ priority: Priority = .userInitiated, _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await run(priority) { Result { try work() } }.get()
    }
}
