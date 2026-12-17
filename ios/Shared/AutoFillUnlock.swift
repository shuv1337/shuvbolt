import Foundation

/// How an AutoFill extension model reacts to a failed vault unlock attempt.
enum AutoFillUnlockFailureAction: Equatable, Sendable {
    /// Keep the sheet open in `.locked` so the user can tap Touch ID / Face ID.
    case stayLocked
    /// Return to `.locked` and dismiss the extension with `.userCanceled`.
    case dismissCancelled
    /// Drop sensitive state and show the `.unavailable(message)` screen.
    case showUnavailable(String)
}

/// Errors produced while unlocking AutoFill vaults behind biometrics.
enum AutoFillVaultLoadError: Error, Equatable, Sendable {
    case cancelled
    case notInteractive
    case unavailable(String)

    var failureAction: AutoFillUnlockFailureAction {
        switch self {
        case .cancelled: .dismissCancelled
        case .notInteractive: .stayLocked
        case .unavailable(let message): .showUnavailable(message)
        }
    }
}

/// Classifies biometric evaluation failures for AutoFill and bounds the
/// automatic post-`viewDidAppear` retry on `LAError.notInteractive`.
enum AutoFillUnlockPolicy {
    static let notInteractiveRetryDelay: Duration = .milliseconds(150)

    static func classifyBiometricError(
        _ error: Error,
        describe: (Error) -> String = { $0.localizedDescription }
    ) -> AutoFillVaultLoadError {
        switch error {
        case Biometrics.Failure.cancelled, Biometrics.Failure.interrupted:
            .cancelled
        case Biometrics.Failure.notInteractive:
            .notInteractive
        default:
            .unavailable(describe(error))
        }
    }

    /// Runs a biometric verification attempt. When `automatic` is true (triggered
    /// after `viewDidAppear`), retries at most once after `retryDelay` if iOS
    /// reports `LAError.notInteractive` while finishing presentation, then falls
    /// back to `.notInteractive` so the view stays `.locked` with the unlock
    /// button ready. Manual button taps never silently retry.
    @MainActor
    static func verify<T>(
        automatic: Bool,
        retryDelay: Duration = notInteractiveRetryDelay,
        describe: (Error) -> String = { $0.localizedDescription },
        sleep: @MainActor (Duration) async -> Void = { try? await Task.sleep(for: $0) },
        attempt: @MainActor () async throws -> T
    ) async throws(AutoFillVaultLoadError) -> T {
        var retriesRemaining = automatic ? 1 : 0
        while true {
            guard !Task.isCancelled else { throw .notInteractive }
            let verified: T
            do {
                verified = try await attempt()
            } catch {
                let mapped = classifyBiometricError(error, describe: describe)
                if mapped == .notInteractive, retriesRemaining > 0, !Task.isCancelled {
                    retriesRemaining -= 1
                    await sleep(retryDelay)
                    guard !Task.isCancelled else { throw .notInteractive }
                    continue
                }
                throw mapped
            }
            guard !Task.isCancelled else { throw .notInteractive }
            return verified
        }
    }
}

/// Coordinates `CredentialProviderViewController` visibility with automatic
/// biometric prompts: waits until `viewDidAppear` before firing, fires
/// immediately when a reused controller is already visible, and consumes each
/// request's automatic trigger at most once.
struct AutoFillPresentationGate: Equatable, Sendable {
    private(set) var isVisible = false
    private(set) var pendingToken: UInt64?

    /// Drops any unconsumed automatic trigger from an older request.
    mutating func beginRequest() {
        pendingToken = nil
    }

    /// Arms automatic unlock for `token`. Returns `true` when the view
    /// controller is already visible and should trigger immediately.
    mutating func arm(token: UInt64) -> Bool {
        if isVisible {
            pendingToken = nil
            return true
        }
        pendingToken = token
        return false
    }

    /// Records `viewDidAppear` and returns the pending request token to
    /// auto-unlock once, if any.
    mutating func didAppear() -> UInt64? {
        isVisible = true
        guard let token = pendingToken else { return nil }
        pendingToken = nil
        return token
    }

    /// Records `viewDidDisappear`.
    mutating func didDisappear() {
        isVisible = false
    }
}
