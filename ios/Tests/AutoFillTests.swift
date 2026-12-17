import Foundation
import LocalAuthentication
import os
import XCTest
@testable import Deadbolt

/// AutoFill unlock policy (`LAError.notInteractive` recovery, `viewDidAppear`
/// presentation gating) and local-first AutoFill publishing before peer/remote
/// network sync.
final class AutoFillTests: XCTestCase {
    private static let passphrase = "correct horse battery staple autofill"
    private var privateDir: URL!
    private var sharedDir: URL!

    override func setUpWithError() throws {
        privateDir = FileManager.default.temporaryDirectory
            .appending(path: "deadbolt-af-priv-" + UUID().uuidString, directoryHint: .isDirectory)
        sharedDir = FileManager.default.temporaryDirectory
            .appending(path: "deadbolt-af-shared-" + UUID().uuidString, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: privateDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: sharedDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: privateDir)
        try? FileManager.default.removeItem(at: sharedDir)
    }

    // MARK: LAError.notInteractive & AutoFill unlock policy

    func testNotInteractiveStaysLockedInsteadOfUnavailableOrCancelled() {
        let failure = Biometrics.failure(code: .notInteractive, message: "User interaction required.")
        XCTAssertEqual(failure, .notInteractive)

        let loadError = AutoFillUnlockPolicy.classifyBiometricError(failure)
        XCTAssertEqual(loadError, .notInteractive)
        XCTAssertEqual(loadError.failureAction, .stayLocked, "notInteractive keeps the unlock button tappable")

        XCTAssertEqual(
            AutoFillUnlockPolicy.classifyBiometricError(Biometrics.Failure.cancelled).failureAction,
            .dismissCancelled
        )
        XCTAssertEqual(
            AutoFillUnlockPolicy.classifyBiometricError(Biometrics.Failure.interrupted).failureAction,
            .dismissCancelled
        )

        let unavailable = AutoFillUnlockPolicy.classifyBiometricError(
            Biometrics.Failure.unavailable("Face ID is not enrolled.")
        )
        XCTAssertEqual(unavailable, .unavailable("Face ID is not enrolled."))
        XCTAssertEqual(unavailable.failureAction, .showUnavailable("Face ID is not enrolled."))

        let lockout = AutoFillUnlockPolicy.classifyBiometricError(
            Biometrics.failure(code: .biometryLockout, message: "Biometry is locked out.")
        )
        XCTAssertEqual(lockout, .unavailable("Biometry is locked out."))
        XCTAssertEqual(lockout.failureAction, .showUnavailable("Biometry is locked out."))
    }

    @MainActor
    func testAutomaticUnlockRetriesNotInteractiveOnceAndFallsBackToStayLocked() async throws {
        // Automatic unlock retries once after `notInteractive` and succeeds if presentation settled.
        var attempts = 0
        var sleeps = 0
        let value = try await AutoFillUnlockPolicy.verify(
            automatic: true,
            retryDelay: .zero,
            sleep: { _ in sleeps += 1 }
        ) {
            attempts += 1
            if attempts == 1 { throw Biometrics.Failure.notInteractive }
            return "ok"
        }
        XCTAssertEqual(value, "ok")
        XCTAssertEqual(attempts, 2)
        XCTAssertEqual(sleeps, 1)

        // Repeated `notInteractive` stops after the single retry and stays locked (never `.unavailable` or `.cancelled`).
        attempts = 0
        sleeps = 0
        do {
            let _: String = try await AutoFillUnlockPolicy.verify(
                automatic: true,
                retryDelay: .zero,
                sleep: { _ in sleeps += 1 }
            ) {
                attempts += 1
                throw Biometrics.Failure.notInteractive
            }
            XCTFail("expected .notInteractive")
        } catch {
            XCTAssertEqual(error, .notInteractive)
            XCTAssertEqual(error.failureAction, .stayLocked)
        }
        XCTAssertEqual(attempts, 2)
        XCTAssertEqual(sleeps, 1)

        // User cancel is never retried.
        attempts = 0
        sleeps = 0
        do {
            let _: String = try await AutoFillUnlockPolicy.verify(
                automatic: true,
                retryDelay: .zero,
                sleep: { _ in sleeps += 1 }
            ) {
                attempts += 1
                throw Biometrics.Failure.cancelled
            }
            XCTFail("expected .cancelled")
        } catch {
            XCTAssertEqual(error, .cancelled)
            XCTAssertEqual(error.failureAction, .dismissCancelled)
        }
        XCTAssertEqual(attempts, 1)
        XCTAssertEqual(sleeps, 0)

        // Manual tap never silently retries and stays locked on `notInteractive`.
        attempts = 0
        sleeps = 0
        do {
            let _: String = try await AutoFillUnlockPolicy.verify(
                automatic: false,
                retryDelay: .zero,
                sleep: { _ in sleeps += 1 }
            ) {
                attempts += 1
                throw Biometrics.Failure.notInteractive
            }
            XCTFail("expected .notInteractive")
        } catch {
            XCTAssertEqual(error, .notInteractive)
            XCTAssertEqual(error.failureAction, .stayLocked)
        }
        XCTAssertEqual(attempts, 1)
        XCTAssertEqual(sleeps, 0)

        // Task cancelled while biometric verification was in flight must not proceed to Keychain/outbox work.
        let cancelledTask = Task { @MainActor () -> AutoFillVaultLoadError? in
            do {
                let _: String = try await AutoFillUnlockPolicy.verify(automatic: true) {
                    withUnsafeCurrentTask { $0?.cancel() }
                    return "ok"
                }
                return nil
            } catch {
                return error as? AutoFillVaultLoadError
            }
        }
        let cancelledError = await cancelledTask.value
        XCTAssertEqual(cancelledError, .notInteractive)
    }

    func testPresentationGateWaitsForViewDidAppearAndHandlesReuse() {
        var gate = AutoFillPresentationGate()
        XCTAssertFalse(gate.isVisible)

        // Normal presentation: armed during `prepareInterface...`, fires only on `viewDidAppear`.
        gate.beginRequest()
        XCTAssertFalse(gate.arm(token: 1), "must not fire before viewDidAppear")
        XCTAssertEqual(gate.didAppear(), 1)
        XCTAssertTrue(gate.isVisible)
        XCTAssertNil(gate.didAppear(), "one-shot per request")

        // Reused controller that is already visible (or async prepare finishing after viewDidAppear).
        gate.beginRequest()
        XCTAssertTrue(gate.arm(token: 2), "already visible controller triggers immediately")
        XCTAssertNil(gate.didAppear())

        // Dismissed controller waits for the next `viewDidAppear` on reuse.
        gate.didDisappear()
        XCTAssertFalse(gate.isVisible)
        gate.beginRequest()
        XCTAssertFalse(gate.arm(token: 3))
        XCTAssertEqual(gate.didAppear(), 3)

        // A newer request replaces any unconsumed pending token.
        gate.didDisappear()
        gate.beginRequest()
        XCTAssertFalse(gate.arm(token: 4))
        gate.beginRequest()
        XCTAssertFalse(gate.arm(token: 5))
        XCTAssertEqual(gate.didAppear(), 5)
    }

    @MainActor
    func testAppModelReportSuppressesNotInteractiveError() {
        let model = AppModel(dataDir: privateDir, sharedDir: sharedDir, publishesAutoFill: false)
        model.report(Biometrics.Failure.notInteractive)
        XCTAssertNil(model.alert)
    }

    // MARK: Local-first AutoFill publish

    @MainActor
    func testUnlockPublishesLocalAutoFillStateBeforePeerSyncReturns() async throws {
        let vaultId = try seedVaultWithLogin()
        let recorder = SyncHookRecorder()
        let peerSyncStarted = DispatchSemaphore(value: 0)
        let releasePeerSync = DispatchSemaphore(value: 0)
        let peerSyncReleased = OSAllocatedUnfairLock(initialState: false)
        defer { releasePeerSync.signal() }

        let peerId = String(repeating: "ab", count: 32)
        let hooks = AutoFillSyncHooks(
            saveBundle: { data, id in recorder.save(data, for: id) },
            deleteBundle: { id in recorder.delete(id) },
            syncPeers: { _ in
                peerSyncStarted.signal()
                let waited = releasePeerSync.wait(timeout: .now() + 10)
                peerSyncReleased.withLock { $0 = (waited == .success) }
                return [MobilePeerSyncResult(deviceId: peerId, deviceName: "Mac", sent: 0, received: 0, error: "timed out")]
            },
            publishIdentities: { records in recorder.publish(records) }
        )

        let model = AppModel(
            dataDir: privateDir,
            sharedDir: sharedDir,
            publishesAutoFill: true,
            syncHooks: hooks
        )
        let unlocked = await model.unlock(passphrase: Self.passphrase)
        XCTAssertTrue(unlocked)

        let enteredPeerSync = await Self.waitForSemaphore(peerSyncStarted)
        XCTAssertTrue(enteredPeerSync, "unlock should enter peer sync after local publish")

        // While peer sync is still blocked, AutoFill already has vaults.json, a valid
        // pack + Keychain bundle, and published QuickType identities.
        let manifest = try VaultManifest.load(from: AppGroup.manifestURL(in: sharedDir))
        XCTAssertEqual(manifest.vaults.map(\.id), [vaultId])
        let entry = try XCTUnwrap(manifest.vaults.first)
        let bundle = try XCTUnwrap(recorder.bundle(for: vaultId))
        let now = UInt64(Date().timeIntervalSince1970)
        XCTAssertTrue(viewerBundleUsable(bundle: bundle, nowUnix: now))
        let viewer = try ViewerHandle.open(
            vaultDir: entry.directory(in: sharedDir).path(percentEncoded: false),
            bundle: bundle,
            nowUnix: now
        )
        XCTAssertEqual(try viewer.lookupSite(query: "example.com").map(\.username), ["octo"])
        XCTAssertEqual(recorder.publishCount, 1)
        XCTAssertTrue(recorder.lastPublished.contains {
            $0.kind == .password(host: "example.com", user: "octo")
        })
        XCTAssertNotNil(model.syncStatus?.packExpiry)

        // Locking before peer sync finishes keeps the published local AutoFill state
        // intact and discards the post-lock peer result.
        model.lock(animated: false)
        releasePeerSync.signal()
        try await waitUntil { !model.isSyncing }

        XCTAssertTrue(peerSyncReleased.withLock { $0 }, "blocked peer sync should be unblocked explicitly, not time out")
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(model.peerSync.isEmpty, "post-lock peer results must be discarded")
        XCTAssertEqual(recorder.publishCount, 1, "post-lock sync must not republish identities")
        let manifestAfterLock = try VaultManifest.load(from: AppGroup.manifestURL(in: sharedDir))
        XCTAssertEqual(manifestAfterLock.vaults.map(\.id), [vaultId])
    }

    @MainActor
    func testUnlockSyncMergesPeerStatsWithoutDuplicatePublishWhenNothingChanged() async throws {
        let vaultId = try seedVaultWithLogin()
        let recorder = SyncHookRecorder()
        let peerSyncDone = DispatchSemaphore(value: 0)
        let peerId = String(repeating: "cd", count: 32)
        let hooks = AutoFillSyncHooks(
            saveBundle: { data, id in recorder.save(data, for: id) },
            deleteBundle: { id in recorder.delete(id) },
            syncPeers: { _ in
                defer { peerSyncDone.signal() }
                return [MobilePeerSyncResult(deviceId: peerId, deviceName: "Mac", sent: 0, received: 0, error: "timed out")]
            },
            publishIdentities: { records in recorder.publish(records) }
        )

        let model = AppModel(
            dataDir: privateDir,
            sharedDir: sharedDir,
            publishesAutoFill: true,
            syncHooks: hooks
        )
        let unlocked = await model.unlock(passphrase: Self.passphrase)
        XCTAssertTrue(unlocked)

        let finishedPeers = await Self.waitForSemaphore(peerSyncDone)
        XCTAssertTrue(finishedPeers)
        try await waitUntil { !model.isSyncing }

        XCTAssertEqual(model.peerSync.count, 1)
        XCTAssertEqual(model.syncStatus?.devicesTried, 1)
        XCTAssertEqual(model.syncStatus?.devicesReached, 0)
        XCTAssertEqual(recorder.saveCount, 1, "unchanged local vault should not rewrite its Keychain bundle twice")
        XCTAssertEqual(recorder.publishCount, 1, "unchanged identities should not republish twice")
        XCTAssertNotNil(recorder.bundle(for: vaultId))
        model.lock(animated: false)
    }

    @MainActor
    func testLocalRefreshDuringActiveRemoteSyncDoesNotCancelRemoteSync() async throws {
        let vaultId = try seedVaultWithLogin()
        let recorder = SyncHookRecorder()
        let firstSaveStarted = DispatchSemaphore(value: 0)
        let releaseFirstSave = DispatchSemaphore(value: 0)
        let firstSaveReleased = OSAllocatedUnfairLock(initialState: false)
        let peerSyncCalls = OSAllocatedUnfairLock(initialState: 0)
        defer { releaseFirstSave.signal() }

        let peerId = String(repeating: "ef", count: 32)
        let hooks = AutoFillSyncHooks(
            saveBundle: { data, id in
                let isFirst = recorder.save(data, for: id) == 1
                if isFirst {
                    firstSaveStarted.signal()
                    let waited = releaseFirstSave.wait(timeout: .now() + 10)
                    firstSaveReleased.withLock { $0 = (waited == .success) }
                }
            },
            deleteBundle: { id in recorder.delete(id) },
            syncPeers: { _ in
                peerSyncCalls.withLock { $0 += 1 }
                return [MobilePeerSyncResult(deviceId: peerId, deviceName: "Mac", sent: 1, received: 0, error: nil)]
            },
            publishIdentities: { records in recorder.publish(records) }
        )

        let model = AppModel(
            dataDir: privateDir,
            sharedDir: sharedDir,
            publishesAutoFill: true,
            syncHooks: hooks
        )
        let unlocked = await model.unlock(passphrase: Self.passphrase)
        XCTAssertTrue(unlocked)

        let enteredFirstPhase = await Self.waitForSemaphore(firstSaveStarted)
        XCTAssertTrue(enteredFirstPhase, "unlock should enter the initial publish phase of the remote sync")

        // Scheduling a local-only edit refresh while Phase 1 is in flight must not
        // cancel the active remote sync or drop its subsequent peer sync phase.
        model.scheduleAutofillRefresh(vault: vaultId)
        releaseFirstSave.signal()

        try await waitUntil { model.peerSync.count == 1 }
        XCTAssertTrue(firstSaveReleased.withLock { $0 })
        XCTAssertEqual(peerSyncCalls.withLock { $0 }, 1)
        XCTAssertEqual(model.syncStatus?.devicesReached, 1)

        // The queued local refresh then runs cleanly once the active remote sync completes.
        try await waitUntil { recorder.saveCount >= 2 && !model.isSyncing }
        XCTAssertEqual(recorder.saveCount, 2)
        XCTAssertEqual(peerSyncCalls.withLock { $0 }, 1, "follow-up local refresh must not re-run peer sync")
        model.lock(animated: false)
    }

    // MARK: Helpers

    nonisolated private static func waitForSemaphore(
        _ semaphore: DispatchSemaphore,
        seconds: TimeInterval = 10
    ) async -> Bool {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: semaphore.wait(timeout: .now() + seconds) == .success)
            }
        }
    }

    private func seedVaultWithLogin() throws -> String {
        let session = try MobileSession.setupSplit(
            privateDir: privateDir.path(percentEncoded: false),
            sharedDir: sharedDir.path(percentEncoded: false),
            passphrase: Self.passphrase,
            deviceName: "Test iPhone"
        )
        defer { session.lock() }
        let vaultId = try session.createVault(name: "personal").vault.id
        _ = try session.createItem(
            vault: vaultId,
            kind: "login",
            name: "Example",
            fields: [
                MobileFieldInput(name: "username", value: "octo", kind: nil),
                MobileFieldInput(name: "password", value: "hunter2-hunter2", kind: nil),
                MobileFieldInput(name: "url", value: "https://example.com/login", kind: nil),
            ],
            favorite: false,
            tags: []
        )
        return vaultId
    }

    @MainActor
    private func waitUntil(timeout: Duration = .seconds(5), _ condition: @MainActor () -> Bool) async throws {
        let deadline = ContinuousClock.now + timeout
        while !condition() {
            if ContinuousClock.now >= deadline {
                XCTFail("timed out waiting for condition")
                return
            }
            try await Task.sleep(for: .milliseconds(10))
        }
    }
}

private final class SyncHookRecorder: Sendable {
    private struct State {
        var bundles: [String: Data] = [:]
        var saveCount = 0
        var published: [[CredentialRecord]] = []
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    @discardableResult
    func save(_ data: Data, for vaultId: String) -> Int {
        state.withLock {
            $0.bundles[vaultId] = data
            $0.saveCount += 1
            return $0.saveCount
        }
    }

    func delete(_ vaultId: String) {
        state.withLock { $0.bundles.removeValue(forKey: vaultId) }
    }

    func publish(_ records: [CredentialRecord]) {
        state.withLock { $0.published.append(records) }
    }

    func bundle(for vaultId: String) -> Data? {
        state.withLock { $0.bundles[vaultId] }
    }

    var saveCount: Int {
        state.withLock { $0.saveCount }
    }

    var publishCount: Int {
        state.withLock { $0.published.count }
    }

    var lastPublished: [CredentialRecord] {
        state.withLock { $0.published.last ?? [] }
    }
}
