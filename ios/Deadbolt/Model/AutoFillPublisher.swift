import Foundation

struct RefreshOutcome: Sendable {
    var status: SyncStatus
    var records: [CredentialRecord]
    /// False when any vault failed. Replacing iOS's identities from a partial
    /// list would wipe QuickType suggestions over a transient error.
    var complete: Bool
}

struct PeerSyncOutcome: Sendable {
    var outcome: RefreshOutcome
    var peers: [MobilePeerSyncResult]?
    /// True when peer frames or vault changes triggered a follow-up `refresh(...)`.
    var refreshed: Bool
    /// Outbox items drained during the post-peer refresh itself.
    var newlyDrained: UInt32
    /// Frames received from peers or pulled during the post-peer refresh itself.
    var newlyPulled: UInt32
}

/// Injectable side effects for `AppModel.syncNow` and `AutoFillPublisher`:
/// production uses the shared Keychain, `ASCredentialIdentityStore`, and
/// `session.syncPeers()`; tests supply in-memory fakes.
struct AutoFillSyncHooks: Sendable {
    var saveBundle: @Sendable (Data, String) throws -> Void
    var deleteBundle: @Sendable (String) throws -> Void
    var syncPeers: @Sendable (MobileSession) throws -> [MobilePeerSyncResult]
    var publishIdentities: @Sendable ([CredentialRecord]) async throws -> Void

    static let live = AutoFillSyncHooks(
        saveBundle: { data, vaultId in
            try KeychainStore.save(
                data,
                account: KeychainStore.Account.viewerBundle(vaultId),
                scope: .shared
            )
        },
        deleteBundle: { vaultId in
            try KeychainStore.delete(
                account: KeychainStore.Account.viewerBundle(vaultId),
                scope: .shared
            )
        },
        syncPeers: { try $0.syncPeers() },
        publishIdentities: { try await CredentialStoreSync.publish($0) }
    )
}

/// Hands vaults to AutoFill: sync (when asked and a remote is set; the
/// caller syncs with other devices directly first), drain
/// the extension's outbox, repack `gen-<n>.pack`, store the fresh
/// `ViewerKeyBundle` in the shared Keychain, write the secret-free manifest,
/// and collect identities for `ASCredentialIdentityStore`.
/// Blocking: call it off the main actor.
enum AutoFillPublisher {
    /// `only` limits the sync and repack to those vaults (an edit touches one);
    /// nil does every vault. Identities always cover every vault. Without
    /// `storesBundles` (demo mode) the Keychain is left alone.
    static func refresh(
        session: MobileSession, vaults: [MobileVaultInfo], dataDir: URL, syncRemote: Bool, only: Set<String>? = nil,
        storesBundles: Bool = true, hooks: AutoFillSyncHooks = .live
    ) throws -> RefreshOutcome {
        let now = UInt64(Date().timeIntervalSince1970)
        let manifestURL = AppGroup.manifestURL(in: dataDir)
        var manifest = (try? VaultManifest.load(from: manifestURL)) ?? VaultManifest()
        var status = SyncStatus(
            finishedAt: Date(), drained: 0, rejected: 0, pulled: 0, pushed: 0,
            anomalies: [], failures: [], packExpiry: nil
        )
        var gone = Set(vaults.filter { !$0.isMember }.map(\.id))

        for vault in vaults where vault.isMember && (only?.contains(vault.id) ?? true) {
            if let error = vault.error {
                status.failures.append("\(vault.name): \(error)")
                continue
            }
            do {
                var repack: MobileRepackResult
                if syncRemote, vault.hasRemote {
                    let report = try session.syncAndRepack(vault: vault.id, nowUnix: 0)
                    status.drained += report.drainedOutbox
                    status.rejected += report.rejectedOutbox
                    status.pulled += report.pulled
                    status.pushed += report.pushed
                    status.anomalies += report.anomalies.map { "\(vault.name): \($0)" }
                    // Never sign new frames or repack after self-rollback; drop
                    // the vault from AutoFill consistently with Forbidden.
                    if report.selfRolledBack {
                        gone.insert(vault.id)
                        continue
                    }
                    if let built = report.repack {
                        repack = built
                    } else {
                        // No repack: this device was removed or the vault is parked,
                        // which repackForAutofill confirms with Forbidden.
                        let built = try session.repackForAutofill(vault: vault.id, nowUnix: 0)
                        status.drained += built.drainedOutbox
                        status.rejected += built.rejectedOutbox
                        repack = built
                    }
                } else {
                    let built = try session.repackForAutofill(vault: vault.id, nowUnix: 0)
                    status.drained += built.drainedOutbox
                    status.rejected += built.rejectedOutbox
                    repack = built
                }
                defer {
                    if !repack.bundle.isEmpty {
                        repack.bundle.resetBytes(in: 0..<repack.bundle.count)
                    }
                }
                if storesBundles {
                    try hooks.saveBundle(repack.bundle, vault.id)
                }
                manifest.upsert(
                    VaultManifest.Entry(
                        id: vault.id, name: vault.name,
                        path: VaultManifest.relativePath(of: repack.vaultDir, in: dataDir),
                        generation: repack.generation, itemCount: repack.itemCount,
                        expiresUnix: repack.expiresUnix, isDefault: vault.isDefault
                    ),
                    now: now
                )
            } catch MobileError.Locked {
                throw MobileError.Locked
            } catch let MobileError.Forbidden(message) {
                gone.insert(vault.id)
                status.anomalies.append("\(vault.name): \(message)")
            } catch {
                status.failures.append("\(vault.name): \(ErrorText.describe(error))")
            }
        }

        // Vaults this device lost or no longer holds take their bundles with them.
        let kept = Set(vaults.map(\.id)).subtracting(gone)
        for id in manifest.retain(ids: kept).union(gone) where storesBundles {
            try? hooks.deleteBundle(id)
        }
        try manifest.save(to: manifestURL)
        AppGroup.protectDirectoryRecursively(at: dataDir)

        let records = try session.listAutofillIdentities().flatMap(Self.records(for:))
        status.packExpiry = manifest.vaults.map(\.expiresUnix).min().map { Date(timeIntervalSince1970: TimeInterval($0)) }
        status.finishedAt = Date()
        return RefreshOutcome(status: status, records: records, complete: status.failures.isEmpty)
    }

    /// Runs the initial AutoFill refresh before `syncPeers()` dials other
    /// devices: when `syncRemote` is true, vaults with a remote run
    /// `syncAndRepack` first so remote rollback checks precede any outbox drain
    /// or repack, while local-only vaults run `repackForAutofill`.
    static func refreshInitial(
        session: MobileSession,
        vaults: [MobileVaultInfo],
        sharedDir: URL,
        privateDir: URL?,
        syncRemote: Bool,
        only: Set<String>? = nil,
        storesBundles: Bool = true,
        hooks: AutoFillSyncHooks = .live
    ) throws -> RefreshOutcome {
        var outcome = try refresh(
            session: session, vaults: vaults, dataDir: sharedDir, syncRemote: syncRemote,
            only: only, storesBundles: storesBundles, hooks: hooks
        )
        protectPrivateDir(privateDir, sharedDir: sharedDir)
        outcome.status.usedRemote = syncRemote && vaults.contains {
            $0.isMember && $0.hasRemote && (only?.contains($0.id) ?? true)
        }
        return outcome
    }

    /// Runs direct peer sync (when `direct`) after the initial AutoFill publish.
    /// Re-runs `refresh(..., syncRemote: true)` only when peers delivered frames
    /// or the vault set changed, merging initial and peer counts.
    static func syncPeersAndRepack(
        session: MobileSession,
        vaults: [MobileVaultInfo],
        sharedDir: URL,
        privateDir: URL?,
        only: Set<String>?,
        direct: Bool,
        storesBundles: Bool,
        initial: RefreshOutcome,
        forceRefresh: Bool = false,
        hooks: AutoFillSyncHooks = .live
    ) throws -> PeerSyncOutcome {
        var peers: [MobilePeerSyncResult]?
        var peerError: String?
        if direct {
            do {
                peers = try hooks.syncPeers(session)
            } catch MobileError.Locked {
                throw MobileError.Locked
            } catch {
                // Only a problem when there was another device to reach.
                if ((try? session.networkStatus())?.knownPeers ?? 0) > 0 { peerError = ErrorText.describe(error) }
            }
        }
        // What peers sent can touch any vault, and add or rename one:
        // list them again and repack every one.
        let received = peers?.contains { $0.received > 0 } == true
        let peerPulled = peers?.reduce(0) { $0 + $1.received } ?? 0
        let peerPushed = peers?.reduce(0) { $0 + $1.sent } ?? 0
        let currentVaults = received ? ((try? session.listVaults()) ?? vaults) : vaults
        let needsRefresh = forceRefresh || received

        var result: RefreshOutcome
        let newlyDrained: UInt32
        let newlyPulled: UInt32
        if needsRefresh {
            result = try refresh(
                session: session, vaults: currentVaults, dataDir: sharedDir, syncRemote: true,
                only: received ? nil : only, storesBundles: storesBundles, hooks: hooks
            )
            protectPrivateDir(privateDir, sharedDir: sharedDir)
            newlyDrained = result.status.drained
            newlyPulled = result.status.pulled + peerPulled
            result.status.drained += initial.status.drained
            result.status.rejected += initial.status.rejected
            result.status.pulled += initial.status.pulled
            result.status.pushed += initial.status.pushed
            for anomaly in initial.status.anomalies where !result.status.anomalies.contains(anomaly) {
                result.status.anomalies.append(anomaly)
            }
            result.status.usedRemote = initial.status.usedRemote || currentVaults.contains {
                $0.isMember && $0.hasRemote && (received || (only?.contains($0.id) ?? true))
            }
        } else {
            result = initial
            result.status.finishedAt = Date()
            newlyDrained = 0
            newlyPulled = peerPulled
        }

        if let peers {
            result.status.pulled += peerPulled
            result.status.pushed += peerPushed
            result.status.devicesTried = peers.count
            result.status.devicesReached = peers.filter { $0.error == nil }.count
        }
        // After `complete` was decided: a missed device never holds
        // back AutoFill's identities.
        if let peerError { result.status.failures.append(String(localized: "Direct sync: \(peerError)")) }
        return PeerSyncOutcome(
            outcome: result, peers: peers, refreshed: needsRefresh,
            newlyDrained: newlyDrained, newlyPulled: newlyPulled
        )
    }

    private static func protectPrivateDir(_ privateDir: URL?, sharedDir: URL) {
        if let privateDir, privateDir.standardizedFileURL != sharedDir.standardizedFileURL {
            AppGroup.protectDirectoryRecursively(at: privateDir)
        }
    }

    /// The identities one item offers. A login gets one per domain Rust
    /// derives from its URLs (\`login_domains\`: each URL's site plus the sites
    /// sharing its credentials, so \`twitter.com\` also covers \`x.com\`): a
    /// password identity only when it has a password, and a one-time code
    /// when it has TOTP. A passkey gets one. Rust hands over names and ids
    /// only; no password, seed or key ever reaches Swift here.
    static func records(for identity: MobileAutofillIdentity) -> [CredentialRecord] {
        switch identity.kind {
        case "login":
            let user = identity.username ?? ""
            let label = user.isEmpty ? identity.title : user
            return identity.domains.flatMap { host -> [CredentialRecord] in
                var out: [CredentialRecord] = []
                if identity.hasPassword {
                    out.append(CredentialRecord(itemId: identity.itemId, kind: .password(host: host, user: user)))
                }
                if identity.hasTotp {
                    out.append(CredentialRecord(itemId: identity.itemId, kind: .oneTimeCode(host: host, label: label)))
                }
                return out
            }
        case "passkey":
            guard let rpId = identity.rpId, let credentialId = identity.credentialId,
                  let userHandle = identity.userHandle
            else { return [] }
            return [CredentialRecord(
                itemId: identity.itemId,
                kind: .passkey(rpId: rpId, userName: identity.username ?? identity.title,
                               credentialId: credentialId, userHandle: userHandle)
            )]
        default:
            return []
        }
    }
}