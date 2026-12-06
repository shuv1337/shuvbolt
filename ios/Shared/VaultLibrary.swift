import Foundation
import LocalAuthentication

/// A vault on this phone: the pack in the App Group container, its keys in
/// the Keychain, and this record (no secrets) beside the packs.
struct VaultRecord: Codable, Identifiable, Equatable, Sendable {
    /// 64 hex digits; the pack's directory under `vaults/`.
    var id: String
    /// The export's file name, which the desktop names after the vault.
    var label: String
    var generation: UInt64
    var itemCount: UInt64
    var expiresUnix: UInt64
    var importedUnix: UInt64
    /// Pack file under `vaults/<id>/`; nil for records saved before this field existed.
    var packFile: String? = nil
    /// Keychain account holding this generation's viewer key bundle; nil for
    /// records saved before staged Keychain commits existed.
    var bundleAccount: String? = nil
    /// Lowercase BLAKE3 hex hash of the checkpoint pack (ETag for incremental sync).
    var packHash: String? = nil
    /// Last successful Tailscale sync timestamp (Unix seconds).
    var lastSyncedUnix: UInt64? = nil
    /// Display name of the host that served the last successful sync.
    var lastSyncedHost: String? = nil
    /// Highest pack generation accepted per normalized sync server URL.
    /// Each desktop maintains an independent local pack counter, so anti-rollback
    /// is enforced monotonically per `(vault, serverURL)`.
    var hostGenerations: [String: UInt64]? = nil

    var effectiveBundleAccount: String {
        bundleAccount ?? Keychain.legacyBundleAccount(id)
    }

    var expires: Date { Date(timeIntervalSince1970: TimeInterval(expiresUnix)) }

    func isExpired(at now: Date = .now) -> Bool {
        UInt64(now.timeIntervalSince1970) >= expiresUnix
    }
}

/// An unlocked vault: its record and the viewer open on its pack.
struct OpenVault: Sendable {
    let record: VaultRecord
    let handle: ViewerHandle
}

/// Where the app and the AutoFill extension find vaults, and the one way
/// either opens them.
enum VaultLibrary {
    /// From Info.plist (`DeadboltAppGroup`, `group.$(DEADBOLT_BUNDLE_ID)`).
    static var appGroup: String {
        Bundle.main.object(forInfoDictionaryKey: "DeadboltAppGroup") as? String ?? "group.dev.shuv.shuvbolt.ios"
    }

    /// The App Group container, which the extension shares; the app's own
    /// Application Support when the group isn't provisioned (a build signed
    /// without it), where the extension can't follow.
    static var root: URL {
        if let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) {
            return group
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Shuvbolt", isDirectory: true)
    }

    static var vaultsDir: URL { root.appendingPathComponent("vaults", isDirectory: true) }
    private static var recordsFile: URL { root.appendingPathComponent("vaults.json") }

    static func records() -> [VaultRecord] {
        guard let data = try? Data(contentsOf: recordsFile),
              let records = try? JSONDecoder().decode([VaultRecord].self, from: data)
        else { return [] }
        return records.sorted { $0.label.localizedStandardCompare($1.label) == .orderedAscending }
    }

    static func save(_ records: [VaultRecord]) throws {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(records)
        try data.write(to: recordsFile, options: [.atomic, .completeFileProtection])
    }

    static var now: UInt64 { UInt64(Date().timeIntervalSince1970) }

    struct BundleStore {
        let write: (Data, String) throws -> Void
        let delete: (String) throws -> Void

        static var keychain: BundleStore {
            BundleStore(
                write: { try Keychain.setBundle($0, account: $1) },
                delete: { try Keychain.deleteBundle(account: $0) }
            )
        }
    }

    /// Opens a desktop export (`shuvbolt mobile export --to <phone key>`)
    /// with this phone's key: installs the validated pack without disturbing
    /// older packs, stages the biometric Keychain bundle under a fresh account,
    /// commits `vaults.json`, and prunes superseded packs and the previous
    /// Keychain account only after commit.
    static func importExport(_ data: Data, label: String) throws -> VaultRecord {
        guard let secret = try Keychain.phoneKey() else {
            throw LibraryError.noPhoneKey
        }
        try FileManager.default.createDirectory(at: vaultsDir, withIntermediateDirectories: true)
        let existing = records()
        let imported = try deadboltImport(
            vaultsDir: vaultsDir.path, export: data, phoneSecretBytes: secret, nowUnix: now
        )
        return try commitImport(imported, label: label, existing: existing)
    }

    enum SyncRollbackCheck: Equatable, Sendable {
        case accept
        case reject(reason: String)
    }

    /// Per-host monotonic anti-rollback guard for synced `DBMX` exports.
    ///
    /// Each desktop maintains its own independent local pack generation counter,
    /// so generation monotonicity is enforced per `(vault, serverURL)` rather
    /// than globally across failover hosts.
    static func checkAntiRollback(
        previous: VaultRecord?,
        serverURL: String,
        importedGeneration: UInt64,
        importedExpiresUnix: UInt64,
        host: String? = nil
    ) -> SyncRollbackCheck {
        guard let previous,
              let recorded = previous.hostGenerations?[serverURL]
        else { return .accept }
        if importedGeneration < recorded {
            return .reject(
                reason: "Refused older pack generation \(importedGeneration) (this phone already accepted \(recorded) from this host). Remove and re-add the vault in Settings if you reset your computer's vault."
            )
        }
        if importedGeneration == recorded,
           let host,
           previous.lastSyncedHost == host,
           previous.generation == recorded,
           importedExpiresUnix < previous.expiresUnix {
            return .reject(
                reason: "Refused older key expiry for pack generation \(importedGeneration). Remove and re-add the vault in Settings if you reset your computer's vault."
            )
        }
        return .accept
    }

    /// Opens a synced `DBMX` export from a Tailscale host, verifying that the
    /// decrypted vault matches `expectedVaultID` and enforcing per-host
    /// anti-rollback before committing the new Keychain bundle and record.
    /// Returns both the committed record and the in-memory bundle so an already
    /// unlocked session can refresh immediately without a second Face ID prompt.
    static func importSyncedExport(
        _ data: Data,
        expectedVaultID: String,
        label: String,
        packHash: String?,
        host: String,
        serverURL: String,
        phoneSecret: Data? = nil,
        nowUnix: UInt64 = Self.now
    ) throws -> (record: VaultRecord, bundle: Data) {
        let secret: Data
        if let provided = phoneSecret {
            secret = provided
        } else if let stored = try Keychain.phoneKey() {
            secret = stored
        } else {
            throw LibraryError.noPhoneKey
        }
        try FileManager.default.createDirectory(at: vaultsDir, withIntermediateDirectories: true)
        let existing = records()
        let imported = try deadboltImport(
            vaultsDir: vaultsDir.path, export: data, phoneSecretBytes: secret, nowUnix: nowUnix
        )
        let record = try commitSyncedImport(
            imported,
            expectedVaultID: expectedVaultID,
            label: label,
            packHash: packHash,
            host: host,
            serverURL: serverURL,
            vaultsDir: vaultsDir,
            existing: existing,
            nowUnix: nowUnix
        )
        return (record, imported.bundle)
    }

    /// Validates `expectedVaultID` and per-host anti-rollback for a staged
    /// synced import, cleaning up the staged pack file on any rejection before
    /// committing via `commitImport`.
    static func commitSyncedImport(
        _ imported: ImportedVault,
        expectedVaultID: String,
        label: String,
        packHash: String?,
        host: String,
        serverURL: String,
        vaultsDir: URL = Self.vaultsDir,
        existing: [VaultRecord],
        nowUnix: UInt64 = Self.now,
        newAccount: String? = nil,
        bundleStore: BundleStore = .keychain,
        saveRecords: ([VaultRecord]) throws -> Void = { try Self.save($0) },
        prunePacks: (String, String, String) throws -> Void = {
            try pruneVaultPacks(vaultsDir: $0, vaultId: $1, keepPackFile: $2)
        }
    ) throws -> VaultRecord {
        let removeStagedIfUnused = {
            let matchingExisting = existing.first { $0.id == imported.vaultId }
            if matchingExisting?.packFile != imported.packFile {
                let stagedPack = vaultsDir
                    .appendingPathComponent(imported.vaultId, isDirectory: true)
                    .appendingPathComponent(imported.packFile)
                try? FileManager.default.removeItem(at: stagedPack)
            }
        }

        guard imported.vaultId == expectedVaultID else {
            removeStagedIfUnused()
            throw LibraryError.vaultMismatch(expected: expectedVaultID, actual: imported.vaultId)
        }

        let previous = existing.first { $0.id == imported.vaultId }
        if case let .reject(reason) = checkAntiRollback(
            previous: previous,
            serverURL: serverURL,
            importedGeneration: imported.generation,
            importedExpiresUnix: imported.expiresUnix,
            host: host
        ) {
            removeStagedIfUnused()
            throw LibraryError.rollbackRejected(reason)
        }

        return try commitImport(
            imported,
            label: label,
            vaultsDir: vaultsDir,
            existing: existing,
            nowUnix: nowUnix,
            newAccount: newAccount,
            packHash: packHash,
            lastSyncedUnix: nowUnix,
            lastSyncedHost: host,
            serverURL: serverURL,
            bundleStore: bundleStore,
            saveRecords: saveRecords,
            prunePacks: prunePacks
        )
    }

    /// Records a `304 Not Modified` (or unchanged cached blob) sync check
    /// without touching the Keychain.
    @discardableResult
    static func markSynced(
        vaultID: String,
        packHash: String?,
        host: String,
        serverURL: String? = nil,
        generation: UInt64? = nil,
        nowUnix: UInt64 = Self.now
    ) throws -> VaultRecord? {
        var all = records()
        guard let idx = all.firstIndex(where: { $0.id == vaultID }) else { return nil }
        all[idx].lastSyncedUnix = nowUnix
        all[idx].lastSyncedHost = host
        if let packHash, !packHash.isEmpty {
            all[idx].packHash = packHash
        }
        if let serverURL, let generation {
            var map = all[idx].hostGenerations ?? [:]
            map[serverURL] = max(map[serverURL] ?? 0, generation)
            all[idx].hostGenerations = map
        }
        try save(all)
        return all[idx]
    }

    /// Commits a staged pack import without mutating the previous Keychain
    /// account or `vaults.json` until the new Keychain entry is written.
    static func commitImport(
        _ imported: ImportedVault,
        label: String,
        vaultsDir: URL = Self.vaultsDir,
        existing: [VaultRecord],
        nowUnix: UInt64 = Self.now,
        newAccount: String? = nil,
        packHash: String? = nil,
        lastSyncedUnix: UInt64? = nil,
        lastSyncedHost: String? = nil,
        serverURL: String? = nil,
        bundleStore: BundleStore = .keychain,
        saveRecords: ([VaultRecord]) throws -> Void = { try Self.save($0) },
        prunePacks: (String, String, String) throws -> Void = {
            try pruneVaultPacks(vaultsDir: $0, vaultId: $1, keepPackFile: $2)
        }
    ) throws -> VaultRecord {
        let previousRecord = existing.first { $0.id == imported.vaultId }
        let isNewPackFile = previousRecord?.packFile != imported.packFile
        let newPackURL = vaultsDir
            .appendingPathComponent(imported.vaultId, isDirectory: true)
            .appendingPathComponent(imported.packFile)
        let account = newAccount ?? "bundle-\(imported.vaultId)-\(UUID().uuidString.lowercased())"

        do {
            try bundleStore.write(imported.bundle, account)
        } catch {
            if isNewPackFile { try? FileManager.default.removeItem(at: newPackURL) }
            throw error
        }

        var mergedHostGenerations = previousRecord?.hostGenerations
        if let serverURL {
            var map = mergedHostGenerations ?? [:]
            map[serverURL] = max(map[serverURL] ?? 0, imported.generation)
            mergedHostGenerations = map
        }

        let record = VaultRecord(
            id: imported.vaultId,
            label: label,
            generation: imported.generation,
            itemCount: imported.itemCount,
            expiresUnix: imported.expiresUnix,
            importedUnix: nowUnix,
            packFile: imported.packFile,
            bundleAccount: account,
            packHash: packHash ?? previousRecord?.packHash,
            lastSyncedUnix: lastSyncedUnix ?? previousRecord?.lastSyncedUnix,
            lastSyncedHost: lastSyncedHost ?? previousRecord?.lastSyncedHost,
            hostGenerations: mergedHostGenerations
        )
        var all = existing.filter { $0.id != record.id }
        all.append(record)
        do {
            try saveRecords(all)
        } catch {
            try? bundleStore.delete(account)
            if isNewPackFile { try? FileManager.default.removeItem(at: newPackURL) }
            throw error
        }

        try? prunePacks(vaultsDir.path, imported.vaultId, imported.packFile)
        if let previous = previousRecord, previous.effectiveBundleAccount != account {
            try? bundleStore.delete(previous.effectiveBundleAccount)
        }
        return record
    }

    static func remove(_ record: VaultRecord) throws {
        try Keychain.deleteBundle(account: record.effectiveBundleAccount)
        try? FileManager.default.removeItem(at: vaultsDir.appendingPathComponent(record.id))
        try save(records().filter { $0.id != record.id })
    }

    /// Asks for Face ID or Touch ID once, then opens every vault whose keys
    /// it releases. A vault that fails to open is reported, not fatal.
    static func unlock(reason: String) async throws -> (open: [OpenVault], failed: [(VaultRecord, Error)]) {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &policyError) else {
            throw LibraryError.noBiometrics(policyError?.localizedDescription)
        }
        try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        var open: [OpenVault] = []
        var failed: [(VaultRecord, Error)] = []
        for record in records() {
            do {
                guard let bundle = try Keychain.bundle(account: record.effectiveBundleAccount, context: context) else {
                    throw LibraryError.keysMissing
                }
                let dir = vaultsDir.appendingPathComponent(record.id).path
                open.append(OpenVault(record: record, handle: try ViewerHandle.open(vaultDir: dir, bundle: bundle, nowUnix: now)))
            } catch {
                failed.append((record, error))
            }
        }
        context.invalidate()
        return (open, failed)
    }
}

/// The FFI's import, under a name that doesn't shadow the library's own.
private func deadboltImport(vaultsDir: String, export: Data, phoneSecretBytes: Data, nowUnix: UInt64) throws -> ImportedVault {
    try importExport(vaultsDir: vaultsDir, export: export, phoneSecretBytes: phoneSecretBytes, nowUnix: nowUnix)
}

enum LibraryError: LocalizedError, Equatable {
    case noPhoneKey
    case noBiometrics(String?)
    case keysMissing
    case rollbackRejected(String)
    case vaultMismatch(expected: String, actual: String)

    var errorDescription: String? {
        switch self {
        case .noPhoneKey:
            return "This phone has no key yet. Open Shuvbolt to make one."
        case let .noBiometrics(why):
            return "Shuvbolt unlocks with Face ID or Touch ID. Set one up in Settings." + (why.map { " (\($0))" } ?? "")
        case .keysMissing:
            return "This vault's keys are gone from the Keychain. Export it from your computer again."
        case let .rollbackRejected(reason):
            return reason
        case let .vaultMismatch(expected, actual):
            return "Server returned vault \(actual.prefix(8)) instead of requested vault \(expected.prefix(8))."
        }
    }
}

extension ViewerError {
    /// What to tell the person, in the app's words.
    var advice: String {
        switch self {
        case .Expired:
            return "These keys expired. Export the vault from your computer again."
        case .WrongKey:
            return "This export was sealed to another phone's key, or it was altered."
        case .PackNotFound:
            return "The vault's data is missing. Export it from your computer again."
        default:
            return localizedDescription
        }
    }
}
