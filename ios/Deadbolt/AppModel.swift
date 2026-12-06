import Foundation
import Observation
import SwiftUI
import UniformTypeIdentifiers

/// One row of the list: an item and the vault it came from.
struct Entry: Identifiable, Hashable, Sendable {
    let vault: VaultRecord
    let hit: ViewerHit

    var id: String { Identities.recordID(vault: vault.id, item: hit.itemId) }
    var isPasskey: Bool { hit.passkeyRpId != nil }

    /// What the search field matches: title, username, sites, relying party.
    func matches(_ query: String) -> Bool {
        let words = query.lowercased().split(whereSeparator: \.isWhitespace)
        guard !words.isEmpty else { return true }
        let text = ([hit.title, hit.username ?? "", hit.passkeyRpId ?? ""] + hit.urls)
            .joined(separator: " ").lowercased()
        return words.allSatisfy { text.contains($0) }
    }

    static func == (a: Entry, b: Entry) -> Bool { a.id == b.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

@MainActor
@Observable
final class AppModel {
    enum State: Equatable {
        /// No vault on this phone yet.
        case empty
        case locked
        case unlocked
    }

    private(set) var state: State = .empty
    private(set) var records: [VaultRecord] = []
    private(set) var entries: [Entry] = []
    private(set) var phoneKey: PhoneKey?
    private(set) var syncAuthKey: SyncAuthKey?
    private(set) var syncServers: [SyncServer] = []
    private(set) var syncing = false
    var syncError: String?
    private var open: [OpenVault] = []
    private var lastAutoSyncAt: Date?
    var message: String?
    var busy = false

    private static let foregroundSyncThrottle: TimeInterval = 60

    var pairingToken: String? {
        guard let phone = phoneKey, let auth = syncAuthKey else { return nil }
        return SyncAuthKey.pairingToken(phoneKey: phone.text, authKey: auth.authKeyText)
    }

    init() {
        reload()
    }

    func reload() {
        records = VaultLibrary.records()
        syncServers = SyncConfig.load()
        if records.isEmpty {
            lock()
            state = .empty
        } else if state == .empty {
            state = .locked
        }
        do {
            phoneKey = try Self.loadPhoneKey()
            syncAuthKey = try SyncAuthKey.loadOrCreate()
        } catch {
            message = error.localizedDescription
        }
    }

    /// This phone's key, made on first launch.
    private static func loadPhoneKey() throws -> PhoneKey {
        if let secret = try Keychain.phoneKey() {
            return try phoneKeyRestore(secret: secret)
        }
        let key = try phoneKeyNew()
        try Keychain.setPhoneKey(key.secret)
        return key
    }

    func handle(for entry: Entry) -> ViewerHandle? {
        open.first { $0.record.id == entry.vault.id }?.handle
    }

    func unlock() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let (open, failed) = try await VaultLibrary.unlock(reason: "Unlock your vaults")
            self.open = open
            rebuildEntries()
            state = .unlocked
            if let (record, error) = failed.first {
                message = "\(record.label): \(Self.describe(error))"
            }
            await Identities.publish(open)
        } catch {
            message = Self.describe(error)
        }
    }

    func lock() {
        open = []
        entries = []
        if state == .unlocked { state = .locked }
    }

    @discardableResult
    func addSyncServer(input: String) throws -> SyncServer {
        let parsed = try SyncConfig.parse(input)
        let result = SyncConfig.upsert(parsed, into: syncServers)
        try SyncConfig.save(result.servers)
        syncServers = result.servers
        syncError = nil
        return result.server
    }

    func removeSyncServer(_ server: SyncServer) {
        let updated = SyncConfig.remove(id: server.id, from: syncServers)
        do {
            try SyncConfig.save(updated)
            syncServers = updated
        } catch {
            message = error.localizedDescription
        }
    }

    /// Pulls updated vaults from configured Tailscale Serve hosts in failover
    /// order. When `silent` is true (foreground auto-sync), throttles to once
    /// every 60 seconds.
    func syncNow(silent: Bool) async {
        guard !syncing else { return }
        guard !syncServers.isEmpty, let authKey = syncAuthKey else { return }
        if silent, let last = lastAutoSyncAt, Date().timeIntervalSince(last) < Self.foregroundSyncThrottle {
            return
        }
        syncing = true
        defer { syncing = false }

        let client = SyncClient()
        let outcome = await client.syncAll(
            servers: syncServers,
            authKey: authKey,
            phoneSecret: phoneKey?.secret
        )
        syncServers = outcome.servers
        try? SyncConfig.save(outcome.servers)
        lastAutoSyncAt = Date()
        records = VaultLibrary.records()
        syncError = outcome.error

        if !outcome.updatedVaultIDs.isEmpty {
            if state == .unlocked {
                refreshOpenVaults(updatedBundles: outcome.updatedBundles)
                await Identities.publish(open)
            } else if state == .empty && !records.isEmpty {
                state = .locked
            }
        } else if state == .unlocked {
            // Refresh records on open vaults so "Synced just now via <host>" stays current.
            let byID = Dictionary(uniqueKeysWithValues: records.map { ($0.id, $0) })
            open = open.map { vault in
                OpenVault(record: byID[vault.record.id] ?? vault.record, handle: vault.handle)
            }
            rebuildEntries()
        }
    }

    private func refreshOpenVaults(updatedBundles: [String: Data]) {
        let byID = Dictionary(uniqueKeysWithValues: records.map { ($0.id, $0) })
        var refreshed: [OpenVault] = []
        var handledIDs: Set<String> = []
        let now = VaultLibrary.now

        for existing in open {
            let id = existing.record.id
            guard let record = byID[id] else { continue }
            if let bundle = updatedBundles[id] {
                let dir = VaultLibrary.vaultsDir.appendingPathComponent(id).path
                if let handle = try? ViewerHandle.open(vaultDir: dir, bundle: bundle, nowUnix: now) {
                    refreshed.append(OpenVault(record: record, handle: handle))
                    handledIDs.insert(id)
                    continue
                }
            }
            refreshed.append(OpenVault(record: record, handle: existing.handle))
            handledIDs.insert(id)
        }
        for (id, bundle) in updatedBundles where !handledIDs.contains(id) {
            guard let record = byID[id] else { continue }
            let dir = VaultLibrary.vaultsDir.appendingPathComponent(id).path
            if let handle = try? ViewerHandle.open(vaultDir: dir, bundle: bundle, nowUnix: now) {
                refreshed.append(OpenVault(record: record, handle: handle))
            }
        }
        open = refreshed
        rebuildEntries()
    }

    private func rebuildEntries() {
        entries = open.flatMap { vault in
            ((try? vault.handle.list()) ?? []).map { Entry(vault: vault.record, hit: $0) }
        }
        .sorted { $0.hit.title.localizedStandardCompare($1.hit.title) == .orderedAscending }
    }

    /// Imports a `.dbmobile` file the desktop wrote for this phone.
    func importFile(_ url: URL) async {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: url)
            let label = url.deletingPathExtension().lastPathComponent
            let record = try VaultLibrary.importExport(data, label: label)
            // An export waiting in this app's Documents (or AirDrop's inbox
            // there) is done with: only this phone could open it anyway.
            if waitingExports().contains(url) { try? FileManager.default.removeItem(at: url) }
            message = "Added \(record.label). Unlock to see it."
            lock()
            state = .locked
            reload()
        } catch {
            message = Self.describe(error)
        }
    }

    /// Exports waiting in Documents (Files → On My iPhone → Shuvbolt, or an
    /// AirDrop's inbox).
    func waitingExports() -> [URL] {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return [docs, docs.appendingPathComponent("Inbox")].flatMap { dir in
            ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
                .filter { $0.pathExtension == "dbmobile" }
        }
    }

    func remove(_ record: VaultRecord) async {
        do {
            try VaultLibrary.remove(record)
            await Identities.clear()
            lock()
            reload()
        } catch {
            message = Self.describe(error)
        }
    }

    static func describe(_ error: Error) -> String {
        if let error = error as? ViewerError { return error.advice }
        return error.localizedDescription
    }
}

extension UTType {
    /// A Shuvbolt mobile export (`shuvbolt mobile export`).
    static let deadboltExport = UTType(exportedAs: "dev.shuv.shuvbolt.mobile-export")
}
