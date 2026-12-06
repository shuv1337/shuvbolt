import CryptoKit
import os
import XCTest

@testable import Shuvbolt

final class PasskeyTests: XCTestCase {
    func testAssertionVerifiesUnderThePasskeysPublicKey() throws {
        let key = P256.Signing.PrivateKey()
        // The desktop stores PKCS#8, base64url.
        let pkcs8 = Base64URL.encode(key.derRepresentation)
        let hash = Data(SHA256.hash(data: Data("clientDataJSON".utf8)))
        let assertion = try Passkey.assertion(
            pkcs8: pkcs8, credentialID: Base64URL.encode(Data([1, 2, 3])), userHandle: "dXNlcg",
            rpID: "example.com", clientDataHash: hash
        )
        let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: assertion.authenticatorData + hash))
        XCTAssertEqual(assertion.credentialID, Data([1, 2, 3]))
        XCTAssertEqual(assertion.userHandle, Data("user".utf8))

        let auth = assertion.authenticatorData
        XCTAssertEqual(auth.count, 37)
        XCTAssertEqual(auth.prefix(32), Data(SHA256.hash(data: Data("example.com".utf8))))
        // UP, UV, BE and BS; sign counter 0.
        XCTAssertEqual(auth[32], 0x1D)
        XCTAssertEqual(auth.suffix(4), Data([0, 0, 0, 0]))
    }

    func testAKeyThatIsNotP256IsRefused() {
        XCTAssertThrowsError(try Passkey.assertion(
            pkcs8: Base64URL.encode(Data("not a key".utf8)), credentialID: "AQ", userHandle: nil,
            rpID: "example.com", clientDataHash: Data(count: 32)
        ))
    }

    func testBase64URLRoundTripsWithoutPadding() {
        for count in 0..<8 {
            let data = Data((0..<count).map { UInt8(($0 * 37 + 250) & 0xff) })
            let text = Base64URL.encode(data)
            XCTAssertFalse(text.contains("=") || text.contains("+") || text.contains("/"))
            XCTAssertEqual(Base64URL.decode(text), data)
        }
        XCTAssertNil(Base64URL.decode("not base64!"))
    }
}

@MainActor
final class ListTests: XCTestCase {
    private func entry(_ title: String, user: String?, urls: [String] = [], rp: String? = nil) -> Entry {
        Entry(
            vault: VaultRecord(id: "v", label: "personal", generation: 1, itemCount: 1, expiresUnix: 0, importedUnix: 0),
            hit: ViewerHit(
                itemId: title, title: title, username: user, urls: urls, passkeyRpId: rp,
                passkeyCredentialId: nil, passkeyUserHandle: nil, hasPassword: rp == nil, hasTotp: false
            )
        )
    }

    func testSearchMatchesEveryWordAcrossTitleUserAndSites() {
        let github = entry("GitHub", user: "sam", urls: ["https://github.com/login"])
        XCTAssertTrue(github.matches(""))
        XCTAssertTrue(github.matches("git"))
        XCTAssertTrue(github.matches("SAM github"))
        XCTAssertTrue(github.matches("github.com"))
        XCTAssertFalse(github.matches("sam gitlab"))
        let passkey = entry("Example", user: nil, rp: "example.com")
        XCTAssertTrue(passkey.matches("example.com"))
        XCTAssertTrue(passkey.isPasskey)
    }

    func testCodesAreGroupedAsAuthenticatorsShowThem() {
        XCTAssertEqual(TotpRow.grouped("123456"), "123 456")
        XCTAssertEqual(TotpRow.grouped("12345678"), "1234 5678")
        XCTAssertEqual(TotpRow.grouped("1234567"), "1234567")
    }

    func testRecordIdentifiersReadBack() {
        let id = Identities.recordID(vault: "ab", item: "cd")
        XCTAssertEqual(Identities.parse(id)?.vault, "ab")
        XCTAssertEqual(Identities.parse(id)?.item, "cd")
        XCTAssertNil(Identities.parse("nocolon"))
        XCTAssertNil(Identities.parse(nil))
    }

    func testQuickTypePasswordMatchRequiresItemInSiteHitsWithPassword() {
        let login = ViewerHit(
            itemId: "item-1", title: "GitHub", username: "sam",
            urls: ["https://github.com"], passkeyRpId: nil,
            passkeyCredentialId: nil, passkeyUserHandle: nil,
            hasPassword: true, hasTotp: false
        )
        let noPassword = ViewerHit(
            itemId: "item-2", title: "GitHub", username: "sam",
            urls: ["https://github.com"], passkeyRpId: "github.com",
            passkeyCredentialId: "AQID", passkeyUserHandle: nil,
            hasPassword: false, hasTotp: false
        )
        XCTAssertEqual(Identities.matchPassword(item: "item-1", in: [login, noPassword])?.itemId, "item-1")
        XCTAssertNil(Identities.matchPassword(item: "item-stale", in: [login]))
        XCTAssertNil(Identities.matchPassword(item: "item-2", in: [login, noPassword]))
    }

    func testQuickTypePasskeyMatchRequiresSameRpAndCredentialId() {
        let cred = Data([1, 2, 3, 4])
        let hit = ViewerHit(
            itemId: "pk-1", title: "Example", username: "sam",
            urls: [], passkeyRpId: "example.com",
            passkeyCredentialId: Base64URL.encode(cred), passkeyUserHandle: nil,
            hasPassword: false, hasTotp: false
        )
        XCTAssertTrue(Identities.matchesPasskey(hit, rpID: "example.com", credentialID: cred))
        XCTAssertTrue(Identities.matchesPasskey(hit, rpID: "EXAMPLE.COM", credentialID: cred))
        XCTAssertFalse(Identities.matchesPasskey(hit, rpID: "other.com", credentialID: cred))
        XCTAssertFalse(Identities.matchesPasskey(hit, rpID: "example.com", credentialID: Data([9, 9])))
    }
}

final class ImportCommitTests: XCTestCase {
    private enum FakeError: Error {
        case keychainWriteFailed
        case recordSaveFailed
    }

    private let vaultID = String(repeating: "a", count: 64)
    private let oldPack = "gen-1-11111111.pack"
    private let newPack = "gen-2-22222222.pack"
    private let oldBundle = Data("old-bundle".utf8)
    private let newBundle = Data("new-bundle".utf8)

    private func makeTempVaultDir() throws -> (root: URL, vaultDir: URL) {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("shuvbolt-commit-test-\(UUID().uuidString)", isDirectory: true)
        let vaultDir = root.appendingPathComponent(vaultID, isDirectory: true)
        try FileManager.default.createDirectory(at: vaultDir, withIntermediateDirectories: true)
        try Data("pack-1".utf8).write(to: vaultDir.appendingPathComponent(oldPack))
        try Data("pack-2".utf8).write(to: vaultDir.appendingPathComponent(newPack))
        return (root, vaultDir)
    }

    private func stagedImport() -> ImportedVault {
        ImportedVault(
            vaultId: vaultID,
            packFile: newPack,
            generation: 2,
            itemCount: 12,
            expiresUnix: 2_000_000_000,
            bundle: newBundle
        )
    }

    func testRefreshKeychainWriteFailurePreservesPreviousVault() throws {
        let (root, vaultDir) = try makeTempVaultDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let oldAccount = "bundle-\(vaultID)-old"
        let oldRecord = VaultRecord(
            id: vaultID, label: "personal", generation: 1, itemCount: 5,
            expiresUnix: 1_900_000_000, importedUnix: 1_800_000_000,
            packFile: oldPack, bundleAccount: oldAccount
        )
        var keychain: [String: Data] = [oldAccount: oldBundle]
        var saved: [VaultRecord] = [oldRecord]
        var pruned = false

        let store = VaultLibrary.BundleStore(
            write: { _, _ in throw FakeError.keychainWriteFailed },
            delete: { keychain.removeValue(forKey: $0) }
        )

        XCTAssertThrowsError(try VaultLibrary.commitImport(
            stagedImport(),
            label: "personal",
            vaultsDir: root,
            existing: saved,
            nowUnix: 1_850_000_000,
            newAccount: "bundle-\(vaultID)-new",
            bundleStore: store,
            saveRecords: { saved = $0 },
            prunePacks: { _, _, _ in pruned = true }
        ))

        XCTAssertEqual(saved, [oldRecord])
        XCTAssertEqual(keychain, [oldAccount: oldBundle])
        XCTAssertFalse(pruned)
        XCTAssertTrue(FileManager.default.fileExists(atPath: vaultDir.appendingPathComponent(oldPack).path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: vaultDir.appendingPathComponent(newPack).path))
    }

    func testRefreshRecordSaveFailureCleansUpStagedKeychainAndPack() throws {
        let (root, vaultDir) = try makeTempVaultDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let oldAccount = "bundle-\(vaultID)-old"
        let oldRecord = VaultRecord(
            id: vaultID, label: "personal", generation: 1, itemCount: 5,
            expiresUnix: 1_900_000_000, importedUnix: 1_800_000_000,
            packFile: oldPack, bundleAccount: oldAccount
        )
        var keychain: [String: Data] = [oldAccount: oldBundle]
        let saved: [VaultRecord] = [oldRecord]
        var pruned = false

        let store = VaultLibrary.BundleStore(
            write: { keychain[$1] = $0 },
            delete: { keychain.removeValue(forKey: $0) }
        )

        XCTAssertThrowsError(try VaultLibrary.commitImport(
            stagedImport(),
            label: "personal",
            vaultsDir: root,
            existing: saved,
            nowUnix: 1_850_000_000,
            newAccount: "bundle-\(vaultID)-new",
            bundleStore: store,
            saveRecords: { _ in throw FakeError.recordSaveFailed },
            prunePacks: { _, _, _ in pruned = true }
        ))

        XCTAssertEqual(keychain, [oldAccount: oldBundle])
        XCTAssertFalse(pruned)
        XCTAssertTrue(FileManager.default.fileExists(atPath: vaultDir.appendingPathComponent(oldPack).path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: vaultDir.appendingPathComponent(newPack).path))
    }

    func testSuccessfulRefreshSwitchesBundleAccountAndPrunesOldState() throws {
        let (root, vaultDir) = try makeTempVaultDir()
        defer { try? FileManager.default.removeItem(at: root) }

        // Legacy record (bundleAccount == nil) resolves to Keychain.legacyBundleAccount.
        let legacyAccount = Keychain.legacyBundleAccount(vaultID)
        let oldRecord = VaultRecord(
            id: vaultID, label: "personal", generation: 1, itemCount: 5,
            expiresUnix: 1_900_000_000, importedUnix: 1_800_000_000,
            packFile: oldPack
        )
        var keychain: [String: Data] = [legacyAccount: oldBundle]
        var saved: [VaultRecord] = [oldRecord]
        var prunedKeep: String?

        let store = VaultLibrary.BundleStore(
            write: { keychain[$1] = $0 },
            delete: { keychain.removeValue(forKey: $0) }
        )

        let newAccount = "bundle-\(vaultID)-new"
        let committed = try VaultLibrary.commitImport(
            stagedImport(),
            label: "personal",
            vaultsDir: root,
            existing: saved,
            nowUnix: 1_850_000_000,
            newAccount: newAccount,
            bundleStore: store,
            saveRecords: { saved = $0 },
            prunePacks: { _, _, keep in
                prunedKeep = keep
                try FileManager.default.removeItem(at: vaultDir.appendingPathComponent(self.oldPack))
            }
        )

        XCTAssertEqual(committed.bundleAccount, newAccount)
        XCTAssertEqual(committed.effectiveBundleAccount, newAccount)
        XCTAssertEqual(committed.packFile, newPack)
        XCTAssertEqual(saved, [committed])
        XCTAssertEqual(keychain, [newAccount: newBundle])
        XCTAssertEqual(prunedKeep, newPack)
        XCTAssertFalse(FileManager.default.fileExists(atPath: vaultDir.appendingPathComponent(oldPack).path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: vaultDir.appendingPathComponent(newPack).path))
    }
}

final class SyncAuthTests: XCTestCase {
    /// Identical vector to Rust (`crates/cli/src/daemon/mobile/auth.rs`):
    /// seed `[0x42; 32]`, `GET /v1/vaults`, timestamp `1_700_000_000`,
    /// nonce `"0123456789abcdef0123456789abcdef"`.
    private let sharedAuthKey = "dbauth1efjprum3peosirjsilqv6lvlns3476t3njpngaexsyhangeb3mjeeim65m"
    private let sharedSig = "D0YUQIjse-9d0xNl5UOUl9EVb9Uul4qkITYI7b8rZMPwklJbGo9m9L7Hw2XAbiCMC4fGW0Ru_3wDJgGqlY3NAw"

    func testDbauth1MatchesRustTestVectorAndRejectsTampering() throws {
        let seed = Data(repeating: 0x42, count: 32)
        let key = try SyncAuthKey(rawRepresentation: seed)
        XCTAssertEqual(key.authKeyText.count, 65)
        XCTAssertEqual(key.authKeyText, sharedAuthKey)

        let parsed = try SyncAuthKey.parseAuthKey(sharedAuthKey)
        XCTAssertEqual(parsed, key.publicKeyData)
        XCTAssertEqual(try SyncAuthKey.parseAuthKey("  \(sharedAuthKey.uppercased())  "), key.publicKeyData)

        // Flip a character and confirm checksum rejects it.
        var chars = Array(sharedAuthKey)
        chars[10] = chars[10] == "a" ? "b" : "a"
        XCTAssertThrowsError(try SyncAuthKey.parseAuthKey(String(chars)))
        XCTAssertThrowsError(try SyncAuthKey.parseAuthKey("wrongprefix"))
    }

    func testCanonicalRequestSigningVerifiesWithCryptoKit() throws {
        let seed = Data(repeating: 0x42, count: 32)
        let key = try SyncAuthKey(rawRepresentation: seed)
        let nonce = "0123456789abcdef0123456789abcdef"
        let headers = try key.signRequest(
            method: "GET",
            path: "/v1/vaults",
            timestamp: 1_700_000_000,
            nonce: nonce
        )

        XCTAssertEqual(headers["X-Shuvbolt-Auth-Key"], sharedAuthKey)
        XCTAssertEqual(headers["X-Shuvbolt-Timestamp"], "1700000000")
        XCTAssertEqual(headers["X-Shuvbolt-Nonce"], nonce)
        XCTAssertEqual(headers["X-Shuvbolt-Signature"], sharedSig)

        let sigBytes = try XCTUnwrap(headers["X-Shuvbolt-Signature"].flatMap(Base64URL.decode))
        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: key.publicKeyData)
        let msg = SyncAuthKey.canonicalMessage(
            method: "GET", path: "/v1/vaults", timestamp: 1_700_000_000, nonce: nonce
        )
        XCTAssertTrue(pub.isValidSignature(sigBytes, for: msg))

        let wrongMsg = SyncAuthKey.canonicalMessage(
            method: "GET", path: "/v1/vaults", timestamp: 1_700_000_001, nonce: nonce
        )
        XCTAssertFalse(pub.isValidSignature(sigBytes, for: wrongMsg))
    }
}

final class SyncConfigTests: XCTestCase {
    func testParsesSyncPayloadAndHttpsURLsStrictly() throws {
        let json = Data(#"{"v":1,"name":"shuvdev","url":"https://shuvdev.tail1234.ts.net/"}"#.utf8)
        let payload = "shuvbolt-sync:v1:" + Base64URL.encode(json)
        let parsed = try SyncConfig.parse(payload)
        XCTAssertEqual(parsed.name, "shuvdev")
        XCTAssertEqual(parsed.url, "https://shuvdev.tail1234.ts.net")

        let plain = try SyncConfig.parse("https://SHUVBOT.tail1234.ts.net/sync/")
        XCTAssertEqual(plain.name, "shuvbot")
        XCTAssertEqual(plain.url, "https://shuvbot.tail1234.ts.net/sync")

        for invalid in [
            "",
            "http://shuvdev.tail1234.ts.net",
            "https://user:pass@shuvdev.tail1234.ts.net",
            "https://shuvdev.tail1234.ts.net?foo=1",
            "https://shuvdev.tail1234.ts.net#frag",
            "https://",
            "shuvbolt-sync:v1:not-valid-json",
        ] {
            XCTAssertThrowsError(try SyncConfig.parse(invalid), "should reject \(invalid)")
        }
    }

    func testUpsertDeduplicatesByNormalizedURL() throws {
        let first = try SyncConfig.parse("https://shuvdev.tail1234.ts.net/")
        let r1 = SyncConfig.upsert(first, into: [], nowUnix: 100)
        XCTAssertEqual(r1.servers.count, 1)

        let renamed = ParsedSyncServer(name: "Shuvdev Primary", url: "https://shuvdev.tail1234.ts.net")
        let r2 = SyncConfig.upsert(renamed, into: r1.servers, nowUnix: 200)
        XCTAssertEqual(r2.servers.count, 1)
        XCTAssertEqual(r2.servers[0].name, "Shuvdev Primary")
    }
}

final class SyncClientTests: XCTestCase {
    private let vaultID = String(repeating: "a", count: 64)
    private let packHash = String(repeating: "b", count: 64)

    private struct FakeState: Sendable {
        var records: [VaultRecord] = []
        var importCalls = 0
        var markSyncedCalls = 0
        var requestedHosts: [String] = []
    }

    func testFailoverFromUnreachableServerToSecondServer() async throws {
        let authKey = try SyncAuthKey(rawRepresentation: Data(repeating: 0x09, count: 32))
        let s1 = SyncServer(id: UUID(), name: "shuvdev", url: "https://shuvdev.tail.ts.net", addedUnix: 1)
        let s2 = SyncServer(id: UUID(), name: "shuvbot", url: "https://shuvbot.tail.ts.net", addedUnix: 2)
        let state = OSAllocatedUnfairLock(initialState: FakeState())
        let vaultID = self.vaultID
        let packHash = self.packHash

        let transport: SyncClient.HTTPTransport = { request in
            let url = request.url!
            let host = url.host ?? ""
            state.withLock { $0.requestedHosts.append(host) }
            if host == "shuvdev.tail.ts.net" {
                throw URLError(.cannotConnectToHost)
            }
            if url.path == "/v1/vaults" {
                let body = Data(#"{"vaults":[{"id":"\#(vaultID)","name":"personal","generation":1,"pack_hash":"\#(packHash)","expires_unix":2000000000,"cached":true}]}"#.utf8)
                return (body, HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!)
            }
            return (
                Data("DBMX-stub".utf8),
                HTTPURLResponse(
                    url: url, statusCode: 200, httpVersion: "HTTP/1.1",
                    headerFields: ["ETag": "\"\(packHash)\"", "X-Shuvbolt-Vault-Name": "personal"]
                )!
            )
        }

        let bridge = SyncClient.VaultBridge(
            loadRecords: { state.withLock { $0.records } },
            importExport: { _, label, hash, host, _, now in
                let rec = VaultRecord(
                    id: vaultID, label: label, generation: 1, itemCount: 1,
                    expiresUnix: 2_000_000_000, importedUnix: now,
                    packHash: hash, lastSyncedUnix: now, lastSyncedHost: host
                )
                state.withLock {
                    $0.importCalls += 1
                    $0.records = [rec]
                }
                return (rec, Data("bundle".utf8))
            },
            markSynced: { _, _, _, _ in nil }
        )

        let outcome = await SyncClient(transport: transport, bridge: bridge)
            .syncAll(servers: [s1, s2], authKey: authKey, phoneSecret: nil, nowUnix: 1_700_000_000)

        XCTAssertNil(outcome.error)
        XCTAssertEqual(outcome.usedHost, "shuvbot")
        XCTAssertEqual(outcome.updatedVaultIDs, [vaultID])
        XCTAssertNotNil(outcome.servers[0].lastError)
        XCTAssertEqual(outcome.servers[1].lastSuccessUnix, 1_700_000_000)
    }

    func testFailoverFrom503ToSecondServer() async throws {
        let authKey = try SyncAuthKey(rawRepresentation: Data(repeating: 0x11, count: 32))
        let s1 = SyncServer(id: UUID(), name: "shuvdev", url: "https://shuvdev.tail.ts.net", addedUnix: 1)
        let s2 = SyncServer(id: UUID(), name: "shuvbot", url: "https://shuvbot.tail.ts.net", addedUnix: 2)
        let state = OSAllocatedUnfairLock(initialState: FakeState())
        let vaultID = self.vaultID
        let packHash = self.packHash

        let transport: SyncClient.HTTPTransport = { request in
            let url = request.url!
            let host = url.host ?? ""
            state.withLock { $0.requestedHosts.append(host) }

            // Primary server returns 503 (locked with no cache) on /export.
            if host == "shuvdev.tail.ts.net" {
                if url.path == "/v1/vaults" {
                    let body = Data(#"{"vaults":[{"id":"\#(vaultID)","name":"personal","generation":2,"pack_hash":"\#(packHash)","expires_unix":2000000000,"cached":false}]}"#.utf8)
                    return (body, HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!)
                }
                let body = Data(#"{"error":"vault_locked_no_cache"}"#.utf8)
                return (body, HTTPURLResponse(url: url, statusCode: 503, httpVersion: "HTTP/1.1", headerFields: nil)!)
            }

            // Secondary server succeeds with 200.
            if url.path == "/v1/vaults" {
                let body = Data(#"{"vaults":[{"id":"\#(vaultID)","name":"personal","generation":2,"pack_hash":"\#(packHash)","expires_unix":2000000000,"cached":true}]}"#.utf8)
                return (body, HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!)
            }
            return (
                Data("DBMX-stub".utf8),
                HTTPURLResponse(
                    url: url, statusCode: 200, httpVersion: "HTTP/1.1",
                    headerFields: ["ETag": "\"\(packHash)\"", "X-Shuvbolt-Vault-Name": "personal"]
                )!
            )
        }

        let bridge = SyncClient.VaultBridge(
            loadRecords: { state.withLock { $0.records } },
            importExport: { _, label, hash, host, _, now in
                let rec = VaultRecord(
                    id: vaultID, label: label, generation: 2, itemCount: 3,
                    expiresUnix: 2_000_000_000, importedUnix: now,
                    packHash: hash, lastSyncedUnix: now, lastSyncedHost: host
                )
                state.withLock {
                    $0.importCalls += 1
                    $0.records = [rec]
                }
                return (rec, Data("bundle".utf8))
            },
            markSynced: { _, _, _, _ in nil }
        )

        let outcome = await SyncClient(transport: transport, bridge: bridge)
            .syncAll(servers: [s1, s2], authKey: authKey, phoneSecret: nil, nowUnix: 1_700_000_000)

        XCTAssertNil(outcome.error)
        XCTAssertEqual(outcome.usedHost, "shuvbot")
        XCTAssertEqual(outcome.updatedVaultIDs, [vaultID])
        XCTAssertEqual(state.withLock { $0.importCalls }, 1)
        XCTAssertNotNil(outcome.servers[0].lastError)
        XCTAssertEqual(outcome.servers[1].lastSuccessUnix, 1_700_000_000)
    }

    func testNotModified304UpdatesTimestampWithoutReimporting() async throws {
        let authKey = try SyncAuthKey(rawRepresentation: Data(repeating: 0x22, count: 32))
        let server = SyncServer(id: UUID(), name: "shuvdev", url: "https://shuvdev.tail.ts.net", addedUnix: 1)
        let now: UInt64 = 1_700_000_000
        let existing = VaultRecord(
            id: vaultID, label: "personal", generation: 2, itemCount: 3,
            expiresUnix: now + 20 * 86_400, importedUnix: now - 3600,
            packHash: packHash, lastSyncedUnix: now - 3600, lastSyncedHost: "shuvdev"
        )
        let state = OSAllocatedUnfairLock(initialState: FakeState(records: [existing]))
        let vaultID = self.vaultID
        let packHash = self.packHash

        let transport: SyncClient.HTTPTransport = { request in
            let url = request.url!
            if url.path == "/v1/vaults" {
                let body = Data(#"{"vaults":[{"id":"\#(vaultID)","name":"personal","generation":2,"pack_hash":"\#(packHash)","expires_unix":\#(now + 20 * 86_400),"cached":true}]}"#.utf8)
                return (body, HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!)
            }
            XCTAssertEqual(request.value(forHTTPHeaderField: "If-None-Match"), "\"\(packHash)\"")
            return (
                Data(),
                HTTPURLResponse(
                    url: url, statusCode: 304, httpVersion: "HTTP/1.1",
                    headerFields: ["ETag": "\"\(packHash)\""]
                )!
            )
        }

        let bridge = SyncClient.VaultBridge(
            loadRecords: { state.withLock { $0.records } },
            importExport: { _, _, _, _, _, _ in
                XCTFail("304 must not re-import or touch Keychain")
                throw LibraryError.keysMissing
            },
            markSynced: { _, hash, host, ts in
                state.withLock {
                    $0.markSyncedCalls += 1
                    $0.records[0].lastSyncedUnix = ts
                    $0.records[0].lastSyncedHost = host
                    $0.records[0].packHash = hash
                    return $0.records[0]
                }
            }
        )

        let outcome = await SyncClient(transport: transport, bridge: bridge)
            .syncAll(servers: [server], authKey: authKey, phoneSecret: nil, nowUnix: now)

        XCTAssertNil(outcome.error)
        XCTAssertTrue(outcome.updatedVaultIDs.isEmpty)
        XCTAssertEqual(outcome.syncedVaultCount, 1)
        XCTAssertEqual(state.withLock { $0.markSyncedCalls }, 1)
        XCTAssertEqual(state.withLock { $0.records[0].lastSyncedUnix }, now)
    }

    func testAntiRollbackRejectsOlderGenerationAndAcceptsKeyRenewal() {
        let previous = VaultRecord(
            id: vaultID, label: "personal", generation: 5, itemCount: 10,
            expiresUnix: 1_800_000_000, importedUnix: 1_700_000_000,
            packHash: packHash
        )

        // Older generation -> rejected.
        if case .reject = VaultLibrary.checkAntiRollback(
            previous: previous, importedGeneration: 4,
            importedExpiresUnix: 1_900_000_000, importedPackHash: packHash
        ) {
            // expected
        } else {
            XCTFail("expected older generation to be rejected")
        }

        // Same generation with older expiry -> rejected.
        if case .reject = VaultLibrary.checkAntiRollback(
            previous: previous, importedGeneration: 5,
            importedExpiresUnix: 1_799_999_999, importedPackHash: packHash
        ) {
            // expected
        } else {
            XCTFail("expected backwards expiry at same generation to be rejected")
        }

        // Same generation with renewed expiry -> accepted.
        XCTAssertEqual(
            VaultLibrary.checkAntiRollback(
                previous: previous, importedGeneration: 5,
                importedExpiresUnix: 1_900_000_000, importedPackHash: packHash
            ),
            .accept
        )

        // Newer generation -> accepted.
        XCTAssertEqual(
            VaultLibrary.checkAntiRollback(
                previous: previous, importedGeneration: 6,
                importedExpiresUnix: 1_900_000_000, importedPackHash: String(repeating: "c", count: 64)
            ),
            .accept
        )
    }
}
