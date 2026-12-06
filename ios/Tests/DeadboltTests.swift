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
    /// seed `[0x42; 32]`, authority `"shuvdev.tail1234.ts.net:10019"`,
    /// `GET /v1/vaults`, timestamp `1_700_000_000`,
    /// nonce `"0123456789abcdef0123456789abcdef"`.
    private let sharedAuthKey = "dbauth1efjprum3peosirjsilqv6lvlns3476t3njpngaexsyhangeb3mjeeim65m"
    private let sharedAuthority = "shuvdev.tail1234.ts.net:10019"
    private let sharedRustSig = "oUYB4kduqqco9z7kpSNOpgxMI00fCjnS6lCAHVRhyLNly9r4EhLDZHU7nOnCiovf2OAAiKib_1KvzRMuv2jQBA"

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

        // Authority extraction omits default :443 and preserves custom ports.
        XCTAssertEqual(try SyncAuthKey.authority(from: "https://SHUVDEV.tail1234.ts.net:443/sync"), "shuvdev.tail1234.ts.net")
        XCTAssertEqual(try SyncAuthKey.authority(from: "https://shuvdev.tail1234.ts.net:10019/"), sharedAuthority)
    }

    func testCanonicalRequestSigningVerifiesWithCryptoKit() throws {
        let seed = Data(repeating: 0x42, count: 32)
        let key = try SyncAuthKey(rawRepresentation: seed)
        let nonce = "0123456789abcdef0123456789abcdef"
        let headers = try key.signRequest(
            authority: sharedAuthority,
            method: "GET",
            path: "/v1/vaults",
            timestamp: 1_700_000_000,
            nonce: nonce
        )

        XCTAssertEqual(headers["X-Shuvbolt-Host"], sharedAuthority)
        XCTAssertEqual(headers["X-Shuvbolt-Auth-Key"], sharedAuthKey)
        XCTAssertEqual(headers["X-Shuvbolt-Timestamp"], "1700000000")
        XCTAssertEqual(headers["X-Shuvbolt-Nonce"], nonce)

        // CryptoKit uses hedged/randomized Ed25519 on newer iOS SDKs, so
        // validate both Swift's generated signature and Rust's deterministic
        // shared-vector signature rather than comparing signature bytes.
        let sigBytes = try XCTUnwrap(headers["X-Shuvbolt-Signature"].flatMap(Base64URL.decode))
        XCTAssertEqual(sigBytes.count, 64)
        let sharedRustSigBytes = try XCTUnwrap(Base64URL.decode(sharedRustSig))
        XCTAssertEqual(sharedRustSigBytes.count, 64)

        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: key.publicKeyData)
        let msg = SyncAuthKey.canonicalMessage(
            authority: sharedAuthority,
            method: "GET",
            path: "/v1/vaults",
            timestamp: 1_700_000_000,
            nonce: nonce
        )
        XCTAssertTrue(pub.isValidSignature(sigBytes, for: msg))
        XCTAssertTrue(pub.isValidSignature(sharedRustSigBytes, for: msg))

        // Reject modified authority, path, timestamp, or method.
        let wrongAuthority = SyncAuthKey.canonicalMessage(
            authority: "shuvbot.tail1234.ts.net:10019",
            method: "GET",
            path: "/v1/vaults",
            timestamp: 1_700_000_000,
            nonce: nonce
        )
        let wrongPath = SyncAuthKey.canonicalMessage(
            authority: sharedAuthority,
            method: "GET",
            path: "/v1/vaults/other",
            timestamp: 1_700_000_000,
            nonce: nonce
        )
        let wrongTimestamp = SyncAuthKey.canonicalMessage(
            authority: sharedAuthority,
            method: "GET",
            path: "/v1/vaults",
            timestamp: 1_700_000_001,
            nonce: nonce
        )
        XCTAssertFalse(pub.isValidSignature(sigBytes, for: wrongAuthority))
        XCTAssertFalse(pub.isValidSignature(sigBytes, for: wrongPath))
        XCTAssertFalse(pub.isValidSignature(sigBytes, for: wrongTimestamp))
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
    private let otherVaultID = String(repeating: "e", count: 64)
    private let packHash = String(repeating: "b", count: 64)

    private struct FakeState: Sendable {
        var records: [VaultRecord] = []
        var importCalls = 0
        var markSyncedCalls = 0
        var requestedHosts: [String] = []
        var sentHostHeaders: [String] = []
    }

    func testFailoverFromUnreachableServerToSecondServer() async throws {
        let authKey = try SyncAuthKey(rawRepresentation: Data(repeating: 0x09, count: 32))
        let s1 = SyncServer(id: UUID(), name: "shuvdev", url: "https://shuvdev.tail.ts.net:10019", addedUnix: 1)
        let s2 = SyncServer(id: UUID(), name: "shuvbot", url: "https://shuvbot.tail.ts.net", addedUnix: 2)
        let state = OSAllocatedUnfairLock(initialState: FakeState())
        let vaultID = self.vaultID
        let packHash = self.packHash

        let transport: SyncClient.HTTPTransport = { request in
            let url = request.url!
            let host = url.host ?? ""
            let xHost = request.value(forHTTPHeaderField: "X-Shuvbolt-Host") ?? ""
            state.withLock {
                $0.requestedHosts.append(host)
                $0.sentHostHeaders.append(xHost)
            }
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
            importExport: { _, expectedID, label, hash, host, serverURL, _, now in
                XCTAssertEqual(expectedID, vaultID)
                let rec = VaultRecord(
                    id: vaultID, label: label, generation: 1, itemCount: 1,
                    expiresUnix: 2_000_000_000, importedUnix: now,
                    packHash: hash, lastSyncedUnix: now, lastSyncedHost: host,
                    hostGenerations: [serverURL: 1]
                )
                state.withLock {
                    $0.importCalls += 1
                    $0.records = [rec]
                }
                return (rec, Data("bundle".utf8))
            },
            markSynced: { _, _, _, _, _, _ in nil }
        )

        let outcome = await SyncClient(transport: transport, bridge: bridge)
            .syncAll(servers: [s1, s2], authKey: authKey, phoneSecret: nil, nowUnix: 1_700_000_000)

        XCTAssertNil(outcome.error)
        XCTAssertEqual(outcome.usedHost, "shuvbot")
        XCTAssertEqual(outcome.updatedVaultIDs, [vaultID])
        XCTAssertNotNil(outcome.servers[0].lastError)
        XCTAssertEqual(outcome.servers[1].lastSuccessUnix, 1_700_000_000)
        XCTAssertEqual(state.withLock { $0.sentHostHeaders }, [
            "shuvdev.tail.ts.net:10019",
            "shuvbot.tail.ts.net",
            "shuvbot.tail.ts.net",
        ])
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
            importExport: { _, expectedID, label, hash, host, serverURL, _, now in
                XCTAssertEqual(expectedID, vaultID)
                let rec = VaultRecord(
                    id: vaultID, label: label, generation: 2, itemCount: 3,
                    expiresUnix: 2_000_000_000, importedUnix: now,
                    packHash: hash, lastSyncedUnix: now, lastSyncedHost: host,
                    hostGenerations: [serverURL: 2]
                )
                state.withLock {
                    $0.importCalls += 1
                    $0.records = [rec]
                }
                return (rec, Data("bundle".utf8))
            },
            markSynced: { _, _, _, _, _, _ in nil }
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
            packHash: packHash, lastSyncedUnix: now - 3600, lastSyncedHost: "shuvdev",
            hostGenerations: [server.url: 2]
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
            importExport: { _, _, _, _, _, _, _, _ in
                XCTFail("304 must not re-import or touch Keychain")
                throw LibraryError.keysMissing
            },
            markSynced: { _, hash, host, _, _, ts in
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

    func testMultiHostPerServerAntiRollback() {
        let hostA = "https://shuvdev.tail1234.ts.net:10019"
        let hostB = "https://shuvbot.tail1234.ts.net:10019"

        let afterHostA = VaultRecord(
            id: vaultID, label: "personal", generation: 10, itemCount: 10,
            expiresUnix: 1_800_000_000, importedUnix: 1_700_000_000,
            packHash: packHash, lastSyncedUnix: 1_700_000_000, lastSyncedHost: "shuvdev",
            hostGenerations: [hostA: 10]
        )

        // Failover to Host B with lower independent generation (4) is allowed!
        XCTAssertEqual(
            VaultLibrary.checkAntiRollback(
                previous: afterHostA, serverURL: hostB,
                importedGeneration: 4, importedExpiresUnix: 1_800_000_000, host: "shuvbot"
            ),
            .accept
        )

        let afterHostB = VaultRecord(
            id: vaultID, label: "personal", generation: 4, itemCount: 10,
            expiresUnix: 1_800_000_000, importedUnix: 1_700_000_100,
            packHash: packHash, lastSyncedUnix: 1_700_000_100, lastSyncedHost: "shuvbot",
            hostGenerations: [hostA: 10, hostB: 4]
        )

        // Host B offering gen 3 (< 4) -> rejected with recovery advice.
        if case let .reject(reason) = VaultLibrary.checkAntiRollback(
            previous: afterHostB, serverURL: hostB,
            importedGeneration: 3, importedExpiresUnix: 1_900_000_000, host: "shuvbot"
        ) {
            XCTAssertTrue(reason.contains("Remove and re-add the vault in Settings"), reason)
        } else {
            XCTFail("expected Host B gen 3 to be rejected")
        }

        // Host A offering gen 9 (< 10) -> rejected with recovery advice.
        if case let .reject(reason) = VaultLibrary.checkAntiRollback(
            previous: afterHostB, serverURL: hostA,
            importedGeneration: 9, importedExpiresUnix: 1_900_000_000, host: "shuvdev"
        ) {
            XCTAssertTrue(reason.contains("Remove and re-add the vault in Settings"), reason)
        } else {
            XCTFail("expected Host A gen 9 to be rejected")
        }

        // Host A offering gen 11 (>= 10) -> accepted.
        XCTAssertEqual(
            VaultLibrary.checkAntiRollback(
                previous: afterHostB, serverURL: hostA,
                importedGeneration: 11, importedExpiresUnix: 1_900_000_000, host: "shuvdev"
            ),
            .accept
        )
    }

    func testMismatchedVaultIdRejectedAndStagedPackCleanedUp() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("shuvbolt-mismatch-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let wrongDir = root.appendingPathComponent(otherVaultID, isDirectory: true)
        try FileManager.default.createDirectory(at: wrongDir, withIntermediateDirectories: true)
        let stagedFile = "gen-1-deadbeef.pack"
        let stagedURL = wrongDir.appendingPathComponent(stagedFile)
        try Data("wrong-vault-pack".utf8).write(to: stagedURL)

        let staged = ImportedVault(
            vaultId: otherVaultID,
            packFile: stagedFile,
            generation: 1,
            itemCount: 2,
            expiresUnix: 2_000_000_000,
            bundle: Data("bundle".utf8)
        )
        var keychainWrites = 0
        var saved: [VaultRecord] = []
        let store = VaultLibrary.BundleStore(
            write: { _, _ in keychainWrites += 1 },
            delete: { _ in }
        )

        XCTAssertThrowsError(try VaultLibrary.commitSyncedImport(
            staged,
            expectedVaultID: vaultID,
            label: "personal",
            packHash: packHash,
            host: "shuvdev",
            serverURL: "https://shuvdev.tail1234.ts.net:10019",
            vaultsDir: root,
            existing: saved,
            nowUnix: 1_700_000_000,
            bundleStore: store,
            saveRecords: { saved = $0 },
            prunePacks: { _, _, _ in }
        )) { error in
            XCTAssertEqual(
                error as? LibraryError,
                .vaultMismatch(expected: vaultID, actual: otherVaultID)
            )
        }

        XCTAssertEqual(keychainWrites, 0)
        XCTAssertTrue(saved.isEmpty)
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: stagedURL.path),
            "mismatched staged pack file must be removed"
        )
    }

    func testSyncedImportAntiRollbackEndToEndOnDisk() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("shuvbolt-sync-rollback-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let vaultDir = root.appendingPathComponent(vaultID, isDirectory: true)
        try FileManager.default.createDirectory(at: vaultDir, withIntermediateDirectories: true)

        let hostA = "https://shuvdev.tail1234.ts.net:10019"
        let hostB = "https://shuvbot.tail1234.ts.net:10019"
        var keychain: [String: Data] = [:]
        var saved: [VaultRecord] = []
        let store = VaultLibrary.BundleStore(
            write: { keychain[$1] = $0 },
            delete: { keychain.removeValue(forKey: $0) }
        )

        func stage(_ gen: UInt64, tag: String) throws -> ImportedVault {
            let file = "gen-\(gen)-\(tag).pack"
            try Data("pack-\(gen)-\(tag)".utf8).write(to: vaultDir.appendingPathComponent(file))
            return ImportedVault(
                vaultId: vaultID,
                packFile: file,
                generation: gen,
                itemCount: 4,
                expiresUnix: 1_900_000_000,
                bundle: Data("bundle-\(gen)-\(tag)".utf8)
            )
        }

        // 1. Host A gen 10 succeeds.
        let rA10 = try VaultLibrary.commitSyncedImport(
            try stage(10, tag: "a10"),
            expectedVaultID: vaultID, label: "personal", packHash: packHash,
            host: "shuvdev", serverURL: hostA, vaultsDir: root, existing: saved,
            nowUnix: 1_700_000_000, newAccount: "acc-a10", bundleStore: store,
            saveRecords: { saved = $0 }, prunePacks: { _, _, _ in }
        )
        XCTAssertEqual(rA10.hostGenerations, [hostA: 10])

        // 2. Host B gen 4 succeeds (independent host counter).
        let rB4 = try VaultLibrary.commitSyncedImport(
            try stage(4, tag: "b4"),
            expectedVaultID: vaultID, label: "personal", packHash: packHash,
            host: "shuvbot", serverURL: hostB, vaultsDir: root, existing: saved,
            nowUnix: 1_700_000_100, newAccount: "acc-b4", bundleStore: store,
            saveRecords: { saved = $0 }, prunePacks: { _, _, _ in }
        )
        XCTAssertEqual(rB4.hostGenerations, [hostA: 10, hostB: 4])

        // 3. Host B gen 3 rejected; staged pack cleaned up and state preserved.
        let badB3 = try stage(3, tag: "b3")
        XCTAssertThrowsError(try VaultLibrary.commitSyncedImport(
            badB3,
            expectedVaultID: vaultID, label: "personal", packHash: packHash,
            host: "shuvbot", serverURL: hostB, vaultsDir: root, existing: saved,
            nowUnix: 1_700_000_200, newAccount: "acc-b3", bundleStore: store,
            saveRecords: { saved = $0 }, prunePacks: { _, _, _ in }
        ))
        XCTAssertFalse(FileManager.default.fileExists(atPath: vaultDir.appendingPathComponent(badB3.packFile).path))
        XCTAssertEqual(saved, [rB4])
        XCTAssertEqual(keychain["acc-b4"], Data("bundle-4-b4".utf8))

        // 4. Host A gen 9 rejected; staged pack cleaned up.
        let badA9 = try stage(9, tag: "a9")
        XCTAssertThrowsError(try VaultLibrary.commitSyncedImport(
            badA9,
            expectedVaultID: vaultID, label: "personal", packHash: packHash,
            host: "shuvdev", serverURL: hostA, vaultsDir: root, existing: saved,
            nowUnix: 1_700_000_300, newAccount: "acc-a9", bundleStore: store,
            saveRecords: { saved = $0 }, prunePacks: { _, _, _ in }
        ))
        XCTAssertFalse(FileManager.default.fileExists(atPath: vaultDir.appendingPathComponent(badA9.packFile).path))
        XCTAssertEqual(saved, [rB4])

        // 5. Host A gen 11 accepted; hostGenerations updated to [hostA: 11, hostB: 4].
        let rA11 = try VaultLibrary.commitSyncedImport(
            try stage(11, tag: "a11"),
            expectedVaultID: vaultID, label: "personal", packHash: packHash,
            host: "shuvdev", serverURL: hostA, vaultsDir: root, existing: saved,
            nowUnix: 1_700_000_400, newAccount: "acc-a11", bundleStore: store,
            saveRecords: { saved = $0 }, prunePacks: { _, _, _ in }
        )
        XCTAssertEqual(rA11.hostGenerations, [hostA: 11, hostB: 4])
    }
}
