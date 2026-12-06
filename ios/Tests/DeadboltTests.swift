import CryptoKit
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
