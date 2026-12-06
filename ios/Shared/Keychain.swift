import Foundation
import LocalAuthentication
import Security

/// The two secrets the phone keeps, both in its Keychain and never synced:
///
/// - the *phone key*: the X25519 secret desktop exports are sealed to,
///   readable while the phone is unlocked (importing needs it);
/// - each vault's *viewer key bundle* (`K_pack`, `K_ix`: one pack's keys,
///   never `K_e` or `D_sign`), readable only after Face ID or Touch ID with
///   the biometrics enrolled when it was stored (`.biometryCurrentSet`).
///
/// Both live in the access group the app and its AutoFill extension share.
enum Keychain {
    static let service = "dev.shuv.shuvbolt.ios"
    private static let phoneAccount = "phone-key"
    private static let syncAuthAccount = "sync-auth-key"

    enum Failure: LocalizedError {
        case status(OSStatus, String)

        var errorDescription: String? {
            switch self {
            case let .status(status, what):
                let message = SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
                return "Keychain (\(what)): \(message)"
            }
        }
    }

    /// The shared access group, from Info.plist (`DeadboltKeychainGroup`,
    /// `$(AppIdentifierPrefix)$(DEADBOLT_BUNDLE_ID).shared`).
    static var accessGroup: String? {
        Bundle.main.object(forInfoDictionaryKey: "DeadboltKeychainGroup") as? String
    }

    private static func base(_ account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let group = accessGroup, !group.isEmpty {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }

    static func legacyBundleAccount(_ vault: String) -> String { "bundle-\(vault)" }

    // MARK: Phone key

    static func phoneKey() throws -> Data? {
        try read(base(phoneAccount), what: "phone key")
    }

    static func setPhoneKey(_ secret: Data) throws {
        var query = base(phoneAccount)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        try replace(query, value: secret, what: "phone key")
    }

    // MARK: Sync auth key

    static func syncAuthKey() throws -> Data? {
        try read(base(syncAuthAccount), what: "sync auth key")
    }

    static func setSyncAuthKey(_ secret: Data) throws {
        var query = base(syncAuthAccount)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        try replace(query, value: secret, what: "sync auth key")
    }

    // MARK: Viewer key bundles

    /// Stores `bundle` under `account` so only a biometric match on this device reads it.
    static func setBundle(_ bundle: Data, account: String) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }
        var query = base(account)
        query[kSecAttrAccessControl as String] = access
        try replace(query, value: bundle, what: "vault keys")
    }

    /// Reads the bundle stored under `account` with a context Face ID or Touch ID
    /// already evaluated, so one match opens every vault.
    static func bundle(account: String, context: LAContext) throws -> Data? {
        var query = base(account)
        query[kSecUseAuthenticationContext as String] = context
        return try read(query, what: "vault keys")
    }

    static func deleteBundle(account: String) throws {
        try delete(base(account), what: "vault keys")
    }

    // MARK: Plumbing

    private static func read(_ query: [String: Any], what: String) throws -> Data? {
        var query = query
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess: return out as? Data
        case errSecItemNotFound: return nil
        default: throw Failure.status(status, what)
        }
    }

    private static func replace(_ query: [String: Any], value: Data, what: String) throws {
        try delete(query, what: what)
        var add = query
        add[kSecValueData as String] = value
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure.status(status, what) }
    }

    private static func delete(_ query: [String: Any], what: String) throws {
        var match = query
        match.removeValue(forKey: kSecAttrAccessControl as String)
        match.removeValue(forKey: kSecAttrAccessible as String)
        let status = SecItemDelete(match as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw Failure.status(status, what)
        }
    }
}
