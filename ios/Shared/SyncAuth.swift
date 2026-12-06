import CryptoKit
import Foundation
import Security

enum SyncAuthError: LocalizedError, Equatable, Sendable {
    case invalidKeyLength
    case invalidAuthKey(String)
    case invalidAuthority(String)
    case randomFailure(OSStatus)

    var errorDescription: String? {
        switch self {
        case .invalidKeyLength:
            return "Invalid Ed25519 sync auth key length."
        case let .invalidAuthKey(reason):
            return reason
        case let .invalidAuthority(reason):
            return reason
        case let .randomFailure(status):
            return "Could not generate request nonce (status \(status))."
        }
    }
}

/// Ed25519 request-signing key (`dbauth1…`) kept in the shared Keychain
/// (`WhenUnlockedThisDeviceOnly`) alongside the X25519 `dbphone1…` key.
///
/// Format shared with Rust (`crates/cli/src/daemon/mobile/auth.rs`):
/// - `checksum = SHA256("shuvbolt/v1 mobile auth\0" || pub32)[0..4]`
/// - `dbauth1` + lowercase unpadded RFC 4648 base32 of `pub32 || checksum` (65 chars)
/// - Canonical signed request string (authority-bound via `X-Shuvbolt-Host`):
///   `"shuvbolt/v1 mobile-sync\n" + AUTHORITY + "\n" + METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n"`
struct SyncAuthKey: Equatable, Sendable {
    static let prefix = "dbauth1"
    static let checksumDomain = Data("shuvbolt/v1 mobile auth\0".utf8)
    static let requestDomain = "shuvbolt/v1 mobile-sync"
    static let phoneTokenPrefix = "shuvbolt-phone:v1:"

    private let secretData: Data
    let publicKeyData: Data
    let authKeyText: String

    init(rawRepresentation: Data) throws {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: rawRepresentation)
        let pub = key.publicKey.rawRepresentation
        self.secretData = key.rawRepresentation
        self.publicKeyData = pub
        self.authKeyText = try Self.encodeAuthKey(publicKey: pub)
    }

    static func loadOrCreate() throws -> SyncAuthKey {
        if let existing = try Keychain.syncAuthKey() {
            return try SyncAuthKey(rawRepresentation: existing)
        }
        let fresh = Curve25519.Signing.PrivateKey()
        let raw = fresh.rawRepresentation
        try Keychain.setSyncAuthKey(raw)
        return try SyncAuthKey(rawRepresentation: raw)
    }

    static func encodeAuthKey(publicKey: Data) throws -> String {
        guard publicKey.count == 32 else { throw SyncAuthError.invalidKeyLength }
        let check = checksum(for: publicKey)
        var raw = Data(capacity: 36)
        raw.append(publicKey)
        raw.append(check)
        return prefix + Base32.encode(raw)
    }

    static func parseAuthKey(_ text: String) throws -> Data {
        let cleaned = text
            .filter { !$0.isWhitespace && $0 != "-" }
            .lowercased()
        guard cleaned.hasPrefix(prefix) else {
            throw SyncAuthError.invalidAuthKey("An auth key starts with \(prefix).")
        }
        let body = String(cleaned.dropFirst(prefix.count))
        guard body.count == 58 else {
            throw SyncAuthError.invalidAuthKey("An auth key is 58 characters after \(prefix).")
        }
        guard let raw = Base32.decode(body), raw.count == 36 else {
            throw SyncAuthError.invalidAuthKey("An auth key is base32.")
        }
        let pub = Data(raw.prefix(32))
        let check = Data(raw.suffix(4))
        guard check == checksum(for: pub) else {
            throw SyncAuthError.invalidAuthKey("The auth key has a typo.")
        }
        _ = try Curve25519.Signing.PublicKey(rawRepresentation: pub)
        return pub
    }

    /// Extracts the normalized lowercase `host` or `host:port` authority from an
    /// `https://` URL, omitting default port `:443`.
    static func authority(from httpsURL: String) throws -> String {
        guard let components = URLComponents(string: httpsURL.trimmingCharacters(in: .whitespacesAndNewlines)),
              components.scheme?.lowercased() == "https",
              let rawHost = components.host,
              !rawHost.isEmpty
        else {
            throw SyncAuthError.invalidAuthority("Could not extract HTTPS authority from sync URL.")
        }
        let host = rawHost.lowercased()
        let formattedHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        if let port = components.port, port != 443 {
            return "\(formattedHost):\(port)"
        }
        return formattedHost
    }

    static func pairingToken(phoneKey: String, authKey: String) -> String {
        "\(phoneTokenPrefix)\(phoneKey):\(authKey)"
    }

    static func canonicalMessage(
        authority: String,
        method: String,
        path: String,
        timestamp: UInt64,
        nonce: String
    ) -> Data {
        Data("\(requestDomain)\n\(authority)\n\(method)\n\(path)\n\(timestamp)\n\(nonce)\n".utf8)
    }

    func signRequest(
        authority: String,
        method: String,
        path: String,
        timestamp: UInt64 = UInt64(Date().timeIntervalSince1970),
        nonce: String? = nil
    ) throws -> [String: String] {
        var normalizedAuthority = authority.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if normalizedAuthority.hasSuffix(":443") {
            normalizedAuthority = String(normalizedAuthority.dropLast(4))
        }
        guard !normalizedAuthority.isEmpty else {
            throw SyncAuthError.invalidAuthority("Authority cannot be empty.")
        }
        let nonceHex = try nonce ?? Self.randomNonceHex()
        let message = Self.canonicalMessage(
            authority: normalizedAuthority,
            method: method,
            path: path,
            timestamp: timestamp,
            nonce: nonceHex
        )
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: secretData)
        let signature = try privateKey.signature(for: message)
        return [
            "X-Shuvbolt-Host": normalizedAuthority,
            "X-Shuvbolt-Auth-Key": authKeyText,
            "X-Shuvbolt-Timestamp": String(timestamp),
            "X-Shuvbolt-Nonce": nonceHex,
            "X-Shuvbolt-Signature": Base64URL.encode(signature),
        ]
    }

    private static func checksum(for publicKey: Data) -> Data {
        var input = Data(capacity: checksumDomain.count + publicKey.count)
        input.append(checksumDomain)
        input.append(publicKey)
        return Data(SHA256.hash(data: input).prefix(4))
    }

    private static func randomNonceHex() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else { throw SyncAuthError.randomFailure(status) }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}

/// Lowercase unpadded RFC 4648 base32 (`a-z`, `2-7`), enforcing canonical
/// zero trailing padding bits on decode.
enum Base32 {
    private static let alphabet: [Character] = Array("abcdefghijklmnopqrstuvwxyz234567")

    static func encode(_ data: Data) -> String {
        var out = ""
        out.reserveCapacity((data.count * 8 + 4) / 5)
        var buffer: UInt32 = 0
        var bits = 0
        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                let idx = Int((buffer >> (bits - 5)) & 0x1F)
                out.append(alphabet[idx])
                bits -= 5
            }
        }
        if bits > 0 {
            let idx = Int((buffer << (5 - bits)) & 0x1F)
            out.append(alphabet[idx])
        }
        return out
    }

    static func decode(_ text: String) -> Data? {
        var out = Data()
        out.reserveCapacity(text.count * 5 / 8)
        var buffer: UInt32 = 0
        var bits = 0
        for scalar in text.lowercased().unicodeScalars {
            let val: UInt32
            switch scalar.value {
            case 97...122: // 'a'...'z'
                val = scalar.value - 97
            case 50...55: // '2'...'7'
                val = scalar.value - 50 + 26
            default:
                return nil
            }
            buffer = (buffer << 5) | val
            bits += 5
            if bits >= 8 {
                let byte = UInt8((buffer >> (bits - 8)) & 0xFF)
                out.append(byte)
                bits -= 8
            }
        }
        if bits >= 5 {
            return nil
        }
        if bits > 0 && (buffer & ((1 << bits) - 1)) != 0 {
            return nil
        }
        return out
    }
}
