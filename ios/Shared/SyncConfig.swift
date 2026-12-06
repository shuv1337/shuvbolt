import Foundation

/// A Tailscale Serve host configured for authenticated E2EE `DBMX` pull sync.
struct SyncServer: Codable, Identifiable, Equatable, Sendable {
    var id: UUID
    var name: String
    var url: String
    var addedUnix: UInt64
    var lastSuccessUnix: UInt64? = nil
    var lastError: String? = nil
}

struct ParsedSyncServer: Equatable, Sendable {
    let name: String
    let url: String
}

enum SyncConfigError: LocalizedError, Equatable, Sendable {
    case emptyInput
    case invalidPayload(String)
    case invalidURL(String)

    var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "Paste a shuvbolt-sync:v1:… payload or https:// URL."
        case let .invalidPayload(reason):
            return reason
        case let .invalidURL(reason):
            return reason
        }
    }
}

/// Persists configured failover sync servers in the App Group container
/// (`sync-servers.json`) and validates `shuvbolt-sync:v1:…` / `https://` inputs.
enum SyncConfig {
    static let payloadPrefix = "shuvbolt-sync:v1:"

    private struct Payload: Decodable {
        let v: Int
        let name: String
        let url: String
    }

    static var serversFile: URL {
        VaultLibrary.root.appendingPathComponent("sync-servers.json")
    }

    static func load(from file: URL = serversFile) -> [SyncServer] {
        guard let data = try? Data(contentsOf: file),
              let servers = try? JSONDecoder().decode([SyncServer].self, from: data)
        else { return [] }
        return servers
    }

    static func save(_ servers: [SyncServer], to file: URL = serversFile) throws {
        let parent = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(servers)
        try data.write(to: file, options: [.atomic, .completeFileProtection])
    }

    /// Accepts either a `shuvbolt-sync:v1:<base64url(json)>` setup payload
    /// (from `shuvbolt mobile pair`) or a plain `https://…` URL.
    static func parse(_ raw: String) throws -> ParsedSyncServer {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw SyncConfigError.emptyInput }

        if trimmed.hasPrefix(payloadPrefix) {
            let encoded = String(trimmed.dropFirst(payloadPrefix.count))
            guard let json = Base64URL.decode(encoded) else {
                throw SyncConfigError.invalidPayload("Invalid base64url in sync pairing payload.")
            }
            let payload: Payload
            do {
                payload = try JSONDecoder().decode(Payload.self, from: json)
            } catch {
                throw SyncConfigError.invalidPayload("Sync pairing payload is not valid JSON.")
            }
            guard payload.v == 1 else {
                throw SyncConfigError.invalidPayload("Unsupported sync payload version \(payload.v).")
            }
            let normalized = try normalizeHTTPSURL(payload.url)
            let name = payload.name.trimmingCharacters(in: .whitespacesAndNewlines)
            return ParsedSyncServer(
                name: name.isEmpty ? defaultName(forHost: normalized.host) : name,
                url: normalized.url
            )
        }

        let normalized = try normalizeHTTPSURL(trimmed)
        return ParsedSyncServer(
            name: defaultName(forHost: normalized.host),
            url: normalized.url
        )
    }

    /// Enforces `https://`, non-empty host, and no credentials, query, or fragment.
    static func normalizeHTTPSURL(_ raw: String) throws -> (url: String, host: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed) else {
            throw SyncConfigError.invalidURL("Not a valid URL.")
        }
        guard let scheme = components.scheme?.lowercased(), scheme == "https" else {
            throw SyncConfigError.invalidURL("Sync server URL must use https://.")
        }
        guard let host = components.host?.lowercased(), !host.isEmpty else {
            throw SyncConfigError.invalidURL("Sync server URL must include a host.")
        }
        if components.user != nil || components.password != nil {
            throw SyncConfigError.invalidURL("Sync server URL must not contain credentials.")
        }
        if components.query != nil || components.fragment != nil {
            throw SyncConfigError.invalidURL("Sync server URL must not contain a query or fragment.")
        }
        var clean = URLComponents()
        clean.scheme = "https"
        clean.host = host
        clean.port = components.port
        var path = components.path
        while path.hasSuffix("/") {
            path.removeLast()
        }
        clean.path = path
        guard let url = clean.string else {
            throw SyncConfigError.invalidURL("Could not normalize sync server URL.")
        }
        return (url, host)
    }

    /// Deduplicates by normalized URL, updating an existing server's name or
    /// appending a new failover server.
    static func upsert(
        _ parsed: ParsedSyncServer,
        into servers: [SyncServer],
        nowUnix: UInt64 = VaultLibrary.now
    ) -> (servers: [SyncServer], server: SyncServer) {
        var updated = servers
        if let idx = updated.firstIndex(where: { $0.url.caseInsensitiveCompare(parsed.url) == .orderedSame }) {
            updated[idx].name = parsed.name
            updated[idx].url = parsed.url
            updated[idx].lastError = nil
            return (updated, updated[idx])
        }
        let server = SyncServer(
            id: UUID(),
            name: parsed.name,
            url: parsed.url,
            addedUnix: nowUnix
        )
        updated.append(server)
        return (updated, server)
    }

    static func remove(id: UUID, from servers: [SyncServer]) -> [SyncServer] {
        servers.filter { $0.id != id }
    }

    private static func defaultName(forHost host: String) -> String {
        host.split(separator: ".").first.map(String.init) ?? host
    }
}
