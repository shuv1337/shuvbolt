import Foundation

/// Authenticated E2EE `DBMX` pull client over Tailscale Serve with automatic
/// multi-host failover, `ETag`/`If-None-Match` (`304`) caching, per-request
/// signing timestamps, and per-host anti-rollback enforcement.
struct SyncClient: Sendable {
    typealias HTTPTransport = @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

    struct VaultBridge: Sendable {
        let loadRecords: @Sendable () -> [VaultRecord]
        let importExport: @Sendable (Data, String, String, String?, String, String, Data?, UInt64) throws -> (record: VaultRecord, bundle: Data)
        let markSynced: @Sendable (String, String?, String, String?, UInt64?, UInt64) throws -> VaultRecord?

        static var live: VaultBridge {
            VaultBridge(
                loadRecords: { VaultLibrary.records() },
                importExport: { data, expectedVaultID, label, packHash, host, serverURL, secret, now in
                    try VaultLibrary.importSyncedExport(
                        data,
                        expectedVaultID: expectedVaultID,
                        label: label,
                        packHash: packHash,
                        host: host,
                        serverURL: serverURL,
                        phoneSecret: secret,
                        nowUnix: now
                    )
                },
                markSynced: { id, packHash, host, serverURL, generation, now in
                    try VaultLibrary.markSynced(
                        vaultID: id,
                        packHash: packHash,
                        host: host,
                        serverURL: serverURL,
                        generation: generation,
                        nowUnix: now
                    )
                }
            )
        }
    }

    struct RemoteVault: Codable, Equatable, Sendable {
        let id: String
        let name: String
        let generation: UInt64
        let packHash: String
        let expiresUnix: UInt64
        let cached: Bool

        enum CodingKeys: String, CodingKey {
            case id, name, generation, cached
            case packHash = "pack_hash"
            case expiresUnix = "expires_unix"
        }
    }

    private struct VaultListResponse: Decodable {
        let vaults: [RemoteVault]
    }

    struct Outcome: Equatable, Sendable {
        var servers: [SyncServer]
        var updatedVaultIDs: [String]
        var updatedBundles: [String: Data]
        var syncedVaultCount: Int
        var usedHost: String?
        var error: String?
    }

    static let requestTimeoutInterval: TimeInterval = 15
    static let resourceTimeoutInterval: TimeInterval = 120
    static let renewWindowSeconds: UInt64 = 7 * 24 * 60 * 60

    private let transport: HTTPTransport
    private let bridge: VaultBridge
    private let clock: @Sendable () -> UInt64

    init(
        transport: HTTPTransport? = nil,
        bridge: VaultBridge = .live,
        clock: @escaping @Sendable () -> UInt64 = { VaultLibrary.now }
    ) {
        self.transport = transport ?? Self.defaultTransport
        self.bridge = bridge
        self.clock = clock
    }

    private static var defaultTransport: HTTPTransport {
        { request in
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = requestTimeoutInterval
            config.timeoutIntervalForResource = resourceTimeoutInterval
            config.waitsForConnectivity = false
            let session = URLSession(configuration: config)
            defer { session.finishTasksAndInvalidate() }
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                throw URLError(.badServerResponse)
            }
            return (data, http)
        }
    }

    /// Pulls authorized vaults across `servers` in priority order, failing over
    /// automatically when a server is unreachable or returns `503` (locked with
    /// no pre-sealed cache). Computes a fresh signing timestamp per request.
    func syncAll(
        servers: [SyncServer],
        authKey: SyncAuthKey,
        phoneSecret: Data?,
        nowUnix: UInt64? = nil
    ) async -> Outcome {
        var updatedServers = servers
        var updatedVaultIDs: [String] = []
        var updatedBundles: [String: Data] = [:]
        var syncedVaults: Set<String> = []
        var pendingVaults: Set<String> = []
        var usedHost: String?
        var lastFailure: String?
        var anyHostSucceeded = false

        let currentTime: () -> UInt64 = { nowUnix ?? clock() }

        guard !updatedServers.isEmpty else {
            return Outcome(
                servers: updatedServers,
                updatedVaultIDs: [],
                updatedBundles: [:],
                syncedVaultCount: 0,
                usedHost: nil,
                error: nil
            )
        }

        for index in updatedServers.indices {
            let server = updatedServers[index]
            let listPath = "/v1/vaults"
            let listResponse: (Data, HTTPURLResponse)
            do {
                let request = try signedRequest(
                    baseURL: server.url,
                    path: listPath,
                    authKey: authKey,
                    timestamp: currentTime(),
                    ifNoneMatch: nil
                )
                listResponse = try await transport(request)
            } catch {
                let message = "Could not reach \(server.name): \(error.localizedDescription)"
                updatedServers[index].lastError = message
                lastFailure = message
                continue
            }

            let (listData, listHTTP) = listResponse
            if listHTTP.statusCode == 401 {
                let message = "Unauthorized on \(server.name). Pair this iPhone on that computer."
                updatedServers[index].lastError = message
                lastFailure = message
                continue
            }
            if listHTTP.statusCode == 503 || listHTTP.statusCode >= 500 {
                let message = "\(server.name) is unavailable (HTTP \(listHTTP.statusCode))."
                updatedServers[index].lastError = message
                lastFailure = message
                continue
            }
            guard listHTTP.statusCode == 200 else {
                let message = "\(server.name) returned HTTP \(listHTTP.statusCode)."
                updatedServers[index].lastError = message
                lastFailure = message
                continue
            }

            let remoteVaults: [RemoteVault]
            do {
                remoteVaults = try JSONDecoder().decode(VaultListResponse.self, from: listData).vaults
            } catch {
                let message = "Invalid vault list from \(server.name)."
                updatedServers[index].lastError = message
                lastFailure = message
                continue
            }

            for remote in remoteVaults where !syncedVaults.contains(remote.id) {
                pendingVaults.insert(remote.id)
            }

            let localRecords = Dictionary(uniqueKeysWithValues: bridge.loadRecords().map { ($0.id, $0) })
            var serverSyncedAny = false
            var serverNeedsFailover = false
            var serverError: String?

            for remote in remoteVaults {
                if syncedVaults.contains(remote.id) { continue }
                let existing = localRecords[remote.id]
                let reqNow = currentTime()
                let etagToSend: String? = {
                    guard let existing,
                          let hash = existing.packHash,
                          !hash.isEmpty,
                          existing.expiresUnix > reqNow &+ Self.renewWindowSeconds
                    else { return nil }
                    return "\"\(hash)\""
                }()

                let exportPath = "/v1/vaults/\(remote.id)/export"
                let exportResponse: (Data, HTTPURLResponse)
                do {
                    let request = try signedRequest(
                        baseURL: server.url,
                        path: exportPath,
                        authKey: authKey,
                        timestamp: reqNow,
                        ifNoneMatch: etagToSend
                    )
                    exportResponse = try await transport(request)
                } catch {
                    let message = "Could not fetch \(remote.name) from \(server.name): \(error.localizedDescription)"
                    serverError = message
                    serverNeedsFailover = true
                    break
                }

                let (body, http) = exportResponse
                let commitNow = currentTime()
                let headerGen = http.value(forHTTPHeaderField: "X-Shuvbolt-Generation").flatMap(UInt64.init)
                let headerExp = http.value(forHTTPHeaderField: "X-Shuvbolt-Expires-Unix").flatMap(UInt64.init)

                switch http.statusCode {
                case 304:
                    let headerHash = Self.parseETag(http.value(forHTTPHeaderField: "ETag")) ?? remote.packHash
                    do {
                        _ = try bridge.markSynced(
                            remote.id,
                            headerHash.isEmpty ? nil : headerHash,
                            server.name,
                            server.url,
                            headerGen ?? (remote.generation > 0 ? remote.generation : nil),
                            commitNow
                        )
                        syncedVaults.insert(remote.id)
                        pendingVaults.remove(remote.id)
                        serverSyncedAny = true
                    } catch {
                        serverError = "\(remote.name): \(error.localizedDescription)"
                    }
                case 200:
                    let headerHash = Self.parseETag(http.value(forHTTPHeaderField: "ETag")) ?? remote.packHash
                    // Skip redundant Keychain re-import if a locked host returned an
                    // unchanged cached pack whose expiry does not extend ours and our
                    // existing bundle still has > 7 days remaining.
                    if let existing,
                       !headerHash.isEmpty,
                       existing.packHash == headerHash,
                       existing.expiresUnix > commitNow &+ Self.renewWindowSeconds,
                       let offeredExp = headerExp,
                       offeredExp <= existing.expiresUnix {
                        do {
                            _ = try bridge.markSynced(
                                remote.id,
                                headerHash,
                                server.name,
                                server.url,
                                headerGen ?? (remote.generation > 0 ? remote.generation : nil),
                                commitNow
                            )
                            syncedVaults.insert(remote.id)
                            pendingVaults.remove(remote.id)
                            serverSyncedAny = true
                            continue
                        } catch {
                            serverError = "\(remote.name): \(error.localizedDescription)"
                            continue
                        }
                    }

                    let label = remote.name.isEmpty
                        ? (http.value(forHTTPHeaderField: "X-Shuvbolt-Vault-Name") ?? existing?.label ?? "Vault")
                        : remote.name
                    do {
                        let result = try bridge.importExport(
                            body,
                            remote.id,
                            label,
                            headerHash.isEmpty ? nil : headerHash,
                            server.name,
                            server.url,
                            phoneSecret,
                            commitNow
                        )
                        syncedVaults.insert(remote.id)
                        pendingVaults.remove(remote.id)
                        updatedVaultIDs.append(result.record.id)
                        updatedBundles[result.record.id] = result.bundle
                        serverSyncedAny = true
                    } catch {
                        serverError = "\(label): \(error.localizedDescription)"
                    }
                case 503:
                    serverError = "\(server.name) is locked with no cached copy of \(remote.name)."
                    serverNeedsFailover = true
                case 401:
                    serverError = "Unauthorized for \(remote.name) on \(server.name)."
                    serverNeedsFailover = true
                default:
                    serverError = "\(server.name) returned HTTP \(http.statusCode) for \(remote.name)."
                    serverNeedsFailover = true
                }
            }

            if serverSyncedAny || (remoteVaults.isEmpty && serverError == nil) {
                anyHostSucceeded = true
                updatedServers[index].lastSuccessUnix = currentTime()
                updatedServers[index].lastError = serverError
                if usedHost == nil { usedHost = server.name }
            } else if let serverError {
                updatedServers[index].lastError = serverError
                lastFailure = serverError
            }

            if !serverNeedsFailover && pendingVaults.isEmpty && anyHostSucceeded {
                break
            }
        }

        let finalError: String? = {
            if !pendingVaults.isEmpty {
                return lastFailure ?? "Some vaults could not be synced from any server."
            }
            if !anyHostSucceeded {
                return lastFailure ?? "Could not sync with any configured server."
            }
            return nil
        }()

        return Outcome(
            servers: updatedServers,
            updatedVaultIDs: updatedVaultIDs,
            updatedBundles: updatedBundles,
            syncedVaultCount: syncedVaults.count,
            usedHost: usedHost,
            error: finalError
        )
    }

    private func signedRequest(
        baseURL: String,
        path: String,
        authKey: SyncAuthKey,
        timestamp: UInt64,
        ifNoneMatch: String?
    ) throws -> URLRequest {
        let base = baseURL.hasSuffix("/") ? String(baseURL.dropLast()) : baseURL
        guard let url = URL(string: base + path) else {
            throw SyncConfigError.invalidURL("Invalid request URL.")
        }
        let authority = try SyncAuthKey.authority(from: base)
        var request = URLRequest(url: url, timeoutInterval: Self.requestTimeoutInterval)
        request.httpMethod = "GET"
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let headers = try authKey.signRequest(
            authority: authority,
            method: "GET",
            path: path,
            timestamp: timestamp
        )
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }
        if let ifNoneMatch {
            request.setValue(ifNoneMatch, forHTTPHeaderField: "If-None-Match")
        }
        return request
    }

    static func parseETag(_ raw: String?) -> String? {
        guard let raw else { return nil }
        var token = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if token.hasPrefix("W/") {
            token = String(token.dropFirst(2)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if token.hasPrefix("\"") && token.hasSuffix("\"") && token.count >= 2 {
            token = String(token.dropFirst().dropLast())
        }
        return token.isEmpty ? nil : token
    }
}
