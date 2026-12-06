import AuthenticationServices
import Foundation

/// The secret-free list iOS shows above the keyboard: one password identity
/// per login and saved site, one passkey identity per passkey. Its record
/// identifier is `<vault id>:<item id>`, which the extension reads back.
enum Identities {
    static func recordID(vault: String, item: String) -> String { "\(vault):\(item)" }

    static func parse(_ recordID: String?) -> (vault: String, item: String)? {
        guard let parts = recordID?.split(separator: ":"), parts.count == 2 else { return nil }
        return (String(parts[0]), String(parts[1]))
    }

    /// Confirms a QuickType password suggestion still matches `item` in the
    /// requested site's hits, guarding against stale suggestions after re-import.
    static func matchPassword(item: String, in siteHits: [ViewerHit]) -> ViewerHit? {
        siteHits.first { $0.itemId == item && $0.hasPassword }
    }

    /// Confirms a QuickType passkey suggestion still matches the item's
    /// relying party and credential id.
    static func matchesPasskey(_ hit: ViewerHit, rpID: String, credentialID: Data) -> Bool {
        guard let hitRp = hit.passkeyRpId,
              let hitCred = hit.passkeyCredentialId.flatMap(Base64URL.decode)
        else { return false }
        return hitRp.caseInsensitiveCompare(rpID) == .orderedSame && hitCred == credentialID
    }

    static func identities(of vaults: [OpenVault]) -> [any ASCredentialIdentity] {
        var out: [any ASCredentialIdentity] = []
        for vault in vaults {
            guard let hits = try? vault.handle.list() else { continue }
            for hit in hits {
                let record = recordID(vault: vault.record.id, item: hit.itemId)
                if let rp = hit.passkeyRpId,
                   let credential = hit.passkeyCredentialId.flatMap(Base64URL.decode) {
                    out.append(ASPasskeyCredentialIdentity(
                        relyingPartyIdentifier: rp,
                        userName: hit.username ?? "",
                        credentialID: credential,
                        userHandle: hit.passkeyUserHandle.flatMap(Base64URL.decode) ?? Data(),
                        recordIdentifier: record
                    ))
                }
                guard hit.hasPassword else { continue }
                for url in hit.urls {
                    out.append(ASPasswordCredentialIdentity(
                        serviceIdentifier: ASCredentialServiceIdentifier(identifier: url, type: .URL),
                        user: hit.username ?? "",
                        recordIdentifier: record
                    ))
                }
            }
        }
        return out
    }

    /// Replaces the store's identities with these vaults', when Deadbolt is
    /// turned on in Settings → General → AutoFill & Passwords.
    static func publish(_ vaults: [OpenVault]) async {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
        try? await store.replaceCredentialIdentities(identities(of: vaults))
    }

    static func clear() async {
        try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
    }
}
