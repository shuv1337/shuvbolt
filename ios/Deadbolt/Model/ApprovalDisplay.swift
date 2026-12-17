import Foundation

/// What an approval shows, split by trust. The headline uses only fields the
/// vault verified (origin device, vault, canonical destination host); every
/// string the caller chose goes in `callerSupplied`, rendered quoted.
struct ApprovalDisplay: Equatable {
    struct Quote: Equatable, Identifiable {
        let label: String
        let text: String
        var id: String { label }
    }

    let headline: String
    let subheadline: String
    let destination: String?
    let rpID: String?
    let browser: String?
    let sensitiveAction: Bool
    let verificationReason: String
    let callerSupplied: [Quote]

    init(_ approval: MobilePendingApproval) {
        func line(_ value: String) -> String {
            Self.clean(value, limit: 80).replacingOccurrences(of: "\n", with: " ")
        }
        let device = line(approval.originDeviceName)
        sensitiveAction = approval.isPasskey && approval.passkeyContext != "sign_in"
        if approval.isPasskey {
            headline = sensitiveAction ? "Re-authenticate with a passkey" : "Sign in with a passkey"
            subheadline = "Requested by \(device)"
            rpID = approval.rpId.map { Self.clean($0, limit: 253) }
            browser = approval.browserLabel.map { Self.clean($0, limit: 80) }
            let rp = rpID ?? ""
            verificationReason = sensitiveAction
                ? String(localized: "Approve a potentially sensitive action on \(rp) from \(device)")
                : String(localized: "Approve one passkey sign-in to \(rp) from \(device)")
        } else {
            headline = "\(device) is asking for a secret"
            let vault = line(approval.vaultName)
            subheadline = "\(vault) vault"
            verificationReason = String(localized: "Allow \(device) to use \(vault)")
            rpID = nil
            browser = nil
        }
        let host = Self.clean(approval.destination, limit: approval.isPasskey ? 268 : 253)
        destination = host.isEmpty ? nil : host
        let queries = Array(Set((approval.candidates + approval.exactItems).map(\.query).filter { !$0.isEmpty })).sorted()
        callerSupplied = [
            Quote(label: "Purpose", text: Self.clean(approval.purpose)),
            Quote(label: "Command", text: Self.clean(approval.command)),
            Quote(label: "Caller", text: Self.clean(approval.caller)),
            Quote(label: "Delivered as", text: Self.clean(approval.carried)),
            Quote(label: queries.count > 1 ? "Queries" : "Query", text: Self.clean(queries.joined(separator: "\n"))),
        ].filter { !$0.text.isEmpty }
    }

    /// Defense in depth over Rust's own stripping: drops control characters
    /// and bidi overrides, keeps newlines, and bounds the length.
    static func clean(_ text: String, limit: Int = 600) -> String {
        let bidi: ClosedRange<UInt32> = 0x202A...0x202E
        let isolates: ClosedRange<UInt32> = 0x2066...0x2069
        let scalars = text.unicodeScalars.filter { scalar in
            if scalar == "\n" { return true }
            if bidi.contains(scalar.value) || isolates.contains(scalar.value) { return false }
            if scalar.value == 0x200E || scalar.value == 0x200F || scalar.value == 0x061C { return false }
            return !scalar.properties.generalCategory.isControlOrFormat
        }
        let cleaned = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.count > limit ? String(cleaned.prefix(limit)) + "…" : cleaned
    }
}

private extension Unicode.GeneralCategory {
    var isControlOrFormat: Bool { self == .control || self == .format }
}

/// M4: a remote approval. Allow (once or for 15 minutes) needs a fresh Face
/// ID check; Deny signs and sends at once. While either is in flight every
