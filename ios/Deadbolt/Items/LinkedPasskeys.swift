import SwiftUI

/// Deleting a login that has linked passkeys, as it stood when the dialog
/// opened: Rust refuses to delete passkeys the user wasn't shown.
struct LinkedDeletion: Equatable, Sendable {
    enum Choice { case loginOnly, withPasskeys }

    let itemId: String
    let vaultId: String
    let label: String
    let passkeyIds: [String]

    /// Nil when there is nothing to choose: any other item, or a login alone.
    init?(_ item: MobileItemSummary) {
        self.init(itemId: item.id, vaultId: item.vaultId, label: item.label, passkeys: item.passkeys)
    }

    init?(_ item: MobileItemDetail) {
        self.init(itemId: item.id, vaultId: item.vaultId, label: item.label, passkeys: item.passkeys)
    }

    private init?(itemId: String, vaultId: String, label: String, passkeys: [MobileLinkedPasskey]) {
        guard !passkeys.isEmpty else { return nil }
        self.itemId = itemId
        self.vaultId = vaultId
        self.label = label
        passkeyIds = passkeys.map(\.id)
    }

    /// What `deleteItem` takes: none keeps the passkeys and unlinks them.
    func deletePasskeyIds(_ choice: Choice) -> [String] {
        switch choice {
        case .loginOnly: []
        case .withPasskeys: passkeyIds
        }
    }
}

extension View {
    /// Asks whether a login's passkeys go with it. Keeping them comes first.
    func linkedDeletionDialog(
        _ deletion: Binding<LinkedDeletion?>, onDelete: @escaping (LinkedDeletion, LinkedDeletion.Choice) -> Void
    ) -> some View {
        confirmationDialog(
            "Delete \(deletion.wrappedValue?.label ?? "")?",
            isPresented: Binding(get: { deletion.wrappedValue != nil }, set: { if !$0 { deletion.wrappedValue = nil } }),
            titleVisibility: .visible,
            presenting: deletion.wrappedValue
        ) { pending in
            Button("Delete login only") { onDelete(pending, .loginOnly) }
            Button("Delete login and \(pending.passkeyIds.count) passkeys", role: .destructive) {
                onDelete(pending, .withPasskeys)
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("This applies to every device in this vault. Passkeys you keep appear as separate items.")
        }
    }
}

/// A login row's marker: a passkey, and how many when there are several.
struct PasskeyBadge: View {
    let count: Int

    var body: some View {
        HStack(spacing: 2) {
            Image(systemName: ItemKind.symbol("passkey"))
            if count > 1 { Text(count, format: .number).monospacedDigit() }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(count) passkeys")
    }
}

/// One linked passkey in its login's detail: the site, then what tells it
/// from another for the same site.
struct LinkedPasskeyRow: View {
    let passkey: MobileLinkedPasskey

    nonisolated static func title(_ passkey: MobileLinkedPasskey) -> String {
        passkey.rpId.isEmpty ? passkey.label : passkey.rpId
    }

    nonisolated static func detail(_ passkey: MobileLinkedPasskey) -> String {
        let created = passkey.created.flatMap { ItemFields.date($0) }?.formatted(date: .abbreviated, time: .omitted)
        let short = passkey.credentialShort.isEmpty ? passkey.shortId : passkey.credentialShort
        return [passkey.username, created.map { String(localized: "Created \($0)") }, short]
            .compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(Self.title(passkey))
            Text(Self.detail(passkey))
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}
