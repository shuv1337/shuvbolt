import SwiftUI

struct ChangePassphraseDraft {
    var current = ""
    var replacement = ""
    var confirmation = ""

    // Swift String equality allows canonically equivalent spellings. The
    // device derives its key from the exact UTF-8 bytes the user entered.
    var mismatch: Bool {
        !confirmation.isEmpty && !replacement.utf8.elementsEqual(confirmation.utf8)
    }

    var ready: Bool {
        !current.isEmpty && !replacement.isEmpty && !confirmation.isEmpty && !mismatch
    }
}

struct ChangePassphraseSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var draft = ChangePassphraseDraft()
    @State private var busy = false
    @State private var failure: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecretField(title: String(localized: "Current passphrase"), text: $draft.current)
                    SecretField(title: String(localized: "New passphrase"), text: $draft.replacement, purpose: .newPassphrase)
                    SecretField(title: String(localized: "Confirm new passphrase"), text: $draft.confirmation, purpose: .newPassphrase) {
                        save()
                    }
                    if draft.mismatch {
                        InlineError(message: String(localized: "The new passphrases don’t match."))
                    } else if let failure {
                        InlineError(message: failure)
                    }
                } footer: {
                    Text("This changes the passphrase on this device only. Use at least 8 characters.")
                }
                .disabled(busy)
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle("Change passphrase")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { dismiss() }
                        .disabled(busy)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if busy {
                        ProgressView().accessibilityLabel("Saving")
                    } else {
                        Button(role: .confirm) { save() }
                            .disabled(!draft.ready)
                            .accessibilityLabel("Save")
                    }
                }
            }
        }
        .interactiveDismissDisabled(busy)
        .trackedSheet(yieldsToLinks: false, busy: busy)
        .onChange(of: draft.current) { failure = nil }
        .onChange(of: draft.replacement) { failure = nil }
        .onChange(of: draft.confirmation) { failure = nil }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { draft = ChangePassphraseDraft() }
        }
        .onDisappear { draft = ChangePassphraseDraft() }
    }

    private func save() {
        guard draft.ready, !busy else { return }
        let current = draft.current, replacement = draft.replacement
        busy = true
        failure = nil
        Task {
            defer { busy = false }
            do {
                // AppModel.run dispatches the blocking KDFs through BlockingWork.
                try await model.run { session in
                    try session.changePassphrase(current: current, newPassphrase: replacement)
                }
                draft = ChangePassphraseDraft()
                dismiss()
            } catch MobileError.Locked {
                // AppModel.run already returned to the unlock screen.
            } catch {
                failure = Sentence.of(error)
            }
        }
    }
}
