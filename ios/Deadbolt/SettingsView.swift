import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var removing: VaultRecord?
    @State private var copiedToken = false
    @State private var serverInput = ""
    @State private var inputError: String?
    @State private var scanningQR = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(model.records) { record in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(record.label).font(.headline)
                            Text("\(record.itemCount) items · pack \(record.generation)")
                                .font(.subheadline).foregroundStyle(.secondary)
                            if let ts = record.lastSyncedUnix {
                                let date = Date(timeIntervalSince1970: TimeInterval(ts))
                                Text("Synced \(date.formatted(.relative(presentation: .named))) via \(record.lastSyncedHost ?? "server")")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Text(record.isExpired()
                                 ? "Keys expired \(record.expires.formatted(date: .abbreviated, time: .omitted))"
                                 : "Keys expire \(record.expires.formatted(date: .abbreviated, time: .omitted))")
                                .font(.subheadline)
                                .foregroundStyle(record.isExpired() ? .red : .secondary)
                        }
                        .swipeActions {
                            Button("Remove", role: .destructive) { removing = record }
                        }
                    }
                } header: {
                    Text("Vaults")
                } footer: {
                    Text("This phone holds a read-only copy of each vault. Sync over Tailscale or export again from your computer to update it or renew its keys.")
                }

                Section {
                    if let token = model.pairingToken {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Pairing Token")
                                .font(.subheadline.weight(.medium))
                            Text(token)
                                .font(.system(.caption2, design: .monospaced))
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .textSelection(.enabled)
                            HStack {
                                Button(copiedToken ? "Copied" : "Copy Pairing Token") {
                                    UIPasteboard.general.string = token
                                    copiedToken = true
                                }
                                .buttonStyle(.bordered)
                                ShareLink(item: token) { Image(systemName: "square.and.arrow.up") }
                                    .buttonStyle(.bordered)
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    ForEach(model.syncServers) { server in
                        SyncServerRow(server: server)
                            .swipeActions {
                                Button("Remove", role: .destructive) {
                                    model.removeSyncServer(server)
                                }
                            }
                    }

                    HStack(spacing: 8) {
                        TextField("shuvbolt-sync:v1:… or https://…", text: $serverInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                        Button("Add") { addServer(serverInput) }
                            .disabled(serverInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    Button {
                        scanningQR = true
                    } label: {
                        Label("Scan Sync QR Code", systemImage: "qrcode.viewfinder")
                    }

                    if !model.syncServers.isEmpty {
                        Button {
                            Task { await model.syncNow(silent: false) }
                        } label: {
                            HStack {
                                Label(model.syncing ? "Syncing…" : "Sync Now", systemImage: "arrow.triangle.2.circlepath")
                                Spacer()
                                if model.syncing { ProgressView() }
                            }
                        }
                        .disabled(model.syncing)
                    }

                    if let inputError {
                        Text(inputError)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                    if let syncError = model.syncError {
                        Text(syncError)
                            .font(.footnote)
                            .foregroundStyle(.orange)
                    }
                } header: {
                    Text("Sync over Tailscale")
                } footer: {
                    Text("Configure multiple computers for automatic failover. Swipe left on a server to remove it.")
                }

                Section("Add or update via file") {
                    AddVaultSteps()
                        .padding(.vertical, 6)
                }

                Section {
                    LabeledContent("AutoFill") {
                        Text("Settings → General → AutoFill & Passwords")
                            .font(.footnote).multilineTextAlignment(.trailing)
                    }
                } footer: {
                    Text("Turn on Shuvbolt there to fill passwords and sign in with passkeys in Safari and apps.")
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
            .sheet(isPresented: $scanningQR) {
                QRScannerSheet { code in
                    addServer(code)
                }
            }
            .confirmationDialog(
                "Remove \(removing?.label ?? "")?",
                isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                titleVisibility: .visible
            ) {
                Button("Remove from this iPhone", role: .destructive) {
                    if let record = removing {
                        Task {
                            await model.remove(record)
                            dismiss()
                        }
                    }
                }
            } message: {
                Text("Its keys and data leave this phone. The vault on your computer stays as it is.")
            }
        }
    }

    private func addServer(_ raw: String) {
        do {
            _ = try model.addSyncServer(input: raw)
            serverInput = ""
            inputError = nil
        } catch {
            inputError = error.localizedDescription
        }
    }
}
