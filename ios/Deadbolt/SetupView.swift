import SwiftUI
import UniformTypeIdentifiers

/// First launch: pair over Tailscale Serve or import a manual `.dbmobile` file.
struct SetupView: View {
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 28) {
                    VStack(alignment: .leading, spacing: 8) {
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 44))
                            .foregroundStyle(.tint)
                        Text("Put a vault on this iPhone")
                            .font(.title2.bold())
                        Text("Your computer seals a copy of the vault to this phone's key. Only this phone can open it, and only after Face ID.")
                            .foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading, spacing: 14) {
                        Text("Sync over Tailscale")
                            .font(.title3.bold())
                        TailscaleSyncSetupCard()
                    }
                    Divider()
                    VStack(alignment: .leading, spacing: 14) {
                        Text("Or import a file manually")
                            .font(.title3.bold())
                        AddVaultSteps()
                    }
                }
                .padding()
            }
            .navigationTitle("Shuvbolt")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

/// Tailscale Serve sync setup controls: copy pairing token, add failover
/// servers by paste or QR code, view configured servers, and trigger sync.
struct TailscaleSyncSetupCard: View {
    @Environment(AppModel.self) private var model
    @State private var copiedToken = false
    @State private var serverInput = ""
    @State private var inputError: String?
    @State private var scanningQR = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let token = model.pairingToken {
                VStack(alignment: .leading, spacing: 8) {
                    Text("1. Pair this iPhone on your computer")
                        .font(.headline)
                    Text(token)
                        .font(.system(.caption2, design: .monospaced))
                        .lineLimit(3)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.fill.tertiary, in: RoundedRectangle(cornerRadius: 8))
                    HStack {
                        Button(copiedToken ? "Copied Token" : "Copy Pairing Token") {
                            UIPasteboard.general.string = token
                            copiedToken = true
                        }
                        .buttonStyle(.borderedProminent)
                        ShareLink(item: token) { Image(systemName: "square.and.arrow.up") }
                            .buttonStyle(.bordered)
                    }
                    Text("shuvbolt mobile pair --name \"iPhone\" --phone \"<token>\"")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("2. Add sync server")
                    .font(.headline)
                HStack(spacing: 8) {
                    TextField("shuvbolt-sync:v1:… or https://…", text: $serverInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .textFieldStyle(.roundedBorder)
                    Button("Add") { addServer(serverInput) }
                        .buttonStyle(.borderedProminent)
                        .disabled(serverInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                Button {
                    scanningQR = true
                } label: {
                    Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)

                if let inputError {
                    Text(inputError)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            }

            if !model.syncServers.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Servers (tried in order)")
                        .font(.subheadline.weight(.semibold))
                    ForEach(model.syncServers) { server in
                        HStack(alignment: .top, spacing: 8) {
                            SyncServerRow(server: server)
                            Spacer(minLength: 0)
                            Button(role: .destructive) {
                                model.removeSyncServer(server)
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Remove \(server.name)")
                        }
                        .padding(10)
                        .background(.fill.tertiary, in: RoundedRectangle(cornerRadius: 8))
                    }
                    Button {
                        Task { await model.syncNow(silent: false) }
                    } label: {
                        HStack {
                            if model.syncing {
                                ProgressView()
                            } else {
                                Image(systemName: "arrow.triangle.2.circlepath")
                            }
                            Text(model.syncing ? "Syncing…" : "Sync Now")
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.syncing)
                }
            }

            if let syncError = model.syncError {
                Text(syncError)
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }
        }
        .sheet(isPresented: $scanningQR) {
            QRScannerSheet { code in
                addServer(code)
            }
        }
    }

    private func addServer(_ raw: String) {
        do {
            _ = try model.addSyncServer(input: raw)
            serverInput = ""
            inputError = nil
            Task { await model.syncNow(silent: false) }
        } catch {
            inputError = error.localizedDescription
        }
    }
}

struct SyncServerRow: View {
    let server: SyncServer

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(server.name).font(.body.weight(.medium))
            Text(server.url)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            if let error = server.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.orange)
            } else if let ts = server.lastSuccessUnix {
                let date = Date(timeIntervalSince1970: TimeInterval(ts))
                Text("Synced \(date.formatted(.relative(presentation: .named)))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text("Not synced yet")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

/// The three steps to add a vault manually, also under Settings → Manual file import.
struct AddVaultSteps: View {
    @Environment(AppModel.self) private var model
    @State private var importing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Step(number: 1, title: "Copy this phone's key") {
                PhoneKeyCard()
            }
            Step(number: 2, title: "On your computer, run") {
                Text("shuvbolt mobile export --to <phone key>")
                    .font(.caption.monospaced())
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.fill.tertiary, in: RoundedRectangle(cornerRadius: 8))
                Text("Check it prints the same fingerprint, then AirDrop the .dbmobile file to this phone.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Step(number: 3, title: "Open the file in Shuvbolt") {
                let waiting = model.waitingExports()
                ForEach(waiting, id: \.self) { url in
                    Button {
                        Task { await model.importFile(url) }
                    } label: {
                        Label("Import \(url.lastPathComponent)", systemImage: "square.and.arrow.down")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                }
                Button {
                    importing = true
                } label: {
                    Label("Choose a file…", systemImage: "folder")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.deadboltExport, .data]) { result in
            if case let .success(url) = result {
                Task { await model.importFile(url) }
            }
        }
    }
}

struct PhoneKeyCard: View {
    @Environment(AppModel.self) private var model
    @State private var copied = false

    var body: some View {
        if let key = model.phoneKey {
            VStack(alignment: .leading, spacing: 10) {
                Text(key.text)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                    .accessibilityIdentifier("phone-key")
                HStack {
                    Label(key.fingerprint, systemImage: "checkmark.seal")
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("Fingerprint \(key.fingerprint)")
                    Spacer()
                    // The key is public: Universal Clipboard may carry it
                    // to the computer.
                    Button(copied ? "Copied" : "Copy") {
                        UIPasteboard.general.string = key.text
                        copied = true
                    }
                    .buttonStyle(.bordered)
                    ShareLink(item: key.text) { Image(systemName: "square.and.arrow.up") }
                        .buttonStyle(.bordered)
                }
            }
            .padding(12)
            .background(.fill.tertiary, in: RoundedRectangle(cornerRadius: 10))
        } else {
            ProgressView()
        }
    }
}

private struct Step<Content: View>: View {
    let number: Int
    let title: String
    @ViewBuilder var content: Content

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(number)")
                .font(.callout.bold())
                .frame(width: 26, height: 26)
                .background(Circle().fill(.tint.opacity(0.15)))
            VStack(alignment: .leading, spacing: 8) {
                Text(title).font(.headline)
                content
            }
        }
    }
}
