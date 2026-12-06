import AVFoundation
import SwiftUI

/// Camera QR scanner for `shuvbolt-sync:v1:…` payloads printed by `shuvbolt mobile pair`.
struct QRScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    let onScanned: @MainActor (String) -> Void

    @State private var authorization: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            ZStack {
                switch authorization {
                case .authorized:
                    if let errorMessage {
                        ContentUnavailableView(
                            "Camera Unavailable",
                            systemImage: "camera.fill",
                            description: Text(errorMessage)
                        )
                    } else {
                        CameraPreview { code in
                            onScanned(code)
                            dismiss()
                        } onError: { message in
                            errorMessage = message
                        }
                        .ignoresSafeArea(edges: .bottom)
                        .overlay(alignment: .bottom) {
                            Text("Point at the QR code printed by `shuvbolt mobile pair`.")
                                .font(.footnote)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 8)
                                .background(.ultraThinMaterial, in: Capsule())
                                .padding(.bottom, 28)
                        }
                    }
                case .notDetermined:
                    ProgressView("Requesting camera access…")
                        .task {
                            let granted = await AVCaptureDevice.requestAccess(for: .video)
                            authorization = granted ? .authorized : .denied
                        }
                case .denied, .restricted:
                    ContentUnavailableView(
                        "Camera Access Denied",
                        systemImage: "camera.fill",
                        description: Text("Enable camera access for Shuvbolt in Settings, or paste the sync payload instead.")
                    )
                @unknown default:
                    ContentUnavailableView(
                        "Camera Unavailable",
                        systemImage: "camera.fill",
                        description: Text("Paste the shuvbolt-sync:v1:… payload instead.")
                    )
                }
            }
            .navigationTitle("Scan Sync QR")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }
}

private struct CameraPreview: UIViewControllerRepresentable {
    let onScanned: @MainActor (String) -> Void
    let onError: @MainActor (String) -> Void

    func makeUIViewController(context: Context) -> ScannerViewController {
        ScannerViewController(onScanned: onScanned, onError: onError)
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {}
}

@MainActor
private final class ScannerViewController: UIViewController {
    private let onScanned: @MainActor (String) -> Void
    private let onError: @MainActor (String) -> Void
    private let capture = CaptureSessionBox()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private let delegateProxy: MetadataDelegateProxy
    private var delivered = false

    init(
        onScanned: @escaping @MainActor (String) -> Void,
        onError: @escaping @MainActor (String) -> Void
    ) {
        self.onScanned = onScanned
        self.onError = onError
        self.delegateProxy = MetadataDelegateProxy()
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        guard let device = AVCaptureDevice.default(for: .video) else {
            onError("This device does not have a camera.")
            return
        }
        let input: AVCaptureDeviceInput
        do {
            input = try AVCaptureDeviceInput(device: device)
        } catch {
            onError("Could not open camera: \(error.localizedDescription)")
            return
        }
        guard capture.session.canAddInput(input) else {
            onError("Could not configure camera input.")
            return
        }
        capture.session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard capture.session.canAddOutput(output) else {
            onError("Could not configure QR scanner.")
            return
        }
        capture.session.addOutput(output)
        delegateProxy.onCode = { [weak self] code in
            Task { @MainActor [weak self] in
                guard let self, !self.delivered else { return }
                self.delivered = true
                self.capture.stop()
                self.onScanned(code)
            }
        }
        output.setMetadataObjectsDelegate(delegateProxy, queue: DispatchQueue.main)
        if output.availableMetadataObjectTypes.contains(.qr) {
            output.metadataObjectTypes = [.qr]
        }

        let preview = AVCaptureVideoPreviewLayer(session: capture.session)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)
        previewLayer = preview
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        if !delivered {
            capture.start()
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        capture.stop()
    }
}

/// Serializes `AVCaptureSession` start/stop off the main thread for Swift 6
/// strict concurrency without sending a bare non-Sendable session.
private final class CaptureSessionBox: @unchecked Sendable {
    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "dev.shuv.shuvbolt.qr-session", qos: .userInitiated)

    func start() {
        queue.async { [self] in
            if !session.isRunning {
                session.startRunning()
            }
        }
    }

    func stop() {
        queue.async { [self] in
            if session.isRunning {
                session.stopRunning()
            }
        }
    }
}

private final class MetadataDelegateProxy: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    var onCode: (@Sendable (String) -> Void)?

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        for object in metadataObjects {
            if let readable = object as? AVMetadataMachineReadableCodeObject,
               readable.type == .qr,
               let value = readable.stringValue,
               !value.isEmpty {
                onCode?(value)
                return
            }
        }
    }
}
