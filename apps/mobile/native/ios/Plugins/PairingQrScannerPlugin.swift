// Camera QR scanner behind `NativeQrScannerPlugin` (apps/mobile/src/qrScanner.ts).
//
// - `AVCaptureMetadataOutput` restricted to `.qr`; any other `formats` request is refused.
// - The first QR code ends the scan: `{ value }`. Closing the sheet: `{ cancelled: true }`.
// - The scanned text carries the pairing secret (`psk`): it is never logged, never put in an
//   error, and the JS side validates it (`isPairingUrl`) before anything else sees it.
// - Errors are fixed codes. Camera permission needs `NSCameraUsageDescription` in Info.plist.

import AVFoundation
import Capacitor
import Foundation
import UIKit

@objc(PairingQrScannerPlugin)
public class PairingQrScannerPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "PairingQrScannerPlugin"
    public let jsName = "PairingQrScanner"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "scan", returnType: CAPPluginReturnPromise),
    ]

    private var active: QrScannerViewController?

    @objc func scan(_ call: CAPPluginCall) {
        guard let formats = call.getArray("formats", String.self), formats == ["QR_CODE"] else {
            return call.reject("invalid")
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            present(call)
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { granted in
                if granted { self.present(call) } else { call.reject("unavailable") }
            }
        default:
            call.reject("unavailable")
        }
    }

    private func present(_ call: CAPPluginCall) {
        DispatchQueue.main.async { [self] in
            guard self.active == nil, let host = self.bridge?.viewController else {
                return call.reject("unavailable")
            }
            let scanner = QrScannerViewController { [weak self] outcome in
                self?.active = nil
                switch outcome {
                case .value(let text):
                    call.resolve(["value": text])
                case .cancelled:
                    call.resolve(["cancelled": true])
                case .unavailable:
                    call.reject("unavailable")
                }
            }
            // The camera is set up before anything is shown: on failure no sheet is ever presented.
            guard scanner.prepare() else {
                return call.reject("unavailable")
            }
            self.active = scanner
            scanner.modalPresentationStyle = .fullScreen
            host.present(scanner, animated: true)
        }
    }
}

enum QrScanOutcome {
    case value(String)
    case cancelled
    case unavailable
}

final class QrScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private var completion: ((QrScanOutcome) -> Void)?
    private let sessionQueue = DispatchQueue(label: "qr-scanner.session")
    private var prepared = false

    init(completion: @escaping (QrScanOutcome) -> Void) {
        self.completion = completion
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        return nil
    }

    /// Configures the camera. Called before the sheet is presented; `false` means do not present it.
    func prepare() -> Bool {
        if !prepared { prepared = configureSession() }
        return prepared
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        // The close button comes first, so the sheet can always be dismissed whatever happens next.
        let close = UIButton(type: .close)
        close.translatesAutoresizingMaskIntoConstraints = false
        close.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)
        view.addSubview(close)
        NSLayoutConstraint.activate([
            close.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 16),
            close.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -16),
        ])
        guard prepare() else {
            finish(.unavailable)
            return
        }
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        // Below the close button.
        view.layer.insertSublayer(layer, at: 0)
        preview = layer
        sessionQueue.async { self.session.startRunning() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    private func configureSession() -> Bool {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            return false
        }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return false }
        session.addOutput(output)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return false }
        // QR only: no other symbology is ever decoded.
        output.metadataObjectTypes = [.qr]
        output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
        return true
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard completion != nil else { return }
        for object in metadataObjects {
            guard let code = object as? AVMetadataMachineReadableCodeObject, code.type == .qr,
                  let text = code.stringValue else { continue }
            finish(.value(text))
            return
        }
    }

    @objc private func cancelTapped() {
        finish(.cancelled)
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        // Swiped away: counts as cancelled.
        finish(.cancelled)
    }

    /// Answers exactly once, stops the camera and closes the sheet.
    private func finish(_ outcome: QrScanOutcome) {
        guard let done = completion else { return }
        completion = nil
        sessionQueue.async { if self.session.isRunning { self.session.stopRunning() } }
        if presentingViewController != nil && !isBeingDismissed {
            dismiss(animated: true)
        }
        done(outcome)
    }
}
