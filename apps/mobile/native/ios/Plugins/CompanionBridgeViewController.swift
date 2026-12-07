// Registers the app-local plugins with the Capacitor bridge. Set this class as the custom class of
// the bridge view controller in `Main.storyboard` (see apps/mobile/README.md).

import Capacitor
import UIKit

class CompanionBridgeViewController: CAPBridgeViewController {
    override open func capacitorDidLoad() {
        bridge?.registerPluginInstance(DeviceSecureStoragePlugin())
        bridge?.registerPluginInstance(DeviceBiometricPlugin())
        bridge?.registerPluginInstance(PairingQrScannerPlugin())
        bridge?.registerPluginInstance(HealthKitBridgePlugin())
        bridge?.registerPluginInstance(ShareBridgePlugin())
        bridge?.registerPluginInstance(LanTransportPlugin())
    }
}
