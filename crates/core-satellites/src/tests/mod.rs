//! Adversarial tests of the satellite client against an in-process ESPHome Noise server.

mod audio_tests;
mod mock;
mod proto_tests;
mod registry_tests;
mod session_tests;
mod transport;

use zeroize::Zeroizing;

use crate::psk::SatellitePsk;

/// The PSK the mock devices are provisioned with.
pub(crate) const PSK_BYTES: [u8; 32] = [
    0x5a, 0x11, 0x2b, 0x9c, 0x07, 0xe4, 0x3d, 0x88, 0x61, 0xf0, 0x1a, 0xc3, 0x4e, 0x92, 0x27, 0xb5,
    0x0d, 0x73, 0xae, 0x19, 0x64, 0xcf, 0x38, 0x81, 0xd6, 0x2f, 0x95, 0x4a, 0xe7, 0x0c, 0xb1, 0x56,
];

pub(crate) fn psk() -> SatellitePsk {
    SatellitePsk::from_bytes(Zeroizing::new(PSK_BYTES)).expect("valid psk")
}

/// Every textual form of the PSK a leak could take.
pub(crate) fn psk_forms() -> Vec<String> {
    let mut forms = vec![psk().to_base64().to_string()];
    forms.push(PSK_BYTES.iter().map(|b| format!("{b:02x}")).collect());
    forms.push(PSK_BYTES.iter().map(|b| format!("{b:02X}")).collect());
    forms.push(format!("{PSK_BYTES:?}"));
    forms.push(format!("{:?}", &PSK_BYTES[..8]));
    // A recognizable prefix of the base64 form.
    forms.push(forms[0][..12].to_owned());
    forms
}

pub(crate) fn assert_no_psk(text: &str) {
    for form in psk_forms() {
        assert!(!text.contains(&form), "PSK material leaked into: {text}");
    }
}

pub(crate) const CLIENT_INFO: &str = "test-hub";
