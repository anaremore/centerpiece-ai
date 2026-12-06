//! LAN-only address guard, pinned resolver and certificate verifier for local hubs (Issue #25a).
//!
//! [`crate::netguard`] keeps internet connectors away from this machine and its network. A Philips
//! Hue bridge is the opposite case: it lives *only* on the local network, so its connections must
//! never leave it. This module is the narrow counterpart, used only by [`crate::hue`]:
//!
//! - [`is_lan_unicast_ip`] admits RFC 1918 IPv4 and IPv6 unique-local (`fc00::/7`) unicast
//!   addresses only. Loopback (so this daemon can never be made to call itself), link-local
//!   (including the `169.254.169.254` cloud metadata address), shared CGNAT, multicast,
//!   broadcast, unspecified and every public address are refused. Names are refused too: a bridge
//!   is addressed by an IP literal, or by the address an mDNS answer carried, checked the same way.
//! - [`PinnedBridgeResolver`] answers for exactly one synthetic name with exactly one verified
//!   address, so no DNS answer (and no rebinding) can redirect a bridge connection.
//! - [`HueCertVerifier`] replaces the Web PKI for bridge connections. A bridge certificate is
//!   accepted only if its subject `CN` is the expected bridge ID (compared in constant time) and
//!   either it chains to an embedded Signify Hue root, or its `SubjectPublicKeyInfo` matches the
//!   SHA-256 pin sealed in the vault at pairing time. Anything else fails the TLS handshake, before
//!   a single HTTP byte (and so before the `hue-application-key` header) is written.

#![forbid(unsafe_code)]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// The Signify "root-bridge" CA (`C=NL, O=Philips Hue, CN=root-bridge`, 2017–2038) that signs the
/// certificates of bridges on current firmware. SHA-256 fingerprint
/// `F0:BD:8E:65:09:E8:2F:77:4D:63:BC:00:9D:53:88:C9:69:FE:3D:CF:7D:6D:54:1D:63:51:B7:2B:89:8D:8A:CF`.
pub const SIGNIFY_ROOT_BRIDGE_PEM: &str = include_str!("hue/fixtures/signify_root_bridge.pem");

/// The newer Signify root (`C=NL, O=Signify Hue, CN=Hue Root CA 01`, 2025–2050), published next to
/// `root-bridge` in Signify's `huebridge_cacert.pem`. SHA-256 fingerprint
/// `D8:B8:94:48:B2:AF:8E:16:76:18:5A:C0:72:19:EE:9D:CB:C8:F0:1C:12:2A:02:6A:2A:4B:7B:5C:FE:03:28:B8`.
pub const SIGNIFY_HUE_ROOT_CA_01_PEM: &str = include_str!("hue/fixtures/signify_hue_root_ca_01.pem");

/// Length of a Hue bridge ID: 16 lowercase hex digits (the bridge's EUI-64).
pub const BRIDGE_ID_LEN: usize = 16;

/// The only name a bridge client resolves. `.invalid` can never be a real DNS name (RFC 6761).
pub const PINNED_BRIDGE_HOST: &str = "hue-bridge.invalid";

/// Whether `ip` is a private LAN unicast address: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
/// or IPv6 unique-local `fc00::/7`, and nothing else.
///
/// Refuses, among everything else, loopback (`127.0.0.0/8`, `::1`, and IPv4-mapped or
/// -compatible forms of it), link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`),
/// CGNAT (`100.64.0.0/10`), multicast, broadcast, unspecified and all public addresses.
#[must_use]
pub fn is_lan_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_lan_v4(ip),
        IpAddr::V6(ip) => {
            // `::ffff:a.b.c.d` and `::a.b.c.d` are IPv4 in disguise. A bridge is addressed by its
            // plain IPv4 address instead, so these are refused outright rather than unwrapped.
            if ip.to_ipv4_mapped().is_some() || ip.segments()[..6] == [0; 6] {
                return false;
            }
            is_lan_v6(ip)
        }
    }
}

fn is_lan_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 10 || (a == 172 && (16..32).contains(&b)) || (a == 192 && b == 168)
}

fn is_lan_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    (first & 0xfe00) == 0xfc00 && !ip.is_multicast() && !ip.is_loopback() && !ip.is_unspecified()
}

/// Parses an IP literal as typed (`192.168.1.20`, `fd00::2`, `[fd00::2]`) and admits it only if it
/// is a LAN unicast address ([`is_lan_unicast_ip`]). Host names, ports, zone IDs and anything else
/// are refused: there is no name resolution for bridges.
#[must_use]
pub fn parse_lan_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.len() > 64 {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip: IpAddr = unbracketed.parse().ok()?;
    // Brackets belong to IPv6 only.
    if ip.is_ipv4() && unbracketed.len() != trimmed.len() {
        return None;
    }
    is_lan_unicast_ip(ip).then_some(ip)
}

/// Whether `id` is a Hue bridge ID as this crate stores it: exactly 16 lowercase hex digits.
#[must_use]
pub fn valid_bridge_id(id: &str) -> bool {
    id.len() == BRIDGE_ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Lowercases a bridge ID as bridges and mDNS sometimes announce it (`001788FFFE1A2B3C`), and
/// returns it only if it is then valid.
#[must_use]
pub fn normalize_bridge_id(raw: &str) -> Option<String> {
    let id = raw.trim().to_ascii_lowercase();
    valid_bridge_id(&id).then_some(id)
}

/// A `reqwest` resolver that knows exactly one name, [`PINNED_BRIDGE_HOST`], and answers it with
/// exactly the one address that passed [`is_lan_unicast_ip`] (or a test's dial address). Every
/// other name fails. No DNS query is ever made.
#[derive(Debug, Clone)]
pub struct PinnedBridgeResolver {
    addr: SocketAddr,
}

impl PinnedBridgeResolver {
    #[must_use]
    pub const fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }
}

impl reqwest::dns::Resolve for PinnedBridgeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let pinned = name.as_str().eq_ignore_ascii_case(PINNED_BRIDGE_HOST);
        let addr = self.addr;
        Box::pin(async move {
            if !pinned {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "only the pinned bridge name resolves",
                )
                .into());
            }
            let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(addr));
            Ok(addrs)
        })
    }
}

/// The trust anchors a [`HueCertVerifier`] chains bridge certificates to.
#[derive(Clone)]
pub struct HueTrustAnchors {
    roots: Arc<RootCertStore>,
}

impl fmt::Debug for HueTrustAnchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HueTrustAnchors")
            .field("roots", &self.roots.len())
            .finish()
    }
}

impl HueTrustAnchors {
    /// The two Signify roots embedded in this crate.
    ///
    /// # Panics
    /// Never: the embedded PEM is fixed and parsed by a unit test.
    #[must_use]
    pub fn signify() -> Self {
        let mut roots = RootCertStore::empty();
        for pem in [SIGNIFY_ROOT_BRIDGE_PEM, SIGNIFY_HUE_ROOT_CA_01_PEM] {
            let der = CertificateDer::from_pem_slice(pem.as_bytes())
                .expect("the embedded Signify root is valid PEM");
            roots.add(der).expect("the embedded Signify root is a valid trust anchor");
        }
        Self { roots: Arc::new(roots) }
    }

    /// Other trust anchors instead of the Signify roots. For tests, which cannot sign with
    /// Signify's key; production code uses [`Self::signify`].
    ///
    /// # Errors
    /// If a certificate is not a usable trust anchor.
    pub fn from_der(certs: &[CertificateDer<'_>]) -> Result<Self, TlsError> {
        let mut roots = RootCertStore::empty();
        for cert in certs {
            roots.add(cert.clone().into_owned())?;
        }
        Ok(Self { roots: Arc::new(roots) })
    }
}

impl Default for HueTrustAnchors {
    fn default() -> Self {
        Self::signify()
    }
}

/// What a successful handshake showed about the bridge, for pinning at pairing time.
#[derive(Clone, PartialEq, Eq)]
pub struct ObservedBridge {
    /// The certificate's subject CN, a valid bridge ID.
    pub bridge_id: String,
    /// SHA-256 of the leaf certificate's DER `SubjectPublicKeyInfo`.
    pub spki_sha256: [u8; 32],
}

impl fmt::Debug for ObservedBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedBridge")
            .field("bridge_id", &self.bridge_id)
            .field("spki_sha256", &crate::ingest::hex_encode(&self.spki_sha256))
            .finish()
    }
}

/// The subject CN and SPKI hash of a DER certificate. `None` unless the certificate parses
/// completely and has exactly one `CN`, which is 16 ASCII hex digits (real Hue bridges emit
/// uppercase hex like `001788FFFE6CD52C`; stored normalized to lowercase).
#[must_use]
pub fn bridge_identity_of_cert(der: &[u8]) -> Option<ObservedBridge> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let mut names = cert.subject().iter_common_name();
    let cn = names.next()?.as_str().ok()?;
    if names.next().is_some() {
        return None;
    }
    let bridge_id = cn.to_ascii_lowercase();
    if !valid_bridge_id(&bridge_id) {
        return None;
    }
    let spki_sha256: [u8; 32] = Sha256::digest(cert.tbs_certificate.subject_pki.raw).into();
    Some(ObservedBridge {
        bridge_id,
        spki_sha256,
    })
}

/// SHA-256 of a DER certificate's `SubjectPublicKeyInfo`, whatever its subject.
#[must_use]
pub fn spki_sha256_of_cert(der: &[u8]) -> Option<[u8; 32]> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    rest.is_empty()
        .then(|| Sha256::digest(cert.tbs_certificate.subject_pki.raw).into())
}

/// Verifies a Hue bridge's TLS certificate instead of the Web PKI. See the module docs.
///
/// Never accepts a certificate whose `CN` is not the expected bridge ID. Without an expected ID
/// (the first pairing with a typed-in address), the `CN` must still be a valid bridge ID and the
/// certificate must chain to a trust anchor: a pin alone is never enough then.
pub struct HueCertVerifier {
    expected_bridge_id: Option<String>,
    pinned_spki_sha256: Option<[u8; 32]>,
    anchors: HueTrustAnchors,
    algorithms: WebPkiSupportedAlgorithms,
    observed: Mutex<Option<ObservedBridge>>,
    rejected: AtomicBool,
}

impl fmt::Debug for HueCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HueCertVerifier")
            .field("expected_bridge_id", &self.expected_bridge_id)
            .field("pinned", &self.pinned_spki_sha256.is_some())
            .field("anchors", &self.anchors)
            .finish_non_exhaustive()
    }
}

impl HueCertVerifier {
    /// A verifier for the bridge `expected_bridge_id` (if known), with the vault pin (if any).
    ///
    /// # Errors
    /// If `expected_bridge_id` is given and is not a valid bridge ID.
    pub fn new(
        expected_bridge_id: Option<&str>,
        pinned_spki_sha256: Option<[u8; 32]>,
        anchors: HueTrustAnchors,
    ) -> Result<Self, TlsError> {
        let expected_bridge_id = match expected_bridge_id {
            Some(id) if valid_bridge_id(id) => Some(id.to_owned()),
            Some(_) => return Err(TlsError::General("invalid bridge id".to_owned())),
            None => None,
        };
        let algorithms = ring_provider().signature_verification_algorithms;
        Ok(Self {
            expected_bridge_id,
            pinned_spki_sha256,
            anchors,
            algorithms,
            observed: Mutex::new(None),
            rejected: AtomicBool::new(false),
        })
    }

    /// The bridge identity seen in the last certificate this verifier accepted.
    #[must_use]
    pub fn observed(&self) -> Option<ObservedBridge> {
        self.observed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether a certificate was refused since the last call. A refused handshake reaches the
    /// HTTP client only as a connection error; this tells it apart from an unreachable bridge.
    pub fn take_rejected(&self) -> bool {
        self.rejected.swap(false, Ordering::SeqCst)
    }

    fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ObservedBridge, TlsError> {
        let Some(seen) = bridge_identity_of_cert(end_entity) else {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        };
        if let Some(expected) = &self.expected_bridge_id {
            let same: bool = seen.bridge_id.as_bytes().ct_eq(expected.as_bytes()).into();
            if !same {
                return Err(TlsError::InvalidCertificate(CertificateError::NotValidForName));
            }
        }
        let pinned = match (&self.expected_bridge_id, &self.pinned_spki_sha256) {
            (Some(_), Some(pin)) => bool::from(seen.spki_sha256.ct_eq(pin)),
            _ => false,
        };
        if !pinned && !self.chains_to_anchor(end_entity, intermediates, now) {
            return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        Ok(seen)
    }

    fn chains_to_anchor(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> bool {
        let Ok(parsed) = ParsedCertificate::try_from(end_entity) else {
            return false;
        };
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.anchors.roots,
            intermediates,
            now,
            self.algorithms.all,
        )
        .is_ok()
    }
}

impl ServerCertVerifier for HueCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        // Bridges are reached by a pinned address, not a name: the bridge ID in the CN is the name.
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match self.check(end_entity, intermediates, now) {
            Ok(seen) => {
                *self
                    .observed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(seen);
            }
            Err(err) => {
                self.rejected.store(true, Ordering::SeqCst);
                return Err(err);
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The `ring` provider, named explicitly as elsewhere in the tree, because rustls panics if it has to
/// guess between several.
///
/// rustls deprecates `ring` for its lack of post-quantum key exchange. Hue bridges offer classic
/// ECDHE only, and the connection never leaves the LAN.
#[allow(deprecated)]
#[must_use]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// A rustls client configuration that verifies with `verifier` only, sends no SNI (the pinned
/// name means nothing to a bridge) and offers HTTP/1.1.
///
/// # Errors
/// If the ring provider rejects the default protocol versions (it does not).
pub fn hue_tls_config(verifier: Arc<HueCertVerifier>) -> Result<rustls::ClientConfig, TlsError> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.enable_sni = false;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_rfc1918_and_ula_unicast_are_lan() {
        for ip in ["192.168.1.50", "10.0.0.5", "172.16.0.1", "172.31.255.254", "fd00::1", "fc00::2"] {
            assert!(is_lan_unicast_ip(ip.parse().expect("ip")), "{ip}");
            assert!(parse_lan_ip(ip).is_some(), "{ip}");
        }
        assert_eq!(parse_lan_ip("[fd00::1]"), Some("fd00::1".parse().expect("ip")));
        assert_eq!(parse_lan_ip(" 192.168.1.50 "), Some("192.168.1.50".parse().expect("ip")));
    }

    #[test]
    fn loopback_link_local_metadata_cgnat_public_and_special_are_not_lan() {
        for ip in [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.50",
            "::192.168.1.50",
            "169.254.169.254",
            "169.254.1.1",
            "fe80::1",
            "0.0.0.0",
            "::",
            "255.255.255.255",
            "224.0.0.251",
            "239.255.255.250",
            "ff02::fb",
            "100.64.0.1",
            "100.127.255.254",
            "8.8.8.8",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "11.0.0.1",
            "2606:4700::1111",
            "fec0::1",
            "64:ff9b::c0a8:132",
            "2002:c0a8:132::",
        ] {
            assert!(!is_lan_unicast_ip(ip.parse().expect("ip")), "{ip}");
            assert!(parse_lan_ip(ip).is_none(), "{ip}");
        }
    }

    #[test]
    fn names_and_malformed_input_are_refused() {
        for raw in [
            "localhost",
            "hue-bridge.local",
            "philips-hue",
            "192.168.1.50:443",
            "https://192.168.1.50",
            "192.168.1",
            "3232235826",
            "0xc0a80132",
            "fd00::1%eth0",
            "",
            " ",
            "[192.168.1.50]",
        ] {
            assert!(parse_lan_ip(raw).is_none(), "{raw:?}");
        }
    }

    #[test]
    fn bridge_ids_are_16_lowercase_hex() {
        assert!(valid_bridge_id("001788fffe1a2b3c"));
        assert!(!valid_bridge_id("001788FFFE1A2B3C"));
        assert!(!valid_bridge_id("001788fffe1a2b3"));
        assert!(!valid_bridge_id("001788fffe1a2b3cd"));
        assert!(!valid_bridge_id("001788fffe1a2b3g"));
        assert_eq!(
            normalize_bridge_id("001788FFFE1A2B3C").as_deref(),
            Some("001788fffe1a2b3c")
        );
        assert!(normalize_bridge_id("ECB5FA1A2B3C").is_none());
    }

    #[test]
    fn embedded_signify_roots_parse_and_are_the_published_ones() {
        let anchors = HueTrustAnchors::signify();
        assert_eq!(anchors.roots.len(), 2);
        let fingerprint = |pem: &str| {
            let der = CertificateDer::from_pem_slice(pem.as_bytes()).expect("pem");
            crate::ingest::hex_encode(&Sha256::digest(der.as_ref()))
        };
        assert_eq!(
            fingerprint(SIGNIFY_ROOT_BRIDGE_PEM),
            "f0bd8e6509e82f774d63bc009d5388c969fe3dcf7d6d541d6351b72b898d8acf"
        );
        assert_eq!(
            fingerprint(SIGNIFY_HUE_ROOT_CA_01_PEM),
            "d8b89448b2af8e1676185ac07219ee9dcbc8f01c122a026a2a4b7b5cfe0328b8"
        );
    }

    /// Every combination of CN, chain and pin, straight against the verifier.
    #[test]
    fn the_verifier_needs_the_cn_and_a_chain_or_the_pin() {
        use crate::hue::test_bridge::{cert_der, self_signed_pin, test_anchors, TestCert};
        let name = ServerName::try_from(PINNED_BRIDGE_HOST).expect("name");
        let id = "001788fffe000001";
        let verify = |expected: Option<&str>, pin: Option<[u8; 32]>, cert: &[u8]| {
            let verifier = HueCertVerifier::new(expected, pin, test_anchors()).expect("verifier");
            let result = verifier.verify_server_cert(
                &CertificateDer::from(cert),
                &[],
                &name,
                &[],
                UnixTime::now(),
            );
            assert_eq!(verifier.take_rejected(), result.is_err());
            assert_eq!(verifier.observed().is_some(), result.is_ok());
            result.map(|_| ())
        };
        let chained = cert_der(TestCert::Chained);
        let wrong_cn = cert_der(TestCert::WrongCn);
        let self_signed = cert_der(TestCert::SelfSigned);
        let wrong_cn_pin = spki_sha256_of_cert(wrong_cn).expect("pin");

        assert!(verify(Some(id), None, chained).is_ok());
        assert!(verify(None, None, chained).is_ok());
        assert!(verify(Some(id), Some(self_signed_pin()), self_signed).is_ok());

        let not_for_name = Err(TlsError::InvalidCertificate(CertificateError::NotValidForName));
        let unknown = Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer));
        // A trusted chain or a matching pin never makes up for the wrong bridge ID.
        assert_eq!(verify(Some(id), None, wrong_cn), not_for_name);
        assert_eq!(verify(Some(id), Some(wrong_cn_pin), wrong_cn), not_for_name);
        // A self-signed certificate needs its pin, and a pin needs a known bridge ID.
        assert_eq!(verify(Some(id), None, self_signed), unknown);
        assert_eq!(verify(Some(id), Some([0; 32]), self_signed), unknown);
        assert_eq!(verify(None, Some(self_signed_pin()), self_signed), unknown);
        // The production roots trust no test CA.
        let signify = HueCertVerifier::new(Some(id), None, HueTrustAnchors::signify()).expect("v");
        assert!(signify
            .verify_server_cert(&CertificateDer::from(chained), &[], &name, &[], UnixTime::now())
            .is_err());
        // Garbage and malformed IDs.
        assert_eq!(
            verify(Some(id), None, b"not a certificate"),
            Err(TlsError::InvalidCertificate(CertificateError::BadEncoding))
        );
        assert!(HueCertVerifier::new(Some("001788FFFE000001"), None, test_anchors()).is_err());

        // Real Hue bridges emit uppercase hex in the certificate CN (e.g. `001788FFFE6CD52C`);
        // `bridge_identity_of_cert` must accept it and normalize to lowercase.
        let mut upper_der = chained.to_vec();
        let needle = b"001788fffe000001";
        let pos = upper_der
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("CN present in test cert");
        upper_der[pos..pos + needle.len()].copy_from_slice(b"001788FFFE000001");
        let observed = bridge_identity_of_cert(&upper_der).expect("uppercase CN accepted");
        assert_eq!(observed.bridge_id, "001788fffe000001");
    }

    #[tokio::test]
    async fn the_resolver_answers_only_the_pinned_name() {
        use reqwest::dns::Resolve;
        let addr: SocketAddr = "192.168.1.50:443".parse().expect("addr");
        let resolver = PinnedBridgeResolver::new(addr);
        let mut addrs = resolver
            .resolve(PINNED_BRIDGE_HOST.parse().expect("name"))
            .await
            .expect("pinned");
        assert_eq!(addrs.next(), Some(addr));
        assert!(addrs.next().is_none());
        for other in ["localhost", "example.com", "hue-bridge.invalid.evil.com"] {
            assert!(resolver.resolve(other.parse().expect("name")).await.is_err(), "{other}");
        }
    }
}
