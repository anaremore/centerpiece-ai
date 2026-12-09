//! 1-click managed local voice: the pinned, SHA-256-verified installer (Issue #35a, ADR-024).
//!
//! Nothing here runs unless the user asks for it on this machine (`POST /setup/voice/install`):
//! never at start, during discovery or in a chat turn. Every artifact is compiled in
//! ([`VoicePins::official`]) with its HTTPS URL, exact byte length and SHA-256 digest:
//!
//! - ONNX Runtime 1.22.0: Microsoft's `Microsoft.ML.OnnxRuntime` NuGet package (one archive for every
//!   platform), from which only this platform's shared library is extracted, under a byte cap, and
//!   checked against its own pinned digest;
//! - Parakeet TDT 0.6B v3 (INT8 ONNX) from Hugging Face at an immutable commit;
//! - Kokoro-82M v1.0 (INT8 ONNX) and its voice pack from the `kokoro-onnx` GitHub release.
//!
//! Downloads go through [`voice_download_client`]: HTTPS only, no proxy, public addresses only
//! (DNS rebinding included), at most [`MAX_REDIRECTS`] redirects and only to
//! [`PINNED_VOICE_CDN_HOSTS`] on port 443. Each streams into `<voice_dir>/.staging/<name>.part`
//! (`0600` on Unix), aborting as soon as it exceeds its pinned length, and is compared in constant
//! time with its pinned digest before anything is renamed into place. Any failure or cancel unlinks
//! the `.part` files; `manifest.json` is written last.

use std::{
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    body::Bytes,
    extract::State,
    http::StatusCode,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    Json,
};
use core_voice::{VoiceComponent, VoiceLayout};
use futures_util::{stream::BoxStream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson},
    records::audit_event,
    AppState,
};
use core_store::AuditStore;

/// The pinned ONNX Runtime release.
pub const ONNXRUNTIME_VERSION: &str = "1.22.0";
/// Version of `<voice_dir>/manifest.json`.
pub const VOICE_MANIFEST_VERSION: u32 = 1;
/// Redirects followed per download, at most.
pub const MAX_REDIRECTS: usize = 5;
/// The only hosts a download may be redirected to (exact names), besides the subdomains of
/// [`PINNED_VOICE_CDN_SUFFIXES`].
pub const PINNED_VOICE_CDN_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "huggingface.co",
    "hf.co",
    "api.nuget.org",
];
/// Subdomains of these are pinned CDN hosts too (`us.aws.cdn.hf.co`, `cdn-lfs.huggingface.co`).
pub const PINNED_VOICE_CDN_SUFFIXES: &[&str] = &[".hf.co", ".huggingface.co"];
/// Largest `manifest.json` read.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// Progress events sent at most this often per file.
const PROGRESS_EVERY_BYTES: u64 = 4 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// A download that sends nothing for this long fails.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------------------------
// The pinned manifest
// ---------------------------------------------------------------------------------------------

/// One file to download, with its pinned length and SHA-256 digest. `dest` is relative to the
/// voice directory (`stt/vocab.txt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedFile {
    pub url: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub dest: String,
}

/// The ONNX Runtime archive and the one member extracted from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedRuntime {
    pub archive: PinnedFile,
    /// The path of the shared library inside the archive.
    pub member: String,
    pub member_size: u64,
    pub member_sha256: [u8; 32],
}

/// Everything the installer may download for this platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoicePins {
    pub runtime: PinnedRuntime,
    pub stt: Vec<PinnedFile>,
    pub tts: Vec<PinnedFile>,
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("a pinned digest must be lower-case hex"),
    }
}

/// A 64-character hex digest, checked at compile time.
const fn hex32(hex: &str) -> [u8; 32] {
    let bytes = hex.as_bytes();
    assert!(bytes.len() == 64, "a pinned digest has 64 hex characters");
    let mut out = [0_u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

/// `Microsoft.ML.OnnxRuntime` 1.22.0. Length and SHA-256 measured from the download, whose SHA-512
/// matched NuGet's catalog `packageHash`
/// (`zb3eqkL6hHPGzZgArsuTH9VWdUs4ooKTJHBXF6ZZfQsPvzModaAEv3u69zwtqKuwUJ/DPc8i+uKoyXMzdwqrPg==`).
const ORT_NUPKG_URL: &str =
    "https://api.nuget.org/v3-flatcontainer/microsoft.ml.onnxruntime/1.22.0/microsoft.ml.onnxruntime.1.22.0.nupkg";
const ORT_NUPKG_SIZE: u64 = 121_402_697;
const ORT_NUPKG_SHA256: [u8; 32] =
    hex32("d571e63a2329baacb713f441e65ad75284de354db6e1ac435fe4bebbb417986a");

/// This platform's library in the package: `(member, length, SHA-256)`, measured.
const fn ort_member() -> Option<(&'static str, u64, [u8; 32])> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Some((
            "runtimes/win-x64/native/onnxruntime.dll",
            12_418_080,
            hex32("579b636403983254346a5c1d80bd28f1519cd1e284cd204f8d4ff41f8d711559"),
        ))
    } else if cfg!(all(windows, target_arch = "aarch64")) {
        Some((
            "runtimes/win-arm64/native/onnxruntime.dll",
            12_679_728,
            hex32("79281671a386ed1baab9dbdbb09fe55f99577011472e9526cf9d0b468bb6bcc7"),
        ))
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some((
            "runtimes/osx-arm64/native/libonnxruntime.dylib",
            33_514_304,
            hex32("6c2f8af5def6e533f17383a4f07dc4eabbd4807d242a478b69f62fcfbe3c1dd3"),
        ))
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some((
            "runtimes/osx-x64/native/libonnxruntime.dylib",
            37_737_280,
            hex32("c3b6c4eb78c7f4b52fb51bfff605176a01cee050f829326bb073ddd22fb42849"),
        ))
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some((
            "runtimes/linux-x64/native/libonnxruntime.so",
            21_042_416,
            hex32("3da6146e14e7b8aaec625dde11d6114c7457c87a5f93d744897da8781e35c673"),
        ))
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some((
            "runtimes/linux-arm64/native/libonnxruntime.so",
            17_643_256,
            hex32("0afd69a0ae38c5099fd0e8604dda398ac43dee67cd9c6394b5142b19e82528de"),
        ))
    } else {
        None
    }
}

/// `istupakov/parakeet-tdt-0.6b-v3-onnx` at this immutable commit.
const PARAKEET_BASE: &str = "https://huggingface.co/istupakov/parakeet-tdt-0.6b-v3-onnx/resolve/8f23f0c03c8761650bdb5b40aaf3e40d2c15f1ce";
/// `(file, length, SHA-256)`. The three graphs: Hugging Face's LFS `oid` (SHA-256) and `size`.
/// `vocab.txt` and `config.json` are not LFS files: measured, with their git blob SHA-1 matching
/// the tree's `oid`.
const PARAKEET_FILES: [(&str, u64, [u8; 32]); 5] = [
    (
        "nemo128.onnx",
        139_764,
        hex32("a9fde1486ebfcc08f328d75ad4610c67835fea58c73ba57e3209a6f6cf019e9f"),
    ),
    (
        "encoder-model.int8.onnx",
        652_183_999,
        hex32("6139d2fa7e1b086097b277c7149725edbab89cc7c7ae64b23c741be4055aff09"),
    ),
    (
        "decoder_joint-model.int8.onnx",
        18_202_004,
        hex32("eea7483ee3d1a30375daedc8ed83e3960c91b098812127a0d99d1c8977667a70"),
    ),
    (
        "vocab.txt",
        93_939,
        hex32("d58544679ea4bc6ac563d1f545eb7d474bd6cfa467f0a6e2c1dc1c7d37e3c35d"),
    ),
    (
        "config.json",
        97,
        hex32("666903c76b9798caf2c210afd4f6cd60b08a8dbf9800ec8d7a3bc0d2148ac466"),
    ),
];

/// `thewh1teagle/kokoro-onnx` release `model-files-v1.0`. GitHub publishes no digest for these
/// assets: lengths match the Releases API, digests measured (ADR-024).
const KOKORO_BASE: &str =
    "https://github.com/thewh1teagle/kokoro-onnx/releases/download/model-files-v1.0";
const KOKORO_FILES: [(&str, u64, [u8; 32]); 2] = [
    (
        "kokoro-v1.0.int8.onnx",
        92_361_271,
        hex32("6e742170d309016e5891a994e1ce1559c702a2ccd0075e67ef7157974f6406cb"),
    ),
    (
        "voices-v1.0.bin",
        28_214_398,
        hex32("bca610b8308e8d99f32e6fe4197e7ec01679264efed0cac9140fe9c29f1fbf7d"),
    ),
];

impl VoicePins {
    /// The compiled-in pins, or `None` on a platform without a pinned ONNX Runtime.
    #[must_use]
    pub fn official() -> Option<Self> {
        let (member, member_size, member_sha256) = ort_member()?;
        let files = |base: &str, dir: &str, list: &[(&str, u64, [u8; 32])]| {
            list.iter()
                .map(|(name, size, sha256)| PinnedFile {
                    url: format!("{base}/{name}"),
                    size: *size,
                    sha256: *sha256,
                    dest: format!("{dir}/{name}"),
                })
                .collect::<Vec<_>>()
        };
        Some(Self {
            runtime: PinnedRuntime {
                archive: PinnedFile {
                    url: ORT_NUPKG_URL.to_owned(),
                    size: ORT_NUPKG_SIZE,
                    sha256: ORT_NUPKG_SHA256,
                    dest: "onnxruntime.nupkg".to_owned(),
                },
                member: member.to_owned(),
                member_size,
                member_sha256,
            },
            stt: files(PARAKEET_BASE, "stt", &PARAKEET_FILES),
            tts: files(KOKORO_BASE, "tts", &KOKORO_FILES),
        })
    }

    fn files(&self, component: VoiceComponent) -> &[PinnedFile] {
        match component {
            VoiceComponent::Stt => &self.stt,
            VoiceComponent::Tts => &self.tts,
        }
    }

    /// Bytes still to download for `wanted`, given what is installed.
    #[must_use]
    pub fn installable_bytes(&self, installed: InstalledVoice, wanted: Components) -> u64 {
        let mut total = 0;
        let stt = wanted.stt() && !installed.stt;
        let tts = wanted.tts() && !installed.tts;
        if (stt || tts) && !installed.runtime {
            total += self.runtime.archive.size;
        }
        if stt {
            total += self.stt.iter().map(|f| f.size).sum::<u64>();
        }
        if tts {
            total += self.tts.iter().map(|f| f.size).sum::<u64>();
        }
        total
    }
}

// ---------------------------------------------------------------------------------------------
// SSRF-hardened download client
// ---------------------------------------------------------------------------------------------

/// Whether a download (or a redirect) may go to `url`: `https` on port 443, no user info, a host
/// *name* that is pinned. IP literals, `localhost` and every other name are refused, before any
/// connection is made.
pub fn check_cdn_url(url: &url::Url) -> Result<(), &'static str> {
    if url.scheme() != "https" {
        return Err("only https is allowed");
    }
    if url.port_or_known_default() != Some(443) {
        return Err("only port 443 is allowed");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("user info is not allowed");
    }
    let Some(url::Host::Domain(host)) = url.host() else {
        return Err("only pinned host names are allowed");
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let pinned = PINNED_VOICE_CDN_HOSTS.contains(&host.as_str())
        || PINNED_VOICE_CDN_SUFFIXES.iter().any(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(|label| !label.is_empty() && !label.ends_with('.'))
        });
    if pinned {
        Ok(())
    } else {
        Err("the host is not a pinned voice download host")
    }
}

/// The client every voice download uses: HTTPS only, no proxy, public addresses only (checked at
/// every resolution), at most [`MAX_REDIRECTS`] redirects, each to a pinned host
/// ([`check_cdn_url`]).
pub fn voice_download_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .dns_resolver(Arc::new(core_connectors::netguard::PublicOnlyResolver))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                return attempt.error("too many redirects");
            }
            match check_cdn_url(attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(reason) => attempt.error(reason),
            }
        }))
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
}

/// Why an install failed. `code` is stable; `message` is for people and never holds a URL with
/// a query, a path on this machine or file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallError {
    pub code: &'static str,
    pub message: String,
}

impl InstallError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn disk(err: &std::io::Error) -> Self {
        Self::new(
            "disk_error",
            format!("cannot write the voice files ({:?})", err.kind()),
        )
    }
}

/// An opened download: its declared length and its body.
pub struct ArtifactStream {
    pub content_length: Option<u64>,
    pub body: BoxStream<'static, Result<Bytes, InstallError>>,
}

/// Where artifacts come from: the network in production ([`HttpsArtifactSource`]), memory in tests.
#[async_trait]
pub trait ArtifactSource: Send + Sync {
    async fn open(&self, url: &str) -> Result<ArtifactStream, InstallError>;
}

/// Downloads through [`voice_download_client`].
pub struct HttpsArtifactSource;

#[async_trait]
impl ArtifactSource for HttpsArtifactSource {
    async fn open(&self, url: &str) -> Result<ArtifactStream, InstallError> {
        let parsed = url::Url::parse(url)
            .map_err(|_| InstallError::new("download_failed", "a pinned URL is malformed"))?;
        check_cdn_url(&parsed).map_err(|reason| InstallError::new("redirect_refused", reason))?;
        let client = voice_download_client()
            .map_err(|_| InstallError::new("download_failed", "cannot set up HTTPS"))?;
        let response = client.get(parsed).send().await.map_err(|err| {
            if err.is_redirect() {
                InstallError::new(
                    "redirect_refused",
                    "a download was redirected off the pinned hosts",
                )
            } else {
                InstallError::new("download_failed", "a download could not be started")
            }
        })?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(InstallError::new(
                "download_failed",
                format!("a download answered HTTP {}", response.status().as_u16()),
            ));
        }
        let content_length = response.content_length();
        let body = response
            .bytes_stream()
            .map(|chunk| {
                chunk
                    .map_err(|_| InstallError::new("download_failed", "a download was interrupted"))
            })
            .boxed();
        Ok(ArtifactStream {
            content_length,
            body,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Streaming verification
// ---------------------------------------------------------------------------------------------

/// Creates `path` for writing, failing if it exists; owner-only on Unix.
fn create_part(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

fn digest_matches(actual: &[u8], expected: &[u8; 32]) -> bool {
    actual.ct_eq(expected.as_slice()).into()
}

/// Streams `stream` into a new file at `part`, enforcing `expected_size` exactly (a declared
/// `Content-Length` that differs is refused before anything is written; one byte more than
/// expected aborts at once) and comparing the SHA-256 in constant time. On any error `part` is
/// removed.
pub async fn stream_verified(
    stream: ArtifactStream,
    expected_size: u64,
    expected_sha256: &[u8; 32],
    part: &Path,
    progress: &mut (dyn FnMut(u64) + Send),
) -> Result<(), InstallError> {
    let result =
        stream_verified_inner(stream, expected_size, expected_sha256, part, progress).await;
    if result.is_err() {
        let _ = std::fs::remove_file(part);
    }
    result
}

async fn stream_verified_inner(
    mut stream: ArtifactStream,
    expected_size: u64,
    expected_sha256: &[u8; 32],
    part: &Path,
    progress: &mut (dyn FnMut(u64) + Send),
) -> Result<(), InstallError> {
    if stream
        .content_length
        .is_some_and(|declared| declared != expected_size)
    {
        return Err(InstallError::new(
            "size_mismatch",
            "a download does not have its pinned length",
        ));
    }
    let file = create_part(part).map_err(|err| InstallError::disk(&err))?;
    let mut file = tokio::fs::File::from_std(file);
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let mut reported: u64 = 0;
    while let Some(chunk) = stream.body.next().await {
        let chunk = chunk?;
        let len = chunk.len() as u64;
        if written.saturating_add(len) > expected_size {
            return Err(InstallError::new(
                "size_mismatch",
                "a download is longer than its pinned length",
            ));
        }
        hasher.update(&chunk);
        tokio::io::AsyncWriteExt::write_all(&mut file, &chunk)
            .await
            .map_err(|err| InstallError::disk(&err))?;
        written += len;
        if written - reported >= PROGRESS_EVERY_BYTES || written == expected_size {
            progress(written - reported);
            reported = written;
        }
    }
    if written != expected_size {
        return Err(InstallError::new(
            "size_mismatch",
            "a download is shorter than its pinned length",
        ));
    }
    if !digest_matches(&hasher.finalize(), expected_sha256) {
        return Err(InstallError::new(
            "digest_mismatch",
            "a download does not match its pinned SHA-256",
        ));
    }
    tokio::io::AsyncWriteExt::flush(&mut file)
        .await
        .map_err(|err| InstallError::disk(&err))?;
    file.sync_all()
        .await
        .map_err(|err| InstallError::disk(&err))?;
    Ok(())
}

/// Extracts the single `member` of the zip `archive` into a new file `out`: refused unless the
/// archive declares exactly `size` bytes for it, read with a cap of `size + 1` bytes whatever it
/// declares (a zip bomb stops there), and compared in constant time with `sha256`. `out` is removed
/// on any error.
pub fn extract_verified_member(
    archive: &Path,
    member: &str,
    size: u64,
    sha256: &[u8; 32],
    out: &Path,
) -> Result<(), InstallError> {
    let result = extract_inner(archive, member, size, sha256, out);
    if result.is_err() {
        let _ = std::fs::remove_file(out);
    }
    result
}

fn extract_inner(
    archive: &Path,
    member: &str,
    size: u64,
    sha256: &[u8; 32],
    out: &Path,
) -> Result<(), InstallError> {
    let bad = |message: &str| InstallError::new("extract_failed", message);
    let file = std::fs::File::open(archive).map_err(|err| InstallError::disk(&err))?;
    let mut zip = zip::ZipArchive::new(std::io::BufReader::new(file))
        .map_err(|_| bad("the ONNX Runtime archive is not a zip file"))?;
    let mut entry = zip
        .by_name(member)
        .map_err(|_| bad("the ONNX Runtime archive lacks the library"))?;
    if entry.size() != size {
        return Err(bad(
            "the library in the archive does not have its pinned length",
        ));
    }
    let mut output = create_part(out).map_err(|err| InstallError::disk(&err))?;
    let mut hasher = Sha256::new();
    let mut limited = (&mut entry).take(size + 1);
    let mut buffer = vec![0_u8; 256 * 1024];
    let mut written: u64 = 0;
    loop {
        let read = limited
            .read(&mut buffer)
            .map_err(|_| bad("the library in the archive is corrupt"))?;
        if read == 0 {
            break;
        }
        written += read as u64;
        if written > size {
            return Err(bad(
                "the library in the archive is longer than its pinned length",
            ));
        }
        hasher.update(&buffer[..read]);
        output
            .write_all(&buffer[..read])
            .map_err(|err| InstallError::disk(&err))?;
    }
    if written != size {
        return Err(bad(
            "the library in the archive is shorter than its pinned length",
        ));
    }
    if !digest_matches(&hasher.finalize(), sha256) {
        return Err(InstallError::new(
            "digest_mismatch",
            "the extracted library does not match its pinned SHA-256",
        ));
    }
    output.sync_all().map_err(|err| InstallError::disk(&err))?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The manifest of what is installed
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VoiceManifest {
    version: u32,
    onnxruntime_version: Option<String>,
    onnxruntime: Option<ManifestFile>,
    stt: Option<Vec<ManifestFile>>,
    tts: Option<Vec<ManifestFile>>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn runtime_entry(pins: &VoicePins) -> ManifestFile {
    ManifestFile {
        path: format!("lib/{}", core_voice::ort_dylib_name()),
        size: pins.runtime.member_size,
        sha256: hex(&pins.runtime.member_sha256),
    }
}

fn file_entries(files: &[PinnedFile]) -> Vec<ManifestFile> {
    files
        .iter()
        .map(|file| ManifestFile {
            path: file.dest.clone(),
            size: file.size,
            sha256: hex(&file.sha256),
        })
        .collect()
}

/// Which parts of the managed voice are installed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct InstalledVoice {
    pub runtime: bool,
    pub stt: bool,
    pub tts: bool,
}

impl InstalledVoice {
    /// Whether the sidecar can serve anything.
    #[must_use]
    pub fn any(self) -> bool {
        self.runtime && (self.stt || self.tts)
    }
}

fn read_manifest(layout: &VoiceLayout) -> Option<VoiceManifest> {
    let file = std::fs::File::open(layout.manifest()).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_MANIFEST_BYTES).read_to_end(&mut raw).ok()?;
    serde_json::from_slice::<VoiceManifest>(&raw)
        .ok()
        .filter(|manifest| manifest.version == VOICE_MANIFEST_VERSION)
}

/// Whether each recorded file is a regular file (not a link) of exactly its recorded length.
fn files_present(layout: &VoiceLayout, entries: &[ManifestFile]) -> bool {
    entries.iter().all(|entry| {
        let relative = Path::new(&entry.path);
        relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
            && std::fs::symlink_metadata(layout.root().join(relative))
                .is_ok_and(|meta| meta.file_type().is_file() && meta.len() == entry.size)
    })
}

/// What `manifest.json` says is installed, counting only entries that equal the compiled-in pins
/// and whose files are on disk with their pinned lengths. Digests were checked at install time.
#[must_use]
pub fn installed_voice(layout: &VoiceLayout, pins: Option<&VoicePins>) -> InstalledVoice {
    let (Some(pins), Some(manifest)) = (pins, read_manifest(layout)) else {
        return InstalledVoice::default();
    };
    let runtime = manifest.onnxruntime.as_ref() == Some(&runtime_entry(pins))
        && files_present(layout, std::slice::from_ref(&runtime_entry(pins)));
    let section = |recorded: &Option<Vec<ManifestFile>>, files: &[PinnedFile]| {
        let expected = file_entries(files);
        recorded.as_ref() == Some(&expected) && files_present(layout, &expected)
    };
    InstalledVoice {
        runtime,
        stt: section(&manifest.stt, &pins.stt),
        tts: section(&manifest.tts, &pins.tts),
    }
}

// ---------------------------------------------------------------------------------------------
// The install itself
// ---------------------------------------------------------------------------------------------

/// What `POST /setup/voice/install` asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Components {
    #[default]
    Both,
    Stt,
    Tts,
}

impl Components {
    #[must_use]
    pub fn stt(self) -> bool {
        matches!(self, Self::Both | Self::Stt)
    }

    #[must_use]
    pub fn tts(self) -> bool {
        matches!(self, Self::Both | Self::Tts)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::Stt => "stt",
            Self::Tts => "tts",
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest {
    #[serde(default)]
    components: Option<Components>,
}

/// Progress of the one install, shared by the SSE stream and `GET /setup/voice/status`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct VoiceInstallStatus {
    /// `idle`, `running`, `done`, `failed` or `cancelled`.
    pub state: &'static str,
    pub components: Option<Components>,
    /// The file being downloaded (`stt/encoder-model.int8.onnx`).
    pub file: Option<String>,
    pub completed_bytes: u64,
    pub total_bytes: u64,
    /// [`InstallError::code`] after a failure.
    pub error: Option<&'static str>,
}

/// The installer's shared state, part of the setup context.
pub(crate) struct VoiceInstaller {
    pub(crate) layout: Option<VoiceLayout>,
    pub(crate) pins: Option<VoicePins>,
    source: Arc<dyn ArtifactSource>,
    status: StdMutex<VoiceInstallStatus>,
    cancel: StdMutex<Option<watch::Sender<bool>>>,
    /// Holds a finished install task after it has published its outcome, for tests.
    #[cfg(test)]
    finish_gate: StdMutex<Option<Arc<tokio::sync::Semaphore>>>,
}

impl VoiceInstaller {
    pub(crate) fn new(
        layout: Option<VoiceLayout>,
        pins: Option<VoicePins>,
        source: Arc<dyn ArtifactSource>,
    ) -> Self {
        Self {
            layout,
            pins,
            source,
            status: StdMutex::new(VoiceInstallStatus {
                state: "idle",
                ..VoiceInstallStatus::default()
            }),
            cancel: StdMutex::new(None),
            #[cfg(test)]
            finish_gate: StdMutex::new(None),
        }
    }

    fn clear_cancel(&self) {
        *self
            .cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    fn status(&self) -> std::sync::MutexGuard<'_, VoiceInstallStatus> {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn installed(&self) -> InstalledVoice {
        match &self.layout {
            Some(layout) => installed_voice(layout, self.pins.as_ref()),
            None => InstalledVoice::default(),
        }
    }

    pub(crate) fn running(&self) -> bool {
        self.status().state == "running"
    }
}

/// One step of an install.
enum Step {
    Runtime,
    File(PinnedFile),
}

/// Removes every staged file it still holds when dropped: on failure, cancel or a panic.
struct Staged {
    staging: PathBuf,
    parts: Vec<PathBuf>,
}

impl Staged {
    fn part_for(&mut self, dest: &str) -> PathBuf {
        let name = dest.replace(['/', '\\'], "__");
        let part = self.staging.join(format!("{name}.part"));
        // A part left by a crash is never reused: it is replaced.
        let _ = std::fs::remove_file(&part);
        self.parts.push(part.clone());
        part
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        for part in self.parts.drain(..) {
            let _ = std::fs::remove_file(part);
        }
        let _ = std::fs::remove_dir(&self.staging);
    }
}

/// Removes every `*.part` left in `<voice_dir>/.staging/`, and the folder if it is then empty.
pub(crate) fn clean_staging(layout: &VoiceLayout) {
    let staging = layout.staging();
    if let Ok(entries) = std::fs::read_dir(&staging) {
        for entry in entries.flatten().take(1024) {
            let path = entry.path();
            let is_part = path.extension().is_some_and(|ext| ext == "part");
            let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
            if is_part && is_file {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    let _ = std::fs::remove_dir(&staging);
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// An SSE event from the install task.
#[derive(Debug, Clone)]
enum InstallEvent {
    Progress(VoiceInstallStatus),
    Ready(InstalledVoice),
    Error(InstallError),
}

/// Downloads, verifies and installs `wanted` into `layout`: [`stage_install`], `before_commit`,
/// then [`commit_install`].
#[cfg(test)]
async fn run_install(
    installer: &VoiceInstaller,
    layout: &VoiceLayout,
    pins: &VoicePins,
    wanted: Components,
    events: &mpsc::Sender<InstallEvent>,
    before_commit: impl std::future::Future<Output = ()>,
) -> Result<InstalledVoice, InstallError> {
    match stage_install(installer, layout, pins, wanted, events).await? {
        None => Ok(installed_voice(layout, Some(pins))),
        Some(plan) => {
            before_commit.await;
            commit_install(layout, pins, plan)
        }
    }
}

/// Everything downloaded and verified, waiting to be renamed into place. Dropping it removes the
/// staged files.
struct StagedInstall {
    staged: Staged,
    /// (staged file, final path) pairs.
    ready: Vec<(PathBuf, PathBuf)>,
    runtime: bool,
    stt: bool,
    tts: bool,
}

/// Downloads and verifies what `wanted` still lacks into `.staging/`, touching nothing installed.
/// `None` when nothing is missing. Safe to cancel (drop) at any point.
async fn stage_install(
    installer: &VoiceInstaller,
    layout: &VoiceLayout,
    pins: &VoicePins,
    wanted: Components,
    events: &mpsc::Sender<InstallEvent>,
) -> Result<Option<StagedInstall>, InstallError> {
    let installed = installed_voice(layout, Some(pins));
    let stt = wanted.stt() && !installed.stt;
    let tts = wanted.tts() && !installed.tts;
    let mut steps = Vec::new();
    if (stt || tts) && !installed.runtime {
        steps.push(Step::Runtime);
    }
    for (component, needed) in [(VoiceComponent::Stt, stt), (VoiceComponent::Tts, tts)] {
        if needed {
            steps.extend(pins.files(component).iter().cloned().map(Step::File));
        }
    }
    if steps.is_empty() {
        return Ok(None);
    }
    let total = pins.installable_bytes(installed, wanted);
    {
        let mut status = installer.status();
        status.total_bytes = total;
        status.completed_bytes = 0;
    }
    create_private_dir(layout.root()).map_err(|err| InstallError::disk(&err))?;
    create_private_dir(&layout.staging()).map_err(|err| InstallError::disk(&err))?;
    let mut staged = Staged {
        staging: layout.staging(),
        parts: Vec::new(),
    };
    // (staged file, final path) pairs, renamed only once everything is verified.
    let mut ready: Vec<(PathBuf, PathBuf)> = Vec::new();
    for step in &steps {
        let file = match step {
            Step::Runtime => &pins.runtime.archive,
            Step::File(file) => file,
        };
        {
            let mut status = installer.status();
            status.file = Some(file.dest.clone());
        }
        let part = staged.part_for(&file.dest);
        let stream = installer.source.open(&file.url).await?;
        let mut progress = |delta: u64| {
            let snapshot = {
                let mut status = installer.status();
                status.completed_bytes += delta;
                status.clone()
            };
            let _ = events.try_send(InstallEvent::Progress(snapshot));
        };
        stream_verified(stream, file.size, &file.sha256, &part, &mut progress).await?;
        match step {
            Step::Runtime => {
                let library = staged.part_for(&format!("lib/{}", core_voice::ort_dylib_name()));
                let (archive, member, size, sha) = (
                    part.clone(),
                    pins.runtime.member.clone(),
                    pins.runtime.member_size,
                    pins.runtime.member_sha256,
                );
                let out = library.clone();
                tokio::task::spawn_blocking(move || {
                    extract_verified_member(&archive, &member, size, &sha, &out)
                })
                .await
                .map_err(|_| InstallError::new("extract_failed", "extracting panicked"))??;
                let _ = std::fs::remove_file(&part);
                ready.push((library, layout.ort_dylib()));
            }
            Step::File(file) => ready.push((part, layout.root().join(&file.dest))),
        }
    }
    Ok(Some(StagedInstall {
        staged,
        ready,
        runtime: steps.iter().any(|step| matches!(step, Step::Runtime)),
        stt,
        tts,
    }))
}

/// Renames the verified files into place and writes `manifest.json` last. The sidecar must have
/// let go of the files first: files in use cannot be replaced on Windows.
fn commit_install(
    layout: &VoiceLayout,
    pins: &VoicePins,
    plan: StagedInstall,
) -> Result<InstalledVoice, InstallError> {
    let StagedInstall {
        mut staged,
        ready,
        runtime,
        stt,
        tts,
    } = plan;
    for (from, to) in &ready {
        if let Some(parent) = to.parent() {
            create_private_dir(parent).map_err(|err| InstallError::disk(&err))?;
        }
        std::fs::rename(from, to).map_err(|err| InstallError::disk(&err))?;
    }
    staged.parts.clear();
    let mut manifest = read_manifest(layout).unwrap_or(VoiceManifest {
        version: VOICE_MANIFEST_VERSION,
        ..VoiceManifest::default()
    });
    if runtime {
        manifest.onnxruntime = Some(runtime_entry(pins));
        manifest.onnxruntime_version = Some(ONNXRUNTIME_VERSION.to_owned());
    }
    if stt {
        manifest.stt = Some(file_entries(&pins.stt));
    }
    if tts {
        manifest.tts = Some(file_entries(&pins.tts));
    }
    let bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|_| InstallError::new("disk_error", "cannot write the manifest"))?;
    let part = staged.part_for("manifest.json");
    {
        let mut file = create_part(&part).map_err(|err| InstallError::disk(&err))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|err| InstallError::disk(&err))?;
    }
    std::fs::rename(&part, layout.manifest()).map_err(|err| InstallError::disk(&err))?;
    staged.parts.clear();
    drop(staged);
    Ok(installed_voice(layout, Some(pins)))
}

fn install_conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "install_running",
        "The local voice is already being installed.",
    )
}

/// `POST /setup/voice/install`: downloads and installs the managed local voice, streaming
/// `progress`, then `ready` or `error`, as server-sent events. The install goes on if the stream is
/// closed; `GET /setup/voice/status` reports it.
pub async fn install(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(request): ApiJson<InstallRequest>,
) -> Result<Response, ApiError> {
    if state.setup.managed.audio {
        return Err(crate::setup::managed_error("Voice"));
    }
    let installer = &state.setup.voice_install;
    let (Some(layout), Some(pins)) = (installer.layout.clone(), installer.pins.clone()) else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "voice_unavailable",
            "The managed local voice is not available on this platform or daemon.",
        ));
    };
    let wanted = request.components.unwrap_or_default();
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    {
        let mut status = installer.status();
        if status.state == "running" {
            return Err(install_conflict());
        }
        *status = VoiceInstallStatus {
            state: "running",
            components: Some(wanted),
            ..VoiceInstallStatus::default()
        };
        *installer
            .cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cancel_tx);
    }
    let started = audit_event(
        actor,
        "voice_install",
        "started",
        json!({ "components": wanted.as_str() }),
    );
    if let Err(err) = state.store.append_audit_event(&started).await {
        // Both under the status lock, so a newer install's cancel handle is never cleared.
        let mut status = installer.status();
        status.state = "failed";
        installer.clear_cancel();
        return Err(err.into());
    }
    info!(
        components = wanted.as_str(),
        "installing the managed local voice"
    );
    let (events_tx, events_rx) = mpsc::channel::<InstallEvent>(64);
    let task_state = state.clone();
    tokio::spawn(async move {
        let installer = &task_state.setup.voice_install;
        // Downloading and verifying can be cancelled; nothing installed is touched yet.
        let staged = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|cancelled| *cancelled) => Err(InstallError::new("cancelled", "the install was cancelled")),
            result = stage_install(installer, &layout, &pins, wanted, &events_tx) => result,
        };
        // Whether the sidecar was stopped for the commit: then it is restarted whatever happens.
        let mut committed = false;
        let outcome = match staged {
            Err(err) => Err(err),
            Ok(None) => Ok(installer.installed()),
            Ok(Some(plan)) => {
                // The commit point: from here on a cancel no longer applies, so the sidecar is
                // never left stopped by a cancel that lands between its stop and the renames.
                {
                    let _status = installer.status();
                    installer.clear_cancel();
                }
                committed = true;
                crate::managed_voice::stop_for_install(&task_state).await;
                commit_install(&layout, &pins, plan)
            }
        };
        // A cancelled `stage_install` was dropped, and its staged files with it.
        clean_staging(&layout);
        let (state_name, audit_outcome, detail) = match &outcome {
            Ok(installed) => (
                "done",
                "completed",
                json!({ "components": wanted.as_str(), "installed": installed }),
            ),
            Err(err) if err.code == "cancelled" => (
                "cancelled",
                "cancelled",
                json!({ "components": wanted.as_str() }),
            ),
            Err(err) => (
                "failed",
                "failed",
                json!({ "components": wanted.as_str(), "error": err.code }),
            ),
        };
        {
            // The cancel handle is cleared before the status says "not running": once it does, a
            // new install may store its own handle, which must not be cleared here.
            let mut status = installer.status();
            installer.clear_cancel();
            status.state = state_name;
            status.file = None;
            status.error = outcome.as_ref().err().map(|err| err.code);
        }
        #[cfg(test)]
        {
            let gate = installer
                .finish_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(gate) = gate {
                let _ = gate.acquire().await;
            }
        }
        let event = audit_event(actor, "voice_install", audit_outcome, detail);
        if let Err(err) = task_state.store.append_audit_event(&event).await {
            warn!(error = %err, "the voice install could not be audited");
        }
        match outcome {
            Ok(installed) => {
                info!(
                    stt = installed.stt,
                    tts = installed.tts,
                    "the managed local voice is installed"
                );
                crate::managed_voice::restart_after_install(&task_state).await;
                let _ = events_tx.send(InstallEvent::Ready(installed)).await;
            }
            Err(err) => {
                warn!(code = err.code, "installing the managed local voice failed");
                if committed {
                    // What was installed before is still there: serve it again.
                    crate::managed_voice::restart_after_install(&task_state).await;
                }
                let _ = events_tx.send(InstallEvent::Error(err)).await;
            }
        }
    });
    let stream = tokio_stream::wrappers::ReceiverStream::new(events_rx).map(|event| {
        let sse = match event {
            InstallEvent::Progress(status) => Event::default().event("progress").json_data(&status),
            InstallEvent::Ready(installed) => Event::default()
                .event("ready")
                .json_data(json!({ "installed": installed })),
            InstallEvent::Error(err) => Event::default()
                .event("error")
                .json_data(json!({ "code": err.code, "message": err.message })),
        };
        Ok::<_, std::convert::Infallible>(sse.unwrap_or_else(|_| Event::default().event("error")))
    });
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response())
}

/// `DELETE /setup/voice/install`: cancels the running install and removes staged `.part` files.
pub async fn cancel(State(state): State<AppState>) -> Json<serde_json::Value> {
    let installer = &state.setup.voice_install;
    let sender = installer
        .cancel
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let cancelled = match sender {
        Some(sender) => sender.send(true).is_ok(),
        None => false,
    };
    if !cancelled && !installer.running() {
        if let Some(layout) = &installer.layout {
            clean_staging(layout);
        }
    }
    Json(json!({ "cancelled": cancelled }))
}

/// What `GET /setup/voice/status` and discovery report about the managed voice.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ManagedVoiceStatus {
    /// There are pins for this platform and a voice directory.
    pub available: bool,
    pub installed: InstalledVoice,
    /// The sidecar can serve something (the runtime and at least one model).
    pub managed_installed: bool,
    /// Not turned off in the web app (`voice_managed_enabled`).
    pub managed_enabled: bool,
    pub managed_running: bool,
    /// `[daemon.audio]` in `config.toml` wins; the managed voice is never started.
    pub managed_by_config: bool,
    /// Bytes still to download, per choice, so the web app can show the size before asking.
    pub installable_bytes: InstallableBytes,
    pub install: VoiceInstallStatus,
    /// Curated Kokoro voices available for selection (filtered against the installed
    /// `voices-v1.0.bin` pack when present, or the curated catalog otherwise) (Issue #108a).
    pub voices: Vec<core_voice::KokoroVoiceInfo>,
    /// Effective selected TTS voice id (`VaultSettings::tts_voice`, active config default, or
    /// `af_heart`) (Issue #108a).
    pub tts_voice: String,
    /// Effective selected TTS speaking rate (`VaultSettings::tts_speed`, active config default, or
    /// `1.0`) (Issue #108a).
    pub tts_speed: f32,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct InstallableBytes {
    pub both: u64,
    pub stt: u64,
    pub tts: u64,
}

pub(crate) fn managed_status(state: &AppState) -> ManagedVoiceStatus {
    let installer = &state.setup.voice_install;
    let installed = installer.installed();
    let installable_bytes =
        installer
            .pins
            .as_ref()
            .map_or_else(InstallableBytes::default, |pins| InstallableBytes {
                both: pins.installable_bytes(installed, Components::Both),
                stt: pins.installable_bytes(installed, Components::Stt),
                tts: pins.installable_bytes(installed, Components::Tts),
            });
    let prefs = state.setup.tts_prefs();
    let engine_defaults = state.tts_service().map(|service| {
        (
            service.default_voice().to_owned(),
            service.default_speed(),
        )
    });
    let tts_voice = if state.setup.managed.audio {
        engine_defaults
            .as_ref()
            .map(|(voice, _)| voice.clone())
            .unwrap_or_else(|| core_voice::DEFAULT_TTS_VOICE.to_owned())
    } else {
        prefs
            .voice
            .or_else(|| engine_defaults.as_ref().map(|(voice, _)| voice.clone()))
            .unwrap_or_else(|| core_voice::DEFAULT_TTS_VOICE.to_owned())
    };
    let tts_speed = if state.setup.managed.audio {
        engine_defaults
            .as_ref()
            .map_or(core_voice::DEFAULT_KOKORO_SPEED, |(_, speed)| *speed)
    } else {
        prefs
            .speed
            .or_else(|| engine_defaults.as_ref().map(|(_, speed)| *speed))
            .unwrap_or(core_voice::DEFAULT_KOKORO_SPEED)
    };
    ManagedVoiceStatus {
        available: installer.layout.is_some() && installer.pins.is_some(),
        installed,
        managed_installed: installed.any(),
        managed_enabled: crate::managed_voice::enabled(state),
        managed_running: crate::managed_voice::running_url(state).is_some(),
        managed_by_config: state.setup.managed.audio,
        installable_bytes,
        install: installer.status().clone(),
        voices: state.setup.available_kokoro_voices(),
        tts_voice,
        tts_speed,
    }
}

/// `GET /setup/voice/status`.
pub async fn status(State(state): State<AppState>) -> impl IntoResponse {
    Json(managed_status(&state))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{collections::HashMap, io::Cursor};

    use super::*;

    /// Serves fixed bodies for URLs; can lie about the length or add bytes.
    #[derive(Default)]
    pub(crate) struct MemorySource {
        pub(crate) bodies: HashMap<String, Vec<u8>>,
        pub(crate) declared: HashMap<String, u64>,
        /// URLs that never finish (for cancel tests).
        pub(crate) stall: Vec<String>,
    }

    #[async_trait]
    impl ArtifactSource for MemorySource {
        async fn open(&self, url: &str) -> Result<ArtifactStream, InstallError> {
            let body = self
                .bodies
                .get(url)
                .cloned()
                .ok_or_else(|| InstallError::new("download_failed", "not found"))?;
            let stall = self.stall.iter().any(|u| u == url);
            let chunks: Vec<Result<Bytes, InstallError>> = body
                .chunks(1000)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            let stream = futures_util::stream::iter(chunks);
            let body = if stall {
                stream.chain(futures_util::stream::pending()).boxed()
            } else {
                stream.boxed()
            };
            Ok(ArtifactStream {
                content_length: self.declared.get(url).copied(),
                body,
            })
        }
    }

    fn sha(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn zip_with(member: &str, data: &[u8]) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut out);
            zip.start_file(
                member,
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
            zip.write_all(data).unwrap();
            zip.finish().unwrap();
        }
        out.into_inner()
    }

    /// Fake pins over small in-memory artifacts, and the source that serves them.
    pub(crate) fn fake_pins() -> (VoicePins, MemorySource) {
        let library = b"fake onnxruntime library".repeat(50);
        let member = "runtimes/test/native/libonnxruntime";
        let archive = zip_with(member, &library);
        let mut source = MemorySource::default();
        let file = |url: &str, dest: &str, data: &[u8], source: &mut MemorySource| {
            source.bodies.insert(url.to_owned(), data.to_vec());
            PinnedFile {
                url: url.to_owned(),
                size: data.len() as u64,
                sha256: sha(data),
                dest: dest.to_owned(),
            }
        };
        let runtime_archive = file(
            "https://api.nuget.org/ort.nupkg",
            "onnxruntime.nupkg",
            &archive,
            &mut source,
        );
        let stt = core_voice::STT_FILES
            .iter()
            .map(|name| {
                file(
                    &format!("https://huggingface.co/p/{name}"),
                    &format!("stt/{name}"),
                    format!("stt {name} ").repeat(300).as_bytes(),
                    &mut source,
                )
            })
            .collect();
        let tts = core_voice::TTS_FILES
            .iter()
            .map(|name| {
                file(
                    &format!("https://github.com/k/{name}"),
                    &format!("tts/{name}"),
                    format!("tts {name} ").repeat(300).as_bytes(),
                    &mut source,
                )
            })
            .collect();
        let pins = VoicePins {
            runtime: PinnedRuntime {
                archive: runtime_archive,
                member: member.to_owned(),
                member_size: library.len() as u64,
                member_sha256: sha(&library),
            },
            stt,
            tts,
        };
        (pins, source)
    }

    /// Every file under `dir`, recursively.
    pub(crate) fn files_under(dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut pending = vec![dir.to_owned()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    found.push(path);
                }
            }
        }
        found
    }

    fn installer(source: MemorySource, pins: &VoicePins, root: &Path) -> VoiceInstaller {
        VoiceInstaller::new(
            Some(VoiceLayout::new(root)),
            Some(pins.clone()),
            Arc::new(source),
        )
    }

    async fn install_into(
        installer: &VoiceInstaller,
        pins: &VoicePins,
        wanted: Components,
    ) -> Result<InstalledVoice, InstallError> {
        let (tx, _rx) = mpsc::channel(1024);
        let layout = installer.layout.clone().unwrap();
        run_install(installer, &layout, pins, wanted, &tx, async {}).await
    }

    #[test]
    fn the_official_pins_are_https_on_pinned_hosts_and_add_up() {
        let pins = VoicePins::official().expect("this platform is pinned");
        for file in std::iter::once(&pins.runtime.archive)
            .chain(&pins.stt)
            .chain(&pins.tts)
        {
            let url = url::Url::parse(&file.url).expect("url");
            assert_eq!(check_cdn_url(&url), Ok(()), "{}", file.url);
            assert!(file.size > 0);
            assert_ne!(file.sha256, [0; 32]);
        }
        // The Hugging Face files are pinned to an immutable 40-hex commit, not a branch.
        let commit = PARAKEET_BASE.rsplit('/').next().unwrap();
        assert_eq!(commit.len(), 40);
        assert!(commit.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(pins.runtime.member.ends_with(core_voice::ort_dylib_name()));
        let both = pins.installable_bytes(InstalledVoice::default(), Components::Both);
        assert_eq!(both, 121_402_697 + 670_619_803 + 120_575_669);
        let all = InstalledVoice {
            runtime: true,
            stt: true,
            tts: true,
        };
        assert_eq!(pins.installable_bytes(all, Components::Both), 0);
        let runtime_only = InstalledVoice {
            runtime: true,
            ..InstalledVoice::default()
        };
        assert_eq!(
            pins.installable_bytes(runtime_only, Components::Tts),
            120_575_669
        );
    }

    #[test]
    fn redirects_off_the_pinned_hosts_are_refused_before_connecting() {
        let ok = [
            "https://github.com/a",
            "https://objects.githubusercontent.com/a",
            "https://release-assets.githubusercontent.com/a?x=1",
            "https://huggingface.co/a",
            "https://hf.co/a",
            "https://us.aws.cdn.hf.co/xet-bridge-us/a",
            "https://cdn-lfs.huggingface.co/a",
            "https://api.nuget.org/v3-flatcontainer/a",
            "https://GITHUB.COM./a",
            "https://github.com:443/a",
        ];
        for url in ok {
            assert_eq!(
                check_cdn_url(&url::Url::parse(url).unwrap()),
                Ok(()),
                "{url}"
            );
        }
        let refused = [
            // Not https.
            "http://github.com/a",
            "ftp://github.com/a",
            // Loopback, RFC 1918, link-local metadata, IPv6: IP literals are never pinned.
            "https://127.0.0.1/a",
            "https://[::1]/a",
            "https://10.0.0.8/a",
            "https://192.168.1.10/a",
            "https://172.16.0.1/a",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/a",
            // Other ports and user info.
            "https://github.com:8443/a",
            "https://user:pw@github.com/a",
            "https://user@huggingface.co/a",
            // Look-alikes.
            "https://github.com.evil.example/a",
            "https://evilgithub.com/a",
            "https://evil-hf.co/a",
            "https://hf.co.evil.example/a",
            "https://.hf.co/a",
            "https://raw.githubusercontent.com/a",
            "https://gist.github.com/a",
        ];
        for url in refused {
            let parsed = url::Url::parse(url).unwrap();
            assert!(check_cdn_url(&parsed).is_err(), "{url}");
        }
        voice_download_client().expect("the hardened client builds");
    }

    #[tokio::test]
    async fn the_production_source_refuses_an_unpinned_url_without_connecting() {
        for url in [
            "http://github.com/x",
            "https://127.0.0.1/x",
            "https://10.1.2.3/x",
        ] {
            let err = HttpsArtifactSource.open(url).await.err().expect("refused");
            assert_eq!(err.code, "redirect_refused", "{url}");
        }
    }

    #[tokio::test]
    async fn a_good_install_verifies_everything_and_writes_the_manifest_last() {
        let dir = tempfile::tempdir().unwrap();
        let (pins, source) = fake_pins();
        let installer = installer(source, &pins, dir.path());
        assert_eq!(installer.installed(), InstalledVoice::default());
        let installed = install_into(&installer, &pins, Components::Both)
            .await
            .expect("installed");
        assert_eq!(
            installed,
            InstalledVoice {
                runtime: true,
                stt: true,
                tts: true
            }
        );
        let layout = VoiceLayout::new(dir.path());
        assert!(layout.has_component(VoiceComponent::Stt));
        assert!(layout.has_component(VoiceComponent::Tts));
        assert_eq!(
            std::fs::read(layout.ort_dylib()).unwrap(),
            b"fake onnxruntime library".repeat(50)
        );
        assert!(!layout.staging().exists(), "staging is cleaned");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(layout.manifest()).unwrap()).unwrap();
        assert_eq!(manifest["version"], 1);
        // Tampering with an installed file's length un-installs that component.
        std::fs::write(layout.root().join("tts/voices-v1.0.bin"), b"x").unwrap();
        let after = installer.installed();
        assert!(after.stt && after.runtime && !after.tts);
        // A manifest that does not equal the pins counts for nothing.
        std::fs::write(layout.manifest(), b"{\"version\":1,\"stt\":[]}").unwrap();
        assert_eq!(installer.installed(), InstalledVoice::default());
    }

    #[tokio::test]
    async fn a_flipped_or_truncated_payload_leaves_no_file_behind() {
        for (what, tamper) in [("flipped", 0_u8), ("truncated", 1), ("appended", 2)] {
            let dir = tempfile::tempdir().unwrap();
            let (pins, mut source) = fake_pins();
            // The last file of the plan, so that everything before it was already staged.
            let victim = pins.tts.last().unwrap().url.clone();
            let body = source.bodies.get_mut(&victim).unwrap();
            match tamper {
                0 => body[17] ^= 0x01,
                1 => {
                    body.pop();
                }
                _ => body.push(b'!'),
            }
            let installer = installer(source, &pins, dir.path());
            let err = install_into(&installer, &pins, Components::Both)
                .await
                .expect_err(what);
            let expected = if tamper == 0 {
                "digest_mismatch"
            } else {
                "size_mismatch"
            };
            assert_eq!(err.code, expected, "{what}");
            assert_eq!(files_under(dir.path()), Vec::<PathBuf>::new(), "{what}");
            assert_eq!(installer.installed(), InstalledVoice::default());
        }
    }

    #[tokio::test]
    async fn an_oversized_stream_stops_at_the_first_byte_past_its_pin() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("x.part");
        let expected = b"0123456789".to_vec();
        // A far too long body: the download must stop as soon as it passes 10 bytes.
        let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counter = Arc::clone(&seen);
        let body = futures_util::stream::repeat_with(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Bytes::from_static(b"0123"))
        })
        // Bounded, so that a missing cap fails this test instead of filling the disk.
        .take(1_000)
        .boxed();
        let err = stream_verified(
            ArtifactStream {
                content_length: None,
                body,
            },
            expected.len() as u64,
            &sha(&expected),
            &part,
            &mut |_| {},
        )
        .await
        .expect_err("too long");
        assert_eq!(err.code, "size_mismatch");
        // 4 + 4 bytes fit, the third chunk would make 12 > 10.
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert!(!part.exists());
        // A declared length that differs is refused before a file is even created.
        let err = stream_verified(
            ArtifactStream {
                content_length: Some(11),
                body: futures_util::stream::iter(vec![Ok(Bytes::from(expected.clone()))]).boxed(),
            },
            expected.len() as u64,
            &sha(&expected),
            &part,
            &mut |_| {},
        )
        .await
        .expect_err("declared");
        assert_eq!(err.code, "size_mismatch");
        assert!(!part.exists());
        // The exact bytes pass.
        stream_verified(
            ArtifactStream {
                content_length: Some(10),
                body: futures_util::stream::iter(vec![Ok(Bytes::from(expected.clone()))]).boxed(),
            },
            expected.len() as u64,
            &sha(&expected),
            &part,
            &mut |_| {},
        )
        .await
        .expect("exact");
        assert_eq!(std::fs::read(&part).unwrap(), expected);
    }

    #[test]
    fn a_zip_bomb_member_is_rejected_at_its_byte_cap() {
        let dir = tempfile::tempdir().unwrap();
        let member = "runtimes/test/native/lib";
        let pinned = vec![7_u8; 1000];
        let out = dir.path().join("lib.part");
        // 64 MiB of zeros compresses to a few KiB: the member declares far more than its pin.
        let bomb = zip_with(member, &vec![0_u8; 64 * 1024 * 1024]);
        let archive = dir.path().join("bomb.zip");
        std::fs::write(&archive, &bomb).unwrap();
        assert!(bomb.len() < 1024 * 1024);
        let err =
            extract_verified_member(&archive, member, 1000, &sha(&pinned), &out).expect_err("bomb");
        assert_eq!(err.code, "extract_failed");
        assert!(!out.exists());
        // The right length with other bytes fails on the digest.
        let other = zip_with(member, &[8_u8; 1000]);
        std::fs::write(&archive, &other).unwrap();
        let err = extract_verified_member(&archive, member, 1000, &sha(&pinned), &out)
            .expect_err("digest");
        assert_eq!(err.code, "digest_mismatch");
        assert!(!out.exists());
        // A missing member, or not a zip at all.
        let good = zip_with(member, &pinned);
        std::fs::write(&archive, &good).unwrap();
        assert!(extract_verified_member(&archive, "other", 1000, &sha(&pinned), &out).is_err());
        std::fs::write(&archive, b"not a zip").unwrap();
        assert!(extract_verified_member(&archive, member, 1000, &sha(&pinned), &out).is_err());
        // The pinned member is extracted.
        std::fs::write(&archive, &good).unwrap();
        extract_verified_member(&archive, member, 1000, &sha(&pinned), &out).expect("good");
        assert_eq!(std::fs::read(&out).unwrap(), pinned);
    }

    #[tokio::test]
    async fn only_the_missing_component_is_downloaded() {
        let dir = tempfile::tempdir().unwrap();
        let (pins, source) = fake_pins();
        let installer = installer(source, &pins, dir.path());
        let installed = install_into(&installer, &pins, Components::Tts)
            .await
            .unwrap();
        assert!(installed.runtime && installed.tts && !installed.stt);
        // The runtime is not fetched again: a source without it still installs speech-to-text.
        let (_, mut second) = fake_pins();
        second.bodies.remove(&pins.runtime.archive.url);
        let installer = super::tests::installer(second, &pins, dir.path());
        let installed = install_into(&installer, &pins, Components::Stt)
            .await
            .unwrap();
        assert!(installed.runtime && installed.tts && installed.stt);
        assert_eq!(
            installer.status().total_bytes,
            pins.stt.iter().map(|f| f.size).sum::<u64>()
        );
    }

    // -----------------------------------------------------------------------------------------
    // The routes, the single flight and the managed sidecar in the voice precedence
    // -----------------------------------------------------------------------------------------

    mod routes {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::{
            body::Body,
            http::{header, Method, Request},
        };
        use core_router::{ModelRouter, RouterConfig};
        use core_store::{AuditFilter, SqliteStore, StoreKey};
        use core_types::PrivacyPolicy;
        use tower::ServiceExt;
        use zeroize::Zeroizing;

        use super::*;
        use crate::{
            AccessPolicy, DeviceService, ManagedByConfig, ManagedVoiceControl, PairingConfig,
            SetupOptions, VoiceReadyCallback, VoiceSource,
        };

        const TOKEN: &str = "0123456789abcdef0123456789abcdef";

        async fn state(options: SetupOptions) -> AppState {
            let store = Arc::new(
                SqliteStore::open_in_memory(StoreKey::from_bytes([5; 32])).expect("store"),
            );
            let router = ModelRouter::new(
                RouterConfig::default(),
                PrivacyPolicy::default(),
                Arc::clone(&store) as _,
                Arc::clone(&store) as _,
            )
            .expect("router");
            let devices = DeviceService::load(
                Arc::clone(&store),
                PairingConfig {
                    app_url: "https://app.example".to_owned(),
                    relay_url: None,
                },
            )
            .await
            .expect("devices");
            let access = AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().unwrap()).unwrap();
            AppState::new(store, Arc::new(router), Arc::new(devices), access).with_setup(options)
        }

        fn request(method: Method, path: &str, body: Option<serde_json::Value>) -> Request<Body> {
            let builder = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
            match body {
                Some(body) => builder
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
                None => builder.body(Body::empty()).unwrap(),
            }
        }

        async fn call(state: &AppState, request: Request<Body>) -> (StatusCode, Vec<u8>) {
            let response = crate::app(state.clone()).oneshot(request).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, body.to_vec())
        }

        async fn voice_status(state: &AppState) -> serde_json::Value {
            let (status, body) = call(
                state,
                request(Method::GET, "/api/v1/setup/voice/status", None),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            serde_json::from_slice(&body).unwrap()
        }

        async fn wait_until_not_running(state: &AppState) -> serde_json::Value {
            for _ in 0..500 {
                let status = voice_status(state).await;
                if status["install"]["state"] != "running" {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("the install never finished");
        }

        async fn audit_outcomes(state: &AppState) -> Vec<String> {
            let mut events = state
                .store
                .query_audit_events(&AuditFilter::default())
                .await
                .unwrap()
                .into_iter()
                .filter(|event| event.event_type == "voice_install")
                .collect::<Vec<_>>();
            events.sort_by_key(|event| event.created_at);
            // Alphabetical: two events may share a timestamp.
            let mut outcomes: Vec<String> = events.into_iter().map(|event| event.outcome).collect();
            outcomes.sort();
            outcomes
        }

        /// A sidecar that serves `core-voice`'s real router with fake engines on an ephemeral
        /// loopback port, and counts starts and stops.
        #[derive(Default)]
        struct FakeSidecar {
            url: StdMutex<Option<String>>,
            starts: AtomicUsize,
            stops: AtomicUsize,
            server: StdMutex<Option<tokio::task::JoinHandle<()>>>,
        }

        struct EchoStt;
        impl core_voice::SpeechToText for EchoStt {
            fn transcribe(&mut self, pcm: &[f32]) -> core_voice::VoiceResult<String> {
                Ok(format!("heard {} samples", pcm.len()))
            }
        }
        struct ToneTts;
        impl core_voice::TextToSpeech for ToneTts {
            fn voices(&self) -> Vec<String> {
                vec!["af_heart".to_owned()]
            }
            fn sample_rate_hz(&self) -> u32 {
                24_000
            }
            fn synthesize(
                &mut self,
                text: &str,
                _: &str,
                _: f32,
            ) -> core_voice::VoiceResult<Zeroizing<Vec<f32>>> {
                Ok(Zeroizing::new(vec![0.1; 240 * text.len()]))
            }
        }

        #[async_trait]
        impl ManagedVoiceControl for FakeSidecar {
            async fn start(&self, on_ready: VoiceReadyCallback) -> Result<String, String> {
                self.starts.fetch_add(1, Ordering::SeqCst);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let app = core_voice::router(core_voice::VoiceServerState::new(
                    Some(Box::new(EchoStt)),
                    Some(Box::new(ToneTts)),
                ));
                *self.server.lock().unwrap() = Some(tokio::spawn(async move {
                    axum::serve(listener, app).await.unwrap()
                }));
                *self.url.lock().unwrap() = Some(url.clone());
                on_ready(Some(url.clone()));
                Ok(url)
            }
            async fn stop(&self) {
                if let Some(server) = self.server.lock().unwrap().take() {
                    self.stops.fetch_add(1, Ordering::SeqCst);
                    server.abort();
                }
                *self.url.lock().unwrap() = None;
            }
            fn running_url(&self) -> Option<String> {
                self.url.lock().unwrap().clone()
            }
        }

        fn options(dir: &Path, source: MemorySource, pins: &VoicePins) -> SetupOptions {
            SetupOptions {
                voice_dir: Some(dir.to_owned()),
                voice_source: Arc::new(source),
                voice_pins: Some(pins.clone()),
                ..SetupOptions::default()
            }
        }

        #[tokio::test]
        async fn a_second_install_conflicts_and_cancel_leaves_no_file() {
            let dir = tempfile::tempdir().unwrap();
            let (pins, mut source) = fake_pins();
            // The encoder never finishes downloading.
            source.stall.push(pins.stt[1].url.clone());
            let state = state(options(dir.path(), source, &pins)).await;
            let before = voice_status(&state).await;
            assert_eq!(
                before["installable_bytes"]["both"],
                pins.installable_bytes(InstalledVoice::default(), Components::Both)
            );
            assert_eq!(before["managed_installed"], false);

            // The SSE body never ends while the install stalls: only the head is awaited here.
            let first = crate::app(state.clone())
                .oneshot(request(
                    Method::POST,
                    "/api/v1/setup/voice/install",
                    Some(json!({"components": "both"})),
                ))
                .await
                .unwrap();
            assert_eq!(first.status(), StatusCode::OK);
            let response = crate::app(state.clone())
                .oneshot(request(
                    Method::POST,
                    "/api/v1/setup/voice/install",
                    Some(json!({})),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert!(String::from_utf8_lossy(&body).contains("install_running"));

            // Something was staged before the stall.
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!files_under(dir.path()).is_empty(), "staging in progress");
            let (status, body) = call(
                &state,
                request(Method::DELETE, "/api/v1/setup/voice/install", None),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["cancelled"],
                true
            );
            let after = wait_until_not_running(&state).await;
            assert_eq!(after["install"]["state"], "cancelled");
            assert_eq!(files_under(dir.path()), Vec::<PathBuf>::new());
            assert_eq!(audit_outcomes(&state).await, vec!["cancelled", "started"]);
            // Unknown fields and components are refused.
            for bad in [
                json!({"components": "all"}),
                json!({"components": "stt", "url": "x"}),
            ] {
                let (status, _) = call(
                    &state,
                    request(Method::POST, "/api/v1/setup/voice/install", Some(bad)),
                )
                .await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            }
        }

        #[tokio::test]
        async fn config_toml_audio_refuses_the_install_and_never_starts_the_sidecar() {
            let dir = tempfile::tempdir().unwrap();
            let (pins, source) = fake_pins();
            // Installed already, so only the precedence can keep the sidecar from starting.
            let installer = super::installer(fake_pins().1, &pins, dir.path());
            install_into(&installer, &pins, Components::Both)
                .await
                .unwrap();
            let sidecar = Arc::new(FakeSidecar::default());
            let state = state(SetupOptions {
                managed: ManagedByConfig {
                    audio: true,
                    ..ManagedByConfig::default()
                },
                voice_sidecar: Some(Arc::clone(&sidecar) as _),
                ..options(dir.path(), source, &pins)
            })
            .await;
            let (status, body) = call(
                &state,
                request(Method::POST, "/api/v1/setup/voice/install", Some(json!({}))),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert!(String::from_utf8_lossy(&body).contains("managed_by_config"));
            crate::start_managed_voice(&state).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(sidecar.starts.load(Ordering::SeqCst), 0);
            let status = voice_status(&state).await;
            assert_eq!(status["managed_by_config"], true);
            assert_eq!(status["managed_installed"], true);
            // Turning it on in the web app is refused too.
            let (status, _) = call(
                &state,
                request(
                    Method::PUT,
                    "/api/v1/setup/settings",
                    Some(json!({"voice_managed_enabled": true})),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT);
        }

        #[tokio::test]
        async fn an_install_streams_ready_adopts_the_sidecar_and_toggle_off_stops_it() {
            let dir = tempfile::tempdir().unwrap();
            let (pins, source) = fake_pins();
            let sidecar = Arc::new(FakeSidecar::default());
            let audio_store = Arc::new(
                SqliteStore::open_in_memory(StoreKey::from_bytes([6; 32])).expect("store"),
            );
            let factory: crate::AudioFactory = Arc::new(move |url: &str| {
                let asr = core_audio::LocalHttpAsrEngine::new(
                    &core_audio::LocalHttpAsrConfig::new(url, "whisper-1"),
                )
                .map_err(|e| e.to_string())?;
                crate::AudioMemoService::new(
                    core_audio::AudioPipelineConfig::default(),
                    core_audio::EnergyVad::default(),
                    Arc::new(asr),
                    Arc::clone(&audio_store) as _,
                    None,
                )
                .map_err(|e| e.to_string())
            });
            let state = state(SetupOptions {
                voice_sidecar: Some(Arc::clone(&sidecar) as _),
                audio_factory: Some(factory),
                ..options(dir.path(), source, &pins)
            })
            .await;
            let (status, body) = call(
                &state,
                request(
                    Method::POST,
                    "/api/v1/setup/voice/install",
                    Some(json!({"components": "both"})),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let events = String::from_utf8_lossy(&body);
            assert!(events.contains("event: progress"), "{events}");
            assert!(events.contains("event: ready"), "{events}");
            let status = voice_status(&state).await;
            assert_eq!(status["install"]["state"], "done");
            assert_eq!(status["managed_installed"], true);
            assert_eq!(status["installable_bytes"]["both"], 0);
            assert_eq!(audit_outcomes(&state).await, vec!["completed", "started"]);

            // The install started the sidecar and took its ephemeral URL into use for both roles.
            for _ in 0..200 {
                if crate::setup::lock_voice(&state).tts.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(sidecar.starts.load(Ordering::SeqCst), 1);
            let url = sidecar.running_url().expect("running");
            {
                let voice = crate::setup::lock_voice(&state);
                for endpoint in [&voice.stt, &voice.tts] {
                    let endpoint = endpoint.as_ref().expect("adopted");
                    assert_eq!(endpoint.source, VoiceSource::Managed);
                    assert_eq!(endpoint.base_url, url);
                }
            }
            let (_, body) = call(&state, request(Method::GET, "/api/v1/setup/status", None)).await;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["effective"]
                    ["audio_stt"],
                true
            );
            // A spoken reply goes through the managed sidecar.
            let (status, body) = call(
                &state,
                request(
                    Method::POST,
                    "/api/v1/audio/tts",
                    Some(json!({"text": "Hello there."})),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            assert_eq!(&body[..4], b"RIFF");

            // Turning it off stops the sidecar at once and drops it from both roles.
            let (status, _) = call(
                &state,
                request(
                    Method::PUT,
                    "/api/v1/setup/settings",
                    Some(json!({"voice_managed_enabled": false})),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sidecar.stops.load(Ordering::SeqCst), 1);
            assert!(sidecar.running_url().is_none());
            {
                let voice = crate::setup::lock_voice(&state);
                assert!(voice.stt.is_none() && voice.tts.is_none());
            }
            assert!(state.audio_service().is_none() && state.tts_service().is_none());
            let saved = crate::load_vault_settings(&state.store)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.voice_managed_enabled, Some(false));
            assert_eq!(voice_status(&state).await["managed_enabled"], false);
            // And on again.
            let (status, _) = call(
                &state,
                request(
                    Method::PUT,
                    "/api/v1/setup/settings",
                    Some(json!({"voice_managed_enabled": true})),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            for _ in 0..200 {
                if sidecar.running_url().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(sidecar.starts.load(Ordering::SeqCst), 2);
            // Shutdown stops it.
            crate::stop_managed_voice(&state).await;
            assert!(sidecar.running_url().is_none());
        }

        async fn post_head(state: &AppState, components: &str) -> StatusCode {
            // Only the head: the SSE body ends when the install task does.
            crate::app(state.clone())
                .oneshot(request(
                    Method::POST,
                    "/api/v1/setup/voice/install",
                    Some(json!({ "components": components })),
                ))
                .await
                .unwrap()
                .status()
        }

        async fn wait_for(mut done: impl FnMut() -> bool) {
            for _ in 0..300 {
                if done() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("timed out");
        }

        /// An install that finishes must not clear the cancel handle of the install started right
        /// after it reported "not running".
        #[tokio::test]
        async fn a_finishing_install_never_clears_the_next_installs_cancel() {
            let dir = tempfile::tempdir().unwrap();
            let (pins, mut source) = fake_pins();
            source.stall.push(pins.tts[0].url.clone());
            let installer = super::installer(fake_pins().1, &pins, dir.path());
            install_into(&installer, &pins, Components::Stt)
                .await
                .unwrap();
            let state = state(options(dir.path(), source, &pins)).await;
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            *state.setup.voice_install.finish_gate.lock().unwrap() = Some(Arc::clone(&gate));

            // Already installed: done at once, then held right after it published "done".
            assert_eq!(post_head(&state, "stt").await, StatusCode::OK);
            assert_eq!(
                wait_until_not_running(&state).await["install"]["state"],
                "done"
            );
            // The next install starts (and stalls) while the first task is still finishing.
            assert_eq!(post_head(&state, "tts").await, StatusCode::OK);
            gate.add_permits(1);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let (status, body) = call(
                &state,
                request(Method::DELETE, "/api/v1/setup/voice/install", None),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["cancelled"],
                true,
                "the second install can no longer be cancelled"
            );
            assert_eq!(
                wait_until_not_running(&state).await["install"]["state"],
                "cancelled"
            );
        }

        /// After the sidecar was stopped for the commit, a failed commit starts it again with what
        /// was installed before; a cancel during the download never stops it.
        #[tokio::test]
        async fn a_failed_commit_restarts_the_managed_voice() {
            let dir = tempfile::tempdir().unwrap();
            let (pins, mut source) = fake_pins();
            let installer = super::installer(fake_pins().1, &pins, dir.path());
            install_into(&installer, &pins, Components::Stt)
                .await
                .unwrap();
            // The first TTS file cannot be renamed into place: a folder is in the way.
            let blocked = dir.path().join(&pins.tts[0].dest);
            std::fs::create_dir_all(blocked.join("in-the-way")).unwrap();
            source.stall.clear();
            let sidecar = Arc::new(FakeSidecar::default());
            let state = state(SetupOptions {
                voice_sidecar: Some(Arc::clone(&sidecar) as _),
                ..options(dir.path(), source, &pins)
            })
            .await;
            crate::start_managed_voice(&state).await;
            wait_for(|| sidecar.running_url().is_some()).await;

            let (status, body) = call(
                &state,
                request(
                    Method::POST,
                    "/api/v1/setup/voice/install",
                    Some(json!({"components": "tts"})),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert!(String::from_utf8_lossy(&body).contains("event: error"));
            let after = voice_status(&state).await;
            assert_eq!(after["install"]["state"], "failed");
            assert_eq!(after["install"]["error"], "disk_error");
            // Stopped for the commit, then started again for the speech-to-text still installed.
            assert_eq!(sidecar.stops.load(Ordering::SeqCst), 1);
            wait_for(|| sidecar.running_url().is_some()).await;
            assert_eq!(sidecar.starts.load(Ordering::SeqCst), 2);
            assert_eq!(after["managed_installed"], true);
            assert!(state.setup.voice_install.installed().stt);
        }

        /// A cancel during the download never stops the running sidecar.
        #[tokio::test]
        async fn a_cancelled_download_leaves_the_sidecar_running() {
            let dir = tempfile::tempdir().unwrap();
            let (pins, mut source) = fake_pins();
            source.stall.push(pins.tts[0].url.clone());
            let installer = super::installer(fake_pins().1, &pins, dir.path());
            install_into(&installer, &pins, Components::Stt)
                .await
                .unwrap();
            let sidecar = Arc::new(FakeSidecar::default());
            let state = state(SetupOptions {
                voice_sidecar: Some(Arc::clone(&sidecar) as _),
                ..options(dir.path(), source, &pins)
            })
            .await;
            crate::start_managed_voice(&state).await;
            wait_for(|| sidecar.running_url().is_some()).await;
            assert_eq!(post_head(&state, "tts").await, StatusCode::OK);
            tokio::time::sleep(Duration::from_millis(50)).await;
            call(
                &state,
                request(Method::DELETE, "/api/v1/setup/voice/install", None),
            )
            .await;
            assert_eq!(
                wait_until_not_running(&state).await["install"]["state"],
                "cancelled"
            );
            assert_eq!(sidecar.stops.load(Ordering::SeqCst), 0);
            assert!(sidecar.running_url().is_some());
        }

        #[tokio::test]
        async fn a_url_saved_in_the_web_app_keeps_its_role() {
            let dir = tempfile::tempdir().unwrap();
            let (pins, source) = fake_pins();
            let installer = super::installer(fake_pins().1, &pins, dir.path());
            install_into(&installer, &pins, Components::Both)
                .await
                .unwrap();
            let sidecar = Arc::new(FakeSidecar::default());
            let state = state(SetupOptions {
                voice: crate::ActiveVoice {
                    tts: Some(crate::VoiceEndpoint {
                        base_url: "http://127.0.0.1:8880".to_owned(),
                        source: VoiceSource::Settings,
                        server: None,
                    }),
                    ..crate::ActiveVoice::default()
                },
                voice_sidecar: Some(Arc::clone(&sidecar) as _),
                ..options(dir.path(), source, &pins)
            })
            .await;
            crate::start_managed_voice(&state).await;
            for _ in 0..200 {
                if sidecar.running_url().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // No audio factory: speech-to-text cannot be built, text-to-speech is the user's.
            let voice = crate::setup::lock_voice(&state);
            assert_eq!(voice.tts.as_ref().unwrap().source, VoiceSource::Settings);
            assert_eq!(
                voice.tts.as_ref().unwrap().base_url,
                "http://127.0.0.1:8880"
            );
        }
    }
}
