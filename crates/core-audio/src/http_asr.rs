//! [`LocalHttpAsrEngine`]: speech-to-text through a local OpenAI-compatible server (Issue #9b).
//!
//! `whisper-server` (whisper.cpp), `speaches`, `parakeet-mlx` and `LocalAI` all serve
//! `POST /v1/audio/transcriptions` with a `multipart/form-data` body holding a `file` and a `model`,
//! and answer `{"text": "..."}`. Talking to such a server keeps this crate free of any C, CMake or
//! LLVM build step: the model runs in a process the owner installed and started, with weights the
//! owner downloaded. Nothing here downloads anything.
//!
//! Each `<= 10 s` segment is encoded in RAM as 16-bit PCM WAV (at most [`MAX_SEGMENT_WAV_BYTES`]),
//! in a buffer that is wiped when dropped, and is never written to disk. The server must be on this
//! machine: [`validate_stt_endpoint`] accepts only `http://` on `127.0.0.1`, `[::1]` or `localhost`,
//! and the client uses no proxy and follows no redirect, so audio cannot be sent anywhere else.
//!
//! The ASR trait is synchronous and is called from blocking threads, from async tasks and from
//! inside `Handle::block_on`. To work in all of these the engine owns one thread with its own
//! single-threaded Tokio runtime, which makes the requests; `transcribe` hands a job to it and waits.

use std::{fmt, sync::Mutex, thread, time::Duration};

use bytes::Bytes;
use reqwest::{header, redirect, Client, Url};
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::buffer::{samples_to_duration_ms, HARD_MAX_SEGMENT_SAMPLES, TARGET_SAMPLE_RATE_HZ};
use crate::error::{AudioError, AudioResult};
use crate::traits::{AsrEngine, TranscriptResult};

/// Path appended to the configured base URL.
pub const TRANSCRIPTIONS_PATH: &str = "v1/audio/transcriptions";
/// Default time allowed for one segment, from connecting to the end of the answer.
pub const DEFAULT_STT_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest time a request may be allowed.
pub const MAX_STT_TIMEOUT: Duration = Duration::from_secs(300);
/// Largest answer read from the server. Ten seconds of speech is a few hundred bytes of text.
pub const MAX_STT_RESPONSE_BYTES: usize = 64 * 1024;
/// Size of the `RIFF`/`fmt `/`data` header written by [`encode_wav_pcm16`].
pub const WAV_HEADER_BYTES: usize = 44;
/// Largest WAV made from one segment: 10 s of 16 kHz mono 16-bit PCM, about 312.5 KiB.
pub const MAX_SEGMENT_WAV_BYTES: usize = WAV_HEADER_BYTES + HARD_MAX_SEGMENT_SAMPLES * 2;
// The issue's bound: one segment's WAV stays within 320 KiB.
const _: () = assert!(MAX_SEGMENT_WAV_BYTES <= 320 * 1024);
/// Longest model name accepted. It is sent as a form field.
const MAX_MODEL_NAME_CHARS: usize = 128;
/// Extra time `transcribe` waits for the worker past the request timeout, before giving up.
const WORKER_GRACE: Duration = Duration::from_secs(5);

/// Checks that `base_url` names a speech-to-text server on this machine and returns the full
/// transcription endpoint (`<base_url>/v1/audio/transcriptions`).
///
/// Only `http://` on `127.0.0.1`, `[::1]` or `localhost` is accepted; userinfo, query strings and
/// fragments are refused. Error messages name the problem, never the rest of the URL.
pub fn validate_stt_endpoint(base_url: &str) -> AudioResult<Url> {
    validate_loopback_endpoint(base_url, "stt_base_url", TRANSCRIPTIONS_PATH)
}

/// Whether `url` is plain `http://` on `127.0.0.1`, `[::1]` or `localhost`, without user info.
#[must_use]
pub fn is_loopback_url(url: &Url) -> bool {
    url.scheme() == "http"
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
        })
}

/// Shared check behind [`validate_stt_endpoint`] and the TTS endpoint: `base_url` must name a
/// server on this machine; returns `<base_url>/<path>`. `field` names the setting in errors.
pub(crate) fn validate_loopback_endpoint(
    base_url: &str,
    field: &str,
    path: &str,
) -> AudioResult<Url> {
    let invalid = |reason: &str| AudioError::InvalidConfig(format!("{field} {reason}"));
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return Err(invalid("is empty"));
    }
    let parsed = Url::parse(trimmed).map_err(|_| invalid("is not a valid URL"))?;
    if parsed.scheme() != "http" {
        return Err(invalid(
            "must use http:// (the server must run on this machine)",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid("must not contain a user name or password"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(invalid("must not contain a query string or fragment"));
    }
    if !is_loopback_url(&parsed) {
        return Err(invalid("must be on 127.0.0.1, [::1] or localhost"));
    }
    let base_path = parsed.path().trim_end_matches('/');
    let mut endpoint = parsed.clone();
    endpoint.set_path(&format!("{base_path}/{path}"));
    Ok(endpoint)
}

/// Encodes 16 kHz mono `f32` PCM (`<= 10 s`) as a 16-bit PCM RIFF/WAVE file, in memory that is
/// wiped when dropped. Samples are clamped to `[-1.0, 1.0]`; non-finite samples are refused.
pub fn encode_wav_pcm16(pcm_16k: &[f32]) -> AudioResult<Zeroizing<Vec<u8>>> {
    if pcm_16k.is_empty() {
        return Err(AudioError::AsrError("empty speech segment".to_owned()));
    }
    if pcm_16k.len() > HARD_MAX_SEGMENT_SAMPLES {
        return Err(AudioError::BufferCapacityExceeded {
            max_samples: HARD_MAX_SEGMENT_SAMPLES,
            attempted: pcm_16k.len(),
        });
    }
    let data_len = pcm_16k.len() * 2;
    // Both fit in u32: data_len <= 320_000.
    let data_len_u32 = u32::try_from(data_len).expect("segment cap keeps data_len small");
    let mut wav = Zeroizing::new(Vec::with_capacity(WAV_HEADER_BYTES + data_len));
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_len_u32).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16_u32.to_le_bytes()); // fmt chunk size
    wav.extend_from_slice(&1_u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1_u16.to_le_bytes()); // mono
    wav.extend_from_slice(&TARGET_SAMPLE_RATE_HZ.to_le_bytes());
    wav.extend_from_slice(&(TARGET_SAMPLE_RATE_HZ * 2).to_le_bytes()); // byte rate
    wav.extend_from_slice(&2_u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16_u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len_u32.to_le_bytes());
    for &sample in pcm_16k {
        if !sample.is_finite() {
            return Err(AudioError::AsrError(
                "non-finite PCM sample in speech segment".to_owned(),
            ));
        }
        // Inverse of the decoders' `i16 / 32768`.
        let scaled = (sample * 32_768.0).round().clamp(-32_768.0, 32_767.0);
        #[allow(clippy::cast_possible_truncation)]
        let value = scaled as i16;
        wav.extend_from_slice(&value.to_le_bytes());
    }
    debug_assert!(wav.len() <= MAX_SEGMENT_WAV_BYTES);
    Ok(wav)
}

/// Settings for [`LocalHttpAsrEngine`].
#[derive(Clone, PartialEq, Eq)]
pub struct LocalHttpAsrConfig {
    /// Base URL of the server, without `/v1`, such as `http://127.0.0.1:8080`.
    pub base_url: String,
    /// Model name sent with each request (`whisper-1` for `whisper-server`, which ignores it).
    pub model: String,
    /// Time allowed for one segment.
    pub timeout: Duration,
}

impl LocalHttpAsrConfig {
    #[must_use]
    pub fn new(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            model: model.into(),
            timeout: DEFAULT_STT_TIMEOUT,
        }
    }

    /// Validates the settings and returns the transcription endpoint.
    pub fn validate(&self) -> AudioResult<Url> {
        let endpoint = validate_stt_endpoint(&self.base_url)?;
        let model = self.model.trim();
        if model.is_empty()
            || model.chars().count() > MAX_MODEL_NAME_CHARS
            || model.chars().any(|c| c.is_control() || c == '"')
        {
            return Err(AudioError::InvalidConfig(format!(
                "STT model must be 1 to {MAX_MODEL_NAME_CHARS} printable characters"
            )));
        }
        if self.timeout.is_zero() || self.timeout > MAX_STT_TIMEOUT {
            return Err(AudioError::InvalidConfig(format!(
                "STT timeout must be within 1..={}s",
                MAX_STT_TIMEOUT.as_secs()
            )));
        }
        Ok(endpoint)
    }
}

impl fmt::Debug for LocalHttpAsrConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalHttpAsrConfig")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// One segment for the worker, and where to put the answer.
struct Job {
    body: Bytes,
    content_type: String,
    reply: std::sync::mpsc::SyncSender<AudioResult<Zeroizing<String>>>,
}

/// [`AsrEngine`] backed by a local OpenAI-compatible `/v1/audio/transcriptions` server.
pub struct LocalHttpAsrEngine {
    endpoint: Url,
    model: String,
    timeout: Duration,
    jobs: Mutex<mpsc::UnboundedSender<Job>>,
}

impl fmt::Debug for LocalHttpAsrEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalHttpAsrEngine")
            .field("endpoint", &self.endpoint.as_str())
            .field("model", &self.model)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl LocalHttpAsrEngine {
    /// Validates `config` and starts the engine's worker thread. Sends nothing until the first
    /// segment.
    pub fn new(config: &LocalHttpAsrConfig) -> AudioResult<Self> {
        let endpoint = config.validate()?;
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(config.timeout)
            .connect_timeout(config.timeout.min(Duration::from_secs(5)))
            .http1_only()
            .build()
            .map_err(|_| AudioError::AsrError("cannot build the STT HTTP client".to_owned()))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| AudioError::AsrError("cannot start the STT runtime".to_owned()))?;
        let (jobs, mut queue) = mpsc::unbounded_channel::<Job>();
        let worker_endpoint = endpoint.clone();
        thread::Builder::new()
            .name("stt-http".to_owned())
            .spawn(move || {
                // Ends when the engine, and with it the sender, is dropped.
                runtime.block_on(async move {
                    while let Some(job) = queue.recv().await {
                        let result =
                            post_segment(&client, &worker_endpoint, job.body, job.content_type)
                                .await;
                        let _ = job.reply.send(result);
                    }
                });
            })
            .map_err(|_| AudioError::AsrError("cannot start the STT thread".to_owned()))?;
        Ok(Self {
            endpoint,
            model: config.model.trim().to_owned(),
            timeout: config.timeout,
            jobs: Mutex::new(jobs),
        })
    }

    /// The full transcription endpoint requests go to.
    #[must_use]
    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Builds the `multipart/form-data` body around `wav`. Returns the body and its content type.
    fn form(&self, wav: &[u8]) -> (Zeroizing<Vec<u8>>, String) {
        // 128 random bits: a WAV segment containing this line by chance is not a practical worry.
        let boundary = format!("----stt-{}", Uuid::new_v4().simple());
        let mut body = Zeroizing::new(Vec::with_capacity(wav.len() + 512));
        let mut field = |name: &str, value: &str| {
            body.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                )
                .as_bytes(),
            );
        };
        field("model", &self.model);
        field("response_format", "json");
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"segment.wav\"\r\nContent-Type: audio/wav\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(wav);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        (body, format!("multipart/form-data; boundary={boundary}"))
    }
}

impl AsrEngine for LocalHttpAsrEngine {
    fn transcribe(&self, pcm_16k: &[f32]) -> AudioResult<TranscriptResult> {
        let duration_ms = samples_to_duration_ms(pcm_16k.len(), TARGET_SAMPLE_RATE_HZ);
        let wav = encode_wav_pcm16(pcm_16k)?;
        let (mut form, content_type) = self.form(&wav);
        drop(wav);
        // The worker gets a second handle to these bytes. Once it has dropped its handle, ours is
        // the only one and the bytes can be wiped in place.
        let body = Bytes::from(std::mem::take(&mut *form));
        let (reply, answer) = std::sync::mpsc::sync_channel(1);
        let sent = self
            .jobs
            .lock()
            .map_err(|_| AudioError::AsrError("STT queue poisoned".to_owned()))?
            .send(Job {
                body: body.clone(),
                content_type,
                reply,
            });
        let result = match sent {
            Ok(()) => answer
                .recv_timeout(self.timeout + WORKER_GRACE)
                .unwrap_or_else(|_| Err(AudioError::AsrError("STT request timed out".to_owned()))),
            Err(_) => Err(AudioError::AsrError("STT worker has stopped".to_owned())),
        };
        if let Ok(mut owned) = body.try_into_mut() {
            owned.zeroize();
        }
        let text = result?;
        Ok(TranscriptResult {
            text: text.as_str().to_owned(),
            language: None,
            confidence: None,
            duration_ms,
        })
    }

    fn model_name(&self) -> &str {
        &self.model
    }
}

#[derive(Deserialize)]
struct TranscriptionResponse {
    text: String,
}

/// Sends one segment and returns the transcript. Errors carry the status or failure class only,
/// never the response body or the transcript.
async fn post_segment(
    client: &Client,
    endpoint: &Url,
    body: Bytes,
    content_type: String,
) -> AudioResult<Zeroizing<String>> {
    let failed = |what: &str| AudioError::AsrError(format!("STT request {what}"));
    let response = client
        .post(endpoint.clone())
        .header(header::CONTENT_TYPE, content_type)
        .header(header::ACCEPT, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|err| failed(request_failure(&err)))?;
    let status = response.status();
    if !status.is_success() {
        return Err(failed(&format!("answered with status {}", status.as_u16())));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_STT_RESPONSE_BYTES as u64)
    {
        return Err(failed("answer is too large"));
    }
    let mut response = response;
    let mut raw = Zeroizing::new(Vec::new());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| failed(request_failure(&err)))?
    {
        if raw.len() + chunk.len() > MAX_STT_RESPONSE_BYTES {
            return Err(failed("answer is too large"));
        }
        raw.extend_from_slice(&chunk);
    }
    let parsed: TranscriptionResponse =
        serde_json::from_slice(&raw).map_err(|_| failed("answer is not {\"text\": ...} JSON"))?;
    Ok(Zeroizing::new(parsed.text))
}

fn request_failure(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timed out"
    } else if err.is_connect() {
        "could not connect to the local STT server"
    } else if err.is_body() || err.is_decode() {
        "failed while reading the answer"
    } else {
        "failed"
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };

    use super::*;
    use crate::memo::{AudioMemoDecoder, WavPcmDecoder};

    /// A one-thread HTTP/1.1 server on a loopback port answering every request with `answer`.
    /// Records each request's raw bytes.
    struct MockServer {
        url: String,
        hits: Arc<AtomicUsize>,
        requests: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl MockServer {
        fn spawn(answer: impl Fn(&[u8]) -> String + Send + 'static) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let url = format!("http://{}", listener.local_addr().expect("address"));
            let hits = Arc::new(AtomicUsize::new(0));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let (hits_in, requests_in) = (Arc::clone(&hits), Arc::clone(&requests));
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let request = read_request(&mut stream);
                    hits_in.fetch_add(1, Ordering::SeqCst);
                    let reply = answer(&request);
                    requests_in.lock().expect("lock").push(request);
                    let _ = stream.write_all(reply.as_bytes());
                }
            });
            Self {
                url,
                hits,
                requests,
            }
        }

        fn json(text: &str) -> Self {
            let body = serde_json::json!({ "text": text }).to_string();
            Self::spawn(move |_| http_reply("200 OK", &body))
        }
    }

    fn http_reply(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn read_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut buf = [0_u8; 8192];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                return data;
            }
            data.extend_from_slice(&buf[..n]);
            let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if data.len() >= end + 4 + len {
                return data;
            }
        }
    }

    fn engine(url: &str) -> LocalHttpAsrEngine {
        LocalHttpAsrEngine::new(&LocalHttpAsrConfig::new(url, "whisper-1")).expect("engine")
    }

    fn tone(samples: usize) -> Vec<f32> {
        (0..samples)
            .map(|i| if i % 2 == 0 { 0.25 } else { -0.25 })
            .collect()
    }

    #[test]
    fn only_plain_http_on_loopback_is_accepted() {
        for good in [
            "http://127.0.0.1:8080",
            "http://localhost:8000/",
            "http://LOCALHOST:9000/stt",
            "http://[::1]:8080",
        ] {
            assert!(validate_stt_endpoint(good).is_ok(), "{good}");
        }
        assert_eq!(
            validate_stt_endpoint("http://127.0.0.1:8080/")
                .expect("ok")
                .as_str(),
            "http://127.0.0.1:8080/v1/audio/transcriptions"
        );
        assert_eq!(
            validate_stt_endpoint("http://localhost:9000/stt/")
                .expect("ok")
                .path(),
            "/stt/v1/audio/transcriptions"
        );
        for bad in [
            "",
            "   ",
            "not a url",
            "https://127.0.0.1:8443",
            "ftp://127.0.0.1",
            "file:///etc/passwd",
            "http://10.0.0.5:8080",
            "http://192.168.1.2:8080",
            "http://0.0.0.0:8080",
            "http://stt.example:8080",
            "http://localhost.evil.example",
            "http://127.0.0.1.nip.io",
            "http://localhost@evil.example",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:8080?model=x",
            "http://127.0.0.1:8080#x",
            "http://[::ffff:127.0.0.1]:8080",
            "http://127.0.0.2:8080",
        ] {
            assert!(validate_stt_endpoint(bad).is_err(), "{bad}");
        }
        // A rejected URL is not echoed back.
        let err = validate_stt_endpoint("http://secret-host.example").unwrap_err();
        assert!(!err.to_string().contains("secret-host"), "{err}");
    }

    #[test]
    fn config_rejects_bad_models_and_timeouts() {
        let ok = LocalHttpAsrConfig::new("http://127.0.0.1:1", "whisper-1");
        assert!(ok.validate().is_ok());
        for model in ["", "  ", "a\r\nb", "x\"y", &"m".repeat(129)] {
            let bad = LocalHttpAsrConfig::new("http://127.0.0.1:1", model);
            assert!(bad.validate().is_err(), "{model:?}");
        }
        let zero = LocalHttpAsrConfig {
            timeout: Duration::ZERO,
            ..ok.clone()
        };
        assert!(zero.validate().is_err());
        let long = LocalHttpAsrConfig {
            timeout: MAX_STT_TIMEOUT + Duration::from_secs(1),
            ..ok
        };
        assert!(long.validate().is_err());
        assert!(LocalHttpAsrEngine::new(&LocalHttpAsrConfig::new("http://10.1.2.3", "m")).is_err());
    }

    #[test]
    fn wav_encoding_is_16k_mono_pcm16_and_round_trips_through_the_memo_decoder() {
        let pcm: Vec<f32> = (0..1_600)
            .map(|i| ((i % 64) as f32 - 32.0) / 32_768.0 * 512.0)
            .collect();
        let wav = encode_wav_pcm16(&pcm).expect("wav");
        assert_eq!(wav.len(), WAV_HEADER_BYTES + pcm.len() * 2);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(
            u32::from_le_bytes(wav[4..8].try_into().unwrap()),
            36 + 3_200
        );
        assert_eq!(&wav[8..16], b"WAVEfmt ");
        assert_eq!(u16::from_le_bytes([wav[20], wav[21]]), 1, "PCM");
        assert_eq!(u16::from_le_bytes([wav[22], wav[23]]), 1, "mono");
        assert_eq!(u32::from_le_bytes(wav[24..28].try_into().unwrap()), 16_000);
        assert_eq!(u32::from_le_bytes(wav[28..32].try_into().unwrap()), 32_000);
        assert_eq!(u16::from_le_bytes([wav[34], wav[35]]), 16, "bits");
        assert_eq!(&wav[36..40], b"data");
        assert_eq!(u32::from_le_bytes(wav[40..44].try_into().unwrap()), 3_200);

        let mut reader = WavPcmDecoder.open(&wav).expect("decodes");
        let chunk = reader.next_chunk().expect("chunk").expect("some");
        assert_eq!(chunk.as_f32_slice(), pcm.as_slice());
        assert!(reader.next_chunk().expect("end").is_none());

        // Clamped, not wrapped.
        let loud = encode_wav_pcm16(&[2.0, -2.0]).expect("wav");
        assert_eq!(i16::from_le_bytes([loud[44], loud[45]]), i16::MAX);
        assert_eq!(i16::from_le_bytes([loud[46], loud[47]]), i16::MIN);
    }

    #[test]
    fn wav_encoding_is_bounded_and_refuses_bad_input() {
        let max = encode_wav_pcm16(&vec![0.0; HARD_MAX_SEGMENT_SAMPLES]).expect("10 s");
        assert_eq!(max.len(), MAX_SEGMENT_WAV_BYTES);
        assert!(matches!(
            encode_wav_pcm16(&vec![0.0; HARD_MAX_SEGMENT_SAMPLES + 1]),
            Err(AudioError::BufferCapacityExceeded { .. })
        ));
        assert!(encode_wav_pcm16(&[]).is_err());
        assert!(encode_wav_pcm16(&[0.0, f32::NAN]).is_err());
        assert!(encode_wav_pcm16(&[f32::INFINITY]).is_err());
    }

    #[test]
    fn transcribes_against_a_loopback_server_with_a_multipart_wav() {
        let server = MockServer::json("hello from the mock");
        let engine = engine(&server.url);
        let pcm = tone(16_000);
        let result = engine.transcribe(&pcm).expect("transcript");
        assert_eq!(result.text, "hello from the mock");
        assert_eq!(result.duration_ms, 1_000);
        assert_eq!(engine.model_name(), "whisper-1");
        assert!(!format!("{result:?}").contains("hello"));

        let requests = server.requests.lock().expect("lock");
        assert_eq!(requests.len(), 1);
        let raw = &requests[0];
        let text = String::from_utf8_lossy(raw);
        assert!(
            text.starts_with("POST /v1/audio/transcriptions HTTP/1.1\r\n"),
            "{text:.80}"
        );
        let lower = text.to_ascii_lowercase();
        assert!(lower.contains("content-type: multipart/form-data; boundary="));
        assert!(text.contains("name=\"model\"\r\n\r\nwhisper-1\r\n"));
        assert!(text.contains("name=\"file\"; filename=\"segment.wav\""));
        // The WAV is in the body, byte for byte.
        let wav = encode_wav_pcm16(&pcm).expect("wav");
        assert!(raw
            .windows(wav.len())
            .any(|window| window == wav.as_slice()));
    }

    #[test]
    fn works_when_called_from_inside_a_tokio_runtime() {
        let server = MockServer::json("inside");
        let engine = Arc::new(engine(&server.url));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let text = runtime.block_on(async {
            // As the memo route calls it: `block_on` inside `spawn_blocking`.
            let handle = tokio::runtime::Handle::current();
            let engine = Arc::clone(&engine);
            tokio::task::spawn_blocking(move || {
                handle.block_on(async { engine.transcribe(&tone(800)).expect("ok").text })
            })
            .await
            .expect("join")
        });
        assert_eq!(text, "inside");
        // And directly on a runtime thread.
        let text = runtime.block_on(async { engine.transcribe(&tone(800)).expect("ok").text });
        assert_eq!(text, "inside");
        drop(runtime);
    }

    #[test]
    fn redirects_are_not_followed() {
        let elsewhere = MockServer::json("leaked");
        let location = format!("{}/v1/audio/transcriptions", elsewhere.url);
        let redirecting = MockServer::spawn(move |_| {
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            )
        });
        let err = engine(&redirecting.url)
            .transcribe(&tone(1_600))
            .expect_err("a redirect is a failure");
        assert!(err.to_string().contains("307"), "{err}");
        assert_eq!(redirecting.hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            elsewhere.hits.load(Ordering::SeqCst),
            0,
            "redirect followed"
        );
    }

    #[test]
    fn failures_never_quote_the_answer() {
        let secret = "the patient said the code is 4711";
        let body = serde_json::json!({ "error": secret }).to_string();
        let failing = MockServer::spawn(move |_| http_reply("500 Internal Server Error", &body));
        let err = engine(&failing.url)
            .transcribe(&tone(1_600))
            .expect_err("500");
        assert!(err.to_string().contains("500"));
        assert!(!err.to_string().contains("4711"), "{err}");

        let wrong_shape = MockServer::spawn(move |_| http_reply("200 OK", "{\"txt\": \"4711\"}"));
        let err = engine(&wrong_shape.url)
            .transcribe(&tone(1_600))
            .expect_err("shape");
        assert!(!err.to_string().contains("4711"), "{err}");
        assert!(!format!("{err:?}").contains("4711"), "{err:?}");
    }

    #[test]
    fn oversized_answers_are_refused() {
        let huge = serde_json::json!({ "text": "a".repeat(MAX_STT_RESPONSE_BYTES) }).to_string();
        let declared = MockServer::spawn({
            let huge = huge.clone();
            move |_| http_reply("200 OK", &huge)
        });
        let err = engine(&declared.url)
            .transcribe(&tone(1_600))
            .expect_err("too big");
        assert!(err.to_string().contains("too large"), "{err}");

        // Without a declared length, the limit holds while reading.
        let chunked = MockServer::spawn(move |_| {
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{huge}"
            )
        });
        let err = engine(&chunked.url)
            .transcribe(&tone(1_600))
            .expect_err("too big");
        assert!(err.to_string().contains("too large"), "{err}");
    }

    #[test]
    fn a_slow_server_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        thread::spawn(move || {
            let held: Vec<_> = listener.incoming().take(1).collect();
            thread::sleep(Duration::from_secs(5));
            drop(held);
        });
        let config = LocalHttpAsrConfig {
            timeout: Duration::from_millis(300),
            ..LocalHttpAsrConfig::new(url, "whisper-1")
        };
        let engine = LocalHttpAsrEngine::new(&config).expect("engine");
        let started = std::time::Instant::now();
        let err = engine.transcribe(&tone(1_600)).expect_err("timeout");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn nothing_listening_is_a_clean_error() {
        let port = TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("address")
            .port();
        let err = engine(&format!("http://127.0.0.1:{port}"))
            .transcribe(&tone(1_600))
            .expect_err("closed port");
        assert!(matches!(err, AudioError::AsrError(_)), "{err}");
    }
}
