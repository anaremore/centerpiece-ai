//! Open-on-press, drop-on-release `cpal` + `rtrb` Push-to-Talk microphone capture.
//!
//! Captures audio only while the user holds the Push-to-Talk button, downmixes to mono on the
//! real-time audio thread with zero heap allocations or locks (`rtrb`), resamples to 16 kHz
//! 16-bit little-endian PCM in a dedicated drain thread, and writes exclusively into a
//! pre-allocated `Zeroizing<Vec<u8>>` capped at 60 seconds (`1_920_000` bytes, under the daemon's
//! 2 MiB audio cap). Audio never touches disk.
//!
//! While recording, the drain thread also reports a bounded voice level every
//! [`LEVEL_INTERVAL`] (for the Quick Chat level bars) and answers snapshot requests with a copy of
//! the audio so far (for the live transcription preview). Every recording has an id, and every
//! cancel request bumps a cancel generation, so a cancel issued for an older recording never stops
//! a newer one, and audio from a cancelled recording is never posted.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde::Serialize;

use cpal::{
    traits::{DeviceTrait, HostTrait, StreamTrait},
    SampleFormat, StreamConfig,
};
use rtrb::{Consumer, Producer, RingBuffer};
use zeroize::Zeroizing;

/// Target sample rate expected by `POST /api/v1/audio/transcribe` (`audio/l16; rate=16000`).
pub const PTT_SAMPLE_RATE_HZ: u32 = 16_000;
/// Hard ceiling on a single Push-to-Talk recording (60 seconds).
pub const MAX_PTT_DURATION_SECS: usize = 60;
/// Maximum mono samples at 16 kHz (`960_000`).
pub const MAX_PTT_SAMPLES: usize = PTT_SAMPLE_RATE_HZ as usize * MAX_PTT_DURATION_SECS;
/// Maximum raw PCM16 LE bytes (`1_920_000` bytes, comfortably below the daemon's 2 MiB limit).
pub const MAX_PTT_PCM_BYTES: usize = MAX_PTT_SAMPLES * 2;
/// `Content-Type` header sent to `POST /api/v1/audio/transcribe`.
pub const PTT_CONTENT_TYPE: &str = "audio/l16; rate=16000; endianness=little-endian";
/// How often a voice level is reported while recording.
pub const LEVEL_INTERVAL: Duration = Duration::from_millis(50);
/// Shortest recording worth a live preview (1.5 s of 16 kHz PCM16).
pub const MIN_PREVIEW_PCM_BYTES: usize = PTT_SAMPLE_RATE_HZ as usize * 2 * 3 / 2;
/// How long a snapshot request waits for the drain thread.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(500);

/// One voice level report, normalized to `0.0..=1.0`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct AudioLevel {
    /// RMS loudness mapped from `-60..=0 dBFS` onto `0.0..=1.0`.
    pub level: f32,
    /// Absolute peak sample, clamped to `0.0..=1.0`.
    pub peak: f32,
}

/// Receives voice levels on the drain thread. Must return quickly.
pub type LevelCallback = Box<dyn FnMut(AudioLevel) + Send + 'static>;

/// Maps an RMS amplitude onto `0.0..=1.0` over a `-60 dBFS..=0 dBFS` range. Non-finite input is 0.
pub fn normalize_rms(rms: f32) -> f32 {
    if !rms.is_finite() || rms <= 0.0 {
        return 0.0;
    }
    let db = 20.0 * rms.log10();
    ((db + 60.0) / 60.0).clamp(0.0, 1.0)
}

/// Accumulates RMS and peak over the samples drained since the last report.
#[derive(Debug, Clone)]
pub struct LevelMeter {
    sum_sq: f64,
    peak: f32,
    count: usize,
    last: Instant,
    interval: Duration,
}

impl LevelMeter {
    pub fn new(interval: Duration, now: Instant) -> Self {
        Self {
            sum_sq: 0.0,
            peak: 0.0,
            count: 0,
            last: now,
            interval,
        }
    }

    /// Adds samples. Non-finite samples count as silence.
    pub fn feed(&mut self, samples: &[f32]) {
        for &sample in samples {
            let s = if sample.is_finite() { sample } else { 0.0 };
            self.sum_sq += f64::from(s) * f64::from(s);
            self.peak = self.peak.max(s.abs());
        }
        self.count += samples.len();
    }

    /// Returns a level once `interval` has passed since the last one, and starts a new window.
    pub fn take_if_due(&mut self, now: Instant) -> Option<AudioLevel> {
        if now.duration_since(self.last) < self.interval {
            return None;
        }
        let rms = if self.count == 0 {
            0.0
        } else {
            (self.sum_sq / self.count as f64).sqrt() as f32
        };
        let level = AudioLevel {
            level: normalize_rms(rms),
            peak: self.peak.clamp(0.0, 1.0),
        };
        self.sum_sq = 0.0;
        self.peak = 0.0;
        self.count = 0;
        self.last = now;
        Some(level)
    }
}

/// Streaming linear resampler from an arbitrary input rate to 16 kHz mono PCM16 LE.
#[derive(Debug, Clone)]
pub struct LinearResampler {
    source_rate_hz: u32,
    target_rate_hz: u32,
    step: f64,
    phase: f64,
    prev: Option<f32>,
}

impl LinearResampler {
    pub fn new(source_rate_hz: u32, target_rate_hz: u32) -> Self {
        let src = source_rate_hz.max(1);
        let dst = target_rate_hz.max(1);
        Self {
            source_rate_hz: src,
            target_rate_hz: dst,
            step: f64::from(src) / f64::from(dst),
            phase: 0.0,
            prev: None,
        }
    }

    /// Resamples `input` into `out` as 16-bit signed little-endian PCM, stopping if `out.len()`
    /// reaches `max_bytes`. Returns `true` when `max_bytes` has been reached.
    pub fn push_chunk(
        &mut self,
        input: &[f32],
        out: &mut Zeroizing<Vec<u8>>,
        max_bytes: usize,
    ) -> bool {
        if out.len() >= max_bytes {
            return true;
        }
        if input.is_empty() {
            return false;
        }

        if self.source_rate_hz == self.target_rate_hz {
            for &sample in input {
                if out.len() + 2 > max_bytes {
                    return true;
                }
                push_pcm16_le(sample, out);
            }
            return out.len() >= max_bytes;
        }

        // Maintain one-sample lookbehind across chunks so linear interpolation is continuous.
        let mut cursor = 0_usize;
        if self.prev.is_none() {
            self.prev = Some(input[0]);
            cursor = 1;
        }

        let mut prev = self.prev.unwrap_or(0.0);
        for &curr in &input[cursor..] {
            while self.phase < 1.0 {
                if out.len() + 2 > max_bytes {
                    self.prev = Some(prev);
                    return true;
                }
                let frac = self.phase as f32;
                let sample = prev + (curr - prev) * frac;
                push_pcm16_le(sample, out);
                self.phase += self.step;
            }
            self.phase -= 1.0;
            prev = curr;
        }
        self.prev = Some(prev);
        out.len() >= max_bytes
    }
}

#[inline]
fn push_pcm16_le(sample: f32, out: &mut Vec<u8>) {
    let clamped = if sample.is_finite() {
        sample.clamp(-1.0, 1.0)
    } else {
        0.0
    };
    let scaled = (clamped * f32::from(i16::MAX)).round() as i16;
    out.extend_from_slice(&scaled.to_le_bytes());
}

/// Lock-free, allocation-free downmix of interleaved frames into an `rtrb` mono ring buffer.
/// Drops samples rather than blocking if the consumer falls behind.
pub fn downmix_to_mono_f32<T: Copy>(
    interleaved: &[T],
    channels: usize,
    to_f32: impl Fn(T) -> f32,
    producer: &mut Producer<f32>,
) {
    let ch = channels.max(1);
    if ch == 1 {
        for &sample in interleaved {
            let _ = producer.push(to_f32(sample));
        }
        return;
    }

    let inv = 1.0 / (ch as f32);
    for frame in interleaved.chunks_exact(ch) {
        let mut sum = 0.0_f32;
        for &sample in frame {
            sum += to_f32(sample);
        }
        let _ = producer.push(sum * inv);
    }
}

/// Target peak amplitude (~-6 dBFS) for bounded in-place normalization of raw WASAPI/CoreAudio
/// Push-to-Talk clips, matching browser `getUserMedia` AGC levels without clipping.
const NORMALIZE_TARGET_PEAK: f32 = 16_384.0;
/// Below this peak (~-54 dBFS) a clip is treated as room silence and left un-amplified.
const NORMALIZE_MIN_PEAK: u16 = 65;
/// Maximum gain applied (+24 dB) so quiet speech reaches VAD/ASR cleanly without boosting noise.
const NORMALIZE_MAX_GAIN: f32 = 16.0;

/// Applies bounded peak normalization in-place to 16-bit little-endian mono PCM.
///
/// Raw OS microphone streams (`cpal`/WASAPI) have no browser AGC, so normal speech can sit around
/// -38 dBFS (below the daemon's 0.02 RMS VAD floor) even while the level meter visibly bounces.
/// Pure room silence (< -54 dBFS) and already-loud clips (>= -6 dBFS) are left untouched.
pub fn normalize_pcm16_le_in_place(pcm: &mut [u8]) {
    let mut peak: u16 = 0;
    for &chunk in pcm.as_chunks::<2>().0 {
        let sample = i16::from_le_bytes(chunk);
        peak = peak.max(sample.unsigned_abs());
    }
    if peak < NORMALIZE_MIN_PEAK || f32::from(peak) >= NORMALIZE_TARGET_PEAK {
        return;
    }
    let gain = (NORMALIZE_TARGET_PEAK / f32::from(peak)).min(NORMALIZE_MAX_GAIN);
    for chunk in pcm.as_chunks_mut::<2>().0 {
        let sample = i16::from_le_bytes(*chunk);
        let scaled = (f32::from(sample) * gain)
            .round()
            .clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
        *chunk = scaled.to_le_bytes();
    }
}

/// Drains all currently available samples from `consumer` through `resampler` into `out`,
/// feeding `meter` if given. Returns `true` if `max_bytes` was reached.
pub fn drain_consumer(
    consumer: &mut Consumer<f32>,
    resampler: &mut LinearResampler,
    out: &mut Zeroizing<Vec<u8>>,
    max_bytes: usize,
    meter: Option<&mut LevelMeter>,
) -> bool {
    let available = consumer.slots();
    if available == 0 {
        return out.len() >= max_bytes;
    }
    if let Ok(chunk) = consumer.read_chunk(available) {
        let (first, second) = chunk.as_slices();
        if let Some(meter) = meter {
            meter.feed(first);
            meter.feed(second);
        }
        let full = resampler.push_chunk(first, out, max_bytes)
            || resampler.push_chunk(second, out, max_bytes);
        chunk.commit_all();
        return full;
    }
    out.len() >= max_bytes
}

/// A request for a copy of the audio recorded so far.
type SnapshotRequest = mpsc::SyncSender<Zeroizing<Vec<u8>>>;

/// What the capture thread gets.
pub struct CaptureCtx {
    /// Set when the recording should end.
    pub stop: Arc<AtomicBool>,
    /// Must be answered once: `Ok` when the microphone is open, `Err` with a message otherwise.
    pub init: mpsc::SyncSender<Result<(), String>>,
    /// Snapshot requests to answer with a copy of the audio so far.
    pub snapshots: mpsc::Receiver<SnapshotRequest>,
    /// Voice level reports, if wanted.
    pub levels: Option<LevelCallback>,
}

impl CaptureCtx {
    /// Answers every pending snapshot request with a copy of `pcm`.
    pub fn serve_snapshots(&self, pcm: &[u8]) {
        while let Ok(reply) = self.snapshots.try_recv() {
            let mut copy = Zeroizing::new(Vec::with_capacity(pcm.len()));
            copy.extend_from_slice(pcm);
            normalize_pcm16_le_in_place(&mut copy);
            let _ = reply.try_send(copy);
        }
    }
}

struct ActiveCapture {
    id: u64,
    stop: Arc<AtomicBool>,
    snapshots: mpsc::Sender<SnapshotRequest>,
    join: JoinHandle<Result<Zeroizing<Vec<u8>>, String>>,
}

/// A finished recording and the cancel generation it was taken under.
pub struct StoppedCapture {
    pub pcm: Zeroizing<Vec<u8>>,
    pub id: u64,
    pub cancel_generation: u64,
}

/// A copy of the audio of a recording still in progress.
pub struct CaptureSnapshot {
    pub pcm: Zeroizing<Vec<u8>>,
    pub id: u64,
    pub cancel_generation: u64,
}

/// Thread-safe controller for open-on-press, drop-on-release Push-to-Talk microphone capture.
#[derive(Default)]
pub struct PttRecorder {
    active: Mutex<Option<ActiveCapture>>,
    /// Id of the newest recording started; ids start at 1.
    started: AtomicU64,
    /// Bumped by every cancel request, at the moment it is made.
    cancels: AtomicU64,
    /// Set while a live preview transcription is in flight (at most one).
    preview_busy: AtomicBool,
}

/// Holds the single live-preview slot until dropped.
pub struct PreviewSlot(Arc<PttRecorder>);

impl Drop for PreviewSlot {
    fn drop(&mut self) {
        self.0.preview_busy.store(false, Ordering::Release);
    }
}

impl PttRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens the default input device and begins capturing into RAM. Returns the recording id.
    pub fn start(&self, levels: Option<LevelCallback>) -> Result<u64, String> {
        self.start_with(levels, run_capture_thread)
    }

    /// Starts a recording whose capture thread runs `body` (the real microphone, or a test fake).
    pub fn start_with<F>(&self, levels: Option<LevelCallback>, body: F) -> Result<u64, String>
    where
        F: FnOnce(CaptureCtx) -> Result<Zeroizing<Vec<u8>>, String> + Send + 'static,
    {
        let mut guard = self
            .active
            .lock()
            .map_err(|_| "push-to-talk state lock poisoned".to_owned())?;
        if let Some(existing) = guard.as_ref() {
            if existing.join.is_finished() {
                if let Some(finished) = guard.take() {
                    let _ = finished.join.join();
                }
            } else {
                return Err("push-to-talk is already recording".to_owned());
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let (snap_tx, snap_rx) = mpsc::channel::<SnapshotRequest>();
        let ctx = CaptureCtx {
            stop: Arc::clone(&stop),
            init: init_tx,
            snapshots: snap_rx,
            levels,
        };

        // A cancel requested while the microphone is still opening (Escape, hide) must win.
        let cancel_generation = self.cancels.load(Ordering::Acquire);
        let join = thread::Builder::new()
            .name("ptt-capture".to_owned())
            .spawn(move || body(ctx))
            .map_err(|err| format!("failed to spawn microphone thread: {err}"))?;

        match init_rx.recv() {
            Ok(Ok(())) if self.cancelled_since(cancel_generation) => {
                stop.store(true, Ordering::Release);
                let _ = join.join();
                Err("push-to-talk was cancelled".to_owned())
            }
            Ok(Ok(())) => {
                let id = self.started.fetch_add(1, Ordering::AcqRel) + 1;
                *guard = Some(ActiveCapture {
                    id,
                    stop,
                    snapshots: snap_tx,
                    join,
                });
                Ok(id)
            }
            Ok(Err(err)) => {
                let _ = join.join();
                Err(err)
            }
            Err(_) => {
                let _ = join.join();
                Err("microphone thread exited before starting".to_owned())
            }
        }
    }

    /// Stops capture, drops the `cpal` stream immediately, and returns the zeroizing 16 kHz
    /// mono PCM16 LE buffer with its cancel generation, or `Ok(None)` if no recording is active.
    pub fn stop(&self) -> Result<Option<StoppedCapture>, String> {
        let (capture, cancel_generation) = {
            let mut guard = self
                .active
                .lock()
                .map_err(|_| "push-to-talk state lock poisoned".to_owned())?;
            (guard.take(), self.cancels.load(Ordering::Acquire))
        };
        let Some(capture) = capture else {
            return Ok(None);
        };
        capture.stop.store(true, Ordering::Release);
        let pcm = capture
            .join
            .join()
            .map_err(|_| "microphone capture thread panicked".to_owned())??;
        Ok(Some(StoppedCapture {
            pcm,
            id: capture.id,
            cancel_generation,
        }))
    }

    /// Records a cancel request at once and returns the newest recording id it covers. Pass the
    /// result to [`Self::cancel_through`], which may run later on a blocking thread: a recording
    /// started after this call is never cancelled by it.
    pub fn request_cancel(&self) -> u64 {
        self.cancels.fetch_add(1, Ordering::AcqRel);
        self.started.load(Ordering::Acquire)
    }

    /// Cancels the active recording if its id is at most `through`, releasing the microphone and
    /// wiping its audio.
    pub fn cancel_through(&self, through: u64) {
        let capture = self.active.lock().ok().and_then(|mut guard| {
            if guard.as_ref().is_some_and(|active| active.id <= through) {
                guard.take()
            } else {
                None
            }
        });
        if let Some(capture) = capture {
            capture.stop.store(true, Ordering::Release);
            let _ = capture.join.join();
        }
    }

    /// Cancels any active capture, releases the microphone immediately, and wipes captured audio.
    pub fn cancel(&self) {
        let through = self.request_cancel();
        self.cancel_through(through);
    }

    /// Whether a cancel was requested after `cancel_generation` was read. Audio taken under an
    /// older generation must then be dropped, never posted.
    pub fn cancelled_since(&self, cancel_generation: u64) -> bool {
        self.cancels.load(Ordering::Acquire) != cancel_generation
    }

    /// Whether recording `id` is still the one in progress and nothing was cancelled since.
    pub fn is_current(&self, id: u64, cancel_generation: u64) -> bool {
        !self.cancelled_since(cancel_generation)
            && self
                .active
                .lock()
                .ok()
                .is_some_and(|guard| guard.as_ref().is_some_and(|active| active.id == id))
    }

    /// Takes the single live-preview slot, or `None` while another preview is in flight.
    pub fn try_begin_preview(self: &Arc<Self>) -> Option<PreviewSlot> {
        self.preview_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| PreviewSlot(Arc::clone(self)))
    }

    /// Copies the audio recorded so far, if a recording is in progress and has at least
    /// `min_bytes`. Blocks for at most a few hundred milliseconds.
    pub fn snapshot(&self, min_bytes: usize) -> Option<CaptureSnapshot> {
        let cancel_generation = self.cancels.load(Ordering::Acquire);
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let id = {
            let guard = self.active.lock().ok()?;
            let active = guard.as_ref()?;
            if active.join.is_finished() {
                return None;
            }
            active.snapshots.send(reply_tx).ok()?;
            active.id
        };
        let pcm = reply_rx.recv_timeout(SNAPSHOT_TIMEOUT).ok()?;
        (pcm.len() >= min_bytes).then_some(CaptureSnapshot {
            pcm,
            id,
            cancel_generation,
        })
    }
}

impl Drop for PttRecorder {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn run_capture_thread(mut ctx: CaptureCtx) -> Result<Zeroizing<Vec<u8>>, String> {
    let stop = Arc::clone(&ctx.stop);
    let init_tx = ctx.init.clone();
    let host = cpal::default_host();
    let Some(device) = host.default_input_device() else {
        let msg = "No default microphone was found.".to_owned();
        let _ = init_tx.send(Err(msg.clone()));
        return Err(msg);
    };

    let supported = match device.default_input_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            let msg = format!("Could not query microphone configuration: {err}");
            let _ = init_tx.send(Err(msg.clone()));
            return Err(msg);
        }
    };

    let sample_format = supported.sample_format();
    let stream_config: StreamConfig = supported.into();
    let source_rate = stream_config.sample_rate.0;
    let channels = usize::from(stream_config.channels);

    let ring_capacity = (source_rate as usize * 2).max(16_384);
    let (mut producer, mut consumer) = RingBuffer::<f32>::new(ring_capacity);

    let err_flag = Arc::clone(&stop);
    let err_fn = move |err: cpal::StreamError| {
        tracing::warn!(error = %err, "microphone stream error");
        err_flag.store(true, Ordering::Release);
    };

    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream(
            &stream_config,
            move |data: &[f32], _| downmix_to_mono_f32(data, channels, |s| s, &mut producer),
            err_fn,
            None,
        ),
        SampleFormat::I16 => device.build_input_stream(
            &stream_config,
            move |data: &[i16], _| {
                downmix_to_mono_f32(
                    data,
                    channels,
                    |s| f32::from(s) / f32::from(i16::MAX),
                    &mut producer,
                )
            },
            err_fn,
            None,
        ),
        SampleFormat::U16 => device.build_input_stream(
            &stream_config,
            move |data: &[u16], _| {
                downmix_to_mono_f32(
                    data,
                    channels,
                    |s| (f32::from(s) - 32768.0) / 32768.0,
                    &mut producer,
                )
            },
            err_fn,
            None,
        ),
        SampleFormat::I32 => device.build_input_stream(
            &stream_config,
            move |data: &[i32], _| {
                downmix_to_mono_f32(
                    data,
                    channels,
                    |s| (s as f64 / f64::from(i32::MAX)) as f32,
                    &mut producer,
                )
            },
            err_fn,
            None,
        ),
        SampleFormat::F64 => device.build_input_stream(
            &stream_config,
            move |data: &[f64], _| downmix_to_mono_f32(data, channels, |s| s as f32, &mut producer),
            err_fn,
            None,
        ),
        other => {
            let msg = format!("Unsupported microphone sample format: {other:?}");
            let _ = init_tx.send(Err(msg.clone()));
            return Err(msg);
        }
    };

    let stream = match stream {
        Ok(stream) => stream,
        Err(err) => {
            let msg = format!("Could not open microphone stream: {err}");
            let _ = init_tx.send(Err(msg.clone()));
            return Err(msg);
        }
    };

    if let Err(err) = stream.play() {
        let msg = format!("Could not start microphone stream: {err}");
        let _ = init_tx.send(Err(msg.clone()));
        return Err(msg);
    }

    // Pre-allocate the entire 60 s RAM buffer up front so draining never reallocates.
    let mut pcm = Zeroizing::new(Vec::with_capacity(MAX_PTT_PCM_BYTES));
    let mut resampler = LinearResampler::new(source_rate, PTT_SAMPLE_RATE_HZ);

    let mut meter = LevelMeter::new(LEVEL_INTERVAL, Instant::now());

    let _ = init_tx.send(Ok(()));

    while !stop.load(Ordering::Acquire) {
        let full = drain_consumer(
            &mut consumer,
            &mut resampler,
            &mut pcm,
            MAX_PTT_PCM_BYTES,
            Some(&mut meter),
        );
        if let Some(level) = meter.take_if_due(Instant::now()) {
            if let Some(report) = ctx.levels.as_mut() {
                report(level);
            }
        }
        ctx.serve_snapshots(&pcm);
        if full {
            break;
        }
        thread::sleep(Duration::from_millis(8));
    }

    // Drop the audio stream immediately so the OS microphone indicator turns off at once.
    drop(stream);
    // No more levels once the microphone is closed.
    ctx.levels = None;

    // Drain any final samples pushed before the stream was dropped.
    let _ = drain_consumer(
        &mut consumer,
        &mut resampler,
        &mut pcm,
        MAX_PTT_PCM_BYTES,
        None,
    );

    normalize_pcm16_le_in_place(&mut pcm);
    Ok(pcm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_pcm16_boosts_quiet_speech_and_leaves_silence_and_loud_clips_alone() {
        // Quiet raw WASAPI speech (~-38 dBFS, peak 410): boosted by 16x to ~6560.
        let mut quiet = Vec::new();
        for s in [410_i16, -410, 200, -200] {
            quiet.extend_from_slice(&s.to_le_bytes());
        }
        normalize_pcm16_le_in_place(&mut quiet);
        let boosted: Vec<i16> = quiet
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| i16::from_le_bytes(*b))
            .collect();
        assert_eq!(boosted, vec![6560, -6560, 3200, -3200]);

        // Room silence (< -54 dBFS, peak 30): untouched so silence stays silent.
        let mut silence = Vec::new();
        for s in [30_i16, -20, 10, 0] {
            silence.extend_from_slice(&s.to_le_bytes());
        }
        let before = silence.clone();
        normalize_pcm16_le_in_place(&mut silence);
        assert_eq!(silence, before);

        // Already-loud clip (>= -6 dBFS, peak 20000): untouched.
        let mut loud = Vec::new();
        for s in [20_000_i16, -15_000] {
            loud.extend_from_slice(&s.to_le_bytes());
        }
        let before_loud = loud.clone();
        normalize_pcm16_le_in_place(&mut loud);
        assert_eq!(loud, before_loud);
    }

    #[test]
    fn resampler_identity_at_16khz() {
        let mut resampler = LinearResampler::new(16_000, PTT_SAMPLE_RATE_HZ);
        let mut out = Zeroizing::new(Vec::with_capacity(16));
        let input = [0.0_f32, 0.5, -0.5, 1.0, -1.0];
        let full = resampler.push_chunk(&input, &mut out, 64);
        assert!(!full);
        assert_eq!(out.len(), input.len() * 2);

        let decoded: Vec<i16> = out
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| i16::from_le_bytes(*b))
            .collect();
        assert_eq!(decoded[0], 0);
        assert!((decoded[1] - 16_384).abs() <= 1);
        assert!((decoded[2] + 16_384).abs() <= 1);
        assert_eq!(decoded[3], i16::MAX);
        assert_eq!(decoded[4], -i16::MAX);
    }

    #[test]
    fn resampler_downsamples_48khz_to_16khz() {
        let mut resampler = LinearResampler::new(48_000, PTT_SAMPLE_RATE_HZ);
        let mut out = Zeroizing::new(Vec::with_capacity(32_000));
        // 1 second of 48 kHz constant 0.25 signal.
        let input = vec![0.25_f32; 48_000];
        let full = resampler.push_chunk(&input, &mut out, MAX_PTT_PCM_BYTES);
        assert!(!full);
        let sample_count = out.len() / 2;
        assert!(
            (15_998..=16_002).contains(&sample_count),
            "expected ~16000 samples, got {sample_count}"
        );
        for pair in out.as_chunks::<2>().0 {
            let v = i16::from_le_bytes(*pair);
            assert!((v - 8_192).abs() <= 2, "unexpected sample value {v}");
        }
    }

    #[test]
    fn resampler_enforces_60s_cap_without_reallocating() {
        let mut resampler = LinearResampler::new(16_000, PTT_SAMPLE_RATE_HZ);
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_PTT_PCM_BYTES));
        let initial_cap = out.capacity();
        // Push 70 seconds of audio in 1-second chunks.
        let chunk = vec![0.1_f32; 16_000];
        let mut hit_cap = false;
        for _ in 0..70 {
            if resampler.push_chunk(&chunk, &mut out, MAX_PTT_PCM_BYTES) {
                hit_cap = true;
                break;
            }
        }
        assert!(hit_cap);
        assert_eq!(out.len(), MAX_PTT_PCM_BYTES);
        assert_eq!(out.capacity(), initial_cap);
        const {
            assert!(MAX_PTT_PCM_BYTES < 2 * 1024 * 1024);
        }
    }

    #[test]
    fn downmix_stereo_and_rtrb_roundtrip() {
        let (mut prod, mut cons) = RingBuffer::<f32>::new(64);
        // Frame 0: [1.0, -1.0] -> 0.0; Frame 1: [0.5, 0.5] -> 0.5; Frame 2: [-0.5, -0.5] -> -0.5
        let interleaved = [1.0_f32, -1.0, 0.5, 0.5, -0.5, -0.5];
        downmix_to_mono_f32(&interleaved, 2, |s| s, &mut prod);

        let mut resampler = LinearResampler::new(16_000, PTT_SAMPLE_RATE_HZ);
        let mut out = Zeroizing::new(Vec::with_capacity(16));
        let full = drain_consumer(&mut cons, &mut resampler, &mut out, MAX_PTT_PCM_BYTES, None);
        assert!(!full);
        assert_eq!(out.len(), 6);
        let samples: Vec<i16> = out
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| i16::from_le_bytes(*b))
            .collect();
        assert_eq!(samples[0], 0);
        assert!((samples[1] - 16_384).abs() <= 1);
        assert!((samples[2] + 16_384).abs() <= 1);
    }

    #[test]
    fn stop_and_cancel_when_idle_are_clean_noops() {
        let recorder = PttRecorder::new();
        assert!(recorder.stop().unwrap().is_none());
        recorder.cancel();
        assert!(recorder.stop().unwrap().is_none());
    }

    /// A stand-in capture thread: "records" `bytes_per_tick` bytes every 2 ms until stopped,
    /// answering snapshot requests like the real one.
    fn fake_capture(
        bytes_per_tick: usize,
    ) -> impl FnOnce(CaptureCtx) -> Result<Zeroizing<Vec<u8>>, String> + Send + 'static {
        move |ctx: CaptureCtx| {
            let _ = ctx.init.send(Ok(()));
            let mut pcm = Zeroizing::new(Vec::new());
            while !ctx.stop.load(Ordering::Acquire) {
                pcm.extend(std::iter::repeat_n(7_u8, bytes_per_tick));
                ctx.serve_snapshots(&pcm);
                thread::sleep(Duration::from_millis(2));
            }
            Ok(pcm)
        }
    }

    #[test]
    fn a_late_cancel_never_stops_a_newer_recording() {
        let recorder = Arc::new(PttRecorder::new());
        let first = recorder.start_with(None, fake_capture(10)).unwrap();
        // The window hides: the cancel is requested now but runs later on a blocking thread.
        let through = recorder.request_cancel();
        assert_eq!(through, first);
        recorder.cancel_through(through);
        // The user re-opens Quick Chat and presses Push-to-Talk again before the late cancel ran
        // a second time (e.g. a duplicate hide event).
        let second = recorder.start_with(None, fake_capture(10)).unwrap();
        assert!(second > first);
        recorder.cancel_through(through);
        let stopped = recorder.stop().unwrap().expect("newer recording survives");
        assert_eq!(stopped.id, second);
        assert!(!stopped.pcm.is_empty());
    }

    #[test]
    fn a_cancel_while_the_microphone_opens_wins() {
        let recorder = Arc::new(PttRecorder::new());
        let (opening_tx, opening_rx) = mpsc::channel::<()>();
        let (proceed_tx, proceed_rx) = mpsc::channel::<()>();
        let released = Arc::new(AtomicBool::new(false));
        let released_in = Arc::clone(&released);
        let starter = Arc::clone(&recorder);
        let start = thread::spawn(move || {
            starter.start_with(None, move |ctx: CaptureCtx| {
                // The device is slow to open; Escape is pressed meanwhile.
                let _ = opening_tx.send(());
                let _ = proceed_rx.recv();
                let _ = ctx.init.send(Ok(()));
                while !ctx.stop.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(1));
                }
                released_in.store(true, Ordering::Release);
                Ok(Zeroizing::new(vec![1_u8; 64]))
            })
        });
        opening_rx.recv().unwrap();
        // `start_with` holds the state lock while opening, so the blocking half of the cancel
        // would wait; only the cancel request itself lands now.
        let _through = recorder.request_cancel();
        proceed_tx.send(()).unwrap();

        assert!(
            start.join().unwrap().is_err(),
            "the start reports the cancel"
        );
        assert!(
            released.load(Ordering::Acquire),
            "the microphone was released"
        );
        assert!(
            recorder.stop().unwrap().is_none(),
            "nothing is left recording"
        );
        assert!(recorder.snapshot(0).is_none());
    }

    #[test]
    fn audio_taken_before_a_cancel_is_marked_stale() {
        let recorder = Arc::new(PttRecorder::new());
        recorder.start_with(None, fake_capture(10)).unwrap();
        thread::sleep(Duration::from_millis(10));
        let stopped = recorder.stop().unwrap().expect("recording");
        assert!(!recorder.cancelled_since(stopped.cancel_generation));
        // While its transcription is in flight, the user presses Escape.
        recorder.cancel();
        assert!(recorder.cancelled_since(stopped.cancel_generation));
    }

    #[test]
    fn snapshots_copy_audio_so_far_and_previews_are_single_flight() {
        let recorder = Arc::new(PttRecorder::new());
        assert!(recorder.snapshot(0).is_none());
        let id = recorder.start_with(None, fake_capture(4_000)).unwrap();
        let mut snap = None;
        for _ in 0..200 {
            snap = recorder.snapshot(MIN_PREVIEW_PCM_BYTES);
            if snap.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let snap = snap.expect("snapshot after 1.5 s of audio");
        assert!(snap.pcm.len() >= MIN_PREVIEW_PCM_BYTES);
        assert_eq!(snap.id, id);
        assert!(recorder.is_current(snap.id, snap.cancel_generation));

        let slot = recorder.try_begin_preview().expect("first preview");
        assert!(
            recorder.try_begin_preview().is_none(),
            "only one preview in flight"
        );
        drop(slot);
        assert!(recorder.try_begin_preview().is_some());

        // After release, a preview of the old recording is stale.
        let stopped = recorder.stop().unwrap().expect("recording");
        assert!(stopped.pcm.len() >= snap.pcm.len());
        assert!(!recorder.is_current(snap.id, snap.cancel_generation));
        assert!(recorder.snapshot(0).is_none());
    }

    #[test]
    fn level_meter_reports_bounded_levels_on_schedule() {
        let t0 = Instant::now();
        let mut meter = LevelMeter::new(LEVEL_INTERVAL, t0);
        meter.feed(&[0.5, -0.5, 0.5, -0.5]);
        assert!(meter.take_if_due(t0 + Duration::from_millis(10)).is_none());
        let level = meter.take_if_due(t0 + LEVEL_INTERVAL).expect("due");
        assert!((level.peak - 0.5).abs() < 1e-6);
        // -6 dBFS maps to 0.9.
        assert!((level.level - 0.9).abs() < 0.01, "{level:?}");
        // Window resets; silence and garbage stay in range.
        meter.feed(&[f32::NAN, f32::INFINITY, 0.0]);
        let quiet = meter.take_if_due(t0 + LEVEL_INTERVAL * 2).expect("due");
        assert_eq!(
            quiet,
            AudioLevel {
                level: 0.0,
                peak: 0.0
            }
        );
        meter.feed(&[4.0, -4.0]);
        let loud = meter.take_if_due(t0 + LEVEL_INTERVAL * 3).expect("due");
        assert_eq!(
            loud,
            AudioLevel {
                level: 1.0,
                peak: 1.0
            }
        );
        assert_eq!(normalize_rms(1e-9), 0.0);
    }

    #[test]
    fn level_callback_is_fed_by_the_capture_thread() {
        let recorder = PttRecorder::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        recorder
            .start_with(
                Some(Box::new(move |level| sink.lock().unwrap().push(level))),
                |mut ctx: CaptureCtx| {
                    let _ = ctx.init.send(Ok(()));
                    let mut meter = LevelMeter::new(Duration::ZERO, Instant::now());
                    while !ctx.stop.load(Ordering::Acquire) {
                        meter.feed(&[0.1; 160]);
                        if let (Some(level), Some(report)) =
                            (meter.take_if_due(Instant::now()), ctx.levels.as_mut())
                        {
                            report(level);
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    Ok(Zeroizing::new(Vec::new()))
                },
            )
            .unwrap();
        thread::sleep(Duration::from_millis(30));
        recorder.stop().unwrap();
        let seen = seen.lock().unwrap();
        assert!(!seen.is_empty());
        assert!(seen.iter().all(|l| (0.0..=1.0).contains(&l.level)));
    }
}
