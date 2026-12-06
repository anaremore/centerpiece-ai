//! Sentence-pipelined spoken replies with instant barge-in (Issue #11b).
//!
//! Pure Rust on top of `cpal` (already used for Push-to-Talk): no `rodio`, no C toolchain.
//!
//! - [`SpeechQueue`] holds decoded sentence clips tagged with the playback *generation* they were
//!   requested under. [`SpeechQueue::barge_in`] bumps the generation and clears the queue under one
//!   short lock, so it returns in microseconds; clips or synthesized audio from the old generation
//!   are refused when they arrive.
//! - The playback thread opens the default output device only while there is something to say,
//!   resamples each clip to the device rate and feeds an `rtrb` ring buffer.
//! - The real-time output callback ([`fill_output`]) compares the generation of the audio in the
//!   ring with the current one on every callback: after a barge-in it discards everything queued and
//!   plays silence from the very next device buffer. It never locks or allocates.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use cpal::{
    traits::{DeviceTrait, HostTrait, StreamTrait},
    SampleFormat, StreamConfig,
};
use rtrb::{Consumer, Producer, RingBuffer};
use zeroize::Zeroizing;

/// Most clips waiting to play. Further clips are refused rather than queued without bound.
pub const MAX_QUEUED_CLIPS: usize = 64;
/// Largest WAV accepted for one clip (matches the daemon's per-chunk TTS bound).
pub const MAX_CLIP_WAV_BYTES: usize = 8 * 1024 * 1024;
/// The output device is released after this long with nothing to say.
const IDLE_RELEASE: Duration = Duration::from_secs(2);
/// Samples pushed to the ring per step (about 10 ms at 48 kHz).
const PUSH_BLOCK: usize = 480;
/// Longest wait for the output callback to drain the ring (it holds about 250 ms of audio). A
/// stream that does not drain in this time is treated as dead and reopened.
const DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// One decoded sentence: mono samples at `rate_hz`.
pub struct SpeechClip {
    pub samples: Zeroizing<Vec<f32>>,
    pub rate_hz: u32,
}

impl std::fmt::Debug for SpeechClip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpeechClip")
            .field("samples", &self.samples.len())
            .field("rate_hz", &self.rate_hz)
            .finish()
    }
}

/// Decodes a 16-bit PCM WAV file into a mono clip. Errors never quote the bytes.
pub fn decode_wav_mono(bytes: &[u8]) -> Result<SpeechClip, String> {
    let bad = |what: &str| format!("speech audio {what}");
    if bytes.len() > MAX_CLIP_WAV_BYTES {
        return Err(bad("is too large"));
    }
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(bad("is not a WAV file"));
    }
    let mut pos = 12_usize;
    let mut format: Option<(u16, u32)> = None;
    while pos + 8 <= bytes.len() {
        let id = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let start = pos + 8;
        let end = start.saturating_add(size).min(bytes.len());
        let body = &bytes[start..end];
        if id == b"fmt " {
            if body.len() < 16 {
                return Err(bad("has a short format chunk"));
            }
            let tag = u16::from_le_bytes([body[0], body[1]]);
            let channels = u16::from_le_bytes([body[2], body[3]]);
            let rate = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let bits = u16::from_le_bytes([body[14], body[15]]);
            if !(tag == 1 || tag == 0xFFFE) || bits != 16 {
                return Err(bad("is not 16-bit PCM"));
            }
            if channels == 0 || channels > 8 || !(4_000..=192_000).contains(&rate) {
                return Err(bad("has an unsupported layout"));
            }
            format = Some((channels, rate));
        } else if id == b"data" {
            let (channels, rate) = format.ok_or_else(|| bad("has no format before its samples"))?;
            let ch = usize::from(channels);
            let frame_bytes = ch * 2;
            let mut samples = Zeroizing::new(Vec::with_capacity(body.len() / frame_bytes));
            for frame in body.chunks_exact(frame_bytes) {
                let mut sum = 0.0_f32;
                for pair in frame.chunks_exact(2) {
                    sum += f32::from(i16::from_le_bytes([pair[0], pair[1]])) / 32_768.0;
                }
                samples.push(sum / ch as f32);
            }
            return Ok(SpeechClip {
                samples,
                rate_hz: rate,
            });
        }
        pos = start.saturating_add(size).saturating_add(size % 2);
    }
    Err(bad("has no samples"))
}

/// Linear resampling of mono `input` from `from_hz` to `to_hz`.
pub fn resample_linear(input: &[f32], from_hz: u32, to_hz: u32) -> Zeroizing<Vec<f32>> {
    if input.is_empty() || from_hz == 0 || to_hz == 0 {
        return Zeroizing::new(Vec::new());
    }
    if from_hz == to_hz {
        return Zeroizing::new(input.to_vec());
    }
    let out_len = ((input.len() as u64 * u64::from(to_hz)) / u64::from(from_hz)).max(1) as usize;
    let step = f64::from(from_hz) / f64::from(to_hz);
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    for i in 0..out_len {
        let pos = i as f64 * step;
        let idx = pos.floor() as usize;
        let frac = (pos - idx as f64) as f32;
        let a = input[idx.min(input.len() - 1)];
        let b = input[(idx + 1).min(input.len() - 1)];
        out.push(a + (b - a) * frac);
    }
    out
}

/// The real-time output step. Plays mono samples from `consumer` into interleaved `out`, or, if the
/// audio in the ring (`ring_generation`) is not of the current generation, discards all of it and
/// plays silence. Never locks or allocates.
pub fn fill_output<T: Copy>(
    out: &mut [T],
    channels: usize,
    consumer: &mut Consumer<f32>,
    ring_generation: &AtomicU64,
    current_generation: &AtomicU64,
    convert: impl Fn(f32) -> T,
) {
    let silence = convert(0.0);
    if ring_generation.load(Ordering::Acquire) != current_generation.load(Ordering::Acquire) {
        let stale = consumer.slots();
        if let Ok(chunk) = consumer.read_chunk(stale) {
            chunk.commit_all();
        }
        out.fill(silence);
        return;
    }
    for frame in out.chunks_mut(channels.max(1)) {
        let sample = consumer.pop().unwrap_or(0.0);
        let value = convert(sample.clamp(-1.0, 1.0));
        frame.fill(value);
    }
}

struct Queued {
    generation: u64,
    clip: SpeechClip,
}

/// Sentence clips waiting to play, and the playback generation.
#[derive(Default)]
pub struct SpeechQueue {
    generation: Arc<AtomicU64>,
    clips: Mutex<VecDeque<Queued>>,
    wake: Condvar,
    /// Set (under the `clips` lock) when the playback thread takes a clip, cleared once that clip
    /// is fully in the output ring, so "queued or being pushed" never has a gap.
    pushing: AtomicBool,
}

impl SpeechQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// The current playback generation. Audio requested under an older one is discarded.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn generation_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.generation)
    }

    /// Queues `clip` if `generation` is still current and the queue has room. Returns whether it
    /// was queued.
    pub fn enqueue(&self, generation: u64, clip: SpeechClip) -> bool {
        let Ok(mut clips) = self.clips.lock() else {
            return false;
        };
        // Checked under the lock, so a barge-in either runs before (refused) or after (cleared).
        if generation != self.generation() || clips.len() >= MAX_QUEUED_CLIPS {
            return false;
        }
        clips.push_back(Queued { generation, clip });
        self.wake.notify_one();
        true
    }

    /// Stops speaking: starts a new generation and drops every queued clip. Returns the new
    /// generation. Returns in microseconds; the output goes silent at the next device buffer.
    pub fn barge_in(&self) -> u64 {
        let (next, stale) = {
            let mut clips = self
                .clips
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let next = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let stale = std::mem::take(&mut *clips);
            self.wake.notify_all();
            (next, stale)
        };
        // Wiping up to a minute of queued audio takes milliseconds: do it off the caller's path.
        if !stale.is_empty() {
            let wiped = thread::Builder::new()
                .name("speech-wipe".to_owned())
                .spawn(move || drop(stale));
            if let Err(err) = wiped {
                tracing::warn!(error = %err, "could not wipe queued speech in the background");
            }
        }
        next
    }

    /// Number of clips waiting.
    pub fn len(&self) -> usize {
        self.clips.lock().map(|clips| clips.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether a clip is waiting or still being fed to the speaker. Once this turns `false`, at
    /// most one output ring (about 250 ms) of audio is left to play.
    pub fn is_busy(&self) -> bool {
        self.clips
            .lock()
            .map(|clips| !clips.is_empty() || self.pushing.load(Ordering::Acquire))
            .unwrap_or(false)
    }

    /// Waits up to `timeout` for the next clip of the current generation.
    fn next(&self, timeout: Duration) -> Option<(u64, SpeechClip)> {
        let mut clips = self.clips.lock().ok()?;
        if clips.is_empty() {
            clips = self.wake.wait_timeout(clips, timeout).ok()?.0;
        }
        while let Some(item) = clips.pop_front() {
            if item.generation == self.generation() {
                self.pushing.store(true, Ordering::Release);
                return Some((item.generation, item.clip));
            }
        }
        None
    }
}

struct OutputStream {
    stream: cpal::Stream,
    producer: Producer<f32>,
    capacity: usize,
    rate_hz: u32,
    ring_generation: Arc<AtomicU64>,
    /// Cleared by the stream's error callback (device unplugged, driver reset).
    healthy: Arc<AtomicBool>,
}

/// Waits until the output callback has emptied the ring. Returns `false` at once if the stream
/// has failed, after `timeout` if it stopped consuming, or on shutdown: the caller must then drop
/// the stream instead of waiting forever.
fn wait_until_drained(
    producer: &Producer<f32>,
    capacity: usize,
    healthy: &AtomicBool,
    shutdown: &AtomicBool,
    timeout: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if producer.slots() >= capacity {
            return true;
        }
        if !healthy.load(Ordering::Acquire)
            || shutdown.load(Ordering::Acquire)
            || std::time::Instant::now() >= deadline
        {
            return false;
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// How pushing one clip into the ring ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PushOutcome {
    /// Every sample is in the ring.
    Done,
    /// Barge-in or shutdown: the rest of the clip is skipped.
    Cancelled,
    /// The stream failed or stopped consuming for `stall_timeout`: reopen the device.
    Dead,
}

/// Pushes `samples` into the ring in small blocks, waiting for room, until done, cancelled
/// (`keep_going` false) or the stream is dead. Never waits longer than `stall_timeout` without
/// progress.
fn push_clip(
    producer: &mut Producer<f32>,
    samples: &[f32],
    healthy: &AtomicBool,
    keep_going: impl Fn() -> bool,
    stall_timeout: Duration,
) -> PushOutcome {
    let mut offset = 0;
    let mut last_progress = std::time::Instant::now();
    while offset < samples.len() {
        if !keep_going() {
            return PushOutcome::Cancelled;
        }
        if !healthy.load(Ordering::Acquire) {
            return PushOutcome::Dead;
        }
        let free = producer.slots();
        if free == 0 {
            if last_progress.elapsed() >= stall_timeout {
                return PushOutcome::Dead;
            }
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        let take = free.min(PUSH_BLOCK).min(samples.len() - offset);
        if let Ok(chunk) = producer.write_chunk_uninit(take) {
            // `fill_from_iter` commits exactly the slots it wrote.
            offset += chunk.fill_from_iter(samples[offset..offset + take].iter().copied());
            last_progress = std::time::Instant::now();
        }
    }
    PushOutcome::Done
}

/// Plays queued sentence clips on the default output device.
pub struct SpeechPlayer {
    queue: Arc<SpeechQueue>,
    shutdown: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Default for SpeechPlayer {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeechPlayer {
    /// Opens nothing until the first clip.
    pub fn new() -> Self {
        Self {
            queue: Arc::new(SpeechQueue::new()),
            shutdown: Arc::new(AtomicBool::new(false)),
            thread: Mutex::new(None),
        }
    }

    pub fn queue(&self) -> &SpeechQueue {
        &self.queue
    }

    /// The current playback generation.
    pub fn generation(&self) -> u64 {
        self.queue.generation()
    }

    /// Stops speaking now (barge-in). Returns the new generation.
    pub fn stop_speaking(&self) -> u64 {
        self.queue.barge_in()
    }

    /// Whether a spoken reply is queued or still being fed to the speaker.
    pub fn is_speaking(&self) -> bool {
        self.queue.is_busy()
    }

    /// Decodes `wav` and queues it for playback if `generation` is still current. Returns whether
    /// it was queued.
    pub fn play_wav(&self, generation: u64, wav: &[u8]) -> Result<bool, String> {
        if generation != self.generation() {
            return Ok(false);
        }
        let clip = decode_wav_mono(wav)?;
        let queued = self.queue.enqueue(generation, clip);
        if queued {
            self.ensure_thread();
        }
        Ok(queued)
    }

    fn ensure_thread(&self) {
        let Ok(mut guard) = self.thread.lock() else {
            return;
        };
        if guard.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        let queue = Arc::clone(&self.queue);
        let shutdown = Arc::clone(&self.shutdown);
        match thread::Builder::new()
            .name("speech-playback".to_owned())
            .spawn(move || playback_thread(&queue, &shutdown))
        {
            Ok(handle) => *guard = Some(handle),
            Err(err) => tracing::warn!(error = %err, "could not start speech playback"),
        }
    }
}

impl Drop for SpeechPlayer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.queue.barge_in();
        if let Some(handle) = self.thread.lock().ok().and_then(|mut guard| guard.take()) {
            let _ = handle.join();
        }
    }
}

fn playback_thread(queue: &SpeechQueue, shutdown: &AtomicBool) {
    let mut output: Option<OutputStream> = None;
    let current = queue.generation_handle();
    while !shutdown.load(Ordering::Acquire) {
        let Some((generation, clip)) = queue.next(IDLE_RELEASE) else {
            // Nothing to say: release the device once the ring has played out, or at once if the
            // stream failed or stopped consuming.
            if let Some(out) = output.as_ref() {
                let _ = wait_until_drained(
                    &out.producer,
                    out.capacity,
                    &out.healthy,
                    shutdown,
                    DRAIN_TIMEOUT,
                );
            }
            output = None;
            continue;
        };
        if output
            .as_ref()
            .is_some_and(|out| !out.healthy.load(Ordering::Acquire))
        {
            output = None;
        }
        if output.is_none() {
            match open_output(&current) {
                Ok(opened) => output = Some(opened),
                Err(err) => {
                    tracing::warn!(error = %err, "could not open the speaker");
                    queue.pushing.store(false, Ordering::Release);
                    continue;
                }
            }
        }
        let Some(out) = output.as_mut() else {
            queue.pushing.store(false, Ordering::Release);
            continue;
        };
        if out.ring_generation.load(Ordering::Acquire) != generation {
            // Wait until the callback has discarded the previous generation's audio, so it can
            // never play under the new one. A stream that cannot drain is replaced.
            if !wait_until_drained(
                &out.producer,
                out.capacity,
                &out.healthy,
                shutdown,
                DRAIN_TIMEOUT,
            ) {
                output = None;
                queue.pushing.store(false, Ordering::Release);
                continue;
            }
            out.ring_generation.store(generation, Ordering::Release);
        }
        let samples = resample_linear(&clip.samples, clip.rate_hz, out.rate_hz);
        drop(clip);
        let keep_going = || queue.generation() == generation && !shutdown.load(Ordering::Acquire);
        let pushed = push_clip(
            &mut out.producer,
            &samples,
            &out.healthy,
            keep_going,
            DRAIN_TIMEOUT,
        );
        queue.pushing.store(false, Ordering::Release);
        if pushed == PushOutcome::Dead {
            tracing::warn!("the speaker stopped playing; it will be reopened");
            output = None;
        }
    }
    drop(output);
}

fn open_output(current: &Arc<AtomicU64>) -> Result<OutputStream, String> {
    let host = cpal::default_host();
    let device = host
        .default_output_device()
        .ok_or_else(|| "no default speaker was found".to_owned())?;
    let supported = device
        .default_output_config()
        .map_err(|err| format!("could not query the speaker: {err}"))?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.into();
    let rate_hz = config.sample_rate.0;
    let channels = usize::from(config.channels);
    // About 250 ms of audio: small enough that nothing stale lingers, large enough to ride out
    // scheduling hiccups.
    let capacity = (rate_hz as usize / 4).max(4_096);
    let (producer, mut consumer) = RingBuffer::<f32>::new(capacity);
    let ring_generation = Arc::new(AtomicU64::new(current.load(Ordering::Acquire)));
    let ring = Arc::clone(&ring_generation);
    let now = Arc::clone(current);
    let healthy = Arc::new(AtomicBool::new(true));
    let health = Arc::clone(&healthy);
    let err_fn = move |err: cpal::StreamError| {
        tracing::warn!(error = %err, "speaker stream error");
        health.store(false, Ordering::Release);
    };

    let stream = match sample_format {
        SampleFormat::F32 => device.build_output_stream(
            &config,
            move |data: &mut [f32], _| {
                fill_output(data, channels, &mut consumer, &ring, &now, |s| s)
            },
            err_fn,
            None,
        ),
        SampleFormat::I16 => device.build_output_stream(
            &config,
            move |data: &mut [i16], _| {
                fill_output(data, channels, &mut consumer, &ring, &now, |s| {
                    (s * f32::from(i16::MAX)) as i16
                })
            },
            err_fn,
            None,
        ),
        SampleFormat::U16 => device.build_output_stream(
            &config,
            move |data: &mut [u16], _| {
                fill_output(data, channels, &mut consumer, &ring, &now, |s| {
                    ((s * 32_767.0) + 32_768.0) as u16
                })
            },
            err_fn,
            None,
        ),
        other => return Err(format!("unsupported speaker sample format: {other:?}")),
    }
    .map_err(|err| format!("could not open the speaker: {err}"))?;
    stream
        .play()
        .map_err(|err| format!("could not start the speaker: {err}"))?;
    Ok(OutputStream {
        stream,
        producer,
        capacity,
        rate_hz,
        ring_generation,
        healthy,
    })
}

impl Drop for OutputStream {
    fn drop(&mut self) {
        let _ = self.stream.pause();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn wav(rate: u32, channels: u16, samples: &[i16]) -> Vec<u8> {
        let data: Vec<u8> = samples.iter().flat_map(|s| s.to_le_bytes()).collect();
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
        out.extend_from_slice(b"WAVEfmt ");
        out.extend_from_slice(&16_u32.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&channels.to_le_bytes());
        out.extend_from_slice(&rate.to_le_bytes());
        out.extend_from_slice(&(rate * u32::from(channels) * 2).to_le_bytes());
        out.extend_from_slice(&(channels * 2).to_le_bytes());
        out.extend_from_slice(&16_u16.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&data);
        out
    }

    fn clip(n: usize) -> SpeechClip {
        SpeechClip {
            samples: Zeroizing::new(vec![0.25; n]),
            rate_hz: 24_000,
        }
    }

    #[test]
    fn wav_decodes_to_mono_and_garbage_is_refused() {
        let decoded = decode_wav_mono(&wav(24_000, 2, &[16_384, -16_384, 16_384, 16_384])).unwrap();
        assert_eq!(decoded.rate_hz, 24_000);
        assert_eq!(decoded.samples.as_slice(), &[0.0, 0.5]);
        assert!(decode_wav_mono(b"not audio at all").is_err());
        assert!(decode_wav_mono(&[0_u8; 4]).is_err());
        let mut eight_bit = wav(24_000, 1, &[1, 2]);
        eight_bit[34] = 8;
        assert!(decode_wav_mono(&eight_bit).is_err());
    }

    #[test]
    fn resampling_keeps_duration_and_level() {
        let input = vec![0.5_f32; 24_000];
        let out = resample_linear(&input, 24_000, 48_000);
        assert_eq!(out.len(), 48_000);
        assert!(out.iter().all(|s| (s - 0.5).abs() < 1e-6));
        assert_eq!(resample_linear(&input, 24_000, 16_000).len(), 16_000);
        assert!(resample_linear(&[], 24_000, 48_000).is_empty());
    }

    #[test]
    fn output_plays_current_audio_and_goes_silent_after_barge_in() {
        let (mut producer, mut consumer) = RingBuffer::<f32>::new(64);
        for _ in 0..32 {
            producer.push(0.5).unwrap();
        }
        let ring = AtomicU64::new(3);
        let current = AtomicU64::new(3);
        let mut out = [0.0_f32; 8];
        fill_output(&mut out, 2, &mut consumer, &ring, &current, |s| s);
        assert_eq!(out, [0.5; 8], "stereo frames carry the mono sample");
        assert_eq!(consumer.slots(), 28);

        // Barge-in: the very next callback is silent and the stale audio is gone.
        current.fetch_add(1, Ordering::AcqRel);
        fill_output(&mut out, 2, &mut consumer, &ring, &current, |s| s);
        assert_eq!(out, [0.0; 8]);
        assert_eq!(consumer.slots(), 0, "stale audio is discarded, not paused");
        // Audio pushed late by the old generation is discarded too.
        producer.push(0.9).unwrap();
        fill_output(&mut out, 2, &mut consumer, &ring, &current, |s| s);
        assert_eq!(out, [0.0; 8]);
        assert_eq!(consumer.slots(), 0);
    }

    #[test]
    fn barge_in_clears_the_queue_and_refuses_stale_clips_in_well_under_5ms() {
        let queue = SpeechQueue::new();
        let generation = queue.generation();
        for _ in 0..MAX_QUEUED_CLIPS {
            assert!(queue.enqueue(generation, clip(24_000)));
        }
        assert!(!queue.enqueue(generation, clip(1)), "the queue is bounded");

        let started = Instant::now();
        let next = queue.barge_in();
        let took = started.elapsed();
        assert!(took < Duration::from_millis(5), "barge-in took {took:?}");
        assert_eq!(next, generation + 1);
        assert!(queue.is_empty());
        // TTS audio synthesized for the cancelled turn arrives late: refused.
        assert!(!queue.enqueue(generation, clip(10)));
        assert!(queue.enqueue(next, clip(10)));
        let (got, _) = queue.next(Duration::from_millis(1)).expect("clip");
        assert_eq!(got, next);
    }

    #[test]
    fn a_dead_output_stream_never_hangs_drain_or_push() {
        // A stream whose callback stopped running: nobody consumes the ring.
        let (mut producer, _consumer) = RingBuffer::<f32>::new(64);
        producer.push(0.5).unwrap();
        let healthy = AtomicBool::new(true);
        let shutdown = AtomicBool::new(false);

        let started = Instant::now();
        assert!(!wait_until_drained(
            &producer,
            64,
            &healthy,
            &shutdown,
            Duration::from_millis(50)
        ));
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(50) && took < Duration::from_secs(2),
            "{took:?}"
        );

        // Filling a ring nobody drains ends as Dead after the stall timeout, not a spin.
        let started = Instant::now();
        let outcome = push_clip(
            &mut producer,
            &[0.1; 1_000],
            &healthy,
            || true,
            Duration::from_millis(50),
        );
        assert_eq!(outcome, PushOutcome::Dead);
        assert!(started.elapsed() < Duration::from_secs(2));

        // An errored stream (error callback ran) is given up on at once.
        healthy.store(false, Ordering::Release);
        let started = Instant::now();
        assert!(!wait_until_drained(
            &producer,
            64,
            &healthy,
            &shutdown,
            Duration::from_secs(30)
        ));
        assert_eq!(
            push_clip(
                &mut producer,
                &[0.1],
                &healthy,
                || true,
                Duration::from_secs(30)
            ),
            PushOutcome::Dead
        );
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn push_clip_completes_into_a_consumed_ring_and_stops_on_barge_in() {
        let (mut producer, mut consumer) = RingBuffer::<f32>::new(64);
        let healthy = AtomicBool::new(true);
        let reader = thread::spawn(move || {
            let mut got = 0;
            while got < 500 {
                if consumer.pop().is_ok() {
                    got += 1;
                } else {
                    thread::sleep(Duration::from_millis(1));
                }
            }
            got
        });
        assert_eq!(
            push_clip(&mut producer, &[0.2; 500], &healthy, || true, DRAIN_TIMEOUT),
            PushOutcome::Done
        );
        assert_eq!(reader.join().unwrap(), 500);
        assert!(wait_until_drained(
            &producer,
            64,
            &healthy,
            &AtomicBool::new(false),
            DRAIN_TIMEOUT
        ));
        assert_eq!(
            push_clip(&mut producer, &[0.2; 10], &healthy, || false, DRAIN_TIMEOUT),
            PushOutcome::Cancelled
        );
    }

    #[test]
    fn player_refuses_stale_audio_without_touching_the_device() {
        let player = SpeechPlayer::new();
        let old = player.generation();
        let new = player.stop_speaking();
        assert!(new > old);
        assert_eq!(player.play_wav(old, &wav(24_000, 1, &[1, 2, 3])), Ok(false));
        assert!(player.play_wav(new, b"junk").is_err());
        assert!(player.thread.lock().unwrap().is_none(), "no device opened");
    }

    #[test]
    fn busy_covers_queued_and_in_flight_clips_without_a_gap() {
        let queue = SpeechQueue::new();
        assert!(!queue.is_busy());
        let generation = queue.generation();
        assert!(queue.enqueue(generation, clip(10)));
        assert!(queue.is_busy(), "queued");
        let taken = queue.next(Duration::from_millis(1));
        assert!(taken.is_some());
        assert!(queue.is_empty());
        assert!(queue.is_busy(), "taken but not yet pushed to the speaker");
        queue.pushing.store(false, Ordering::Release);
        assert!(!queue.is_busy(), "fully pushed");
    }
}
