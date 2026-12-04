//! Open-on-press, drop-on-release `cpal` + `rtrb` Push-to-Talk microphone capture.
//!
//! Captures audio only while the user holds the Push-to-Talk button, downmixes to mono on the
//! real-time audio thread with zero heap allocations or locks (`rtrb`), resamples to 16 kHz
//! 16-bit little-endian PCM in a dedicated drain thread, and writes exclusively into a
//! pre-allocated `Zeroizing<Vec<u8>>` capped at 60 seconds (`1_920_000` bytes, under the daemon's
//! 2 MiB audio cap). Audio never touches disk.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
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

/// Drains all currently available samples from `consumer` through `resampler` into `out`.
/// Returns `true` if `max_bytes` was reached.
pub fn drain_consumer(
    consumer: &mut Consumer<f32>,
    resampler: &mut LinearResampler,
    out: &mut Zeroizing<Vec<u8>>,
    max_bytes: usize,
) -> bool {
    let available = consumer.slots();
    if available == 0 {
        return out.len() >= max_bytes;
    }
    if let Ok(chunk) = consumer.read_chunk(available) {
        let (first, second) = chunk.as_slices();
        let full = resampler.push_chunk(first, out, max_bytes)
            || resampler.push_chunk(second, out, max_bytes);
        chunk.commit_all();
        return full;
    }
    out.len() >= max_bytes
}

struct ActiveCapture {
    stop: Arc<AtomicBool>,
    join: JoinHandle<Result<Zeroizing<Vec<u8>>, String>>,
}

/// Thread-safe controller for open-on-press, drop-on-release Push-to-Talk microphone capture.
#[derive(Default)]
pub struct PttRecorder {
    active: Mutex<Option<ActiveCapture>>,
}

impl PttRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens the default input device and begins capturing into RAM.
    pub fn start(&self) -> Result<(), String> {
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
        let stop_thread = Arc::clone(&stop);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        let join = thread::Builder::new()
            .name("ptt-capture".to_owned())
            .spawn(move || run_capture_thread(stop_thread, init_tx))
            .map_err(|err| format!("failed to spawn microphone thread: {err}"))?;

        match init_rx.recv() {
            Ok(Ok(())) => {
                *guard = Some(ActiveCapture { stop, join });
                Ok(())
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
    /// mono PCM16 LE buffer, or `Ok(None)` if no recording is currently active.
    pub fn stop(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let capture = {
            let mut guard = self
                .active
                .lock()
                .map_err(|_| "push-to-talk state lock poisoned".to_owned())?;
            guard.take()
        };
        let Some(capture) = capture else {
            return Ok(None);
        };
        capture.stop.store(true, Ordering::Release);
        capture
            .join
            .join()
            .map_err(|_| "microphone capture thread panicked".to_owned())?
            .map(Some)
    }

    /// Cancels any active capture, releases the microphone immediately, and wipes captured audio.
    pub fn cancel(&self) {
        let capture = self.active.lock().ok().and_then(|mut guard| guard.take());
        if let Some(capture) = capture {
            capture.stop.store(true, Ordering::Release);
            let _ = capture.join.join();
        }
    }
}

impl Drop for PttRecorder {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn run_capture_thread(
    stop: Arc<AtomicBool>,
    init_tx: mpsc::SyncSender<Result<(), String>>,
) -> Result<Zeroizing<Vec<u8>>, String> {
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
            move |data: &[f64], _| {
                downmix_to_mono_f32(data, channels, |s| s as f32, &mut producer)
            },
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

    let _ = init_tx.send(Ok(()));

    while !stop.load(Ordering::Acquire) {
        if drain_consumer(&mut consumer, &mut resampler, &mut pcm, MAX_PTT_PCM_BYTES) {
            break;
        }
        thread::sleep(Duration::from_millis(8));
    }

    // Drop the audio stream immediately so the OS microphone indicator turns off at once.
    drop(stream);

    // Drain any final samples pushed before the stream was dropped.
    let _ = drain_consumer(&mut consumer, &mut resampler, &mut pcm, MAX_PTT_PCM_BYTES);

    Ok(pcm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resampler_identity_at_16khz() {
        let mut resampler = LinearResampler::new(16_000, PTT_SAMPLE_RATE_HZ);
        let mut out = Zeroizing::new(Vec::with_capacity(16));
        let input = [0.0_f32, 0.5, -0.5, 1.0, -1.0];
        let full = resampler.push_chunk(&input, &mut out, 64);
        assert!(!full);
        assert_eq!(out.len(), input.len() * 2);

        let decoded: Vec<i16> = out
            .chunks_exact(2)
            .map(|b| i16::from_le_bytes([b[0], b[1]]))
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
        for pair in out.chunks_exact(2) {
            let v = i16::from_le_bytes([pair[0], pair[1]]);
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
        let full = drain_consumer(&mut cons, &mut resampler, &mut out, MAX_PTT_PCM_BYTES);
        assert!(!full);
        assert_eq!(out.len(), 6);
        let samples: Vec<i16> = out
            .chunks_exact(2)
            .map(|b| i16::from_le_bytes([b[0], b[1]]))
            .collect();
        assert_eq!(samples[0], 0);
        assert!((samples[1] - 16_384).abs() <= 1);
        assert!((samples[2] + 16_384).abs() <= 1);
    }

    #[test]
    fn stop_and_cancel_when_idle_are_clean_noops() {
        let recorder = PttRecorder::new();
        assert_eq!(recorder.stop().unwrap(), None);
        recorder.cancel();
        assert_eq!(recorder.stop().unwrap(), None);
    }
}
