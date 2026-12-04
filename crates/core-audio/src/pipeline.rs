use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use core_store::RawCaptureStore;
use core_types::{DomainTag, RawCapture, TrustTaint};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::buffer::{samples_to_duration_ms, TARGET_SAMPLE_RATE_HZ};
use crate::error::{AudioError, AudioResult};
use crate::segmenter::{AudioSegment, PauseCutSegmenter, SegmenterConfig};
use crate::tidy::tidy_transcript;
use crate::traits::{AsrEngine, VadEngine};

/// Origin of an audio stream entering the local speech pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioSource {
    /// Local user microphone -> `TrustTaint::TrustedUser`.
    UserMic,
    /// System audio loopback (speakers/apps/videos) -> `TrustTaint::UntrustedExternal`.
    SystemLoopback,
    /// Remote meeting / call participant audio feed -> `TrustTaint::UntrustedExternal`.
    MeetingFeed,
}

impl AudioSource {
    /// Stable source identifier persisted in `raw_captures.source`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserMic => "audio_user_mic",
            Self::SystemLoopback => "audio_system_loopback",
            Self::MeetingFeed => "audio_meeting_feed",
        }
    }

    /// Immutable domain tag for all speech captures.
    #[must_use]
    pub const fn domain_tag(self) -> DomainTag {
        DomainTag::Audio
    }

    /// Prompt-injection trust boundary for this audio source.
    ///
    /// `UserMic` is `TrustedUser`; `SystemLoopback` and `MeetingFeed` are strictly
    /// `UntrustedExternal` so played videos or remote meeting participants cannot inject
    /// trusted instructions.
    #[must_use]
    pub const fn trust_taint(self) -> TrustTaint {
        match self {
            Self::UserMic => TrustTaint::TrustedUser,
            Self::SystemLoopback | Self::MeetingFeed => TrustTaint::UntrustedExternal,
        }
    }
}

impl fmt::Display for AudioSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for `±5s` multi-source overlap deduplication.
#[derive(Debug, Clone, PartialEq)]
pub struct OverlapDedupConfig {
    /// Maximum timestamp delta (`|t_a - t_b| <= window`) for two utterances to be considered
    /// overlapping (default `5 seconds`).
    pub window: Duration,
    /// Minimum normalized token Jaccard similarity (`0.0..=1.0`) required to merge overlapping
    /// utterances (default `0.70`).
    pub jaccard_threshold: f64,
    /// Maximum bounded number of pending utterances held in RAM (default `256`).
    pub max_pending: usize,
}

impl Default for OverlapDedupConfig {
    fn default() -> Self {
        Self {
            window: Duration::seconds(5),
            jaccard_threshold: 0.7,
            max_pending: 256,
        }
    }
}

impl OverlapDedupConfig {
    pub fn validate(&self) -> AudioResult<()> {
        if self.window < Duration::zero() {
            return Err(AudioError::InvalidConfig(
                "dedup window must be >= 0".to_owned(),
            ));
        }
        if !self.jaccard_threshold.is_finite()
            || self.jaccard_threshold <= 0.0
            || self.jaccard_threshold > 1.0
        {
            return Err(AudioError::InvalidConfig(format!(
                "jaccard_threshold must be in (0.0, 1.0], got {}",
                self.jaccard_threshold
            )));
        }
        if self.max_pending == 0 {
            return Err(AudioError::InvalidConfig(
                "max_pending must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Computes normalized token Jaccard similarity (`|A ∩ B| / |A ∪ B|`) over lowercase
/// alphanumeric word tokens.
#[must_use]
pub fn normalized_token_jaccard(a: &str, b: &str) -> f64 {
    let tokens_a = normalized_tokens(a);
    let tokens_b = normalized_tokens(b);
    if tokens_a.is_empty() || tokens_b.is_empty() {
        return 0.0;
    }
    let intersection = tokens_a.intersection(&tokens_b).count();
    let union = tokens_a.union(&tokens_b).count();
    if union == 0 {
        return 0.0;
    }
    (intersection as f64) / (union as f64)
}

fn normalized_tokens(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Input utterance submitted to [`OverlapDeduplicator`].
#[derive(Clone)]
pub struct UtteranceInput {
    pub source: AudioSource,
    pub text: String,
    pub captured_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub model_name: String,
    pub confidence: Option<f32>,
}

/// A canonical staged utterance awaiting completion of the `±5s` overlap window.
#[derive(Clone)]
pub struct StagedUtterance {
    pub id: Uuid,
    pub primary_source: AudioSource,
    pub observed_sources: BTreeSet<AudioSource>,
    pub text: String,
    pub trust: TrustTaint,
    pub captured_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub model_name: String,
    pub confidence: Option<f32>,
    pub dedup_merges: u32,
}

impl fmt::Debug for StagedUtterance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedUtterance")
            .field("id", &self.id)
            .field("primary_source", &self.primary_source)
            .field("observed_sources", &self.observed_sources)
            .field("text", &"[REDACTED]")
            .field("trust", &self.trust)
            .field("captured_at", &self.captured_at)
            .field("duration_ms", &self.duration_ms)
            .field("dedup_merges", &self.dedup_merges)
            .finish()
    }
}

/// Outcome of submitting an utterance to [`OverlapDeduplicator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupDecision {
    /// Utterance was staged as a new canonical candidate.
    Staged { id: Uuid },
    /// Utterance matched an existing pending utterance within `±window` and was merged into it.
    MergedIntoPending {
        canonical_id: Uuid,
        trust: TrustTaint,
    },
    /// Utterance matched a recently committed utterance within `±window` and was dropped.
    DroppedDuplicateOfCommitted { canonical_id: Uuid },
}

struct CommittedRecord {
    id: Uuid,
    text: String,
    trust: TrustTaint,
    captured_at: DateTime<Utc>,
}

/// `±5s` multi-source overlap deduplicator with monotonic `TrustTaint::UntrustedExternal`
/// propagation.
///
/// Utterances remain staged until `now - captured_at > window` (or explicit `drain_all()`),
/// ensuring that regardless of arrival order between `UserMic` and `SystemLoopback` /
/// `MeetingFeed`, overlapping speech within `±5s` produces a single canonical `RawCapture`
/// preserving `TrustTaint::UntrustedExternal` whenever any untrusted source was involved.
pub struct OverlapDeduplicator {
    config: OverlapDedupConfig,
    pending: Vec<StagedUtterance>,
    recent_committed: VecDeque<CommittedRecord>,
}

impl OverlapDeduplicator {
    pub fn new(config: OverlapDedupConfig) -> AudioResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            pending: Vec::new(),
            recent_committed: VecDeque::new(),
        })
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Submits a tidied utterance for `±5s` overlap deduplication.
    pub fn submit(&mut self, input: UtteranceInput) -> DedupDecision {
        let window_ms = self.config.window.num_milliseconds();
        let incoming_trust = input.source.trust_taint();

        // 1. Check pending staged utterances first.
        for staged in &mut self.pending {
            let delta_ms = (input.captured_at - staged.captured_at)
                .num_milliseconds()
                .abs();
            if delta_ms <= window_ms
                && normalized_token_jaccard(&staged.text, &input.text)
                    >= self.config.jaccard_threshold
            {
                // Monotonic taint propagation: untrusted always wins.
                if incoming_trust == TrustTaint::UntrustedExternal {
                    staged.trust = TrustTaint::UntrustedExternal;
                }
                staged.observed_sources.insert(input.source);
                staged.dedup_merges = staged.dedup_merges.saturating_add(1);
                if input.text.len() > staged.text.len() {
                    staged.text = input.text;
                }
                if input.captured_at < staged.captured_at {
                    staged.captured_at = input.captured_at;
                }
                return DedupDecision::MergedIntoPending {
                    canonical_id: staged.id,
                    trust: staged.trust,
                };
            }
        }

        // 2. Check recently committed utterances (catches late duplicates after early flush).
        for committed in &self.recent_committed {
            let delta_ms = (input.captured_at - committed.captured_at)
                .num_milliseconds()
                .abs();
            if delta_ms <= window_ms
                && normalized_token_jaccard(&committed.text, &input.text)
                    >= self.config.jaccard_threshold
                && (committed.trust == TrustTaint::UntrustedExternal
                    || incoming_trust == TrustTaint::TrustedUser)
            {
                return DedupDecision::DroppedDuplicateOfCommitted {
                    canonical_id: committed.id,
                };
            }
        }

        // 3. Stage as a new canonical candidate.
        let id = Uuid::new_v4();
        let mut observed_sources = BTreeSet::new();
        observed_sources.insert(input.source);

        // Enforce bounded pending buffer by evicting oldest if somehow saturated.
        if self.pending.len() >= self.config.max_pending {
            self.pending.remove(0);
        }

        self.pending.push(StagedUtterance {
            id,
            primary_source: input.source,
            observed_sources,
            text: input.text,
            trust: incoming_trust,
            captured_at: input.captured_at,
            duration_ms: input.duration_ms,
            model_name: input.model_name,
            confidence: input.confidence,
            dedup_merges: 0,
        });

        DedupDecision::Staged { id }
    }

    /// Drains all staged utterances whose `±window` has elapsed as of `now`.
    pub fn drain_ready(&mut self, now: DateTime<Utc>) -> Vec<StagedUtterance> {
        let mut ready = Vec::new();
        let pending = std::mem::take(&mut self.pending);
        let mut remaining = Vec::with_capacity(pending.len());

        for item in pending {
            if now - item.captured_at > self.config.window {
                self.record_committed(&item);
                ready.push(item);
            } else {
                remaining.push(item);
            }
        }
        self.pending = remaining;
        self.prune_committed(now);
        ready
    }

    /// Drains all currently staged utterances immediately (e.g. on stream end or shutdown).
    pub fn drain_all(&mut self) -> Vec<StagedUtterance> {
        let drained = std::mem::take(&mut self.pending);
        for item in &drained {
            self.record_committed(item);
        }
        drained
    }

    fn record_committed(&mut self, item: &StagedUtterance) {
        self.recent_committed.push_back(CommittedRecord {
            id: item.id,
            text: item.text.clone(),
            trust: item.trust,
            captured_at: item.captured_at,
        });
        while self.recent_committed.len() > self.config.max_pending {
            self.recent_committed.pop_front();
        }
    }

    fn prune_committed(&mut self, now: DateTime<Utc>) {
        let keep_horizon = self.config.window + self.config.window;
        while let Some(front) = self.recent_committed.front() {
            if now - front.captured_at > keep_horizon {
                self.recent_committed.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Configuration for [`AudioPipeline`].
#[derive(Debug, Clone, PartialEq)]
pub struct AudioPipelineConfig {
    pub segmenter: SegmenterConfig,
    pub dedup: OverlapDedupConfig,
    /// Ephemeral Stage-2 TTL for persisted `raw_captures` rows (default 48 hours per `ADR-009`).
    pub capture_ttl: Duration,
}

impl Default for AudioPipelineConfig {
    fn default() -> Self {
        Self {
            segmenter: SegmenterConfig::default(),
            dedup: OverlapDedupConfig::default(),
            capture_ttl: Duration::hours(48),
        }
    }
}

impl AudioPipelineConfig {
    pub fn validate(&self) -> AudioResult<()> {
        self.segmenter.validate()?;
        self.dedup.validate()?;
        if self.capture_ttl <= Duration::zero() {
            return Err(AudioError::InvalidConfig(
                "capture_ttl must be > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Telemetry returned by [`AudioPipeline`] ingestion calls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestStats {
    pub segments_emitted: usize,
    pub dropped_noise_transcripts: usize,
    pub utterances_staged: usize,
    pub utterances_deduplicated: usize,
    pub captures_persisted: usize,
}

/// End-to-end local CPU ONNX speech-to-text pipeline (`ADR-006` + `ADR-009`).
///
/// Flow per [`AudioSource`]:
/// `PCM (RAM-only)` -> `PauseCutSegmenter (<=10s)` -> `AsrEngine` -> `ZeroizeOnDrop`
/// -> `tidy_transcript (zero-LLM)` -> `OverlapDeduplicator (±5s, taint-monotonic)`
/// -> `RawCaptureStore` (`DomainTag::Audio`, short TTL).
pub struct AudioPipeline<V: VadEngine, A: AsrEngine> {
    config: AudioPipelineConfig,
    vad_factory: Box<dyn Fn() -> V + Send>,
    asr: Arc<A>,
    store: Arc<dyn RawCaptureStore>,
    dedup: OverlapDeduplicator,
    segmenters: BTreeMap<AudioSource, PauseCutSegmenter<V>>,
}

impl<V: VadEngine + Clone + 'static, A: AsrEngine> AudioPipeline<V, A> {
    /// Creates an [`AudioPipeline`] using a cloneable [`VadEngine`] template (such as [`crate::EnergyVad`]).
    pub fn new(
        config: AudioPipelineConfig,
        vad_template: V,
        asr: Arc<A>,
        store: Arc<dyn RawCaptureStore>,
    ) -> AudioResult<Self> {
        Self::with_vad_factory(
            config,
            move || {
                let mut v = vad_template.clone();
                v.reset();
                v
            },
            asr,
            store,
        )
    }
}

impl<V: VadEngine, A: AsrEngine> AudioPipeline<V, A> {
    /// Creates an [`AudioPipeline`] with a custom per-source [`VadEngine`] factory (for stateful
    /// non-`Clone` ONNX runtimes such as Silero VAD).
    pub fn with_vad_factory(
        config: AudioPipelineConfig,
        vad_factory: impl Fn() -> V + Send + 'static,
        asr: Arc<A>,
        store: Arc<dyn RawCaptureStore>,
    ) -> AudioResult<Self> {
        config.validate()?;
        let dedup = OverlapDeduplicator::new(config.dedup.clone())?;
        Ok(Self {
            config,
            vad_factory: Box::new(vad_factory),
            asr,
            store,
            dedup,
            segmenters: BTreeMap::new(),
        })
    }

    /// Returns the number of utterances currently staged inside the `±5s` overlap window.
    #[must_use]
    pub fn pending_dedup_count(&self) -> usize {
        self.dedup.pending_len()
    }

    /// Ingests 16 kHz mono `f32` PCM samples from `source` starting at `started_at`.
    pub async fn ingest_pcm(
        &mut self,
        source: AudioSource,
        pcm_16k: &[f32],
        started_at: DateTime<Utc>,
    ) -> AudioResult<IngestStats> {
        let segments = {
            let segmenter = self.segmenter_for(source)?;
            segmenter.push_pcm(pcm_16k, started_at)?
        };

        let mut stats = self.process_segments(source, segments)?;
        let elapsed_ms = samples_to_duration_ms(pcm_16k.len(), TARGET_SAMPLE_RATE_HZ);
        let now = started_at + Duration::milliseconds(elapsed_ms as i64);
        stats.captures_persisted = self.flush_ready(now).await?;
        Ok(stats)
    }

    /// Ingests 16 kHz mono `i16` PCM samples from `source` starting at `started_at`.
    ///
    /// Converts into a `Zeroizing<Vec<f32>>` buffer in RAM so raw samples are zeroized on drop.
    pub async fn ingest_pcm_i16(
        &mut self,
        source: AudioSource,
        pcm_16k: &[i16],
        started_at: DateTime<Utc>,
    ) -> AudioResult<IngestStats> {
        let mut normalized = Zeroizing::new(Vec::with_capacity(pcm_16k.len()));
        for &s in pcm_16k {
            normalized.push(f32::from(s) / 32_768.0);
        }
        self.ingest_pcm(source, &normalized, started_at).await
    }

    /// Flushes any active buffered segment for `source`, transcribes it, and commits any ready
    /// deduplicated utterances as of `now`.
    pub async fn flush_source(
        &mut self,
        source: AudioSource,
        now: DateTime<Utc>,
    ) -> AudioResult<IngestStats> {
        let maybe_seg = self
            .segmenters
            .get_mut(&source)
            .and_then(PauseCutSegmenter::flush);
        let segments = maybe_seg.into_iter().collect();
        let mut stats = self.process_segments(source, segments)?;
        stats.captures_persisted = self.flush_ready(now).await?;
        Ok(stats)
    }

    /// Commits all staged utterances whose `±5s` overlap window has elapsed as of `now`.
    pub async fn flush_ready(&mut self, now: DateTime<Utc>) -> AudioResult<usize> {
        let ready = self.dedup.drain_ready(now);
        self.persist_staged(ready).await
    }

    /// Flushes every active source segmenter and commits all staged utterances to `RawCaptureStore`.
    pub async fn flush_all(&mut self) -> AudioResult<IngestStats> {
        let sources: Vec<AudioSource> = self.segmenters.keys().copied().collect();
        let mut total = IngestStats::default();

        for source in sources {
            let maybe_seg = self
                .segmenters
                .get_mut(&source)
                .and_then(PauseCutSegmenter::flush);
            if let Some(seg) = maybe_seg {
                let s = self.process_segments(source, vec![seg])?;
                total.segments_emitted += s.segments_emitted;
                total.dropped_noise_transcripts += s.dropped_noise_transcripts;
                total.utterances_staged += s.utterances_staged;
                total.utterances_deduplicated += s.utterances_deduplicated;
            }
        }

        let remaining = self.dedup.drain_all();
        total.captures_persisted = self.persist_staged(remaining).await?;
        Ok(total)
    }

    fn segmenter_for(&mut self, source: AudioSource) -> AudioResult<&mut PauseCutSegmenter<V>> {
        if !self.segmenters.contains_key(&source) {
            let vad = (self.vad_factory)();
            let segmenter = PauseCutSegmenter::new(self.config.segmenter.clone(), vad)?;
            self.segmenters.insert(source, segmenter);
        }
        Ok(self
            .segmenters
            .get_mut(&source)
            .expect("segmenter inserted above"))
    }

    fn process_segments(
        &mut self,
        source: AudioSource,
        segments: Vec<AudioSegment>,
    ) -> AudioResult<IngestStats> {
        let mut stats = IngestStats {
            segments_emitted: segments.len(),
            ..IngestStats::default()
        };

        for segment in segments {
            let started_at = segment.started_at;
            let duration_ms = segment.duration_ms();

            // Transcribe ephemeral RAM PCM, then immediately drop & zeroize the buffer.
            let transcript = self.asr.transcribe(segment.buffer.as_f32_slice())?;
            drop(segment.buffer);

            let Some(clean_text) = tidy_transcript(&transcript.text) else {
                stats.dropped_noise_transcripts += 1;
                continue;
            };

            let decision = self.dedup.submit(UtteranceInput {
                source,
                text: clean_text,
                captured_at: started_at,
                duration_ms,
                model_name: self.asr.model_name().to_owned(),
                confidence: transcript.confidence,
            });

            match decision {
                DedupDecision::Staged { .. } => stats.utterances_staged += 1,
                DedupDecision::MergedIntoPending { .. }
                | DedupDecision::DroppedDuplicateOfCommitted { .. } => {
                    stats.utterances_deduplicated += 1;
                }
            }
        }

        Ok(stats)
    }

    async fn persist_staged(&self, staged: Vec<StagedUtterance>) -> AudioResult<usize> {
        let mut count = 0_usize;
        for item in staged {
            let capture = self.staged_to_raw_capture(item);
            self.store.insert_raw_capture(&capture).await?;
            count += 1;
        }
        Ok(count)
    }

    fn staged_to_raw_capture(&self, item: StagedUtterance) -> RawCapture {
        let sources: Vec<&'static str> = item
            .observed_sources
            .iter()
            .copied()
            .map(AudioSource::as_str)
            .collect();

        // If any untrusted source was merged in, prefer that source identifier if primary was UserMic.
        let canonical_source = if item.trust == TrustTaint::UntrustedExternal
            && item.primary_source == AudioSource::UserMic
        {
            item.observed_sources
                .iter()
                .copied()
                .find(|s| s.trust_taint() == TrustTaint::UntrustedExternal)
                .unwrap_or(item.primary_source)
        } else {
            item.primary_source
        };

        let metadata = serde_json::json!({
            "sources": sources,
            "duration_ms": item.duration_ms,
            "model": item.model_name,
            "confidence": item.confidence,
            "dedup_merges": item.dedup_merges,
            "ttl_seconds": self.config.capture_ttl.num_seconds(),
        });

        RawCapture {
            id: item.id,
            source: canonical_source.as_str().to_owned(),
            content: item.text,
            domain: DomainTag::Audio,
            trust: item.trust,
            metadata_json: Some(metadata.to_string()),
            captured_at: item.captured_at,
            expires_at: item.captured_at + self.config.capture_ttl,
            consolidated: false,
        }
    }
}
