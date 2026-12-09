//! WAV reading, resampling and chunking (Issue #92).

use crate::audio::{
    encode_pcm16_le_to_verbatim_flac_frames, flac_streaminfo_header, pcm16_16k_wav, pcm16_le_bytes,
    pcm16_wav, pcm_chunks, resample_24k_to_16k, resample_to_16k, test_chime_pcm,
    test_media_chime_flac, tts_wav_to_satellite_pcm, wav_to_pcm16_mono, AudioFormatError,
    FLAC_MAX_BLOCK_SIZE, FLAC_STREAMINFO_LEN, MAX_CHUNK_BYTES, MAX_WAV_BYTES, MIN_CHUNK_BYTES,
    WAV_HEADER_LEN,
};

fn tone(freq: f64, rate: u32, samples: usize, amplitude: f64) -> Vec<i16> {
    (0..samples)
        .map(|i| {
            let t = i as f64 / f64::from(rate);
            ((2.0 * std::f64::consts::PI * freq * t).sin() * amplitude) as i16
        })
        .collect()
}

/// RMS of the middle of `samples` (edges excluded: the filter zero-pads there).
fn rms(samples: &[i16]) -> f64 {
    let middle = &samples[samples.len() / 8..samples.len() * 7 / 8];
    let sum: f64 = middle.iter().map(|s| f64::from(*s).powi(2)).sum();
    (sum / middle.len() as f64).sqrt()
}

fn zero_crossings(samples: &[i16]) -> usize {
    samples
        .windows(2)
        .filter(|w| (w[0] < 0) != (w[1] < 0))
        .count()
}

/// Builds a WAV from raw parts, for malformed inputs.
fn wav_with(format: &[u8], data: &[u8], data_size: u32) -> Vec<u8> {
    let mut out = b"RIFF\0\0\0\0WAVE".to_vec();
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&u32::try_from(format.len()).expect("fits").to_le_bytes());
    out.extend_from_slice(format);
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn fmt_chunk(encoding: u16, channels: u16, rate: u32, bits: u16) -> Vec<u8> {
    let align = channels * (bits / 8);
    let mut f = Vec::new();
    f.extend_from_slice(&encoding.to_le_bytes());
    f.extend_from_slice(&channels.to_le_bytes());
    f.extend_from_slice(&rate.to_le_bytes());
    f.extend_from_slice(&(rate * u32::from(align)).to_le_bytes());
    f.extend_from_slice(&align.to_le_bytes());
    f.extend_from_slice(&bits.to_le_bytes());
    f
}

#[test]
fn wav_round_trips() {
    let samples = tone(440.0, 24_000, 2400, 12_000.0);
    let wav = pcm16_wav(&samples, 24_000);
    let pcm = wav_to_pcm16_mono(&wav).expect("valid wav");
    assert_eq!(pcm.sample_rate, 24_000);
    assert_eq!(pcm.samples.as_slice(), samples.as_slice());
    assert!(!format!("{pcm:?}").contains("12000"), "Debug shows no samples");
}

#[test]
fn stereo_is_averaged_and_odd_chunks_are_padded() {
    let mut data = Vec::new();
    for (l, r) in [(1000i16, 3000i16), (-4000, 2000), (i16::MAX, i16::MAX)] {
        data.extend_from_slice(&l.to_le_bytes());
        data.extend_from_slice(&r.to_le_bytes());
    }
    // An odd-sized LIST chunk (with its pad byte) before `fmt `.
    let mut wav = b"RIFF\0\0\0\0WAVELIST\x03\0\0\0abc\0".to_vec();
    let format = fmt_chunk(1, 2, 16_000, 16);
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&format);
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&u32::try_from(data.len()).expect("fits").to_le_bytes());
    wav.extend_from_slice(&data);
    let pcm = wav_to_pcm16_mono(&wav).expect("valid");
    assert_eq!(pcm.samples.as_slice(), &[2000, -1000, i16::MAX]);
}

#[test]
fn streaming_data_sizes_mean_to_the_end() {
    let data = pcm16_le_bytes(&[1, 2, 3]);
    let mut with_tail = data.to_vec();
    with_tail.push(0x7f); // A trailing odd byte is ignored.
    let wav = wav_with(&fmt_chunk(1, 1, 24_000, 16), &with_tail, u32::MAX);
    assert_eq!(wav_to_pcm16_mono(&wav).expect("valid").samples.as_slice(), &[1, 2, 3]);
}

#[test]
fn extensible_pcm_is_accepted() {
    let mut format = fmt_chunk(0xFFFE, 1, 24_000, 16);
    format.extend_from_slice(&22u16.to_le_bytes()); // cbSize
    format.extend_from_slice(&16u16.to_le_bytes()); // valid bits
    format.extend_from_slice(&4u32.to_le_bytes()); // channel mask
    format.extend_from_slice(&1u16.to_le_bytes()); // KSDATAFORMAT_SUBTYPE_PCM
    format.extend_from_slice(&[0; 14]);
    let wav = wav_with(&format, &pcm16_le_bytes(&[7, 8]), 4);
    assert_eq!(wav_to_pcm16_mono(&wav).expect("valid").samples.as_slice(), &[7, 8]);
    let mut float = format.clone();
    float[24] = 3; // IEEE float subformat
    assert_eq!(
        wav_to_pcm16_mono(&wav_with(&float, &[0; 4], 4)).err(),
        Some(AudioFormatError::UnsupportedEncoding)
    );
}

#[test]
fn malformed_wavs_are_refused() {
    let data = pcm16_le_bytes(&[1, 2]);
    let cases: Vec<(Vec<u8>, AudioFormatError)> = vec![
        (b"RIFX\0\0\0\0WAVE".to_vec(), AudioFormatError::NotWave),
        (b"RIFF\0\0\0\0AVI ".to_vec(), AudioFormatError::NotWave),
        (b"RIFF".to_vec(), AudioFormatError::NotWave),
        (wav_with(&fmt_chunk(3, 1, 24_000, 32), &data, 4), AudioFormatError::UnsupportedEncoding),
        (wav_with(&fmt_chunk(1, 1, 24_000, 24), &data, 4), AudioFormatError::UnsupportedBitDepth(24)),
        (wav_with(&fmt_chunk(1, 3, 24_000, 16), &data, 4), AudioFormatError::UnsupportedChannels(3)),
        (wav_with(&fmt_chunk(1, 0, 24_000, 16), &data, 4), AudioFormatError::UnsupportedChannels(0)),
        (wav_with(&fmt_chunk(1, 1, 96_000, 16), &data, 4), AudioFormatError::UnsupportedRate(96_000)),
        (wav_with(&fmt_chunk(1, 1, 4_000, 16), &data, 4), AudioFormatError::UnsupportedRate(4_000)),
        (wav_with(&[1, 0, 1, 0], &data, 4), AudioFormatError::Truncated),
        (b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0".to_vec(), AudioFormatError::Truncated),
        (b"RIFF\0\0\0\0WAVEdata\x04\0\0\0\x01\0\x02\0".to_vec(), AudioFormatError::MissingFormat),
        (b"RIFF\0\0\0\0WAVE".to_vec(), AudioFormatError::MissingData),
    ];
    for (wav, expected) in cases {
        assert_eq!(wav_to_pcm16_mono(&wav).err(), Some(expected), "{expected}");
    }
    let mut block_align = fmt_chunk(1, 1, 24_000, 16);
    block_align[12] = 4;
    assert_eq!(
        wav_to_pcm16_mono(&wav_with(&block_align, &data, 4)).err(),
        Some(AudioFormatError::UnsupportedEncoding)
    );
    let huge = vec![0u8; MAX_WAV_BYTES + 1];
    assert_eq!(wav_to_pcm16_mono(&huge).err(), Some(AudioFormatError::TooLarge));
}

/// 24 kHz -> 16 kHz keeps an audible tone (same pitch, same level) and removes a tone above the
/// new 8 kHz Nyquist frequency. Dropping every third sample (or nearest-neighbour picking) would
/// fold the 11 kHz tone down to 5 kHz at full level and fail the second half.
#[test]
fn resampling_keeps_the_band_and_removes_aliases() {
    let audible = tone(1000.0, 24_000, 24_000, 10_000.0);
    let out = resample_24k_to_16k(&audible);
    assert_eq!(out.len(), 16_000, "one second stays one second");
    let ratio = rms(&out) / rms(&audible);
    assert!((0.95..1.05).contains(&ratio), "passband level kept: {ratio}");
    let crossings = zero_crossings(&out);
    assert!((1980..=2020).contains(&crossings), "1 kHz stays 1 kHz: {crossings} crossings");

    let above_nyquist = tone(11_000.0, 24_000, 24_000, 10_000.0);
    let out = resample_24k_to_16k(&above_nyquist);
    let ratio = rms(&out) / rms(&above_nyquist);
    assert!(ratio < 0.02, "an 11 kHz tone must not alias into the 16 kHz output: {ratio}");

    // Unity DC gain, and full-scale input never overflows.
    let flat = vec![1000i16; 2400];
    let out = resample_24k_to_16k(&flat);
    assert!(out[200..1400].iter().all(|s| (999..=1001).contains(s)));
    let loud: Vec<i16> = (0..2400).map(|i| if i % 2 == 0 { i16::MAX } else { i16::MIN }).collect();
    let _ = resample_24k_to_16k(&loud);
}

/// Review S2: the precomputed polyphase kernel gives the same samples as the tap-by-tap filter
/// (to rounding) for every usual TTS rate, including the edges where the input is zero-padded.
#[test]
fn polyphase_resampling_matches_the_direct_filter() {
    for rate in [24_000, 22_050, 44_100, 48_000, 11_025, 12_000, 8_000] {
        let input: Vec<i16> = tone(440.0, rate, rate as usize / 4, 9_000.0)
            .iter()
            .zip(tone(5_100.0, rate, rate as usize / 4, 6_000.0))
            .map(|(a, b)| a.saturating_add(b))
            .collect();
        let fast = resample_to_16k(&input, rate).expect("polyphase");
        let direct = crate::audio::resample_to_16k_direct(&input, rate);
        assert_eq!(fast.len(), direct.len(), "{rate} Hz");
        let worst = fast
            .iter()
            .zip(direct.iter())
            .map(|(a, b)| (i32::from(*a) - i32::from(*b)).abs())
            .max()
            .unwrap_or(0);
        assert!(worst <= 1, "{rate} Hz differs by {worst}");
    }
    // A rate whose reduced ratio has too many phases still resamples (directly).
    let odd = tone(300.0, 47_999, 4_800, 8_000.0);
    let out = resample_to_16k(&odd, 47_999).expect("direct path");
    assert_eq!(out.len(), 4_800 * 16_000 / 47_999);
}

#[test]
fn other_rates_resample_or_are_refused() {
    let same = tone(500.0, 16_000, 1600, 5_000.0);
    assert_eq!(resample_to_16k(&same, 16_000).expect("copy").as_slice(), same.as_slice());
    assert_eq!(resample_to_16k(&vec![0; 4800], 48_000).expect("48k").len(), 1600);
    assert_eq!(resample_to_16k(&vec![0; 800], 8_000).expect("8k").len(), 1600);
    assert_eq!(
        resample_to_16k(&[0; 10], 96_000).err(),
        Some(AudioFormatError::UnsupportedRate(96_000))
    );
    assert!(resample_24k_to_16k(&[]).is_empty());
}

#[test]
fn tts_wav_becomes_16k_pcm_bytes_in_bounded_chunks() {
    let wav = pcm16_wav(&tone(440.0, 24_000, 24_000, 8_000.0), 24_000);
    let pcm = tts_wav_to_satellite_pcm(&wav).expect("convert");
    assert_eq!(pcm.len(), 32_000, "one second of 16 kHz 16-bit mono");
    let chunks: Vec<&[u8]> = pcm_chunks(&pcm, 2048).collect();
    assert_eq!(chunks.len(), 16);
    assert!(chunks[..15].iter().all(|c| c.len() == 2048));
    assert_eq!(chunks[15].len(), 32_000 - 15 * 2048, "the last chunk is the remainder");
    // Clamped to the bounds and to whole samples.
    assert!(pcm_chunks(&pcm, 10).all(|c| c.len() <= MIN_CHUNK_BYTES));
    assert_eq!(pcm_chunks(&pcm, 10).next().map(<[u8]>::len), Some(MIN_CHUNK_BYTES));
    assert_eq!(pcm_chunks(&pcm, 1 << 20).next().map(<[u8]>::len), Some(MAX_CHUNK_BYTES));
    assert_eq!(pcm_chunks(&pcm, 2047).next().map(<[u8]>::len), Some(2046));
    assert!(tts_wav_to_satellite_pcm(b"not a wav").is_err());
}

#[test]
fn microphone_pcm_is_wrapped_as_16k_wav() {
    let pcm = pcm16_le_bytes(&[5, -5, 300]);
    let mut odd = pcm.to_vec();
    odd.push(1);
    let wav = pcm16_16k_wav(&odd);
    assert_eq!(wav.len(), WAV_HEADER_LEN + 6);
    assert_eq!(&wav[0..4], b"RIFF");
    assert_eq!(&wav[36..40], b"data");
    let back = wav_to_pcm16_mono(&wav).expect("valid");
    assert_eq!(back.sample_rate, 16_000);
    assert_eq!(back.samples.as_slice(), &[5, -5, 300]);
    assert_eq!(pcm16_16k_wav(&[]).len(), WAV_HEADER_LEN);
}

#[test]
fn chime_is_short_and_audible() {
    let chime = test_chime_pcm();
    assert_eq!(chime.len(), 2 * 2400 * 2, "two 150 ms tones at 16 kHz");
    let samples: Vec<i16> = chime.as_chunks::<2>().0.iter().map(|b| i16::from_le_bytes(*b)).collect();
    assert!(rms(&samples) > 3000.0);
}

#[test]
fn verbatim_flac_frames_have_valid_streaminfo_sync_and_sample_cursors() {
    let chime = test_media_chime_flac();
    assert_eq!(&chime[0..4], b"fLaC");
    assert_eq!(chime[4], 0x80, "STREAMINFO must be the final metadata block");
    assert_eq!(u16::from_be_bytes([chime[8], chime[9]]), 16, "min_block_size");
    assert_eq!(
        u16::from_be_bytes([chime[10], chime[11]]),
        FLAC_MAX_BLOCK_SIZE as u16,
        "max_block_size"
    );
    // First frame starts immediately after the 42-byte STREAMINFO header with sync 0xFFF9.
    assert_eq!(&chime[FLAC_STREAMINFO_LEN..FLAC_STREAMINFO_LEN + 2], &[0xFF, 0xF9]);
    // 6400 samples at 16 kHz mono -> 6 * 1024 + 256 = 7 verbatim frames; total > 12_800 PCM bytes.
    assert!(chime.len() > FLAC_STREAMINFO_LEN + 6_400 * 2);

    // Stereo 44.1 kHz live streaming header has total_samples = 0 and advances sample cursor.
    let hdr = flac_streaminfo_header(44_100, 2, 16, 0);
    assert_eq!(&hdr[0..4], b"fLaC");
    let mut pcm = Vec::with_capacity(2048 * 4);
    for i in 0..2048i16 {
        pcm.extend_from_slice(&i.to_le_bytes());
        pcm.extend_from_slice(&(-i).to_le_bytes());
    }
    let mut framed = Vec::new();
    let next = encode_pcm16_le_to_verbatim_flac_frames(&pcm, 44_100, 2, 0, &mut framed);
    assert_eq!(next, 2048);
    assert_eq!(&framed[0..2], &[0xFF, 0xF9]);
    // Sample-rate code 0b1001 (44.1 kHz) in low nibble of byte 2; stereo 0b0001 in high nibble of byte 3.
    assert_eq!(framed[2] & 0x0F, 0b1001);
    assert_eq!(framed[3] >> 4, 0b0001);
}
