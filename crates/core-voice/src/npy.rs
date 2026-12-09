//! Reads Kokoro's voice pack: a NumPy `.npz` (a zip of `<voice>.npy` arrays), each a
//! little-endian `float32` array of shape `(510, 1, 256)`: one style vector per token count.

use std::{collections::BTreeMap, io::Read};

use crate::{VoiceError, VoiceResult};

/// Style vectors per voice (token counts `0..STYLE_ROWS`).
pub const STYLE_ROWS: usize = 510;
/// Length of one style vector.
pub const STYLE_DIM: usize = 256;
/// Voices read from a pack, at most.
const MAX_VOICES: usize = 128;
/// Largest `.npy` header accepted.
const MAX_NPY_HEADER: usize = 4096;

/// Voice names in a `.npz` pack that pass `keep`, sorted and deduplicated, without reading or
/// allocating the style tensors.
pub fn read_voice_pack_names(
    npz: impl std::io::Read + std::io::Seek,
    keep: impl Fn(&str) -> bool,
) -> VoiceResult<Vec<String>> {
    let bad = |what: &str| VoiceError::Missing(format!("the voice pack {what}"));
    let mut archive = zip::ZipArchive::new(npz).map_err(|_| bad("is not a zip archive"))?;
    if archive.len() > MAX_VOICES {
        return Err(bad("has too many entries"));
    }
    let mut names = std::collections::BTreeSet::new();
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|_| bad("has an unreadable entry"))?;
        let entry_name = entry
            .name()
            .map_err(|_| bad("has an unreadable entry"))?
            .into_owned();
        let Some(name) = entry_name.strip_suffix(".npy").map(str::to_owned) else {
            continue;
        };
        if keep(&name) {
            names.insert(name);
        }
    }
    if names.is_empty() {
        return Err(bad("holds no usable voice"));
    }
    Ok(names.into_iter().collect())
}

/// Voices of a `.npz` pack whose names pass `keep`, each `STYLE_ROWS * STYLE_DIM` floats.
pub fn read_voice_pack(
    npz: impl std::io::Read + std::io::Seek,
    keep: impl Fn(&str) -> bool,
) -> VoiceResult<BTreeMap<String, Vec<f32>>> {
    let bad = |what: &str| VoiceError::Missing(format!("the voice pack {what}"));
    let mut archive = zip::ZipArchive::new(npz).map_err(|_| bad("is not a zip archive"))?;
    if archive.len() > MAX_VOICES {
        return Err(bad("has too many entries"));
    }
    let expected = STYLE_ROWS * STYLE_DIM * 4;
    let mut voices = BTreeMap::new();
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|_| bad("has an unreadable entry"))?;
        let entry_name = entry
            .name()
            .map_err(|_| bad("has an unreadable entry"))?
            .into_owned();
        let Some(name) = entry_name.strip_suffix(".npy").map(str::to_owned) else {
            continue;
        };
        if !keep(&name) {
            continue;
        }
        // Bounded read: a header plus exactly the expected data, never what the entry declares.
        let limit = (MAX_NPY_HEADER + expected + 1) as u64;
        let mut raw = Vec::with_capacity(expected + 256);
        (&mut entry)
            .take(limit)
            .read_to_end(&mut raw)
            .map_err(|_| bad("has an unreadable entry"))?;
        let data = npy_f32_data(&raw, &[STYLE_ROWS, 1, STYLE_DIM])
            .ok_or_else(|| bad("has a voice of an unexpected shape"))?;
        voices.insert(name, data);
    }
    if voices.is_empty() {
        return Err(bad("holds no usable voice"));
    }
    Ok(voices)
}

/// The `float32` data of a version 1/2/3 `.npy` file with exactly `shape`, C order, little-endian.
fn npy_f32_data(raw: &[u8], shape: &[usize]) -> Option<Vec<f32>> {
    if raw.len() < 10 || &raw[..6] != b"\x93NUMPY" {
        return None;
    }
    let (header_len, start) = match raw[6] {
        1 => (usize::from(u16::from_le_bytes([raw[8], raw[9]])), 10),
        2 | 3 => {
            let bytes: [u8; 4] = raw.get(8..12)?.try_into().ok()?;
            (usize::try_from(u32::from_le_bytes(bytes)).ok()?, 12)
        }
        _ => return None,
    };
    if header_len > MAX_NPY_HEADER {
        return None;
    }
    let header = std::str::from_utf8(raw.get(start..start + header_len)?).ok()?;
    let compact: String = header.chars().filter(|c| !c.is_whitespace()).collect();
    let shape_text = shape
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if !compact.contains("'descr':'<f4'")
        || !compact.contains("'fortran_order':False")
        || !compact.contains(&format!("'shape':({shape_text})"))
    {
        return None;
    }
    let data = &raw[start + header_len..];
    let count: usize = shape.iter().product();
    if data.len() != count * 4 {
        return None;
    }
    Some(
        data.as_chunks::<4>()
            .0
            .iter()
            .map(|b| f32::from_le_bytes(*b))
            .collect(),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Cursor, Write};

    use super::*;

    /// A `.npy` (version 1) of `shape` filled with `value`.
    pub(crate) fn npy(shape: &[usize], value: f32) -> Vec<u8> {
        let dims = shape
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let mut header = format!("{{'descr': '<f4', 'fortran_order': False, 'shape': ({dims}), }}");
        while (10 + header.len() + 1) % 64 != 0 {
            header.push(' ');
        }
        header.push('\n');
        let mut out = b"\x93NUMPY\x01\x00".to_vec();
        out.extend_from_slice(&u16::try_from(header.len()).unwrap().to_le_bytes());
        out.extend_from_slice(header.as_bytes());
        for _ in 0..shape.iter().product::<usize>() {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out
    }

    /// A voice pack with the given voices, each filled with its value.
    pub(crate) fn pack(voices: &[(&str, f32)]) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut out);
            for (name, value) in voices {
                zip.start_file(
                    format!("{name}.npy"),
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored),
                )
                .unwrap();
                zip.write_all(&npy(&[STYLE_ROWS, 1, STYLE_DIM], *value))
                    .unwrap();
            }
            zip.finish().unwrap();
        }
        out.into_inner()
    }

    #[test]
    fn voices_of_the_expected_shape_are_read() {
        let bytes = pack(&[("af_heart", 0.5), ("zf_xiaobei", 0.25)]);
        let voices =
            read_voice_pack(Cursor::new(&bytes), |name| name.starts_with("af_")).expect("pack");
        assert_eq!(voices.len(), 1);
        let heart = &voices["af_heart"];
        assert_eq!(heart.len(), STYLE_ROWS * STYLE_DIM);
        assert!(heart.iter().all(|v| (*v - 0.5).abs() < f32::EPSILON));
    }

    #[test]
    fn wrong_shapes_and_types_are_refused() {
        assert!(npy_f32_data(&npy(&[2, 2], 1.0), &[2, 2]).is_some());
        assert!(npy_f32_data(&npy(&[2, 3], 1.0), &[2, 2]).is_none());
        let mut truncated = npy(&[2, 2], 1.0);
        truncated.pop();
        assert!(npy_f32_data(&truncated, &[2, 2]).is_none());
        let doubles = npy(&[2, 2], 1.0)
            .iter()
            .map(|b| b.to_owned())
            .collect::<Vec<u8>>();
        let text = String::from_utf8_lossy(&doubles).replace("<f4", "<f8");
        assert!(npy_f32_data(text.as_bytes(), &[2, 2]).is_none());
        assert!(read_voice_pack(Cursor::new(b"not a zip".to_vec()), |_| true).is_err());
    }
}
