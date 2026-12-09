//! Pure-Rust magic-byte raster image header validator (`#![forbid(unsafe_code)]`).
//!
//! Shared between web image search (`core-api`) and Google Photos Picker thumbnail
//! ingestion (`core-connectors`) so neither ever trusts an HTTP `Content-Type` header or
//! decodes full pixels before checking format and pixel-bomb bounds.

/// Largest accepted raster thumbnail in bytes (1 MiB).
pub const MAX_RASTER_BYTES: usize = 1024 * 1024;
/// Largest accepted width or height in pixels.
pub const MAX_RASTER_SIDE: u32 = 4096;
/// Most pixels accepted (`4096 * 4096`).
pub const MAX_RASTER_PIXELS: u64 = 16_777_216;

/// The raster formats accepted by the image proxy and vault photo store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Jpeg,
    Png,
    Webp,
}

impl ImageFormat {
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }
}

/// Format and pixel dimensions read from an accepted image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasterInfo {
    pub format: ImageFormat,
    pub width: u32,
    pub height: u32,
}

/// Why an image was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImageRejection {
    /// Not JPEG, PNG or WebP by its magic bytes (SVG, HTML, GIF, anything else).
    #[error("not a JPEG, PNG or WebP image")]
    NotRaster,
    /// The header that states the size is missing or cut off.
    #[error("the image header is incomplete")]
    Truncated,
    /// Zero, or more than 4096 on a side, or more than 16 777 216 pixels.
    #[error("the image is {width}x{height}, outside the allowed size")]
    Dimensions { width: u32, height: u32 },
    /// An animated WebP.
    #[error("animated images are not accepted")]
    Animated,
}

/// Accepts only a JPEG, PNG or WebP image, decided by its **magic bytes** alone, whose width and
/// height (read from the PNG `IHDR`, the JPEG `SOFn`, or the WebP `VP8`/`VP8L`/`VP8X` header) are
/// both 1 to [`MAX_RASTER_SIDE`] with at most [`MAX_RASTER_PIXELS`] pixels. Nothing is decoded.
pub fn validate_raster_image(bytes: &[u8]) -> Result<RasterInfo, ImageRejection> {
    let (format, width, height) = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        let (w, h) = png_size(bytes).ok_or(ImageRejection::Truncated)?;
        (ImageFormat::Png, w, h)
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        let (w, h) = jpeg_size(bytes).ok_or(ImageRejection::Truncated)?;
        (ImageFormat::Jpeg, w, h)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let (w, h) = webp_size(bytes)?;
        (ImageFormat::Webp, w, h)
    } else {
        return Err(ImageRejection::NotRaster);
    };
    let pixels = u64::from(width) * u64::from(height);
    if width == 0
        || height == 0
        || width > MAX_RASTER_SIDE
        || height > MAX_RASTER_SIDE
        || pixels > MAX_RASTER_PIXELS
    {
        return Err(ImageRejection::Dimensions { width, height });
    }
    Ok(RasterInfo {
        format,
        width,
        height,
    })
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le24(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at + 3)?;
    Some(u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16))
}

/// The first chunk of a PNG must be a 13-byte `IHDR`.
fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if be32(bytes, 8)? != 13 || bytes.get(12..16)? != b"IHDR" {
        return None;
    }
    Some((be32(bytes, 16)?, be32(bytes, 20)?))
}

/// Walks the JPEG segments to the first frame header (`SOF0`..`SOF15` without `DHT`, `JPG` and
/// `DAC`). A scan or the end of the image before it means there is no size.
fn jpeg_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut at = 2;
    loop {
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        while *bytes.get(at)? == 0xFF {
            at += 1;
        }
        let marker = *bytes.get(at)?;
        at += 1;
        match marker {
            0x01 | 0xD0..=0xD8 => continue,
            0xD9 | 0xDA => return None,
            _ => {}
        }
        let len = usize::from(be16(bytes, at)?);
        if len < 2 {
            return None;
        }
        if (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            // Length, precision, height and width: a shorter frame header has no size.
            if len < 7 {
                return None;
            }
            let height = be16(bytes, at + 3)?;
            let width = be16(bytes, at + 5)?;
            return Some((u32::from(width), u32::from(height)));
        }
        at = at.checked_add(len)?;
    }
}

fn webp_size(bytes: &[u8]) -> Result<(u32, u32), ImageRejection> {
    let truncated = ImageRejection::Truncated;
    match bytes.get(12..16).ok_or(truncated)? {
        b"VP8X" => {
            let flags = *bytes.get(20).ok_or(truncated)?;
            if flags & 0x02 != 0 {
                return Err(ImageRejection::Animated);
            }
            let width = le24(bytes, 24).ok_or(truncated)? + 1;
            let height = le24(bytes, 27).ok_or(truncated)? + 1;
            Ok((width, height))
        }
        b"VP8 " => {
            if bytes.get(23..26).ok_or(truncated)? != [0x9D, 0x01, 0x2A] {
                return Err(truncated);
            }
            let width = le16(bytes, 26).ok_or(truncated)? & 0x3FFF;
            let height = le16(bytes, 28).ok_or(truncated)? & 0x3FFF;
            Ok((u32::from(width), u32::from(height)))
        }
        b"VP8L" => {
            if *bytes.get(20).ok_or(truncated)? != 0x2F {
                return Err(truncated);
            }
            let bits = u32::from_le_bytes(
                bytes
                    .get(21..25)
                    .ok_or(truncated)?
                    .try_into()
                    .map_err(|_| truncated)?,
            );
            Ok(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
        }
        _ => Err(ImageRejection::NotRaster),
    }
}
