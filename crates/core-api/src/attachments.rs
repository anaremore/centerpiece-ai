//! Validation of the files attached to a chat turn (Issue #45).
//!
//! Nothing the client says about a file is trusted: the declared type only picks which check runs,
//! an image is accepted by its magic bytes and header size alone (the web image proxy's
//! [`validate_raster_image`], so no decoder ever sees a pixel bomb), a text file must be UTF-8
//! without NUL bytes. Every buffer is [`Zeroizing`]: the base64 the request carried, the decoded
//! bytes and what is handed to the router are wiped when the turn drops them.
//!
//! The result is a `TaintedContext` that is `force_local`, [`TrustTaint::UntrustedExternal`] and
//! tagged with each file's domain (`vision` for images, `notes` for files): the router merges it
//! into the turn and keeps the turn on this device (`docs/DECISIONS.md` ADR-028).

use std::{collections::BTreeSet, sync::Arc};

use axum::http::StatusCode;
use base64ct::{Base64, Encoding};
use core_router::{AttachedImage, AttachedText, TurnAttachments};
use core_types::{
    base64_len, is_pdf, sanitize_attachment_name, validate_attachment_text, AttachmentKind,
    AttachmentRejection, AttachmentSummary, DeclaredType, DomainTag, TaintedContext, TrustTaint,
    MAX_ATTACHMENTS_PER_TURN, MAX_IMAGE_ATTACHMENT_BYTES, MAX_TEXT_ATTACHMENT_BYTES,
    MAX_TOTAL_ATTACHMENT_BYTES,
};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::ApiError,
    web_images::{validate_raster_image, ImageRejection},
};

/// Largest `POST /chat` body: every attachment at the per-turn total, base64-encoded, plus room
/// for the message and the other fields. The route's own body limit (and the relay's for a paired
/// device, `rpc::MAX_CHAT_BODY_BYTES`) is this.
pub const MAX_CHAT_BODY_BYTES: usize = base64_len(MAX_TOTAL_ATTACHMENT_BYTES) + 256 * 1024;

/// One attached file as the client sends it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatAttachmentInput {
    /// Only shown and stored as a badge, after [`sanitize_attachment_name`].
    #[serde(default)]
    pub name: String,
    /// A hint: `image/png`, `text/csv`, ... Never trusted for an image.
    #[serde(default)]
    pub mime_type: String,
    /// Standard padded base64, without a `data:` prefix. Wiped once read.
    #[serde(with = "crate::connectors::zstr")]
    pub data_base64: Zeroizing<String>,
}

impl std::fmt::Debug for ChatAttachmentInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatAttachmentInput")
            .field("mime_type", &self.mime_type)
            .field("encoded_len", &self.data_base64.len())
            .finish_non_exhaustive()
    }
}

/// The API error for a refused attachment: `413` for size, `415` for a kind that is never
/// accepted, `422` for anything else (bad base64, too many files, an empty file).
#[must_use]
pub fn rejection_error(rejection: AttachmentRejection) -> ApiError {
    let message = rejection.to_string();
    if rejection.is_too_large() {
        ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "attachment_too_large", message)
    } else if rejection.is_unsupported() {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_attachment",
            message,
        )
    } else {
        ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_attachment", message)
    }
}

/// Validates every attachment of a turn, or refuses the turn. `None` for a turn without any.
///
/// The inputs' base64 is wiped as it is read (also when a later file is refused), so the caller
/// keeps no copy. Bounds are checked on the encoded length before anything is decoded.
pub fn validate_attachments(
    inputs: &mut [ChatAttachmentInput],
) -> Result<Option<TaintedContext<Arc<TurnAttachments>>>, AttachmentRejection> {
    let result = validate_inner(inputs);
    for input in inputs.iter_mut() {
        input.data_base64.zeroize();
    }
    result
}

fn validate_inner(
    inputs: &mut [ChatAttachmentInput],
) -> Result<Option<TaintedContext<Arc<TurnAttachments>>>, AttachmentRejection> {
    if inputs.is_empty() {
        return Ok(None);
    }
    if inputs.len() > MAX_ATTACHMENTS_PER_TURN {
        return Err(AttachmentRejection::TooMany);
    }
    // A coarse bound before decoding. Each file is padded to a multiple of 4 on its own, so files
    // that add up to exactly the decoded total can encode to up to 4 bytes more per extra file.
    // The exact decoded total is checked below.
    let encoded: usize = inputs.iter().map(|i| i.data_base64.len()).sum();
    let slack = 4 * inputs.len().saturating_sub(1);
    if encoded > base64_len(MAX_TOTAL_ATTACHMENT_BYTES) + slack {
        return Err(AttachmentRejection::TotalTooLarge);
    }
    let mut files = TurnAttachments::default();
    let mut domains = BTreeSet::new();
    let mut total = 0usize;
    for input in inputs.iter_mut() {
        let name = sanitize_attachment_name(&input.name);
        let declared = DeclaredType::from_mime(&input.mime_type);
        let cap = match declared {
            DeclaredType::Image => MAX_IMAGE_ATTACHMENT_BYTES,
            DeclaredType::Text(_) => MAX_TEXT_ATTACHMENT_BYTES,
            DeclaredType::Pdf => return Err(AttachmentRejection::PdfUnsupported),
            DeclaredType::Other => return Err(AttachmentRejection::UnsupportedType),
        };
        if input.data_base64.len() > base64_len(cap) {
            return Err(match declared {
                DeclaredType::Image => AttachmentRejection::ImageTooLarge,
                _ => AttachmentRejection::TextTooLarge,
            });
        }
        let bytes = decode(&input.data_base64)?;
        input.data_base64.zeroize();
        if bytes.is_empty() {
            return Err(AttachmentRejection::Empty);
        }
        if is_pdf(&bytes) {
            return Err(AttachmentRejection::PdfUnsupported);
        }
        total += bytes.len();
        if total > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(AttachmentRejection::TotalTooLarge);
        }
        let (kind, mime) = match declared {
            DeclaredType::Image => {
                if bytes.len() > MAX_IMAGE_ATTACHMENT_BYTES {
                    return Err(AttachmentRejection::ImageTooLarge);
                }
                let info = validate_raster_image(&bytes).map_err(|err| match err {
                    ImageRejection::NotRaster => AttachmentRejection::NotAnImage,
                    ImageRejection::Truncated
                    | ImageRejection::Dimensions { .. }
                    | ImageRejection::Animated => AttachmentRejection::BadImage,
                })?;
                let mime = info.format.mime();
                files.images.push(AttachedImage {
                    name: name.clone(),
                    mime,
                    width: info.width,
                    height: info.height,
                    base64: Zeroizing::new(Base64::encode_string(&bytes)),
                });
                (AttachmentKind::Image, mime)
            }
            DeclaredType::Text(format) => {
                let text = validate_attachment_text(&bytes)?;
                files.texts.push(AttachedText {
                    name: name.clone(),
                    mime: format.mime(),
                    text: Zeroizing::new(text.to_owned()),
                });
                (AttachmentKind::Text, format.mime())
            }
            DeclaredType::Pdf | DeclaredType::Other => unreachable!("refused above"),
        };
        domains.insert(kind.domain());
        files.summaries.push(AttachmentSummary {
            name,
            mime,
            size_bytes: bytes.len(),
            kind,
        });
    }
    debug_assert!(domains.iter().all(|d| matches!(d, DomainTag::Vision | DomainTag::Notes)));
    let tainted = TaintedContext::new_multi(Arc::new(files), domains, TrustTaint::UntrustedExternal)
        .force_local();
    Ok(Some(tainted))
}

/// Standard padded base64 into a buffer that is wiped on drop, allocated once at its final size.
fn decode(encoded: &str) -> Result<Zeroizing<Vec<u8>>, AttachmentRejection> {
    let mut out = Zeroizing::new(vec![0u8; encoded.len() / 4 * 3 + 3]);
    let len = Base64::decode(encoded.as_bytes(), &mut out)
        .map_err(|_| AttachmentRejection::BadEncoding)?
        .len();
    out.truncate(len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 2x3 PNG header (signature + IHDR); nothing past it is read.
    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        bytes.extend(13u32.to_be_bytes());
        bytes.extend(b"IHDR");
        bytes.extend(width.to_be_bytes());
        bytes.extend(height.to_be_bytes());
        bytes.extend([8, 6, 0, 0, 0, 0, 0, 0, 0]);
        bytes
    }

    fn input(name: &str, mime: &str, bytes: &[u8]) -> ChatAttachmentInput {
        ChatAttachmentInput {
            name: name.to_owned(),
            mime_type: mime.to_owned(),
            data_base64: Zeroizing::new(Base64::encode_string(bytes)),
        }
    }

    fn rejected(inputs: &mut [ChatAttachmentInput]) -> AttachmentRejection {
        validate_attachments(inputs).expect_err("must be refused")
    }

    #[test]
    fn spoofed_image_type_is_refused_by_magic_bytes() {
        for body in [
            &b"<html><script>alert(1)</script></html>"[..],
            b"GIF89a\x01\x00\x01\x00",
            b"<svg xmlns='http://www.w3.org/2000/svg'/>",
            b"hello, just text",
        ] {
            let mut inputs = [input("cat.png", "image/png", body)];
            assert_eq!(rejected(&mut inputs), AttachmentRejection::NotAnImage);
        }
        let err = rejection_error(AttachmentRejection::NotAnImage);
        assert_eq!(err.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[test]
    fn a_real_png_is_typed_from_its_bytes_not_its_label() {
        // Declared as JPEG, named .gif: the bytes say PNG.
        let mut inputs = [input("shot.gif", "image/jpeg", &png(2, 3))];
        let files = validate_attachments(&mut inputs).expect("valid").expect("some");
        assert!(files.is_force_local_only());
        assert_eq!(files.trust(), TrustTaint::UntrustedExternal);
        assert_eq!(files.domains(), &BTreeSet::from([DomainTag::Vision]));
        let files = files.as_local_ref();
        assert_eq!(files.images[0].mime, "image/png");
        assert_eq!((files.images[0].width, files.images[0].height), (2, 3));
        assert_eq!(files.summaries[0].badge(), "[Attached: shot.gif (image/png, 33 B)]");
        // The request's own copy is wiped as soon as it is read.
        assert!(inputs[0].data_base64.is_empty());
    }

    #[test]
    fn pixel_bombs_and_oversized_files_are_refused() {
        let mut bomb = [input("bomb.png", "image/png", &png(50_000, 50_000))];
        assert_eq!(rejected(&mut bomb), AttachmentRejection::BadImage);

        let mut big = png(10, 10);
        big.resize(MAX_IMAGE_ATTACHMENT_BYTES + 1, 0);
        let mut inputs = [input("big.png", "image/png", &big)];
        assert_eq!(rejected(&mut inputs), AttachmentRejection::ImageTooLarge);
        assert_eq!(
            rejection_error(AttachmentRejection::ImageTooLarge).status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );

        let text = vec![b'a'; MAX_TEXT_ATTACHMENT_BYTES + 1];
        let mut inputs = [input("big.txt", "text/plain", &text)];
        assert_eq!(rejected(&mut inputs), AttachmentRejection::TextTooLarge);

        // Exactly at the limits is fine.
        let mut ok = png(10, 10);
        ok.resize(MAX_IMAGE_ATTACHMENT_BYTES, 0);
        let mut inputs = [input("ok.png", "image/png", &ok)];
        assert!(validate_attachments(&mut inputs).is_ok());
    }

    #[test]
    fn at_most_four_files_and_eight_mib_together() {
        let mut five: Vec<_> = (0..5).map(|n| input(&format!("{n}.txt"), "text/plain", b"x")).collect();
        assert_eq!(rejected(&mut five), AttachmentRejection::TooMany);
        assert!(five.iter().all(|i| i.data_base64.is_empty()), "wiped even when refused");

        let mut image = png(10, 10);
        image.resize(MAX_IMAGE_ATTACHMENT_BYTES, 0);
        let mut three: Vec<_> = (0..3).map(|n| input(&format!("{n}.png"), "image/png", &image)).collect();
        assert_eq!(rejected(&mut three), AttachmentRejection::TotalTooLarge);

        // Two images of exactly 4 MiB are exactly 8 MiB: allowed, although each is padded on its
        // own and the two encode to more than `base64_len(8 MiB)`.
        let mut two: Vec<_> = (0..2).map(|n| input(&format!("{n}.png"), "image/png", &image)).collect();
        let encoded: usize = two.iter().map(|i| i.data_base64.len()).sum();
        assert!(encoded > base64_len(MAX_TOTAL_ATTACHMENT_BYTES), "{encoded}");
        let files = validate_attachments(&mut two).expect("valid").expect("some");
        assert_eq!(files.as_local_ref().images.len(), 2);
        assert_eq!(
            files.as_local_ref().summaries.iter().map(|s| s.size_bytes).sum::<usize>(),
            MAX_TOTAL_ATTACHMENT_BYTES
        );

        // One byte more decoded is refused, by the exact check after decoding.
        let mut over = [
            input("a.png", "image/png", &image),
            input("b.png", "image/png", &image),
            input("c.txt", "text/plain", b"a"),
        ];
        assert_eq!(rejected(&mut over), AttachmentRejection::TotalTooLarge);

        let mut four: Vec<_> = (0..4).map(|n| input(&format!("{n}.md"), "text/markdown", b"# hi")).collect();
        let files = validate_attachments(&mut four).expect("valid").expect("some");
        assert_eq!(files.as_local_ref().texts.len(), 4);
        assert_eq!(files.domains(), &BTreeSet::from([DomainTag::Notes]));
    }

    #[test]
    fn text_files_must_be_text_and_pdfs_are_refused() {
        let mut nul = [input("a.txt", "text/plain", b"abc\0def")];
        assert_eq!(rejected(&mut nul), AttachmentRejection::NotText);
        let mut binary = [input("a.csv", "text/csv", &png(1, 1))];
        assert_eq!(rejected(&mut binary), AttachmentRejection::NotText);
        let mut pdf = [input("a.pdf", "application/pdf", b"%PDF-1.7\n")];
        assert_eq!(rejected(&mut pdf), AttachmentRejection::PdfUnsupported);
        // A PDF dressed up as text is still a PDF.
        let mut disguised = [input("a.txt", "text/plain", b"%PDF-1.4\nstuff")];
        assert_eq!(rejected(&mut disguised), AttachmentRejection::PdfUnsupported);
        let mut zip = [input("a.zip", "application/zip", b"PK\x03\x04")];
        assert_eq!(rejected(&mut zip), AttachmentRejection::UnsupportedType);
        let mut bad = [ChatAttachmentInput {
            name: "a.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            data_base64: Zeroizing::new("not base64!!".to_owned()),
        }];
        assert_eq!(rejected(&mut bad), AttachmentRejection::BadEncoding);
        let mut empty = [input("a.txt", "text/plain", b"")];
        assert_eq!(rejected(&mut empty), AttachmentRejection::Empty);
    }

    #[test]
    fn mixed_turn_is_vision_and_notes_untrusted_and_local() {
        let mut inputs = [
            input("a.png", "image/png", &png(4, 4)),
            input("b.csv", "text/csv", b"date,amount\n2026-01-01,4.20\n"),
        ];
        let files = validate_attachments(&mut inputs).expect("valid").expect("some");
        assert_eq!(
            files.domains(),
            &BTreeSet::from([DomainTag::Notes, DomainTag::Vision])
        );
        assert!(files.is_force_local_only());
        assert!(validate_attachments(&mut []).expect("ok").is_none());
    }
}
