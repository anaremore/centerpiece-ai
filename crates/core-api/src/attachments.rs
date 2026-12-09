//! Validation of the files attached to a chat turn (Issue #45).
//!
//! Nothing the client says about a file is trusted: the declared type only picks which check runs,
//! an image is accepted by its magic bytes and header size alone (the web image proxy's
//! [`validate_raster_image`], so no decoder ever sees a pixel bomb), a text file must be UTF-8
//! without NUL bytes, and a file whose bytes start with `%PDF-` is a PDF whatever it was declared
//! as (Issue #77): its text is extracted in RAM by the sandboxed, `forbid(unsafe_code)`
//! [`core_connectors::pdf`] extractor (caps, decode budget, 2 at a time, 5 s) and only that text
//! goes on, as a text attachment of type `application/pdf`. In the daemon the extractor runs in a
//! disposable, OS-memory-limited worker process ([`core_connectors::pdf_sandbox`], Issue #77b),
//! which is handed the bytes over a pipe and nothing else. Every buffer is [`Zeroizing`]: the
//! base64 the request carried, the decoded bytes (also those handed to the extractor) and what is
//! handed to the router are wiped when the turn drops them.
//!
//! The result is a `TaintedContext` that is `force_local`, [`TrustTaint::UntrustedExternal`] and
//! tagged with each file's domain (`vision` for images, `notes` for text files and PDFs): the
//! router merges it into the turn and keeps the turn on this device (`docs/DECISIONS.md` ADR-028,
//! ADR-047).

use std::{collections::BTreeSet, sync::Arc};

use axum::http::StatusCode;
use base64ct::{Base64, Encoding};
use core_connectors::{pdf::PdfLimits, pdf_sandbox::extract_pdf};
use core_router::{AttachedImage, AttachedText, TurnAttachments};
use core_types::{
    base64_len, is_pdf, sanitize_attachment_name, validate_attachment_text_with_cap,
    AttachmentKind, AttachmentRejection, AttachmentSummary, DeclaredType, DomainTag, PdfRejection,
    TaintedContext, TrustTaint, MAX_ATTACHMENTS_PER_TURN, MAX_IMAGE_ATTACHMENT_BYTES,
    MAX_PDF_ATTACHMENT_BYTES, MAX_TABULAR_ATTACHMENT_BYTES, MAX_TEXT_ATTACHMENT_BYTES,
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

/// The MIME type of an attached PDF, in its badge and in front of the local model.
pub const PDF_MIME: &str = "application/pdf";

/// The API error for a refused attachment: `413` for size, `415` for a kind that is never
/// accepted, `503` when every PDF slot stayed busy, `422` for anything else (bad base64, too many
/// files, an empty file, a PDF that is damaged, encrypted, a scan, a bomb or too slow).
#[must_use]
pub fn rejection_error(rejection: AttachmentRejection) -> ApiError {
    let message = rejection.to_string();
    if rejection.is_busy() {
        ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "attachment_busy", message)
    } else if rejection.is_too_large() {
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
/// keeps no copy. Bounds are checked on the encoded length before anything is decoded. PDFs are
/// read one after the other, each within the extractor's own time limit.
pub async fn validate_attachments(
    inputs: &mut [ChatAttachmentInput],
) -> Result<Option<TaintedContext<Arc<TurnAttachments>>>, AttachmentRejection> {
    let result = validate_inner(inputs).await;
    for input in inputs.iter_mut() {
        input.data_base64.zeroize();
    }
    result
}

async fn validate_inner(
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
        let is_tabular_text = matches!(declared, DeclaredType::Text(fmt) if fmt.is_tabular())
            || (matches!(declared, DeclaredType::Text(_)) && has_tabular_extension(&name));
        let cap = match declared {
            DeclaredType::Image => MAX_IMAGE_ATTACHMENT_BYTES,
            DeclaredType::Text(_) if is_tabular_text => MAX_TABULAR_ATTACHMENT_BYTES,
            DeclaredType::Text(_) => MAX_TEXT_ATTACHMENT_BYTES,
            DeclaredType::Pdf => MAX_PDF_ATTACHMENT_BYTES,
            DeclaredType::Other => return Err(AttachmentRejection::UnsupportedType),
        };
        if input.data_base64.len() > base64_len(cap) {
            return Err(match declared {
                DeclaredType::Image => AttachmentRejection::ImageTooLarge,
                DeclaredType::Pdf => AttachmentRejection::Pdf(PdfRejection::TooLarge),
                _ => AttachmentRejection::TextTooLarge,
            });
        }
        let bytes = decode(&input.data_base64)?;
        input.data_base64.zeroize();
        if bytes.is_empty() {
            return Err(AttachmentRejection::Empty);
        }
        let size_bytes = bytes.len();
        total += size_bytes;
        if total > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(AttachmentRejection::TotalTooLarge);
        }
        // Issue #77: the bytes decide. A PDF is read as a PDF, whatever it was declared as (and
        // within the smaller cap of what it was declared as); a file declared as a PDF must be one.
        if is_pdf(&bytes) {
            // Issue #77b: the installed extractor (in the daemon, a memory-limited worker).
            let text = extract_pdf(bytes, PdfLimits::CHAT)
                .await
                .map_err(AttachmentRejection::Pdf)?;
            files.texts.push(AttachedText {
                name: name.clone(),
                mime: PDF_MIME,
                text: text.joined(),
            });
            domains.insert(AttachmentKind::Pdf.domain());
            files.summaries.push(AttachmentSummary {
                name,
                mime: PDF_MIME,
                size_bytes,
                kind: AttachmentKind::Pdf,
            });
            continue;
        }
        let (kind, mime) = match declared {
            DeclaredType::Pdf => return Err(AttachmentRejection::Pdf(PdfRejection::NotPdf)),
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
                let text = validate_attachment_text_with_cap(&bytes, cap)?;
                files.texts.push(AttachedText {
                    name: name.clone(),
                    mime: format.mime(),
                    text: Zeroizing::new(text.to_owned()),
                });
                (AttachmentKind::Text, format.mime())
            }
            DeclaredType::Other => unreachable!("refused above"),
        };
        domains.insert(kind.domain());
        files.summaries.push(AttachmentSummary {
            name,
            mime,
            size_bytes,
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

/// Whether `name` ends with a tabular extension (`.csv`, `.tsv`, `.jsonl`, `.ndjson`).
fn has_tabular_extension(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".csv")
        || lower.ends_with(".tsv")
        || lower.ends_with(".jsonl")
        || lower.ends_with(".ndjson")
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

    /// A PDF of the given objects (numbered from 1, object 1 the catalog) with a classic
    /// cross-reference table.
    fn build_pdf(objects: &[String], trailer_extra: &str) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for (n, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend(format!("{} 0 obj\n{body}\nendobj\n", n + 1).as_bytes());
        }
        let xref = out.len();
        out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
        for offset in offsets {
            out.extend(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R {trailer_extra} >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    /// One page showing `content` (a raw content stream) with Helvetica as `/F1`.
    fn pdf_page(content: &str) -> Vec<String> {
        vec![
            "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
            "<< /Type /Pages /Kids [4 0 R] /Count 1 >>".to_owned(),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_owned(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R \
             /Resources << /Font << /F1 3 0 R >> >> >>"
                .to_owned(),
            format!("<< /Length {} >>\nstream\n{content}\nendstream", content.len()),
        ]
    }

    fn pdf(lines: &[&str]) -> Vec<u8> {
        let shown: Vec<String> = lines.iter().map(|l| format!("({l}) Tj T*")).collect();
        build_pdf(&pdf_page(&format!("BT /F1 12 Tf 14 TL 72 720 Td {} ET", shown.join(" "))), "")
    }

    fn input(name: &str, mime: &str, bytes: &[u8]) -> ChatAttachmentInput {
        ChatAttachmentInput {
            name: name.to_owned(),
            mime_type: mime.to_owned(),
            data_base64: Zeroizing::new(Base64::encode_string(bytes)),
        }
    }

    async fn rejected(inputs: &mut [ChatAttachmentInput]) -> AttachmentRejection {
        validate_attachments(inputs).await.expect_err("must be refused")
    }

    #[tokio::test]
    async fn spoofed_image_type_is_refused_by_magic_bytes() {
        for body in [
            &b"<html><script>alert(1)</script></html>"[..],
            b"GIF89a\x01\x00\x01\x00",
            b"<svg xmlns='http://www.w3.org/2000/svg'/>",
            b"hello, just text",
        ] {
            let mut inputs = [input("cat.png", "image/png", body)];
            assert_eq!(rejected(&mut inputs).await, AttachmentRejection::NotAnImage);
        }
        let err = rejection_error(AttachmentRejection::NotAnImage);
        assert_eq!(err.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn a_real_png_is_typed_from_its_bytes_not_its_label() {
        // Declared as JPEG, named .gif: the bytes say PNG.
        let mut inputs = [input("shot.gif", "image/jpeg", &png(2, 3))];
        let files = validate_attachments(&mut inputs).await.expect("valid").expect("some");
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

    #[tokio::test]
    async fn pixel_bombs_and_oversized_files_are_refused() {
        let mut bomb = [input("bomb.png", "image/png", &png(50_000, 50_000))];
        assert_eq!(rejected(&mut bomb).await, AttachmentRejection::BadImage);

        let mut big = png(10, 10);
        big.resize(MAX_IMAGE_ATTACHMENT_BYTES + 1, 0);
        let mut inputs = [input("big.png", "image/png", &big)];
        assert_eq!(rejected(&mut inputs).await, AttachmentRejection::ImageTooLarge);
        assert_eq!(
            rejection_error(AttachmentRejection::ImageTooLarge).status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );

        let text = vec![b'a'; MAX_TEXT_ATTACHMENT_BYTES + 1];
        let mut inputs = [input("big.txt", "text/plain", &text)];
        assert_eq!(rejected(&mut inputs).await, AttachmentRejection::TextTooLarge);

        // Exactly at the limits is fine.
        let mut ok = png(10, 10);
        ok.resize(MAX_IMAGE_ATTACHMENT_BYTES, 0);
        let mut inputs = [input("ok.png", "image/png", &ok)];
        assert!(validate_attachments(&mut inputs).await.is_ok());
    }

    #[tokio::test]
    async fn at_most_four_files_and_eight_mib_together() {
        let mut five: Vec<_> = (0..5).map(|n| input(&format!("{n}.txt"), "text/plain", b"x")).collect();
        assert_eq!(rejected(&mut five).await, AttachmentRejection::TooMany);
        assert!(five.iter().all(|i| i.data_base64.is_empty()), "wiped even when refused");

        let mut image = png(10, 10);
        image.resize(MAX_IMAGE_ATTACHMENT_BYTES, 0);
        let mut three: Vec<_> = (0..3).map(|n| input(&format!("{n}.png"), "image/png", &image)).collect();
        assert_eq!(rejected(&mut three).await, AttachmentRejection::TotalTooLarge);

        // Two images of exactly 4 MiB are exactly 8 MiB: allowed, although each is padded on its
        // own and the two encode to more than `base64_len(8 MiB)`.
        let mut two: Vec<_> = (0..2).map(|n| input(&format!("{n}.png"), "image/png", &image)).collect();
        let encoded: usize = two.iter().map(|i| i.data_base64.len()).sum();
        assert!(encoded > base64_len(MAX_TOTAL_ATTACHMENT_BYTES), "{encoded}");
        let files = validate_attachments(&mut two).await.expect("valid").expect("some");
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
        assert_eq!(rejected(&mut over).await, AttachmentRejection::TotalTooLarge);

        let mut four: Vec<_> = (0..4).map(|n| input(&format!("{n}.md"), "text/markdown", b"# hi")).collect();
        let files = validate_attachments(&mut four).await.expect("valid").expect("some");
        assert_eq!(files.as_local_ref().texts.len(), 4);
        assert_eq!(files.domains(), &BTreeSet::from([DomainTag::Notes]));
    }

    #[tokio::test]
    async fn text_files_must_be_text_and_broken_pdfs_are_refused() {
        let mut nul = [input("a.txt", "text/plain", b"abc\0def")];
        assert_eq!(rejected(&mut nul).await, AttachmentRejection::NotText);
        let mut binary = [input("a.csv", "text/csv", &png(1, 1))];
        assert_eq!(rejected(&mut binary).await, AttachmentRejection::NotText);
        let mut pdf = [input("a.pdf", "application/pdf", b"%PDF-1.7\n")];
        assert_eq!(rejected(&mut pdf).await, AttachmentRejection::Pdf(PdfRejection::Malformed));
        // A PDF dressed up as text is still a PDF.
        let mut disguised = [input("a.txt", "text/plain", b"%PDF-1.4\nstuff")];
        assert_eq!(rejected(&mut disguised).await, AttachmentRejection::Pdf(PdfRejection::Malformed));
        let mut zip = [input("a.zip", "application/zip", b"PK\x03\x04")];
        assert_eq!(rejected(&mut zip).await, AttachmentRejection::UnsupportedType);
        let mut bad = [ChatAttachmentInput {
            name: "a.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            data_base64: Zeroizing::new("not base64!!".to_owned()),
        }];
        assert_eq!(rejected(&mut bad).await, AttachmentRejection::BadEncoding);
        let mut empty = [input("a.txt", "text/plain", b"")];
        assert_eq!(rejected(&mut empty).await, AttachmentRejection::Empty);
    }

    #[tokio::test]
    async fn tabular_attachments_allow_8_mib_preserve_tsv_and_accept_jsonl_while_txt_caps_at_256_kib()
    {
        // 300 KiB CSV accepted under the 8 MiB tabular cap.
        let mut csv = b"id,val\n".to_vec();
        while csv.len() < 300 * 1024 {
            csv.extend_from_slice(b"1,abcdef0123456789\n");
        }
        let mut csv_inputs = [input("big.csv", "text/csv", &csv)];
        let validated_csv = validate_attachments(&mut csv_inputs)
            .await
            .expect("300 KiB csv must be accepted")
            .expect("some");
        assert_eq!(validated_csv.as_local_ref().texts[0].mime, "text/csv");

        // 50 B JSONL accepted under application/jsonl and application/x-ndjson.
        let jsonl = br#"{"id":1,"name":"Ada","score":42.5,"ok":true}
"#;
        assert!(jsonl.len() <= 50);
        for mime in ["application/x-ndjson", "application/jsonl", "application/jsonlines"] {
            let mut inputs = [input("events.jsonl", mime, jsonl)];
            let validated = validate_attachments(&mut inputs)
                .await
                .expect("jsonl must be accepted")
                .expect("some");
            assert_eq!(validated.as_local_ref().texts[0].mime, "application/x-ndjson");
        }

        // TSV preserves `text/tab-separated-values` MIME (never rewritten to text/csv).
        let mut tsv_inputs = [input("sheet.tsv", "text/tab-separated-values", b"a\tb\n1\t2\n")];
        let validated_tsv = validate_attachments(&mut tsv_inputs)
            .await
            .expect("tsv must be accepted")
            .expect("some");
        assert_eq!(
            validated_tsv.as_local_ref().texts[0].mime,
            "text/tab-separated-values"
        );
        assert_eq!(
            validated_tsv.as_local_ref().summaries[0].mime,
            "text/tab-separated-values"
        );

        // 300 KiB plain .txt is still rejected at the 256 KiB non-tabular text cap.
        let big_txt = vec![b'x'; 300 * 1024];
        let mut txt_inputs = [input("notes.txt", "text/plain", &big_txt)];
        assert_eq!(
            rejected(&mut txt_inputs).await,
            AttachmentRejection::TextTooLarge
        );
    }

    #[tokio::test]
    async fn mixed_turn_is_vision_and_notes_untrusted_and_local() {
        let mut inputs = [
            input("a.png", "image/png", &png(4, 4)),
            input("b.csv", "text/csv", b"date,amount\n2026-01-01,4.20\n"),
        ];
        let files = validate_attachments(&mut inputs).await.expect("valid").expect("some");
        assert_eq!(
            files.domains(),
            &BTreeSet::from([DomainTag::Notes, DomainTag::Vision])
        );
        assert!(files.is_force_local_only());
        assert!(validate_attachments(&mut []).await.expect("ok").is_none());
    }

    /// Issue #77: a PDF is read on this machine and only its text goes on, as untrusted `notes`
    /// that keep the turn local; its badge is all that is stored; the request's copy is wiped.
    #[tokio::test]
    async fn a_pdf_is_read_locally_and_only_its_text_goes_on() {
        let bytes = pdf(&["Lease agreement", "Rent is due on the 1st"]);
        let mut inputs = [input("lease.pdf", "application/pdf", &bytes)];
        let files = validate_attachments(&mut inputs).await.expect("valid").expect("some");
        assert!(files.is_force_local_only());
        assert_eq!(files.trust(), TrustTaint::UntrustedExternal);
        assert_eq!(files.domains(), &BTreeSet::from([DomainTag::Notes]));
        assert!(inputs[0].data_base64.is_empty());
        let files = files.as_local_ref();
        assert!(files.images.is_empty());
        assert_eq!(files.texts[0].mime, PDF_MIME);
        assert_eq!(
            files.texts[0].text.as_str(),
            "--- Page 1 ---\nLease agreement\nRent is due on the 1st"
        );
        assert_eq!(files.summaries[0].kind, AttachmentKind::Pdf);
        assert_eq!(files.summaries[0].size_bytes, bytes.len());
        let badge = files.summaries[0].badge();
        assert!(badge.starts_with("[Attached: lease.pdf (application/pdf, "), "{badge}");
        assert!(!badge.contains("Lease agreement"));

        // The bytes decide: declared as text or as an image, a PDF is still read as a PDF.
        for declared in ["text/plain", "image/png"] {
            let mut inputs = [input("x", declared, &bytes)];
            let files = validate_attachments(&mut inputs).await.expect("valid").expect("some");
            assert_eq!(files.as_local_ref().texts[0].mime, PDF_MIME, "{declared}");
            assert_eq!(files.as_local_ref().summaries[0].kind, AttachmentKind::Pdf);
        }

        // With an image and a text file in the same turn.
        let mut inputs = [
            input("a.png", "image/png", &png(4, 4)),
            input("lease.pdf", "application/pdf", &bytes),
            input("b.md", "text/markdown", b"# hi"),
        ];
        let files = validate_attachments(&mut inputs).await.expect("valid").expect("some");
        assert_eq!(
            files.domains(),
            &BTreeSet::from([DomainTag::Notes, DomainTag::Vision])
        );
        let kinds: Vec<_> = files.as_local_ref().summaries.iter().map(|s| s.kind).collect();
        assert_eq!(kinds, [AttachmentKind::Image, AttachmentKind::Pdf, AttachmentKind::Text]);
    }

    /// Issue #77: every PDF that cannot be read is refused with its own plain-English reason and
    /// the right status, and the request's copy is still wiped.
    #[tokio::test]
    async fn unreadable_pdfs_are_refused_with_their_reason() {
        let encrypted = {
            let mut objects = pdf_page("BT /F1 12 Tf (secret) Tj ET");
            objects.push(format!(
                "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <{}> /U <{}> >>",
                "ab".repeat(32),
                "cd".repeat(32)
            ));
            build_pdf(&objects, "/Encrypt 6 0 R /ID [<00112233> <00112233>]")
        };
        let scan = build_pdf(&pdf_page("q 612 0 0 792 0 0 cm Q"), "");
        let cases: [(&[u8], &str, PdfRejection, StatusCode); 4] = [
            (b"just text", "application/pdf", PdfRejection::NotPdf, StatusCode::UNSUPPORTED_MEDIA_TYPE),
            (&encrypted, "application/pdf", PdfRejection::Encrypted, StatusCode::UNPROCESSABLE_ENTITY),
            (&scan, "application/pdf", PdfRejection::NoText, StatusCode::UNPROCESSABLE_ENTITY),
            (b"%PDF-1.7\n%%EOF", "text/plain", PdfRejection::Malformed, StatusCode::UNPROCESSABLE_ENTITY),
        ];
        for (bytes, mime, reason, status) in cases {
            let mut inputs = [input("x.pdf", mime, bytes)];
            let refused = rejected(&mut inputs).await;
            assert_eq!(refused, AttachmentRejection::Pdf(reason));
            assert!(inputs[0].data_base64.is_empty());
            let err = rejection_error(refused);
            assert_eq!(err.status(), status, "{reason:?}");
        }
        assert!(AttachmentRejection::Pdf(PdfRejection::Encrypted)
            .to_string()
            .contains("password-protected"));

        // Over 8 MiB is refused on its encoded length, before anything is decoded or parsed
        // (a single file that large is over the per-turn total first).
        let mut big = pdf(&["big"]);
        big.resize(MAX_PDF_ATTACHMENT_BYTES + 1, b' ');
        let mut inputs = [input("big.pdf", "application/pdf", &big)];
        assert_eq!(rejected(&mut inputs).await, AttachmentRejection::TotalTooLarge);
        for too_large in [
            AttachmentRejection::Pdf(PdfRejection::TooLarge),
            AttachmentRejection::Pdf(PdfRejection::TooManyPages),
        ] {
            assert_eq!(rejection_error(too_large).status(), StatusCode::PAYLOAD_TOO_LARGE);
        }
        // Busy extractor slots, or no worker process (Issue #77b): try again later.
        for later in [PdfRejection::Busy, PdfRejection::Unavailable] {
            assert_eq!(
                rejection_error(AttachmentRejection::Pdf(later)).status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        // A PDF that ran its worker out of memory (Issue #77b) is the file's fault.
        assert_eq!(
            rejection_error(AttachmentRejection::Pdf(PdfRejection::ResourceLimitExceeded)).status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    /// Issue #77b: a chat PDF goes to the extractor the daemon installed (its memory-limited
    /// worker process), never straight to the in-process parser, and keeps every #77 invariant.
    /// The real worker is tested end to end by the daemon's integration tests.
    #[tokio::test]
    async fn a_chat_pdf_goes_to_the_installed_extractor() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use core_connectors::{
            pdf::PdfText,
            pdf_sandbox::{install_extractor, InProcessExtractor, PdfExtractor},
        };

        const MARKER: &str = "Lease agreement 77b";

        /// Counts what it is given and reads it in process, as every other test of this binary
        /// expects.
        struct Counting(AtomicUsize);

        #[async_trait::async_trait]
        impl PdfExtractor for Counting {
            async fn extract(
                &self,
                bytes: Zeroizing<Vec<u8>>,
                limits: PdfLimits,
            ) -> Result<PdfText, PdfRejection> {
                assert_eq!(limits, PdfLimits::CHAT);
                // Other tests of this binary may read PDFs through it meanwhile: count this one.
                if bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
                InProcessExtractor.extract(bytes, limits).await
            }
        }

        let counting = Arc::new(Counting(AtomicUsize::new(0)));
        assert!(
            install_extractor(Arc::clone(&counting) as Arc<dyn PdfExtractor>),
            "installed once, by this test only"
        );

        let bytes = pdf(&[MARKER]);
        let mut inputs = [input("lease.pdf", "application/pdf", &bytes)];
        let files = validate_attachments(&mut inputs).await.expect("valid").expect("some");
        assert_eq!(counting.0.load(Ordering::SeqCst), 1, "the installed extractor read it");
        assert!(files.is_force_local_only());
        assert_eq!(files.trust(), TrustTaint::UntrustedExternal);
        assert_eq!(
            files.as_local_ref().texts[0].text.as_str(),
            "--- Page 1 ---\nLease agreement 77b"
        );
        assert!(!files.as_local_ref().summaries[0].badge().contains("Lease"));
    }
}
