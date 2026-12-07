//! Issue #77: adversarial and regression tests of the sandboxed PDF extractor. Every fixture is
//! built here byte by byte, so each attack is exactly the one named.

use std::io::Write as _;

use flate2::{write::ZlibEncoder, Compression};

use super::*;

const MIB: usize = 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------------------------

/// A PDF whose objects are numbered `1..=n` in order, object 1 the catalog, with a classic
/// cross-reference table that points at each of them.
fn build_pdf(objects: &[Vec<u8>], trailer_extra: &str) -> Vec<u8> {
    build_pdf_with_tail(objects, trailer_extra, |_, _| Vec::new())
}

/// [`build_pdf`], with more objects written by `tail` after `objects`: it is given the file so far
/// and the number of its first object, and returns the offset of each object it wrote.
fn build_pdf_with_tail(
    objects: &[Vec<u8>],
    trailer_extra: &str,
    tail: impl FnOnce(&mut Vec<u8>, usize) -> Vec<usize>,
) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (n, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", n + 1).as_bytes());
        out.extend(body);
        out.extend(b"\nendobj\n");
    }
    let first_tail_id = objects.len() + 1;
    offsets.extend(tail(&mut out, first_tail_id));
    let objects = offsets.len();
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects + 1).as_bytes());
    for offset in offsets {
        out.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R {trailer_extra} >>\nstartxref\n{xref}\n%%EOF\n",
            objects + 1
        )
        .as_bytes(),
    );
    out
}

fn stream(dict: &str, data: &[u8]) -> Vec<u8> {
    let mut out = format!("<< {dict} /Length {} >>\nstream\n", data.len()).into_bytes();
    out.extend(data);
    out.extend(b"\nendstream");
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).expect("compress");
    encoder.finish().expect("compress")
}

/// `n` zero bytes, zlib-compressed, without holding them all at once.
fn zlib_zeros(n: usize) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    let block = vec![0u8; MIB];
    let mut left = n;
    while left > 0 {
        let take = left.min(MIB);
        encoder.write_all(&block[..take]).expect("compress");
        left -= take;
    }
    encoder.finish().expect("compress")
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)")
}

/// A content stream showing each line with Helvetica (WinAnsi), one line under the other.
fn content_for(lines: &[&str]) -> Vec<u8> {
    let mut content = String::from("BT /F1 12 Tf 72 720 Td\n");
    for (n, line) in lines.iter().enumerate() {
        if n > 0 {
            content.push_str("0 -14 Td\n");
        }
        content.push_str(&format!("({}) Tj\n", escape(line)));
    }
    content.push_str("ET\n");
    content.into_bytes()
}

/// The page resources of [`pdf_with_contents`]: Helvetica as `/F1`.
const FONT_F1: &str = "/Font << /F1 3 0 R >>";

/// Catalog (1), page tree (2), font (3), then a page and its content stream per entry of
/// `contents` (raw content stream objects, already built). `extra` objects follow, numbered
/// from `4 + 2 * pages`. `resources` is the inside of every page's `/Resources`.
fn pdf_with_contents(contents: Vec<Vec<u8>>, extra: Vec<Vec<u8>>, resources: &str) -> Vec<u8> {
    build_pdf(&page_objects(contents, extra, resources), "")
}

/// The objects of [`pdf_with_contents`].
fn page_objects(contents: Vec<Vec<u8>>, extra: Vec<Vec<u8>>, resources: &str) -> Vec<Vec<u8>> {
    let pages = contents.len();
    let kids: Vec<String> = (0..pages).map(|i| format!("{} 0 R", 4 + 2 * i)).collect();
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {pages} >>",
            kids.join(" ")
        )
        .into_bytes(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    ];
    for (i, content) in contents.into_iter().enumerate() {
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {} 0 R \
                 /Resources << {resources} >> >>",
                5 + 2 * i
            )
            .into_bytes(),
        );
        objects.push(content);
    }
    objects.extend(extra);
    objects
}

/// How the overlapping objects of [`overlapping_pdf`] hold their data.
#[derive(Clone, Copy)]
enum Overlap {
    /// Unfiltered streams, every one ending at the same `endstream`.
    Streams,
    /// Literal strings, each nested in the one before.
    Strings,
}

/// A readable one-page PDF followed by `n` objects that overlap: object `k`'s header sits inside
/// the data of object `k - 1`, so each one's data is every later header plus `payload`. A file
/// barely larger than `payload` turns into `n` copies of it in memory, without any filter.
fn overlapping_pdf(n: usize, payload: &[u8], kind: Overlap) -> Vec<u8> {
    let objects = page_objects(
        vec![stream("", &content_for(&["Overlapping objects follow"]))],
        Vec::new(),
        FONT_F1,
    );
    build_pdf_with_tail(&objects, "", |out, first_id| {
        let mut offsets = Vec::with_capacity(n);
        match kind {
            Overlap::Streams => {
                // `/Length` is written later into a fixed-width field.
                let mut length_at = Vec::with_capacity(n);
                let mut data_at = Vec::with_capacity(n);
                for k in 0..n {
                    offsets.push(out.len());
                    out.extend(format!("{} 0 obj\n<< /Length ", first_id + k).as_bytes());
                    length_at.push(out.len());
                    out.extend(b"           >>\nstream\n");
                    data_at.push(out.len());
                }
                out.extend(payload);
                let end = out.len();
                out.extend(b"\nendstream\nendobj\n");
                for (at, start) in length_at.into_iter().zip(data_at) {
                    let length = format!("{:<10}", end - start);
                    out[at..at + 10].copy_from_slice(length.as_bytes());
                }
            }
            Overlap::Strings => {
                for k in 0..n {
                    offsets.push(out.len());
                    out.extend(format!("{} 0 obj\n(", first_id + k).as_bytes());
                }
                out.extend(payload);
                for _ in 0..n {
                    out.extend(b")\nendobj\n");
                }
            }
        }
        offsets
    })
}

/// A plain PDF, one entry of `pages` per page, lines split on `\n`.
fn text_pdf(pages: &[&str]) -> Vec<u8> {
    let contents = pages
        .iter()
        .map(|page| stream("", &content_for(&page.split('\n').collect::<Vec<_>>())))
        .collect();
    pdf_with_contents(contents, Vec::new(), FONT_F1)
}

fn far_deadline() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

/// The synchronous core without the process-wide slot, as the blocking task runs it.
fn extract(bytes: &[u8]) -> Result<PdfText, PdfRejection> {
    run_guarded(bytes, &PdfLimits::CHAT, far_deadline())
}

fn all_text(text: &PdfText) -> String {
    text.joined().as_str().to_owned()
}

// ---------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------

#[test]
fn reads_the_text_of_each_page_in_order() {
    let pdf = text_pdf(&[
        "Quarterly report\nRevenue grew 12%",
        "Second page (with parens)",
    ]);
    let text = extract(&pdf).expect("readable");
    assert_eq!(text.page_count, 2);
    assert!(!text.truncated);
    assert_eq!(text.pages.len(), 2);
    assert_eq!(text.pages[0].number, 1);
    assert_eq!(
        text.pages[0].text.as_str(),
        "Quarterly report\nRevenue grew 12%"
    );
    assert_eq!(text.pages[1].text.as_str(), "Second page (with parens)");
    assert_eq!(
        all_text(&text),
        "--- Page 1 ---\nQuarterly report\nRevenue grew 12%\n\n--- Page 2 ---\nSecond page (with parens)"
    );
    // The redacted `Debug` never shows the document.
    assert!(!format!("{text:?}").contains("Revenue"));
}

#[test]
fn compressed_content_streams_are_read() {
    let content = zlib(&content_for(&["Compressed hello"]));
    let pdf = pdf_with_contents(
        vec![stream("/Filter /FlateDecode", &content)],
        Vec::new(),
        FONT_F1,
    );
    let text = extract(&pdf).expect("readable");
    assert_eq!(text.pages[0].text.as_str(), "Compressed hello");
}

#[test]
fn text_is_cut_at_the_cap_and_marked() {
    let long = vec!["word word word word word"; 2_000].join(
        "
",
    );
    let pdf = text_pdf(&[&long, "never reached"]);
    let limits = PdfLimits {
        max_text_bytes: 1_000,
        ..PdfLimits::CHAT
    };
    let text = run_guarded(&pdf, &limits, far_deadline()).expect("readable");
    assert!(text.truncated);
    assert!(text.text_bytes() <= 1_000, "{}", text.text_bytes());
    assert_eq!(text.pages.len(), 1);
    assert!(all_text(&text).ends_with("it is too long. ---"));
}

#[test]
fn a_damaged_cross_reference_table_is_rebuilt() {
    let mut pdf = text_pdf(&["Survives a broken xref"]);
    // Point `startxref` at nothing useful.
    let at = pdf
        .windows(9)
        .rposition(|w| w == b"startxref")
        .expect("startxref");
    let tail = b"startxref\n9\n%%EOF\n";
    pdf.truncate(at);
    pdf.extend(tail);
    let text = extract(&pdf).expect("rebuilt");
    assert_eq!(text.pages[0].text.as_str(), "Survives a broken xref");
}

// ---------------------------------------------------------------------------------------------
// Refusals before parsing
// ---------------------------------------------------------------------------------------------

#[test]
fn only_pdfs_within_the_size_cap_are_parsed() {
    assert_eq!(
        extract(b"hello, not a pdf").unwrap_err(),
        PdfRejection::NotPdf
    );
    assert_eq!(
        extract(b"\x89PNG\r\n\x1a\n").unwrap_err(),
        PdfRejection::NotPdf
    );
    let mut big = b"%PDF-1.7\n".to_vec();
    big.resize(MAX_PDF_FILE_BYTES + 1, b' ');
    assert_eq!(extract(&big).unwrap_err(), PdfRejection::TooLarge);
    let small = PdfLimits {
        max_file_bytes: 100,
        ..PdfLimits::CHAT
    };
    let pdf = text_pdf(&["fits the global cap, not this one"]);
    assert_eq!(
        run_guarded(&pdf, &small, far_deadline()).unwrap_err(),
        PdfRejection::TooLarge
    );
    // A caller cannot raise the global cap.
    let loose = PdfLimits {
        max_file_bytes: usize::MAX,
        ..PdfLimits::CHAT
    };
    assert_eq!(precheck(&big, &loose).unwrap_err(), PdfRejection::TooLarge);
}

#[test]
fn malformed_files_are_refused_not_panicked_on() {
    for bytes in [
        &b"%PDF-1.7\n"[..],
        b"%PDF-1.4\n%%EOF",
        b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 99 0 R >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF",
        b"%PDF-1.7\n1 0 obj << << << << [[[[ (((( endobj",
        b"%PDF-\xff\xfe\x00\x00garbage\x00\x01\x02 xref trailer startxref -5 %%EOF",
    ] {
        assert_eq!(extract(bytes).unwrap_err(), PdfRejection::Malformed, "{bytes:?}");
    }
    // Truncated in the middle of the body.
    let pdf = text_pdf(&["cut short"]);
    let half = &pdf[..pdf.len() / 3];
    assert!(extract(half).is_err());
}

#[test]
fn too_many_cross_reference_sections_are_refused_before_loading() {
    let pdf = text_pdf(&["many updates"]);
    let mut chained = pdf.clone();
    // Seventeen `/Prev` names, half of them spelled with `#xx` escapes.
    for n in 0..=MAX_PDF_XREF_SECTIONS {
        let name = if n % 2 == 0 { "/Prev" } else { "/P#72e#76" };
        chained.extend(format!("% {name} 0\n").as_bytes());
    }
    assert_eq!(
        count_xref_section_names(&chained),
        MAX_PDF_XREF_SECTIONS + 1
    );
    assert_eq!(extract(&chained).unwrap_err(), PdfRejection::TooComplex);
    // Exactly at the cap is fine.
    let mut at_cap = pdf;
    for _ in 0..MAX_PDF_XREF_SECTIONS {
        at_cap.extend(b"% /XRefStm 0\n");
    }
    assert!(extract(&at_cap).is_ok());
    // Longer names that merely start with `Prev` do not count.
    assert_eq!(count_xref_section_names(b"/Previous /PrevX /XRefStmY"), 0);
}

// ---------------------------------------------------------------------------------------------
// Decompression bombs
// ---------------------------------------------------------------------------------------------

/// Forty pages whose content streams each inflate to 1 MiB: every one is under `lopdf`'s
/// per-stream limit and the per-page limit, but together they are 40 MiB. Only the cumulative
/// budget catches this.
#[test]
fn many_small_bombs_add_up_to_one_refusal() {
    let mut content = b"BT /F1 12 Tf (x) Tj ET\n".to_vec();
    content.resize(MIB, b' ');
    let packed = zlib(&content);
    assert!(packed.len() < 8 * 1024, "{}", packed.len());
    let contents = (0..40)
        .map(|_| stream("/Filter /FlateDecode", &packed))
        .collect();
    let pdf = pdf_with_contents(contents, Vec::new(), FONT_F1);
    assert!(pdf.len() < MIB / 2);
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::DecompressionBomb);

    // Under the budget the same document is fine.
    let contents = (0..20)
        .map(|_| stream("/Filter /FlateDecode", &packed))
        .collect();
    let pdf = pdf_with_contents(contents, Vec::new(), FONT_F1);
    assert_eq!(extract(&pdf).expect("under budget").pages.len(), 20);
}

/// `[/FlateDecode /FlateDecode]`: a ~100-byte object stream that would inflate to 48 MiB.
#[test]
fn a_nested_flate_object_stream_bomb_is_refused() {
    let inner = zlib_zeros(48 * MIB);
    let outer = zlib(&inner);
    assert!(outer.len() < 4 * 1024, "{}", outer.len());
    let bomb = stream(
        "/Type /ObjStm /N 1 /First 4 /Filter [/FlateDecode /FlateDecode]",
        &outer,
    );
    let pdf = pdf_with_contents(
        vec![stream("", &content_for(&["looks innocent"]))],
        vec![bomb],
        FONT_F1,
    );
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::DecompressionBomb);
}

/// N-1 (#77 re-check): a one-page PDF with `k` streams `S_i` whose `/Length` is `L_i 0 R`, where
/// object `L_i` lives in object stream `C_i` next to a `member_bytes` string. `lopdf` decodes and
/// keeps each `C_i` while resolving the `/Length` of `S_i`, before the load filter sees either.
/// `container_dict` is the start of each container's dictionary; `first_key` its `/First` key.
/// The cross-reference table is a stream: only one can mark objects as compressed.
fn indirect_length_pdf(
    k: usize,
    container_dict: &str,
    first_key: &str,
    member_bytes: usize,
) -> Vec<u8> {
    let text = content_for(&["Object streams follow"]);
    let mut objects = page_objects(vec![stream("", &text)], Vec::new(), FONT_F1);
    let first_stream = objects.len() + 1;
    let first_container = first_stream + k;
    let first_member = first_container + k;
    let data = b"hello";
    for i in 0..k {
        let length_id = first_member + 2 * i;
        let mut body = format!("<< /Length {length_id} 0 R >>\nstream\n").into_bytes();
        body.extend(data);
        body.extend(b"\nendstream");
        objects.push(body);
    }
    let string = format!("({})", "a".repeat(member_bytes));
    for i in 0..k {
        let length_id = first_member + 2 * i;
        let length = data.len().to_string();
        let members = format!("{length} {string}");
        let index = format!("{length_id} 0 {} {} ", length_id + 1, length.len() + 1);
        let packed = zlib(format!("{index}{members}").as_bytes());
        objects.push(stream(
            &format!(
                "{container_dict} /N 2 {first_key} {} /Filter /FlateDecode",
                index.len()
            ),
            &packed,
        ));
    }

    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    // Type 1 (offset) or type 2 (container, index) entries, `/W [1 4 2]`.
    let mut entries: Vec<(u8, u32, u16)> = vec![(0, 0, 0xFFFF)];
    for (n, body) in objects.iter().enumerate() {
        entries.push((1, u32::try_from(out.len()).unwrap(), 0));
        out.extend(format!("{} 0 obj\n", n + 1).as_bytes());
        out.extend(body);
        out.extend(b"\nendobj\n");
    }
    for i in 0..k {
        let container = u32::try_from(first_container + i).unwrap();
        entries.push((2, container, 0));
        entries.push((2, container, 1));
    }
    let xref_id = entries.len();
    let xref_offset = out.len();
    entries.push((1, u32::try_from(xref_offset).unwrap(), 0));
    let mut table = Vec::with_capacity(entries.len() * 7);
    for (kind, field, index) in entries {
        table.push(kind);
        table.extend(field.to_be_bytes());
        table.extend(index.to_be_bytes());
    }
    out.extend(format!("{xref_id} 0 obj\n").as_bytes());
    out.extend(stream(
        &format!("/Type /XRef /Size {} /W [1 4 2] /Root 1 0 R", xref_id + 1),
        &table,
    ));
    out.extend(format!("\nendobj\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes());
    out
}

/// N-1 (#77 re-check, reproduced at 365 KiB → 334 MiB): many object streams reached only through
/// indirect `/Length`s are all decoded and kept by `lopdf` before the load filter sees one, and
/// marked as images they are never charged to the budget at all. The document is refused before
/// loading, whether its containers say `/Type /ObjStm` or not and however `/First` is spelled.
#[test]
fn indirect_lengths_through_many_object_streams_are_refused_before_loading() {
    let k = 50;
    assert!(k > MAX_PDF_OBJECT_STREAMS);
    for (container_dict, first_key) in [
        ("/Type /ObjStm /Subtype /Image", "/First"),
        ("/Subtype /Image", "/Fir#73t"),
    ] {
        let pdf = indirect_length_pdf(k, container_dict, first_key, MIB - 4 * 1024);
        assert!(pdf.len() < 200 * 1024, "{}", pdf.len());
        assert_eq!(count_object_stream_containers(&pdf), k, "{container_dict}");
        // The load itself never notices: the containers cost `k` MiB, none of it charged.
        let doc = load(&pdf, false, far_deadline()).expect("the budget alone lets it through");
        assert_eq!(doc.get_pages().len(), 1);
        drop(doc);
        assert_eq!(
            extract(&pdf).unwrap_err(),
            PdfRejection::DecompressionBomb,
            "{container_dict}"
        );
    }

    // Up to the cap the same shape reads, members and all.
    let pdf = indirect_length_pdf(MAX_PDF_OBJECT_STREAMS, "/Type /ObjStm", "/First", 1024);
    let doc = load(&pdf, false, far_deadline()).expect("at the cap");
    let first_member = 6 + 2 * u32::try_from(MAX_PDF_OBJECT_STREAMS).unwrap();
    let member = |id: u32| doc.get_object((id, 0)).expect("member").clone();
    assert_eq!(member(first_member).as_i64().expect("a length"), 5);
    assert_eq!(
        member(first_member + 1).as_str().expect("a string").len(),
        1024
    );
    drop(doc);
    assert_eq!(
        extract(&pdf).expect("at the cap").pages[0].text.as_str(),
        "Object streams follow"
    );
}

#[test]
fn object_stream_containers_are_counted_lexically() {
    let count = |bytes: &[u8]| count_object_stream_containers(bytes);
    assert_eq!(count(b"<< /Type /ObjStm /N 3 /First 17 >>"), 1);
    assert_eq!(count(b"<</First 17>>"), 1);
    assert_eq!(count(b"<< /Fir#73t 17 >>"), 1, "escaped");
    assert_eq!(
        count(b"<< /First#zz 17 >>"),
        1,
        "lopdf ends the name at `#z`"
    );
    // An outline item's `/First` is a reference.
    assert_eq!(count(b"<< /First 12 0 R /Last 14 0 R >>"), 0);
    assert_eq!(count(b"<< /First\n12\r\n0\tR >>"), 0);
    // Spellings that might not be read as a reference are counted.
    assert_eq!(count(b"<< /First 12 %c\n0 R >>"), 1);
    assert_eq!(count(b"<< /First 99999999999 0 R >>"), 1);
    assert_eq!(count(b"<< /First 12 99999 R >>"), 1);
    assert_eq!(count(b"<< /First 12 0 >>"), 1);
    assert_eq!(count(b"<< /First -1 >> /First"), 2);
    // Other names are not.
    assert_eq!(count(b"<< /Firsts 1 /Firs 2 /ObjStm 3 /FirstPage 4 >>"), 0);
}

/// One flate stream inflating past the whole budget, as page content.
#[test]
fn a_single_page_content_bomb_is_refused() {
    let bomb = zlib_zeros(MAX_PDF_DECODED_BYTES + MIB);
    let pdf = pdf_with_contents(
        vec![stream("/Filter /FlateDecode", &bomb)],
        Vec::new(),
        FONT_F1,
    );
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::DecompressionBomb);
}

/// Images, font programs and form XObjects are never decoded, so a huge one neither counts
/// against the budget nor costs the time to inflate it.
#[test]
fn streams_never_read_are_never_decoded() {
    let huge = zlib_zeros(64 * MIB);
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 8192 /Height 8192 /ColorSpace /DeviceRGB \
         /BitsPerComponent 8 /Filter /FlateDecode",
        &huge,
    );
    let font_file = stream("/Length1 67108864 /Filter /FlateDecode", &huge);
    let content = content_for(&["Text next to a big picture"]);
    let pdf = pdf_with_contents(
        vec![stream("", &content)],
        vec![image, font_file],
        "/Font << /F1 3 0 R >> /XObject << /Im1 6 0 R >>",
    );
    let started = Instant::now();
    let text = extract(&pdf).expect("readable");
    assert_eq!(text.pages[0].text.as_str(), "Text next to a big picture");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn streams_with_unknown_filters_are_dropped_not_guessed() {
    let content = content_for(&["Hidden behind a crypt filter"]);
    let pdf = pdf_with_contents(
        vec![stream("/Filter [/FlateDecode /Crypt]", &zlib(&content))],
        Vec::new(),
        FONT_F1,
    );
    // The only page has nothing readable left.
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::NoText);
}

/// A page whose `ToUnicode` map turns every byte into 200 characters, shown 4 KiB at a time
/// hundreds of times (≈ 400 MiB of text uncapped): reading stops at the cap.
#[test]
fn to_unicode_expansion_is_capped_while_reading() {
    let expansion = "0041".repeat(200);
    let cmap = format!(
        "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n\
         /CMapName /Bomb def /CMapType 2 def\n\
         1 begincodespacerange <00> <FF> endcodespacerange\n\
         1 beginbfchar <01> <{expansion}> endbfchar\n\
         endcmap CMapName currentdict /CMap defineresource pop end end\n"
    );
    let show = format!("({}) Tj\n", "\x01".repeat(MAX_PDF_STRING_OPERAND_BYTES));
    let content = format!("BT /F2 12 Tf\n{}ET\n", show.repeat(500));
    let packed = zlib(content.as_bytes());
    let font = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /ToUnicode 7 0 R >>".to_vec();
    let pdf = pdf_with_contents(
        vec![stream("/Filter /FlateDecode", &packed)],
        vec![font, stream("", cmap.as_bytes())],
        "/Font << /F1 3 0 R /F2 6 0 R >>",
    );
    let started = Instant::now();
    let text = extract(&pdf).expect("readable");
    assert!(text.truncated);
    assert!(text.text_bytes() <= MAX_TEXT_ATTACHMENT_BYTES);
    assert!(text.pages[0].text.starts_with("AAAA"));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------------------------
// Encryption, scans, page counts, fonts
// ---------------------------------------------------------------------------------------------

fn encrypted(user_password: &str) -> Vec<u8> {
    let mut doc = Document::load_mem(&text_pdf(&["Encrypted secret text"])).expect("load");
    let id = Object::String(
        b"0123456789abcdef".to_vec(),
        lopdf::StringFormat::Hexadecimal,
    );
    doc.trailer.set("ID", Object::Array(vec![id.clone(), id]));
    let version = lopdf::EncryptionVersion::V2 {
        document: &doc,
        owner_password: "owner-secret",
        user_password,
        key_length: 128,
        permissions: lopdf::Permissions::all(),
    };
    let state = lopdf::EncryptionState::try_from(version).expect("state");
    doc.encrypt(&state).expect("encrypt");
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save");
    out
}

#[test]
fn password_protected_pdfs_are_refused() {
    let pdf = encrypted("user-secret");
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::Encrypted);
}

#[test]
fn pdfs_encrypted_only_with_the_empty_user_password_are_read() {
    let pdf = encrypted("");
    let text = extract(&pdf).expect("opens with the empty password");
    assert_eq!(text.pages[0].text.as_str(), "Encrypted secret text");
}

#[test]
fn an_encryption_dictionary_without_a_known_password_is_refused() {
    let objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        format!(
            "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <{}> /U <{}> >>",
            "ab".repeat(32),
            "cd".repeat(32)
        )
        .into_bytes(),
    ];
    let pdf = build_pdf(
        &objects,
        "/Encrypt 4 0 R /ID [<0011223344556677> <0011223344556677>]",
    );
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::Encrypted);
}

#[test]
fn a_scan_without_selectable_text_is_named_as_such() {
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray \
         /BitsPerComponent 8",
        b"\x80",
    );
    let pdf = pdf_with_contents(
        vec![stream("", b"q 612 0 0 792 0 0 cm /Im1 Do Q\n")],
        vec![image],
        "/Font << /F1 3 0 R >> /XObject << /Im1 6 0 R >>",
    );
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::NoText);
    // Punctuation and whitespace alone are not text either.
    assert_eq!(
        extract(&text_pdf(&["  . , - ", "***"])).unwrap_err(),
        PdfRejection::NoText
    );
    assert!(PdfRejection::NoText.to_string().contains("scan"));
}

#[test]
fn page_count_is_capped() {
    let pages: Vec<String> = (0..=MAX_PDF_PAGES).map(|n| format!("page {n}")).collect();
    let refs: Vec<&str> = pages.iter().map(String::as_str).collect();
    assert_eq!(
        extract(&text_pdf(&refs)).unwrap_err(),
        PdfRejection::TooManyPages
    );
    let text = extract(&text_pdf(&refs[..MAX_PDF_PAGES])).expect("exactly the cap");
    assert_eq!(text.page_count, MAX_PDF_PAGES);
    let fewer = PdfLimits {
        max_pages: 3,
        ..PdfLimits::CHAT
    };
    assert_eq!(
        run_guarded(&text_pdf(&refs[..4]), &fewer, far_deadline()).unwrap_err(),
        PdfRejection::TooManyPages
    );
}

#[test]
fn a_page_with_too_many_fonts_is_refused() {
    let fonts: String = (0..MAX_PDF_FONTS_PER_PAGE)
        .map(|n| format!("/G{n} 3 0 R "))
        .collect();
    let content = || vec![stream("", &content_for(&["many fonts"]))];
    let too_many = format!("/Font << /F1 3 0 R {fonts}>>");
    let pdf = pdf_with_contents(content(), Vec::new(), &too_many);
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::TooComplex);
    // One fewer is fine.
    let at_cap = too_many.replace("/G0 3 0 R ", "");
    let pdf = pdf_with_contents(content(), Vec::new(), &at_cap);
    assert!(extract(&pdf).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Scrubbing
// ---------------------------------------------------------------------------------------------

#[test]
fn hidden_and_control_characters_are_scrubbed() {
    let raw = "  Pay\u{0}ee:\u{202E}evil\u{202C} Bob\u{200B}\r\n\r\n\r\nAmount\t\t42\u{7}\u{1B}[31m\u{85}\
               tag\u{E0041}\u{E0042}s\u{00AD}hy\u{FEFF}phen\u{2028}line\u{2029}para  \u{A0}end  \n\n";
    assert_eq!(
        scrub_extracted_text(raw),
        "Payee:evil Bob\n\nAmount 42[31m\ntagshyphen\nline\npara end"
    );
    assert_eq!(scrub_extracted_text("\u{0}\u{1}\u{202A}"), "");
    // Every format character the badge sanitizer strips is gone here too.
    for c in [
        '\u{200B}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}', '\u{FEFF}',
    ] {
        assert_eq!(scrub_extracted_text(&format!("a{c}b")), "ab", "{c:?}");
    }
}

#[test]
fn control_bytes_inside_a_pdf_never_reach_the_text() {
    let pdf = text_pdf(&["Hello\u{1}\u{7}\u{8} world"]);
    let text = extract(&pdf).expect("readable");
    assert!(
        text.pages[0]
            .text
            .chars()
            .all(|c| c == '\n' || !c.is_control()),
        "{:?}",
        text.pages[0].text.as_str()
    );
    assert!(text.pages[0].text.starts_with("Hello"));
}

// ---------------------------------------------------------------------------------------------
// Sandbox: budget, deadline, slots, panics
// ---------------------------------------------------------------------------------------------

#[test]
fn the_load_filter_runs_on_the_loading_thread() {
    // If `lopdf` ran the filter elsewhere (its `rayon` feature), every object would be dropped
    // (fail closed) and this document would have no pages.
    let content = zlib(&content_for(&["same thread"]));
    let pdf = pdf_with_contents(
        vec![stream("/Filter /FlateDecode", &content)],
        Vec::new(),
        FONT_F1,
    );
    let doc = load(&pdf, false, far_deadline()).expect("loads");
    let stream = doc
        .get_object((5, 0))
        .and_then(Object::as_stream)
        .expect("content");
    assert!(!stream.is_compressed(), "decoded in place by the filter");
    assert_eq!(doc.get_pages().len(), 1);
}

#[test]
fn the_load_filter_keeps_nothing_without_a_budget() {
    let mut object = Object::Integer(7);
    assert!(budget_filter((1, 0), &mut object).is_none());
    // A panic inside a load does not leave a budget behind for the next one.
    let _ = catch_unwind(|| {
        let _session = BudgetSession::start(10, far_deadline(), 0);
        panic!("parser bug");
    });
    assert!(BUDGET.with_borrow(Option::is_none));
    assert!(
        BudgetSession::start(1, far_deadline(), 0)
            .finish()
            .remaining
            == 1
    );
}

/// B-1 (#77 review): 200 unfiltered streams over one shared 256 KiB payload, in a file of
/// barely more than that, would be 50 MiB of copies. Unfiltered streams count against the
/// budget like decoded ones.
#[test]
fn overlapping_unfiltered_streams_are_charged_to_the_budget() {
    let payload = vec![b'a'; 256 * 1024];
    let pdf = overlapping_pdf(200, &payload, Overlap::Streams);
    assert!(pdf.len() < 300 * 1024, "{}", pdf.len());
    let started = Instant::now();
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::DecompressionBomb);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );

    // The same shape well under the budget still reads.
    let pdf = overlapping_pdf(20, &payload, Overlap::Streams);
    let text = extract(&pdf).expect("under budget");
    assert_eq!(text.pages[0].text.as_str(), "Overlapping objects follow");
}

/// B-1: literal strings nested in one another (each object's header inside the string before)
/// copy the shared payload once per object too.
#[test]
fn overlapping_strings_are_charged_to_the_budget() {
    let payload = vec![b'a'; MIB];
    let pdf = overlapping_pdf(40, &payload, Overlap::Strings);
    assert!(pdf.len() < MIB + 64 * 1024, "{}", pdf.len());
    assert_eq!(extract(&pdf).unwrap_err(), PdfRejection::DecompressionBomb);

    let pdf = overlapping_pdf(8, &payload, Overlap::Strings);
    assert_eq!(
        extract(&pdf).expect("under budget").pages[0].text.as_str(),
        "Overlapping objects follow"
    );
}

/// A stream whose `/Length` `lopdf` could not resolve while parsing is copied out of the file
/// after the filter ran: it is charged the most that copy can be.
#[test]
fn streams_read_after_the_filter_are_charged_their_upper_bound() {
    let mut dict = Dictionary::new();
    dict.set("Length", Object::Reference((99, 0)));
    let mut budget = Budget::new(MAX_PDF_DECODED_BYTES, far_deadline(), 8 * MIB);
    let mut deferred = Stream::with_position(dict, MIB);
    charge_stream(&mut budget, &mut deferred);
    assert!(
        budget.remaining <= MAX_PDF_DECODED_BYTES - 7 * MIB,
        "{}",
        MAX_PDF_DECODED_BYTES - budget.remaining
    );
    // Five of those in an 8 MiB file are more than the budget.
    for _ in 0..4 {
        let mut dict = Dictionary::new();
        dict.set("Length", Object::Reference((99, 0)));
        charge_stream(&mut budget, &mut Stream::with_position(dict, MIB));
    }
    assert!(budget.exceeded);
}

/// SF-1 (#77 review): the deadline is checked before every object, not only after the load.
#[test]
fn a_deadline_passing_while_loading_stops_the_load() {
    let pdf = text_pdf(&["slow load"]);
    assert_eq!(
        load(&pdf, false, Instant::now()).unwrap_err(),
        PdfRejection::Timeout
    );
    assert!(BUDGET.with_borrow(Option::is_none), "no budget left behind");
    assert!(load(&pdf, false, far_deadline()).is_ok());
}

/// Once the budget is spent, the filter does not just drop the rest: it stops `lopdf` with a
/// silent unwind that [`load`] turns into a refusal.
#[test]
fn a_spent_budget_aborts_the_load_at_the_next_object() {
    let _session = BudgetSession::start(4, far_deadline(), 0);
    let mut big = Object::string_literal(vec![b'x'; 5]);
    let payload =
        catch_unwind(AssertUnwindSafe(|| budget_filter((1, 0), &mut big))).expect_err("aborts");
    assert!(payload.is::<LoadAborted>());
    let mut small = Object::Integer(1);
    let payload = catch_unwind(AssertUnwindSafe(|| budget_filter((2, 0), &mut small)))
        .expect_err("stays aborted");
    assert!(payload.is::<LoadAborted>());
}

#[test]
fn a_passed_deadline_stops_the_work() {
    let pdf = text_pdf(&["slow"]);
    let past = Instant::now();
    assert_eq!(
        run_guarded(&pdf, &PdfLimits::CHAT, past).unwrap_err(),
        PdfRejection::Timeout
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_async_extractor_reads_and_frees_its_slot() {
    let pdf = Zeroizing::new(text_pdf(&["Async hello"]));
    let text = extract_pdf_text(pdf, PdfLimits::CHAT)
        .await
        .expect("readable");
    assert_eq!(text.pages[0].text.as_str(), "Async hello");
    let not_pdf = Zeroizing::new(b"plain".to_vec());
    assert_eq!(
        extract_pdf_text(not_pdf, PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::NotPdf
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_free_slot_the_extractor_is_busy() {
    // Both slots taken (other tests may hold one briefly: this waits for both).
    let held = PDF_PERMITS
        .acquire_many(PDF_EXTRACT_CONCURRENCY as u32)
        .await
        .expect("slots");
    let limits = PdfLimits {
        timeout: Duration::from_millis(50),
        ..PdfLimits::CHAT
    };
    let pdf = Zeroizing::new(text_pdf(&["waiting"]));
    assert_eq!(
        extract_pdf_text(pdf, limits).await.unwrap_err(),
        PdfRejection::Busy
    );
    let bytes = text_pdf(&["waiting too"]);
    let blocking = tokio::task::spawn_blocking(move || extract_pdf_text_blocking(&bytes, &limits));
    assert_eq!(
        blocking.await.expect("join").unwrap_err(),
        PdfRejection::Busy
    );
    drop(held);
    let bytes = text_pdf(&["free again"]);
    let text =
        tokio::task::spawn_blocking(move || extract_pdf_text_blocking(&bytes, &PdfLimits::CHAT))
            .await
            .expect("join")
            .expect("readable");
    assert_eq!(text.pages[0].text.as_str(), "free again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_parse_keeps_its_slot_until_it_stops() {
    // Big enough to take longer than 1 ms to load: 150 pages of text.
    let pages: Vec<String> = (0..150).map(|n| format!("page {n} ").repeat(200)).collect();
    let refs: Vec<&str> = pages.iter().map(String::as_str).collect();
    let pdf = Zeroizing::new(text_pdf(&refs));
    let limits = PdfLimits {
        timeout: Duration::from_millis(1),
        ..PdfLimits::CHAT
    };
    let result = extract_pdf_text(pdf, limits).await;
    assert!(
        matches!(result, Err(PdfRejection::Timeout | PdfRejection::Busy)),
        "{result:?}"
    );
    // The blocking task stops at its own deadline and then gives the slot back.
    let freed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(both) = PDF_PERMITS.try_acquire_many(PDF_EXTRACT_CONCURRENCY as u32) {
                drop(both);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(freed.is_ok(), "slots never came back");
}

#[test]
fn outside_a_runtime_the_blocking_extractor_refuses() {
    let pdf = text_pdf(&["no runtime"]);
    assert_eq!(
        extract_pdf_text_blocking(&pdf, &PdfLimits::CHAT).unwrap_err(),
        PdfRejection::Busy
    );
}

// ---------------------------------------------------------------------------------------------
// Chunking
// ---------------------------------------------------------------------------------------------

fn page(number: u32, text: &str) -> PdfPage {
    PdfPage {
        number,
        text: Zeroizing::new(text.to_owned()),
    }
}

fn sentence(n: usize) -> String {
    format!("Sentence number {n} talks about the budget for project {n}.")
}

#[test]
fn chunks_are_bounded_overlapping_and_deterministic() {
    let paragraphs: Vec<String> = (0..60)
        .map(|p| {
            (0..4)
                .map(|s| sentence(p * 4 + s))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    let pages = vec![
        page(1, &paragraphs[..20].join("\n\n")),
        page(2, &paragraphs[20..45].join("\n\n")),
        page(4, &paragraphs[45..].join("\n\n")),
    ];
    let chunks = chunk_pdf_pages(&pages);
    assert_eq!(chunks, chunk_pdf_pages(&pages), "deterministic");
    assert!(chunks.len() > 10, "{}", chunks.len());
    for (n, chunk) in chunks.iter().enumerate() {
        let chars = chunk.text.chars().count();
        assert!(chars <= PDF_CHUNK_CHARS, "chunk {n}: {chars}");
        assert!(chunk.first_page <= chunk.last_page);
        assert!(!chunk.text.starts_with(char::is_whitespace));
        if n > 0 {
            // The start of every later chunk repeats the end of the one before.
            let previous = &chunks[n - 1].text;
            let head: String = chunk.text.chars().take(40).collect();
            assert!(previous.contains(&head), "chunk {n} does not overlap");
            assert_eq!(chunk.first_page, chunks[n - 1].last_page);
            // Overlap is whole words and at most the overlap size.
            let shared = longest_suffix_prefix(previous, &chunk.text);
            assert!(shared <= PDF_CHUNK_OVERLAP_CHARS, "chunk {n}: {shared}");
            assert!(shared >= 40, "chunk {n}: {shared}");
        }
    }
    assert_eq!(
        (chunks[0].first_page, chunks.last().unwrap().last_page),
        (1, 4)
    );
    // Nothing is lost: every sentence is in some chunk whole.
    for s in 0..240 {
        let wanted = sentence(s);
        assert!(chunks.iter().any(|c| c.text.contains(&wanted)), "{wanted}");
    }
    // A paragraph that fits is never split.
    for paragraph in &paragraphs {
        assert!(chunks.iter().any(|c| c.text.contains(paragraph.as_str())));
    }
}

fn longest_suffix_prefix(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let a_chars: Vec<char> = a.chars().collect();
    (1..=b_chars.len().min(a_chars.len()))
        .rev()
        .find(|&n| a_chars[a_chars.len() - n..] == b_chars[..n])
        .unwrap_or(0)
}

#[test]
fn a_long_unbroken_run_is_cut_hard_but_never_lost() {
    let run: String = "abcdefghij".repeat(500);
    let chunks = chunk_pdf_pages(&[page(3, &run)]);
    assert!(chunks.len() >= 5);
    for chunk in &chunks {
        assert!(chunk.text.chars().count() <= PDF_CHUNK_CHARS);
        assert_eq!((chunk.first_page, chunk.last_page), (3, 3));
    }
    let joined: String = chunks.iter().map(|c| c.text.as_str()).collect();
    assert!(joined.len() >= run.len());
    // Multi-byte characters are never split.
    let wide: String = "ü€😀".repeat(1_000);
    for chunk in chunk_pdf_pages(&[page(1, &wide)]) {
        assert!(chunk.text.chars().count() <= PDF_CHUNK_CHARS);
    }
}

#[test]
fn small_documents_are_one_chunk_and_empty_ones_none() {
    let chunks = chunk_pdf_pages(&[page(1, "Short note."), page(2, "Second page.")]);
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].text, "Short note.\n\nSecond page.");
    assert_eq!((chunks[0].first_page, chunks[0].last_page), (1, 2));
    assert!(chunk_pdf_pages(&[]).is_empty());
    assert!(chunk_pdf_pages(&[page(1, "\n\n \n\n")]).is_empty());
}
