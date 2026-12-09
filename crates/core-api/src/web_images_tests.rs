//! Adversarial tests of web image search (Issue #39a). Nothing here reaches the internet: the
//! searches and downloads go to a fake that records every request, and the few tests of the real
//! client only ever aim at this machine and prove that no connection is made.

use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;

use axum::{
    body::{to_bytes, Body},
    http::{Method, Request},
    Router,
};
use core_mcp::McpServerLocality;
use core_router::{ModelRouter, RouterConfig};
use core_store::{StoreKey, ThreadStore};
use core_types::{CloudGateError, PrivacyPolicy, PrivacyPreset, MAX_WEB_IMAGE_ITEMS};
use tower::ServiceExt;

use super::*;
use crate::{AccessPolicy, DeviceService, PairingConfig};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

// --- Image fixtures -----------------------------------------------------------------------------

fn png(width: u32, height: u32) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(13u32.to_be_bytes());
    out.extend(b"IHDR");
    out.extend(width.to_be_bytes());
    out.extend(height.to_be_bytes());
    out.extend([8, 6, 0, 0, 0]);
    out.extend([0; 4]); // CRC: never checked, nothing is decoded.
    out.extend(b"\0\0\0\0IEND\xaeB`\x82");
    out
}

fn jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    // APP0 (JFIF), then a SOF0 frame header.
    out.extend([0xFF, 0xE0, 0x00, 0x10]);
    out.extend(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
    out.extend([0xFF, 0xC0, 0x00, 0x11, 0x08]);
    out.extend(height.to_be_bytes());
    out.extend(width.to_be_bytes());
    out.extend([3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    out.extend([0xFF, 0xD9]);
    out
}

fn webp_vp8x(width: u32, height: u32, flags: u8) -> Vec<u8> {
    let mut out = b"RIFF\0\0\0\0WEBPVP8X".to_vec();
    out.extend(10u32.to_le_bytes());
    out.extend([flags, 0, 0, 0]);
    out.extend(&(width - 1).to_le_bytes()[..3]);
    out.extend(&(height - 1).to_le_bytes()[..3]);
    out
}

fn webp_vp8(width: u16, height: u16) -> Vec<u8> {
    let mut out = b"RIFF\0\0\0\0WEBPVP8 ".to_vec();
    out.extend(10u32.to_le_bytes());
    out.extend([0x10, 0x02, 0x00, 0x9D, 0x01, 0x2A]);
    out.extend(width.to_le_bytes());
    out.extend(height.to_le_bytes());
    out
}

fn webp_vp8l(width: u32, height: u32) -> Vec<u8> {
    let mut out = b"RIFF\0\0\0\0WEBPVP8L".to_vec();
    out.extend(5u32.to_le_bytes());
    out.push(0x2F);
    let bits = (width - 1) | ((height - 1) << 14);
    out.extend(bits.to_le_bytes());
    out
}

const SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(2)</script></svg>"#;
const HTML: &[u8] = b"<!doctype html><html><script>fetch('/api/v1/tasks')</script></html>";
/// A GIF header in front of a script: a classic polyglot.
const GIF_POLYGLOT: &[u8] = b"GIF89a/*\x01\x00\x01\x00\x00\x00\x00*/=1;alert(1)//";

// --- Raster validation ----------------------------------------------------------------------------

#[test]
fn only_jpeg_png_and_webp_pass_by_their_magic_bytes() {
    let ok = |bytes: Vec<u8>, format, w, h| {
        assert_eq!(
            validate_raster_image(&bytes),
            Ok(RasterInfo { format, width: w, height: h })
        );
    };
    ok(png(640, 480), ImageFormat::Png, 640, 480);
    ok(jpeg(800, 600), ImageFormat::Jpeg, 800, 600);
    ok(webp_vp8x(1024, 768, 0), ImageFormat::Webp, 1024, 768);
    ok(webp_vp8(320, 200), ImageFormat::Webp, 320, 200);
    ok(webp_vp8l(17, 33), ImageFormat::Webp, 17, 33);
    // The largest allowed.
    ok(png(4096, 4096), ImageFormat::Png, 4096, 4096);

    for (name, bytes) in [
        ("svg", SVG.to_vec()),
        ("html", HTML.to_vec()),
        ("gif polyglot", GIF_POLYGLOT.to_vec()),
        ("leading space html", [b" ".as_slice(), HTML].concat()),
        ("xml svg", [b"<?xml version=\"1.0\"?>".as_slice(), SVG].concat()),
        ("bmp", b"BM\0\0\0\0\0\0\0\0".to_vec()),
        ("empty", Vec::new()),
        ("riff wave", b"RIFF\0\0\0\0WAVEfmt ".to_vec()),
    ] {
        assert_eq!(
            validate_raster_image(&bytes),
            Err(ImageRejection::NotRaster),
            "{name}"
        );
    }
    // A PNG signature in front of HTML has no IHDR, so no size: refused.
    let fake_png = [b"\x89PNG\r\n\x1a\n".as_slice(), HTML].concat();
    assert_eq!(validate_raster_image(&fake_png), Err(ImageRejection::Truncated));
    assert_eq!(validate_raster_image(&png(10, 10)[..20]), Err(ImageRejection::Truncated));
    // A JPEG whose scan starts before any frame header states no size.
    assert_eq!(
        validate_raster_image(&[0xFF, 0xD8, 0xFF, 0xDA, 0, 2]),
        Err(ImageRejection::Truncated)
    );
    assert_eq!(
        validate_raster_image(&webp_vp8x(64, 64, 0x02)),
        Err(ImageRejection::Animated)
    );
}

/// Pixel bombs are refused from the header, before anything is decoded.
#[test]
fn pixel_bombs_and_degenerate_sizes_are_refused() {
    for (name, bytes) in [
        ("png 65535x65535", png(65_535, 65_535)),
        ("png 4097x1", png(4097, 1)),
        ("png 1x4097", png(1, 4097)),
        ("png 0x10", png(0, 10)),
        ("png 10x0", png(10, 0)),
        ("png u32::MAX", png(u32::MAX, u32::MAX)),
        ("jpeg 65535x65535", jpeg(65_535, 65_535)),
        ("jpeg 0 height (DNL)", jpeg(100, 0)),
        ("webp vp8x 16384x16384", webp_vp8x(16_384, 16_384, 0)),
        ("webp vp8l 16384x2", webp_vp8l(16_384, 2)),
    ] {
        assert!(
            matches!(validate_raster_image(&bytes), Err(ImageRejection::Dimensions { .. })),
            "{name}: {:?}",
            validate_raster_image(&bytes)
        );
    }
}

// --- SSRF ---------------------------------------------------------------------------------------

#[test]
fn only_public_https_urls_without_user_info_may_be_fetched() {
    for bad in [
        "https://127.0.0.1/x.png",
        "https://127.1/x.png",
        "https://2130706433/x.png",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::ffff:127.0.0.1]/x.png",
        "https://[::1]/x.png",
        "https://[64:ff9b::a9fe:a9fe]/x.png",
        "https://10.0.0.1/x.png",
        "https://192.168.1.1/x.png",
        "https://100.64.0.1/x.png",
        "https://localhost/x.png",
        "https://printer.localhost/x.png",
        "http://upload.wikimedia.org/x.png",
        "https://user:pw@upload.wikimedia.org/x.png",
        "https://user@upload.wikimedia.org/x.png",
        "file:///etc/passwd",
        "ftp://upload.wikimedia.org/x.png",
    ] {
        let url = Url::parse(bad).expect(bad);
        assert!(check_fetch_url(&url).is_err(), "{bad}");
    }
    let ok = Url::parse("https://upload.wikimedia.org/wikipedia/commons/x.png").expect("url");
    assert!(check_fetch_url(&ok).is_ok());
}

/// Whether a connection reaches `listener` within a short while.
async fn connected(listener: &tokio::net::TcpListener) -> bool {
    tokio::time::timeout(Duration::from_millis(300), listener.accept())
        .await
        .is_ok()
}

/// The real client never connects to this machine: an IP literal is refused before any socket
/// (it would bypass the resolver), and a name that resolves here is refused by
/// [`PublicOnlyResolver`] (DNS rebinding). Fails without either guard: the listener is reached.
#[tokio::test]
async fn the_real_client_never_connects_to_this_machine() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let net = HttpsWebImagesNet::new().expect("client");

    for url in [
        format!("https://127.0.0.1:{port}/x.png"),
        format!("https://[::ffff:127.0.0.1]:{port}/x.png"),
    ] {
        let url = Url::parse(&url).expect("url");
        assert!(matches!(net.fetch_image(&url).await, Err(WebImageError::Refused)), "{url}");
        assert!(!connected(&listener).await, "{url}");
    }
    // The image client itself, past the URL check: its resolver refuses `localhost`.
    let direct = net.images.get(format!("https://localhost:{port}/x.png")).send().await;
    assert!(direct.is_err());
    assert!(!connected(&listener).await, "the resolver let localhost through");
    // The search client reaches only the pinned search hosts.
    let off_list = Url::parse(&format!("https://localhost:{port}/w/api.php")).expect("url");
    assert!(matches!(net.search_json(&off_list, &[]).await, Err(WebImageError::Refused)));
    let direct = net.search.get(format!("https://localhost:{port}/")).send().await;
    assert!(direct.is_err());
    assert!(!connected(&listener).await, "the pinned resolver let localhost through");
}

/// The download stops at `MAX_IMAGE_BYTES + 1`, however long the stream: it never reads on.
#[tokio::test]
async fn an_oversized_image_stream_is_aborted_at_the_cap() {
    let pulled = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&pulled);
    let endless = futures_util::stream::repeat_with(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok::<_, std::io::Error>(vec![0u8; 64 * 1024])
    });
    let result = read_capped(Box::pin(endless), MAX_IMAGE_BYTES).await;
    assert!(matches!(result, Err(WebImageError::TooLarge)));
    // 16 chunks fill 1 MiB exactly; the 17th would pass it and ends the read.
    assert_eq!(pulled.load(Ordering::SeqCst), MAX_IMAGE_BYTES / (64 * 1024) + 1);

    let exact = futures_util::stream::iter([Ok::<_, std::io::Error>(vec![1u8; MAX_IMAGE_BYTES])]);
    assert_eq!(read_capped(Box::pin(exact), MAX_IMAGE_BYTES).await.expect("fits").len(), MAX_IMAGE_BYTES);
    let one_more = futures_util::stream::iter([
        Ok::<_, std::io::Error>(vec![1u8; MAX_IMAGE_BYTES]),
        Ok(vec![1u8]),
    ]);
    assert!(matches!(read_capped(Box::pin(one_more), MAX_IMAGE_BYTES).await, Err(WebImageError::TooLarge)));
}

// --- Cache --------------------------------------------------------------------------------------

fn z(bytes: Vec<u8>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes)
}

#[test]
fn the_cache_holds_only_valid_rasters_within_its_bounds() {
    let cache = ImageCache::default();
    assert!(cache.insert(z(SVG.to_vec())).is_none());
    assert!(cache.insert(z(HTML.to_vec())).is_none());
    assert!(cache.insert(z(png(65_535, 65_535))).is_none());
    let mut big = png(100, 100);
    big.resize(MAX_IMAGE_BYTES + 1, 0);
    assert!(cache.insert(z(big)).is_none());
    assert!(cache.is_empty());

    let ids: Vec<String> = (0..MAX_CACHE_ENTRIES + 6)
        .map(|_| cache.insert(z(png(10, 10))).expect("insert").0)
        .collect();
    assert_eq!(cache.len(), MAX_CACHE_ENTRIES);
    // The least recently used went first.
    assert!(cache.get(&ids[0]).is_none());
    assert!(cache.get(&ids[ids.len() - 1]).is_some());
    for id in &ids {
        assert!(is_opaque_id(id) && id.len() == 32, "{id}");
    }

    // The byte budget: ~900 KiB images, never more than 24 MiB held.
    let cache = ImageCache::default();
    let mut large = png(4096, 4096);
    large.resize(900 * 1024, 0);
    for _ in 0..40 {
        cache.insert(z(large.clone())).expect("insert");
        assert!(cache.total_bytes() <= MAX_CACHE_BYTES);
    }
    assert_eq!(cache.len(), MAX_CACHE_BYTES / large.len());

    for bad in ["", "../etc/passwd", "a/b", "x".repeat(65).as_str(), "%2e%2e"] {
        assert!(cache.get(bad).is_none(), "{bad}");
    }
}

#[tokio::test]
async fn cached_images_expire_and_are_forgotten_by_time_and_by_thread() {
    let short = ImageCache::with_ttl(Duration::from_millis(30));
    let (id, _) = short.insert(z(png(5, 5))).expect("insert");
    assert!(short.get(&id).is_some());
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(short.get(&id).is_none());
    assert!(short.is_empty());

    let cache = ImageCache::default();
    let (a, _) = cache.insert(z(png(5, 5))).expect("insert");
    let (b, _) = cache.insert(z(png(6, 6))).expect("insert");
    let (c, _) = cache.insert(z(png(7, 7))).expect("insert");
    let thread = Uuid::new_v4();
    cache.bind_thread([a.as_str(), b.as_str()], thread);
    // A second thread cannot take them over.
    cache.bind_thread([a.as_str()], Uuid::new_v4());
    assert_eq!(cache.forget_thread(thread), 2);
    assert!(cache.get(&a).is_none() && cache.get(&b).is_none());
    assert!(cache.get(&c).is_some());
    assert_eq!(cache.forget_since(Utc::now() + chrono::Duration::minutes(1)), 0);
    assert_eq!(cache.forget_since(Utc::now() - chrono::Duration::minutes(15)), 1);
    assert!(cache.is_empty());
    assert_eq!(cache.total_bytes(), 0);
}

// --- The fake network -----------------------------------------------------------------------------

#[derive(Default)]
struct FakeNet {
    /// Answers by search host.
    answers: Mutex<HashMap<String, Value>>,
    images: Mutex<HashMap<String, Vec<u8>>>,
    /// Every request: `search <url>` or `fetch <url>`, plus `header <name>` for headers sent.
    log: Mutex<Vec<String>>,
}

impl FakeNet {
    fn hits(&self) -> Vec<String> {
        self.log.lock().expect("log").clone()
    }

    fn answer(&self, host: &str, body: Value) {
        self.answers.lock().expect("answers").insert(host.to_owned(), body);
    }

    fn image(&self, url: &str, bytes: Vec<u8>) {
        self.images.lock().expect("images").insert(url.to_owned(), bytes);
    }
}

#[async_trait]
impl WebImagesNet for FakeNet {
    async fn search_json(
        &self,
        url: &Url,
        headers: &[(&'static str, Zeroizing<String>)],
    ) -> Result<Value, WebImageError> {
        let mut log = self.log.lock().expect("log");
        log.push(format!("search {url}"));
        log.extend(headers.iter().map(|(name, _)| format!("header {name}")));
        let host = url.host_str().unwrap_or_default();
        self.answers
            .lock()
            .expect("answers")
            .get(host)
            .cloned()
            .ok_or(WebImageError::Status(503))
    }

    async fn fetch_image(&self, url: &Url) -> Result<Zeroizing<Vec<u8>>, WebImageError> {
        self.log.lock().expect("log").push(format!("fetch {url}"));
        check_fetch_url(url)?;
        self.images
            .lock()
            .expect("images")
            .get(url.as_str())
            .cloned()
            .map(Zeroizing::new)
            .ok_or(WebImageError::Status(404))
    }
}

/// A Wikimedia answer with good images and every kind of bad one.
fn wikimedia_answer() -> Value {
    let page = |index: u64, name: &str| {
        json!({
            "index": index,
            "title": format!("File:{name}.jpg"),
            "imageinfo": [{
                "thumburl": format!("https://upload.wikimedia.org/thumb/{name}.jpg"),
                "descriptionurl": format!("https://commons.wikimedia.org/wiki/File:{name}.jpg"),
                "width": 4000, "height": 3000, "mime": "image/jpeg"
            }]
        })
    };
    let mut pages: Vec<Value> = (0..8).map(|i| page(i + 10, &format!("Nudibranch_{i}"))).collect();
    pages.extend([
        page(1, "Svg_in_disguise"),
        page(2, "Html_polyglot"),
        page(3, "Pixel_bomb"),
        json!({ "index": 4, "title": "File:Metadata.jpg", "imageinfo": [{
            "thumburl": "https://169.254.169.254/latest/meta-data/",
            "descriptionurl": "https://commons.wikimedia.org/wiki/File:Metadata.jpg" }] }),
        json!({ "index": 5, "title": "File:Plain.jpg", "imageinfo": [{
            "thumburl": "http://upload.wikimedia.org/thumb/Plain.jpg",
            "descriptionurl": "https://commons.wikimedia.org/wiki/File:Plain.jpg" }] }),
    ]);
    json!({ "query": { "pages": pages } })
}

fn fake_net() -> Arc<FakeNet> {
    let net = Arc::new(FakeNet::default());
    net.answer(WIKIMEDIA_HOST, wikimedia_answer());
    for i in 0..8 {
        net.image(&format!("https://upload.wikimedia.org/thumb/Nudibranch_{i}.jpg"), jpeg(640, 480));
    }
    net.image("https://upload.wikimedia.org/thumb/Svg_in_disguise.jpg", SVG.to_vec());
    net.image("https://upload.wikimedia.org/thumb/Html_polyglot.jpg", HTML.to_vec());
    net.image("https://upload.wikimedia.org/thumb/Pixel_bomb.jpg", png(65_535, 65_535));
    net
}

fn store() -> Arc<SqliteStore> {
    Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([39; 32])).expect("store"))
}

struct Rig {
    net: Arc<FakeNet>,
    service: Arc<WebImages>,
    mcp: McpHost,
    store: Arc<SqliteStore>,
}

async fn make_rig() -> Rig {
    let net = fake_net();
    let store = store();
    let service = Arc::new(WebImages::new(Arc::clone(&net) as _));
    let mcp = McpHost::new(Arc::clone(&store));
    assert!(register_web_tools(&mcp, Arc::clone(&service), Arc::clone(&store)).await.expect("register"));
    Rig { net, service, mcp, store }
}

fn search_call(query: &str) -> McpToolCall {
    let mut args = serde_json::Map::new();
    args.insert("query".to_owned(), Value::String(query.to_owned()));
    McpToolCall::new(WEB_SERVER_ID, SEARCH_IMAGES, &args).expect("call")
}

async fn invoke(
    rig: &Rig,
    query: &str,
    domains: &[DomainTag],
    policy: &PrivacyPolicy,
) -> McpResult<McpInvokeOutcome> {
    let tainted = TaintedContext::new_multi(search_call(query), domains.iter().copied(), TrustTaint::TrustedUser)
        .with_thread_id(Uuid::new_v4());
    let gate = GateContext { policy, consent: None, is_unattended: false };
    rig.mcp.invoke(tainted, gate).await
}

async fn completed(rig: &Rig, query: &str) -> (McpToolCall, TaintedContext<McpToolOutput>) {
    match invoke(rig, query, &[DomainTag::Public], &PrivacyPolicy::default()).await.expect("invoke") {
        McpInvokeOutcome::Completed { output } => (search_call(query), output),
        McpInvokeOutcome::ApprovalRequired { .. } => panic!("a read-only search never waits"),
    }
}

// --- The tool -------------------------------------------------------------------------------------

#[tokio::test]
async fn the_tool_is_remote_public_read_only_and_offered_only_for_visual_requests() {
    let rig = make_rig().await;
    assert_eq!(rig.mcp.locality(WEB_SERVER_ID), Some(McpServerLocality::RemoteCloud));
    assert_eq!(rig.mcp.domain(WEB_SERVER_ID), Some(DomainTag::Public));
    let tools = rig.mcp.tools();
    // Issue #97: the same server also holds `web__search`, which the keyword ranker never offers.
    assert_eq!(tools.len(), 2);
    let images = tools.iter().find(|t| t.qualified_name() == "web__search_images").expect("images");
    assert_eq!(images.effect, EffectClass::ReadOnly);
    for visual in ["show me photos of nudibranchs", "what does a pangolin look like", "pictures of Japanese joinery"] {
        assert!(!rig.mcp.select_tools_for_turn(visual, 4).is_empty(), "{visual}");
    }
    for plain in ["what is the capital of france", "search the web for tax law", "summarize this article"] {
        assert!(rig.mcp.select_tools_for_turn(plain, 4).is_empty(), "{plain}");
    }
    // A second registration (or a `config.toml` server named `web`) is left alone.
    assert!(!register_web_tools(&rig.mcp, Arc::clone(&rig.service), Arc::clone(&rig.store)).await.expect("again"));
}

/// A search yields a bounded `web_images` card of validated images only: the SVG, the HTML
/// polyglot, the pixel bomb, the metadata address and the `http://` thumbnail never make it in.
#[tokio::test]
async fn a_search_yields_a_card_of_validated_cached_images_only() {
    let rig = make_rig().await;
    let (call, output) = completed(&rig, "nudibranchs").await;
    let text = output.as_local_ref().text();
    assert!(!output.as_local_ref().is_error, "{text}");
    assert!(text.contains("Wikimedia Commons") && !text.contains("https://"), "{text}");
    let hits = rig.net.hits();
    assert!(hits[0].starts_with("search https://commons.wikimedia.org/w/api.php?"), "{hits:?}");
    assert!(hits[0].contains("gsrsearch=nudibranchs+filetype%3Abitmap"), "{hits:?}");
    // The metadata address and the `http://` thumbnail were never even requested.
    assert!(!hits.iter().any(|h| h.contains("169.254") || h.contains("http://")), "{hits:?}");

    let thread = Uuid::new_v4();
    let card = card_from_results(&rig.service, &[(call, output)], thread).expect("card");
    assert_eq!((card.domain, card.trust, &card.sync), (DomainTag::Public, TrustTaint::UntrustedExternal, &DomainSyncState::LiveWeb));
    let ResponseCard::WebImages { items, links, provider, query } = &card.card else { panic!("kind") };
    assert_eq!((query.as_str(), provider.as_str()), ("nudibranchs", "wikimedia"));
    assert_eq!(items.len(), MAX_WEB_IMAGE_ITEMS);
    for (n, item) in items.iter().enumerate() {
        assert_eq!(item.title, format!("Nudibranch {n}"));
        assert_eq!(item.source_host, "commons.wikimedia.org");
        assert_eq!((item.width, item.height), (640, 480));
        let (bytes, format) = rig.service.cache.get(&item.id).expect("cached");
        assert_eq!(format, ImageFormat::Jpeg);
        assert_eq!(bytes, jpeg(640, 480));
    }
    assert_eq!(links.len(), 1);
    assert!(links[0].url.starts_with("https://commons.wikimedia.org/w/index.php?search=nudibranchs"));
    // No third-party image URL anywhere in the card.
    let wire = serde_json::to_string(&card).expect("json");
    assert!(!wire.contains("upload.wikimedia.org"), "{wire}");
    // The images now belong to the thread.
    assert_eq!(rig.service.cache.forget_thread(thread), MAX_WEB_IMAGE_ITEMS);
}

/// The privacy gate decides before anything is sent: a turn that carries a `LocalOnly` domain,
/// or is locked local, gets `BlockedLocalOnly`; Strict without consent asks. Zero requests.
#[tokio::test]
async fn local_only_or_unconsented_turns_send_nothing() {
    let rig = make_rig().await;
    let default = PrivacyPolicy::default();
    for local_only in [DomainTag::Finance, DomainTag::Health, DomainTag::Vision] {
        let err = invoke(&rig, "nudibranchs", &[DomainTag::Public, local_only], &default)
            .await
            .expect_err("blocked");
        assert!(
            matches!(err, McpError::CloudGate(CloudGateError::BlockedLocalOnly { .. })),
            "{local_only:?}: {err:?}"
        );
    }
    let locked = TaintedContext::new(search_call("nudibranchs"), DomainTag::Public, TrustTaint::TrustedUser).force_local();
    let gate = GateContext { policy: &default, consent: None, is_unattended: false };
    assert!(matches!(
        rig.mcp.invoke(locked, gate).await,
        Err(McpError::CloudGate(CloudGateError::BlockedLocalOnly { .. }))
    ));
    let strict = PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal);
    let err = invoke(&rig, "nudibranchs", &[DomainTag::Public], &strict).await.expect_err("strict");
    assert!(matches!(err, McpError::CloudGate(CloudGateError::ConsentRequired { .. })), "{err:?}");
    // Background work without the background opt-in is refused as well.
    let background = TaintedContext::new(search_call("nudibranchs"), DomainTag::Public, TrustTaint::TrustedUser);
    let gate = GateContext { policy: &default, consent: None, is_unattended: true };
    assert!(rig.mcp.invoke(background, gate).await.is_err());

    assert!(rig.net.hits().is_empty(), "{:?}", rig.net.hits());
    assert!(rig.service.cache.is_empty());
}

/// Hard PII never leaves in a query: SSN, API key and bearer token are cut out, placeholders too.
#[tokio::test]
async fn hard_pii_is_scrubbed_from_the_outbound_query() {
    let rig = make_rig().await;
    let ssn = "123-45-6789";
    let key = "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let bearer = "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0LzXcVbNm1234567890abcdefgh";
    let query = format!("nudibranchs {ssn} {key} Bearer {bearer}");
    let _ = completed(&rig, &query).await;
    let hits = rig.net.hits().join("\n");
    for secret in [ssn, "123-45", key, "sk-ant", bearer, "REDACTED"] {
        assert!(!hits.contains(secret), "{secret} leaked: {hits}");
    }
    assert!(hits.contains("gsrsearch=nudibranchs+Bearer+filetype"), "{hits}");
    assert_eq!(outbound_query(&format!("{ssn} {key}")), None);
    assert_eq!(outbound_query("  a\u{0}b\n c "), Some("a b c".to_owned()));
}

/// With a saved Brave key, Brave answers first and gets the key as a header; without results
/// it falls back to Wikimedia, and Wikimedia without images to Openverse.
#[tokio::test]
async fn brave_goes_first_with_a_key_and_the_free_apis_back_it_up() {
    let rig = make_rig().await;
    rig.store.put_secret(BRAVE_VAULT_KEY, b"brave-test-key").await.expect("key");
    rig.net.answer(BRAVE_HOST, json!({ "results": [{
        "title": "Brave nudibranch",
        "url": "https://example.org/nudibranch",
        "thumbnail": { "src": "https://imgs.search.brave.com/n.jpg" }
    }]}));
    rig.net.image("https://imgs.search.brave.com/n.jpg", webp_vp8(300, 200));
    let (call, output) = completed(&rig, "nudibranchs").await;
    let hits = rig.net.hits();
    assert!(hits[0].starts_with("search https://api.search.brave.com/res/v1/images/search?q=nudibranchs"), "{hits:?}");
    assert_eq!(hits[1], "header x-subscription-token");
    assert!(!hits.join(" ").contains("brave-test-key"));
    let card = card_from_results(&rig.service, &[(call, output)], Uuid::new_v4()).expect("card");
    let ResponseCard::WebImages { provider, items, .. } = &card.card else { panic!("kind") };
    assert_eq!((provider.as_str(), items.len()), ("brave", 1));
    assert_eq!(items[0].source_host, "example.org");

    // Brave down, Wikimedia without a usable image: Openverse answers.
    let rig = make_rig().await;
    rig.store.put_secret(BRAVE_VAULT_KEY, b"brave-test-key").await.expect("key");
    rig.net.answer(WIKIMEDIA_HOST, json!({ "query": { "pages": [] } }));
    rig.net.answer(OPENVERSE_HOST, json!({ "results": [{
        "title": "Openverse slug",
        "thumbnail": "https://api.openverse.org/v1/images/abc/thumb/",
        "foreign_landing_url": "https://www.flickr.com/photos/x/1"
    }]}));
    rig.net.image("https://api.openverse.org/v1/images/abc/thumb/", png(200, 100));
    let (call, output) = completed(&rig, "sea slug").await;
    let searched: Vec<String> = rig.net.hits().into_iter().filter(|h| h.starts_with("search")).collect();
    assert_eq!(searched.len(), 3, "{searched:?}");
    assert!(searched[2].starts_with("search https://api.openverse.org/v1/images/?q=sea+slug&page_size=6"), "{searched:?}");
    let card = card_from_results(&rig.service, &[(call, output)], Uuid::new_v4()).expect("card");
    let ResponseCard::WebImages { provider, .. } = &card.card else { panic!("kind") };
    assert_eq!(provider, "openverse");
}

/// Only the built-in server's results become a card; a failed search or other tool none.
#[tokio::test]
async fn only_successful_built_in_searches_become_cards() {
    let rig = make_rig().await;
    let (call, output) = completed(&rig, "nudibranchs").await;
    let unregistered = WebImages::new(Arc::clone(&rig.net) as _);
    assert!(card_from_results(&unregistered, &[(call.clone(), output.clone())], Uuid::new_v4()).is_none());
    let other = McpToolCall::new("other", SEARCH_IMAGES, &serde_json::Map::new()).expect("call");
    assert!(card_from_results(&rig.service, &[(other, output)], Uuid::new_v4()).is_none());

    let empty = make_rig().await;
    empty.net.answer(WIKIMEDIA_HOST, json!({ "query": { "pages": [] } }));
    let (call, output) = completed(&empty, "nothing at all").await;
    assert!(output.as_local_ref().is_error);
    assert!(card_from_results(&empty.service, &[(call, output)], Uuid::new_v4()).is_none());
}

#[test]
fn explicit_image_requests_are_recognised() {
    assert_eq!(explicit_image_query("Show me photos of nudibranchs").as_deref(), Some("nudibranchs"));
    assert_eq!(explicit_image_query("pictures of Japanese joinery").as_deref(), Some("japanese joinery"));
    assert_eq!(explicit_image_query("can I see some images of the aurora borealis?").as_deref(), Some("aurora borealis"));
    assert_eq!(explicit_image_query("what is a nudibranch"), None);
    assert_eq!(explicit_image_query("show me my calendar"), None);
    assert_eq!(explicit_image_query("show me photos"), None);
}

/// Issue #96: "search the web for a funny pic" and its kin are explicit image requests, and the
/// request words never become part of the query. Fails without the fix: `search` was not a verb
/// that asks for images, so nothing was searched before a text-only cloud turn.
#[test]
fn search_get_fetch_and_pull_requests_are_recognised() {
    for (message, query) in [
        ("Search the web for a funny pic", "funny"),
        ("search the internet for pictures of red pandas", "red pandas"),
        ("Searching online for a photo of the Eiffel Tower", "eiffel tower"),
        ("get me a pic of a corgi", "corgi"),
        ("Fetch some images of the northern lights", "northern lights"),
        ("pull up photos of Saturn", "saturn"),
    ] {
        assert_eq!(explicit_image_query(message).as_deref(), Some(query), "{message}");
    }
    // Still nothing without an image noun, or with nothing left to search for.
    assert_eq!(explicit_image_query("search the web for the weather"), None);
    assert_eq!(explicit_image_query("search the web for a pic"), None);
    // Issue #96 Fix R1 (SF-1 / S2): routine technical questions, code snippets, and unrelated
    // sentences containing get/fetch/pull/search + image/photo must NOT trigger web image fetches.
    for unrelated in [
        "How do I pull a Docker image from ghcr.io?",
        "Why does fetch() fail on cross-origin images in Safari?",
        "How do I get image dimensions in Rust?",
        "How does reverse image search work?",
        "I need to get my passport photos renewed",
        "fn fetch_image() {\n    let pic = get();\n}",
    ] {
        assert_eq!(explicit_image_query(unrelated), None, "{unrelated}");
    }
}

/// Issue #96: such a request is pre-hydrated on `Auto` and `ForceCloud` turns to a text-only
/// cloud, like "show me photos of …".
#[test]
fn a_search_the_web_request_is_pre_hydrated_for_text_only_clouds() {
    use core_router::RouteTarget;
    for target in [RouteTarget::Auto, RouteTarget::ForceCloud] {
        let mut request = RouteRequest::new(
            Uuid::new_v4(),
            "Search the web for a funny pic".to_owned(),
            [DomainTag::Public],
            TrustTaint::TrustedUser,
        );
        request.target = target;
        assert_eq!(
            prehydration_query(true, Some(false), DomainPolicy::CloudAllowed, false, &request)
                .as_deref(),
            Some("funny"),
            "{target:?}"
        );
    }
}

/// The text-only cloud pre-hydration runs only for an explicit image request of a turn that is
/// `public` alone, may go to a cloud backend without tools, and has `public` cleared for the cloud.
#[test]
fn pre_hydration_is_only_for_public_turns_to_text_only_clouds() {
    use core_router::{RetrievedContext, RouteTarget};
    let request = |message: &str, domains: &[DomainTag]| {
        RouteRequest::new(Uuid::new_v4(), message.to_owned(), domains.iter().copied(), TrustTaint::TrustedUser)
    };
    let public = request("show me photos of nudibranchs", &[DomainTag::Public]);
    let allowed = DomainPolicy::CloudAllowed;
    let query = |cloud: Option<bool>, policy: DomainPolicy, locked: bool, request: &RouteRequest| {
        prehydration_query(true, cloud, policy, locked, request)
    };
    assert_eq!(query(Some(false), allowed, false, &public).as_deref(), Some("nudibranchs"));
    // Not registered, no cloud, a cloud that takes tools, or `public` not cleared: nothing.
    assert_eq!(prehydration_query(false, Some(false), allowed, false, &public), None);
    assert_eq!(query(None, allowed, false, &public), None);
    assert_eq!(query(Some(true), allowed, false, &public), None);
    assert_eq!(query(Some(false), DomainPolicy::AskBeforeCloud, false, &public), None);
    assert_eq!(query(Some(false), DomainPolicy::LocalOnly, false, &public), None);
    let mut local = public.clone();
    local.target = RouteTarget::ForceLocal;
    assert_eq!(query(Some(false), allowed, false, &local), None);
    // Review B2: a thread locked to this device, or a turn leaning on earlier turns: nothing.
    assert_eq!(query(Some(false), allowed, true, &public), None);
    for leaning in ["show me more photos of nudibranchs", "and pictures of those?", "show me photos of what we discussed"] {
        assert_eq!(query(Some(false), allowed, false, &request(leaning, &[DomainTag::Public])), None, "{leaning}");
    }
    // Anything personal in the turn: nothing.
    let mixed = request("show me photos of nudibranchs", &[DomainTag::Public, DomainTag::Health]);
    assert_eq!(query(Some(false), allowed, false, &mixed), None);
    let mut retrieved = public.clone();
    retrieved.retrieved_memories.push(RetrievedContext {
        content: "x".to_owned(),
        domain: DomainTag::Finance,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
    });
    assert_eq!(query(Some(false), allowed, false, &retrieved), None);
    // Review N2: a card labelled `public` whose content is not is not trusted for its label.
    let mut mislabelled = public.clone();
    mislabelled.verified_cards.push(HydratedCard {
        domain: DomainTag::Public,
        trust: TrustTaint::TrustedUser,
        sync: DomainSyncState::LiveWeb,
        card: ResponseCard::Email {
            messages: Vec::new(),
            total_matched: None,
        },
    });
    assert_eq!(query(Some(false), allowed, false, &mislabelled), None);
    // Not an explicit image request: nothing.
    let plain = request("what is a nudibranch", &[DomainTag::Public]);
    assert_eq!(query(Some(false), allowed, false, &plain), None);
}

/// Review SF2: every successful search of a turn is tied to its thread, not only the one shown.
#[tokio::test]
async fn several_searches_in_one_turn_are_all_wiped_with_their_thread() {
    let rig = make_rig().await;
    let first = completed(&rig, "nudibranchs").await;
    let second = completed(&rig, "sea slugs").await;
    let failed = {
        let empty = make_rig().await;
        empty.net.answer(WIKIMEDIA_HOST, json!({ "query": { "pages": [] } }));
        completed(&empty, "nothing").await
    };
    assert!(rig.service.cache.len() >= 2);
    let thread = Uuid::new_v4();
    let card = card_from_results(&rig.service, &[first, failed, second], thread).expect("card");
    assert!(matches!(card.card, ResponseCard::WebImages { ref query, .. } if query == "sea slugs"));
    rig.service.cache.forget_thread(thread);
    assert!(rig.service.cache.is_empty(), "{} images outlived their thread", rig.service.cache.len());
}

/// Review SF3: images cached while a turn runs belong to its thread from the start, so a delete
/// racing the search (or a cancelled turn that never shows a card) leaves none behind; a search
/// that finishes after the delete stores nothing.
#[tokio::test]
async fn images_cached_during_a_turn_belong_to_its_thread_even_before_a_card() {
    let rig = make_rig().await;
    let thread = Uuid::new_v4();
    let _ = in_turn_of(thread, completed(&rig, "nudibranchs")).await;
    assert!(!rig.service.cache.is_empty());
    rig.service.cache.forget_thread(thread);
    assert!(rig.service.cache.is_empty());

    // The search still in flight when the thread went: refused at insert and at bind.
    let (call, output) = in_turn_of(thread, completed(&rig, "sea slugs")).await;
    assert!(rig.service.cache.is_empty());
    assert!(card_from_results(&rig.service, &[(call, output)], thread).is_none());
    let (id, _) = rig.service.cache.insert(z(png(4, 4))).expect("outside a turn");
    rig.service.cache.bind_thread([id.as_str()], thread);
    assert!(rig.service.cache.get(&id).is_none());

    // Another thread is unaffected.
    let other = Uuid::new_v4();
    let _ = in_turn_of(other, completed(&rig, "nudibranchs")).await;
    assert!(!rig.service.cache.is_empty());
}

/// A cloud backend that cannot use tools (like a subscription CLI). Never actually dispatched to.
struct TextOnlyCloud;

#[async_trait]
impl core_router::CloudDispatcher for TextOnlyCloud {
    fn info(&self) -> core_router::CloudBackendInfo {
        core_router::CloudBackendInfo {
            provider_kind: "claude_cli",
            model: "sonnet".to_owned(),
            input_cost_per_million_usd: 0.0,
            output_cost_per_million_usd: 0.0,
            supports_tools: false,
        }
    }

    fn preflight(&self) -> core_router::RouterResult<()> {
        Ok(())
    }

    async fn dispatch(
        &self,
        _: CloudCleared<core_router::PreparedRequest>,
    ) -> core_router::RouterResult<core_router::ProviderStream> {
        Err(core_router::RouterError::CloudNotConfigured)
    }
}

async fn new_thread(state: &AppState, locked_local: bool) -> Uuid {
    let now = Utc::now();
    let thread = core_types::ChatThread {
        id: Uuid::new_v4(),
        title: "t".to_owned(),
        taint_domains: [DomainTag::Public].into(),
        trust: TrustTaint::TrustedUser,
        locked_local,
        created_at: now,
        updated_at: now,
        archived_at: None,
        space_id: None,
    };
    state.store.create_thread(&thread).await.expect("thread");
    thread.id
}

/// Review B2: before a text-only cloud turn, a thread locked to this device or a turn leaning on
/// earlier ones makes no request at all; a plain public one does, and its search tool is dropped.
#[tokio::test]
async fn pre_hydration_sends_nothing_for_locked_threads_or_back_references() {
    let net = fake_net();
    let state = app_state_with(Arc::clone(&net), Some(Arc::new(TextOnlyCloud))).await;
    let turn = |thread: Uuid, message: &str| {
        let mut request =
            RouteRequest::new(thread, message.to_owned(), [DomainTag::Public], TrustTaint::TrustedUser);
        request.tools.push(core_router::ToolDefinition {
            name: "web__search_images".to_owned(),
            description: String::new(),
            parameters: json!({ "type": "object" }),
        });
        request
    };

    let locked = new_thread(&state, true).await;
    let request = with_prehydrated_card(&state, turn(locked, "show me photos of nudibranchs")).await;
    assert!(request.verified_cards.is_empty());
    assert_eq!(request.tools.len(), 1);
    assert_eq!(net.hits(), Vec::<String>::new(), "a locked thread sent something");

    let open = new_thread(&state, false).await;
    for leaning in ["show me more photos of nudibranchs", "and pictures of those?"] {
        let request = with_prehydrated_card(&state, turn(open, leaning)).await;
        assert!(request.verified_cards.is_empty(), "{leaning}");
    }
    assert_eq!(net.hits(), Vec::<String>::new(), "a back-reference sent something");
    // A thread that does not exist is treated as locked.
    let request = with_prehydrated_card(&state, turn(Uuid::new_v4(), "show me photos of nudibranchs")).await;
    assert!(request.verified_cards.is_empty());
    assert_eq!(net.hits(), Vec::<String>::new());

    // The control: the same request in a plain thread is pre-hydrated, once.
    let request = in_turn_of(open, with_prehydrated_card(&state, turn(open, "show me photos of nudibranchs"))).await;
    assert_eq!(request.verified_cards.len(), 1);
    assert!(request.tools.is_empty(), "the search tool is not offered again");
    assert!(!net.hits().is_empty());
    state.web_images.cache.forget_thread(open);
    assert!(state.web_images.cache.is_empty());
}

#[test]
fn a_jpeg_frame_header_too_short_for_a_size_is_refused() {
    // `SOF0` that claims 2 bytes, followed by bytes that would read as a 640x480 size.
    let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x02, 0x08, 0x01, 0xE0, 0x02, 0x80];
    bytes.extend([3, 1, 0x22, 0, 0xFF, 0xD9]);
    assert_eq!(validate_raster_image(&bytes).err(), Some(ImageRejection::Truncated));
    bytes[5] = 0x06;
    assert_eq!(validate_raster_image(&bytes).err(), Some(ImageRejection::Truncated));
    bytes[5] = 0x11;
    assert!(validate_raster_image(&bytes).is_ok());
}

/// Review N6: provider titles reach the model cleaned.
#[tokio::test]
async fn provider_titles_are_cleaned_before_the_model_reads_them() {
    let rig = make_rig().await;
    rig.net.answer(WIKIMEDIA_HOST, json!({ "query": { "pages": [{
        "index": 1,
        "title": "File:Sea\u{202E}gnols\u{200B}\u{0007} slug.jpg",
        "imageinfo": [{
            "thumburl": "https://upload.wikimedia.org/thumb/Nudibranch_0.jpg",
            "descriptionurl": "https://commons.wikimedia.org/wiki/File:Sea.jpg"
        }]
    }] } }));
    let (_, output) = completed(&rig, "sea slug").await;
    let text = output.as_local_ref().content[0]["text"].as_str().expect("text").to_owned();
    assert!(text.contains("Seagnols slug"), "{text}");
    assert!(!text.contains(['\u{202E}', '\u{200B}', '\u{0007}']), "{text:?}");
    assert!(text.contains("(commons.wikimedia.org)"), "{text}");
}

// --- Routes ---------------------------------------------------------------------------------------

async fn app_state(net: Arc<FakeNet>) -> AppState {
    app_state_with(net, None).await
}

async fn app_state_with(net: Arc<FakeNet>, cloud: Option<Arc<dyn core_router::CloudDispatcher>>) -> AppState {
    let store = store();
    let mut router = ModelRouter::new(
        RouterConfig::default(),
        PrivacyPolicy::default(),
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    if let Some(cloud) = cloud {
        router = router.with_cloud_dispatcher(cloud);
    }
    let pairing = PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
    let devices = DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    let state = AppState::new(store, Arc::new(router), Arc::new(devices), access).with_web_images_net(net);
    start_web_tools(&state).await;
    state
}

fn local(method: Method, path: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1:8420")
}

fn bearer(method: Method, path: &str) -> axum::http::request::Builder {
    local(method, path).header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone().oneshot(request).await.expect("response")
}

async fn body(response: Response) -> Vec<u8> {
    to_bytes(response.into_body(), usize::MAX).await.expect("body").to_vec()
}

/// A browser session cookie, from the pasted-token flow of the web app.
async fn cookie(app: &Router, state: &AppState) -> String {
    let response = send(
        app,
        browser(Method::POST, "/api/v1/auth/token-session", true)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "token": TOKEN }).to_string()))
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let name = state.access.cookie_name();
    let set = response.headers()[header::SET_COOKIE].to_str().expect("cookie").to_owned();
    let value = set.split(';').next().expect("pair").to_owned();
    assert!(value.starts_with(&format!("{name}=")), "{set}");
    value
}

fn browser(method: Method, path: &str, csrf: bool) -> axum::http::request::Builder {
    let host = "localhost:8420";
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, host)
        .header(header::ORIGIN, format!("http://{host}"))
        .header("sec-fetch-site", "same-origin");
    if csrf {
        request = request.header("x-cp-csrf", "1");
    }
    request
}

/// `GET /api/v1/media/image/:id` serves the validated bytes with their real type, `nosniff` and
/// `no-store`, behind the token or a session cookie with `X-CP-CSRF: 1` on this machine, and in a
/// paired device's encrypted session; `404` for an unknown, malformed or forgotten id.
#[tokio::test]
async fn the_image_route_is_guarded_typed_and_forgettable() {
    let state = app_state(fake_net()).await;
    let (id, _) = state.web_images.cache.insert(z(png(32, 16))).expect("insert");
    let path = format!("/api/v1/media/image/{id}");
    let app = crate::app(state.clone());
    let remote = crate::remote_app(state.clone());

    let check = |response: &Response| {
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(headers[header::CONTENT_TYPE], "image/png");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
    };
    let response = send(&app, bearer(Method::GET, &path).body(Body::empty()).expect("req")).await;
    check(&response);
    assert_eq!(body(response).await, png(32, 16));

    // No credentials, or a cookie without the web app's CSRF header: refused.
    let response = send(&app, local(Method::GET, &path).body(Body::empty()).expect("req")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let session = cookie(&app, &state).await;
    let without = browser(Method::GET, &path, false).header(header::COOKIE, &session);
    let response = send(&app, without.body(Body::empty()).expect("req")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let with = browser(Method::GET, &path, true).header(header::COOKIE, &session);
    check(&send(&app, with.body(Body::empty()).expect("req")).await);

    // A paired device, inside its encrypted session.
    let response = send(&remote, Request::get(&path).body(Body::empty()).expect("req")).await;
    check(&response);
    assert_eq!(body(response).await, png(32, 16));

    for missing in [
        "/api/v1/media/image/00000000000000000000000000000000".to_owned(),
        "/api/v1/media/image/..%2F..%2Fetc".to_owned(),
        format!("/api/v1/media/image/{}", "a".repeat(65)),
    ] {
        let response = send(&remote, Request::get(&missing).body(Body::empty()).expect("req")).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
    }

    // "Forget the last 15 min", from the phone: the image is gone at once.
    let forget = Request::post("/api/v1/privacy/forget-recent")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"window":"15m"}"#))
        .expect("req");
    assert_eq!(send(&remote, forget).await.status(), StatusCode::OK);
    let response = send(&remote, Request::get(&path).body(Body::empty()).expect("req")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(state.web_images.cache.is_empty());
}

/// Deleting a thread wipes the images it showed, and only those.
#[tokio::test]
async fn deleting_a_thread_wipes_its_images() {
    let state = app_state(fake_net()).await;
    let now = Utc::now();
    let thread = core_types::ChatThread {
        id: Uuid::new_v4(),
        title: "t".to_owned(),
        taint_domains: [DomainTag::Public].into(),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: now,
        updated_at: now,
        archived_at: None,
        space_id: None,
    };
    state.store.create_thread(&thread).await.expect("thread");
    let (mine, _) = state.web_images.cache.insert(z(png(8, 8))).expect("insert");
    let (other, _) = state.web_images.cache.insert(z(png(9, 9))).expect("insert");
    state.web_images.cache.bind_thread([mine.as_str()], thread.id);
    let remote = crate::remote_app(state.clone());
    let delete = Request::delete(format!("/api/v1/threads/{}", thread.id)).body(Body::empty()).expect("req");
    assert_eq!(send(&remote, delete).await.status(), StatusCode::NO_CONTENT);
    assert!(state.web_images.cache.get(&mine).is_none());
    assert!(state.web_images.cache.get(&other).is_some());
}

/// The Brave key routes exist on this machine only, never echo the key, and refuse unknown
/// fields.
#[tokio::test]
async fn brave_key_routes_are_loopback_only_and_never_echo_the_key() {
    let state = app_state(fake_net()).await;
    let app = crate::app(state.clone());
    let remote = crate::remote_app(state.clone());
    let save = |builder: axum::http::request::Builder, body: Value| {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("req")
    };
    for (method, path) in [
        (Method::GET, "/api/v1/connectors/brave-search/status"),
        (Method::POST, "/api/v1/connectors/brave-search"),
        (Method::DELETE, "/api/v1/connectors/brave-search"),
    ] {
        let request = save(Request::builder().method(method.clone()).uri(path), json!({ "api_key": "k" }));
        assert_eq!(send(&remote, request).await.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
    assert!(state.store.get_secret(BRAVE_VAULT_KEY).await.expect("vault").is_none());

    let status = || bearer(Method::GET, "/api/v1/connectors/brave-search/status").body(Body::empty()).expect("req");
    assert_eq!(body(send(&app, status()).await).await, br#"{"configured":false}"#);
    let unknown = save(bearer(Method::POST, "/api/v1/connectors/brave-search"), json!({ "api_key": "k", "x": 1 }));
    assert!(send(&app, unknown).await.status().is_client_error());
    let empty = save(bearer(Method::POST, "/api/v1/connectors/brave-search"), json!({ "api_key": "  " }));
    assert_eq!(send(&app, empty).await.status(), StatusCode::BAD_REQUEST);
    let secret = "BSA-secret-key-0123456789";
    let ok = save(bearer(Method::POST, "/api/v1/connectors/brave-search"), json!({ "api_key": secret }));
    let response = send(&app, ok).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!String::from_utf8(body(response).await).expect("utf8").contains(secret));
    let stored = state.store.get_secret(BRAVE_VAULT_KEY).await.expect("vault").expect("saved");
    assert_eq!(stored.as_slice(), secret.as_bytes());
    let status_body = String::from_utf8(body(send(&app, status()).await).await).expect("utf8");
    assert_eq!(status_body, r#"{"configured":true}"#);
    let delete = bearer(Method::DELETE, "/api/v1/connectors/brave-search").body(Body::empty()).expect("req");
    assert_eq!(send(&app, delete).await.status(), StatusCode::NO_CONTENT);
    assert!(state.store.get_secret(BRAVE_VAULT_KEY).await.expect("vault").is_none());
}
