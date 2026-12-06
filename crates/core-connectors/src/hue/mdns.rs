//! A bounded one-shot mDNS (RFC 6762) browse for `_hue._tcp.local` (Issue #25a).
//!
//! One legacy-unicast PTR query goes to `224.0.0.251:5353` from an ephemeral port, and answers are
//! collected for a fixed window ([`DISCOVERY_WINDOW`], 800 ms). Only PTR, SRV, TXT, A and AAAA
//! records are read. The parser is written for hostile input: every slice is bounds-checked,
//! compression pointers are followed at most [`MAX_POINTER_HOPS`] times, names are capped at 255
//! bytes, and nothing in it can panic. Every address an answer carries goes through
//! [`is_lan_unicast_ip`] before it is returned.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::lan_guard::{is_lan_unicast_ip, normalize_bridge_id};

/// How long a scan listens for answers.
pub const DISCOVERY_WINDOW: Duration = Duration::from_millis(800);
/// Most compression pointers followed while reading one name.
pub const MAX_POINTER_HOPS: usize = 16;
/// Longest accepted mDNS packet.
pub const MAX_PACKET_BYTES: usize = 9000;
/// Most bridges one scan reports.
pub const MAX_BRIDGES: usize = 32;
/// Most packets one scan reads.
const MAX_PACKETS: usize = 256;
/// Most resource records read from one packet.
const MAX_RECORDS: usize = 256;
/// Most questions skipped in one packet.
const MAX_QUESTIONS: usize = 32;
/// Longest name in wire format (RFC 1035 §2.3.4).
const MAX_NAME_BYTES: usize = 255;
const MAX_MODEL_ID_LEN: usize = 32;

const MDNS_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353);
const SERVICE: [&str; 3] = ["_hue", "_tcp", "local"];

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;

/// A bridge that answered a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveredBridge {
    /// 16 lowercase hex digits.
    pub bridge_id: String,
    /// A LAN unicast address ([`is_lan_unicast_ip`]).
    pub ip: IpAddr,
    /// The `modelid` the bridge announced (`BSB002`), letters and digits only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
}

/// The wire-format PTR query for `_hue._tcp.local` (ID 0, one question, class IN).
#[must_use]
pub fn build_query() -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in SERVICE {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&TYPE_PTR.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet
}

/// A name as lowercase labels. Labels are kept apart because an instance label may contain dots.
type Name = Vec<String>;

fn be16(buf: &[u8], at: usize) -> Option<u16> {
    let bytes = buf.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Reads the (possibly compressed) name at `start`. Returns it and the offset after it in the
/// record (after the first pointer, if any). `None` for any malformed name.
fn read_name(buf: &[u8], start: usize) -> Option<(Name, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut after: Option<usize> = None;
    let mut hops = 0usize;
    let mut wire_len = 1usize;
    loop {
        let len = *buf.get(pos)?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    return Some((labels, after.unwrap_or(pos + 1)));
                }
                let len = usize::from(len);
                wire_len += len + 1;
                if wire_len > MAX_NAME_BYTES {
                    return None;
                }
                let label = buf.get(pos + 1..pos + 1 + len)?;
                labels.push(String::from_utf8_lossy(label).to_lowercase());
                pos += 1 + len;
            }
            0xc0 => {
                let low = *buf.get(pos + 1)?;
                hops += 1;
                if hops > MAX_POINTER_HOPS {
                    return None;
                }
                if after.is_none() {
                    after = Some(pos + 2);
                }
                let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
                if target >= buf.len() {
                    return None;
                }
                pos = target;
            }
            // 0x40 and 0x80 are reserved label types.
            _ => return None,
        }
    }
}

#[derive(Default)]
struct Records {
    /// Instance names the service PTR records point to.
    instances: BTreeSet<Name>,
    /// Instance name to SRV target host.
    srv: BTreeMap<Name, Name>,
    /// Instance name to TXT key/value pairs (keys lowercase).
    txt: BTreeMap<Name, BTreeMap<String, String>>,
    /// Host name to addresses.
    addrs: BTreeMap<Name, Vec<IpAddr>>,
}

fn is_service(name: &[String]) -> bool {
    name.len() == SERVICE.len() && name.iter().zip(SERVICE).all(|(a, b)| a == b)
}

fn is_instance(name: &[String]) -> bool {
    name.len() == SERVICE.len() + 1 && is_service(&name[1..])
}

fn read_txt(rdata: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut pos = 0usize;
    while let Some(&len) = rdata.get(pos) {
        let Some(entry) = rdata.get(pos + 1..pos + 1 + usize::from(len)) else {
            break;
        };
        pos += 1 + usize::from(len);
        let entry = String::from_utf8_lossy(entry);
        if let Some((key, value)) = entry.split_once('=') {
            if out.len() < 32 {
                out.insert(key.to_ascii_lowercase(), value.to_owned());
            }
        }
    }
    out
}

fn read_records(packet: &[u8]) -> Option<Records> {
    let questions = usize::from(be16(packet, 4)?);
    let records = usize::from(be16(packet, 6)?)
        .saturating_add(usize::from(be16(packet, 8)?))
        .saturating_add(usize::from(be16(packet, 10)?));
    // Responses only (QR bit set).
    if packet.get(2)? & 0x80 == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..questions.min(MAX_QUESTIONS) {
        let (_, next) = read_name(packet, pos)?;
        pos = next.checked_add(4)?;
    }
    let mut out = Records::default();
    for _ in 0..records.min(MAX_RECORDS) {
        let Some((owner, next)) = read_name(packet, pos) else {
            break;
        };
        let (Some(rtype), Some(rdlen)) = (be16(packet, next), be16(packet, next + 8)) else {
            break;
        };
        let start = next + 10;
        let Some(end) = start.checked_add(usize::from(rdlen)) else {
            break;
        };
        let Some(rdata) = packet.get(start..end) else {
            break;
        };
        pos = end;
        match rtype {
            TYPE_PTR if is_service(&owner) => {
                if let Some((target, _)) = read_name(packet, start) {
                    if is_instance(&target) {
                        out.instances.insert(target);
                    }
                }
            }
            TYPE_SRV if is_instance(&owner) => {
                // priority, weight, port, then the target name.
                if rdata.len() > 6 {
                    if let Some((target, _)) = read_name(packet, start + 6) {
                        out.srv.insert(owner, target);
                    }
                }
            }
            TYPE_TXT if is_instance(&owner) => {
                out.txt.insert(owner, read_txt(rdata));
            }
            TYPE_A => {
                if let Ok(octets) = <[u8; 4]>::try_from(rdata) {
                    let ip = IpAddr::V4(Ipv4Addr::from(octets));
                    out.addrs.entry(owner).or_default().push(ip);
                }
            }
            TYPE_AAAA => {
                if let Ok(octets) = <[u8; 16]>::try_from(rdata) {
                    let ip = IpAddr::V6(Ipv6Addr::from(octets));
                    out.addrs.entry(owner).or_default().push(ip);
                }
            }
            _ => {}
        }
    }
    Some(out)
}

fn clean_model_id(raw: &str) -> Option<String> {
    let id = raw.trim();
    (!id.is_empty() && id.len() <= MAX_MODEL_ID_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| id.to_owned())
}

/// The Hue bridges an mDNS response announces. `source` is the address the packet came from,
/// used only when the answer names no address of its own, and only if it is a LAN address.
/// Never panics, and never returns an address that fails [`is_lan_unicast_ip`].
#[must_use]
pub fn parse_response(packet: &[u8], source: Option<IpAddr>) -> Vec<DiscoveredBridge> {
    if packet.len() > MAX_PACKET_BYTES {
        return Vec::new();
    }
    let Some(records) = read_records(packet) else {
        return Vec::new();
    };
    let mut instances = records.instances.clone();
    instances.extend(records.srv.keys().cloned());
    instances.extend(records.txt.keys().cloned());

    let mut bridges = Vec::new();
    for instance in instances {
        let txt = records.txt.get(&instance);
        let bridge_id = txt
            .and_then(|txt| txt.get("bridgeid"))
            .and_then(|id| normalize_bridge_id(id))
            .or_else(|| instance.first().and_then(|label| normalize_bridge_id(label)));
        let Some(bridge_id) = bridge_id else {
            continue;
        };
        let announced = records
            .srv
            .get(&instance)
            .and_then(|host| records.addrs.get(host))
            .into_iter()
            .flatten()
            .copied()
            .filter(|ip| is_lan_unicast_ip(*ip));
        // IPv4 first: it is what bridges are usually reached by.
        let mut candidates: Vec<IpAddr> = announced.collect();
        candidates.sort_by_key(|ip| u8::from(ip.is_ipv6()));
        let ip = candidates
            .first()
            .copied()
            .or_else(|| source.filter(|ip| is_lan_unicast_ip(*ip)));
        let Some(ip) = ip else {
            continue;
        };
        let model_id = txt
            .and_then(|txt| txt.get("modelid"))
            .and_then(|id| clean_model_id(id));
        bridges.push(DiscoveredBridge {
            bridge_id,
            ip,
            model_id,
        });
    }
    bridges
}

/// Sends one `_hue._tcp.local` query and collects answers for `window` (at most 2 s). Bridges are
/// deduplicated by ID; at most [`MAX_BRIDGES`] are returned.
///
/// # Errors
/// If no UDP socket can be opened or the query cannot be sent.
pub async fn discover_bridges(window: Duration) -> std::io::Result<Vec<DiscoveredBridge>> {
    let window = window.min(Duration::from_secs(2));
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    socket.set_multicast_ttl_v4(255)?;
    socket.send_to(&build_query(), MDNS_V4).await?;

    let deadline = Instant::now() + window;
    let mut found: BTreeMap<String, DiscoveredBridge> = BTreeMap::new();
    let mut buf = vec![0u8; MAX_PACKET_BYTES];
    for _ in 0..MAX_PACKETS {
        let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await;
        let Ok(Ok((len, from))) = received else {
            if received.is_err() {
                break;
            }
            continue;
        };
        // Answers to a legacy query come from the mDNS port.
        if from.port() != MDNS_V4.port() {
            continue;
        }
        for bridge in parse_response(&buf[..len], Some(from.ip())) {
            if found.len() >= MAX_BRIDGES && !found.contains_key(&bridge.bridge_id) {
                break;
            }
            found.entry(bridge.bridge_id.clone()).or_insert(bridge);
        }
    }
    Ok(found.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(labels: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for label in labels {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn record(owner: &[u8], rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&0x8001u16.to_be_bytes());
        out.extend_from_slice(&120u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    fn txt(entries: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            out.push(entry.len() as u8);
            out.extend_from_slice(entry.as_bytes());
        }
        out
    }

    fn response(records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0, 0, 0x84, 0, 0, 0];
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        for record in records {
            out.extend_from_slice(record);
        }
        out
    }

    /// A typical bridge answer: PTR, SRV, TXT and A, with the given A address.
    fn bridge_answer(a: [u8; 4]) -> Vec<u8> {
        let instance = name(&["Hue Bridge - 1A2B3C", "_hue", "_tcp", "local"]);
        let host = name(&["001788fffe1a2b3c", "local"]);
        let mut srv = vec![0, 0, 0, 0, 1, 187];
        srv.extend_from_slice(&host);
        response(&[
            record(&name(&SERVICE), TYPE_PTR, &instance),
            record(&instance, TYPE_SRV, &srv),
            record(&instance, TYPE_TXT, &txt(&["bridgeid=001788FFFE1A2B3C", "modelid=BSB002"])),
            record(&host, TYPE_A, &a),
        ])
    }

    #[test]
    fn the_query_asks_for_hue_ptr_records() {
        let query = build_query();
        assert_eq!(&query[4..6], &[0, 1]);
        assert_eq!(read_name(&query, 12).expect("name").0, SERVICE.to_vec());
    }

    #[test]
    fn a_bridge_answer_yields_its_id_lan_address_and_model() {
        let bridges = parse_response(&bridge_answer([192, 168, 1, 50]), None);
        assert_eq!(
            bridges,
            vec![DiscoveredBridge {
                bridge_id: "001788fffe1a2b3c".to_owned(),
                ip: "192.168.1.50".parse().expect("ip"),
                model_id: Some("BSB002".to_owned()),
            }]
        );
    }

    #[test]
    fn non_lan_addresses_are_never_returned() {
        for a in [[127, 0, 0, 1], [8, 8, 8, 8], [169, 254, 169, 254], [100, 64, 0, 1], [0, 0, 0, 0]] {
            let packet = bridge_answer(a);
            assert!(parse_response(&packet, None).is_empty(), "{a:?}");
            // A non-LAN source address is not used as a fallback either.
            let loopback = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert!(parse_response(&packet, loopback).is_empty(), "{a:?}");
        }
        // A LAN source address stands in when the announced one is unusable.
        let lan: IpAddr = "10.0.0.7".parse().expect("ip");
        let bridges = parse_response(&bridge_answer([127, 0, 0, 1]), Some(lan));
        assert_eq!(bridges[0].ip, lan);
    }

    #[test]
    fn a_self_referencing_pointer_is_refused() {
        // The answer's owner name is a pointer to itself (offset 12): `0xC0 0x0C`.
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120, 0, 2, 0xc0, 0x0c]);
        assert!(read_name(&packet, 12).is_none());
        assert!(parse_response(&packet, None).is_empty());
    }

    #[test]
    fn pointer_chains_longer_than_the_hop_limit_are_refused() {
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        // A terminal empty name at offset 12, then a chain of pointers each to the previous one.
        packet.push(0);
        let mut previous = 12usize;
        for _ in 0..(MAX_POINTER_HOPS + 2) {
            let here = packet.len();
            packet.extend_from_slice(&[0xc0 | (previous >> 8) as u8, previous as u8]);
            previous = here;
        }
        // Exactly the limit is fine, one more is not.
        let within = 13 + 2 * (MAX_POINTER_HOPS - 1);
        assert!(read_name(&packet, within).is_some());
        assert!(read_name(&packet, within + 2).is_none());
    }

    #[test]
    fn truncated_and_overlong_names_are_refused() {
        // Label length runs past the end.
        assert!(read_name(&[5, b'a', b'b'], 0).is_none());
        // Pointer cut in half.
        assert!(read_name(&[0xc0], 0).is_none());
        // Pointer past the end.
        assert!(read_name(&[0xc0, 0x40], 0).is_none());
        // Reserved label types.
        assert!(read_name(&[0x40, 0], 0).is_none());
        assert!(read_name(&[0x80, 0], 0).is_none());
        // More than 255 bytes in total.
        let mut long = Vec::new();
        for _ in 0..5 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        long.push(0);
        assert!(read_name(&long, 0).is_none());
    }

    #[test]
    fn queries_and_garbage_yield_nothing() {
        assert!(parse_response(&build_query(), None).is_empty());
        assert!(parse_response(&[], None).is_empty());
        assert!(parse_response(&[0xff; 11], None).is_empty());
        assert!(parse_response(&vec![0u8; MAX_PACKET_BYTES + 1], None).is_empty());
    }

    /// Every truncation and every single-byte corruption of a valid answer parses without a
    /// panic, and whatever it yields is a LAN address with a valid ID.
    #[test]
    fn mutated_answers_never_panic_or_yield_non_lan_addresses() {
        let good = bridge_answer([192, 168, 1, 50]);
        let check = |packet: &[u8]| {
            for bridge in parse_response(packet, None) {
                assert!(is_lan_unicast_ip(bridge.ip));
                assert!(crate::lan_guard::valid_bridge_id(&bridge.bridge_id));
            }
        };
        for len in 0..good.len() {
            check(&good[..len]);
        }
        for at in 0..good.len() {
            for value in [0x00, 0x01, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xc0 | 0x0c, 0xff] {
                let mut packet = good.clone();
                packet[at] = value;
                check(&packet);
            }
        }
        // A deterministic pseudo-random walk over byte strings.
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let len = (seed % 160) as usize;
            let mut packet = Vec::with_capacity(len);
            let mut s = seed;
            for _ in 0..len {
                s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                packet.push((s >> 56) as u8);
            }
            if packet.len() > 2 {
                packet[2] |= 0x80;
            }
            check(&packet);
        }
    }

    #[test]
    fn bridge_id_falls_back_to_a_hex_instance_label_only() {
        let instance = name(&["001788FFFE00AA11", "_hue", "_tcp", "local"]);
        let host = name(&["bridge", "local"]);
        let mut srv = vec![0, 0, 0, 0, 1, 187];
        srv.extend_from_slice(&host);
        let packet = response(&[
            record(&name(&SERVICE), TYPE_PTR, &instance),
            record(&instance, TYPE_SRV, &srv),
            record(&host, TYPE_A, &[10, 0, 0, 9]),
        ]);
        let bridges = parse_response(&packet, None);
        assert_eq!(bridges.len(), 1);
        assert_eq!(bridges[0].bridge_id, "001788fffe00aa11");
        assert_eq!(bridges[0].model_id, None);

        // "Hue Bridge - 1A2B3C" without a TXT bridgeid is not a bridge ID.
        let instance = name(&["Hue Bridge - 1A2B3C", "_hue", "_tcp", "local"]);
        let packet = response(&[record(&name(&SERVICE), TYPE_PTR, &instance)]);
        assert!(parse_response(&packet, Some("10.0.0.9".parse().expect("ip"))).is_empty());
    }
}
