//! Public-address guards against server-side request forgery (Issue #13a).
//!
//! Sources the web app adds (vault connectors) may only reach public internet hosts: a URL or IMAP
//! host typed into a form must never make this machine talk to itself, its LAN or a cloud metadata
//! endpoint. Literal addresses and `localhost` names are refused when a source is configured, and
//! names are checked again when they are resolved, at every connection, so that a name that later
//! resolves to a private address (DNS rebinding) is not connected to either.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use url::Host;

/// Whether `ip` is a public unicast address: not loopback, private (RFC 1918), shared (RFC 6598),
/// link-local (including the `169.254.169.254` metadata address), unique-local, documentation,
/// benchmarking, multicast, broadcast, reserved or unspecified.
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let first = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (first & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (first & 0xffc0) == 0xfec0 // site-local fec0::/10
                || first == 0x2001 && ip.segments()[1] == 0x0db8 // documentation
                || first == 0x0064 && ip.segments()[1] == 0xff9b // NAT64 of IPv4
                || first == 0x2002 // 6to4, which embeds IPv4
                || ip.segments()[..6] == [0; 6]) // IPv4-compatible ::a.b.c.d
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b)) // shared 100.64.0.0/10
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || a >= 240) // reserved
}

/// The host is not `localhost` (or a name under it), not empty, and not a non-public IP literal.
/// A name passes; what it resolves to is checked when connecting.
#[must_use]
pub fn is_public_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => is_public_name(domain),
        Host::Ipv4(ip) => is_public_v4(*ip),
        Host::Ipv6(ip) => is_public_ip(IpAddr::V6(*ip)),
    }
}

/// Like [`is_public_host`], for a bare host string as typed for IMAP (`imap.gmail.com`,
/// `203.0.113.5`, `[2001:db8::1]`).
#[must_use]
pub fn is_public_host_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    match unbracketed.parse::<IpAddr>() {
        Ok(ip) => is_public_ip(ip),
        Err(_) => is_public_name(unbracketed),
    }
}

fn is_public_name(domain: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    !(domain.is_empty()
        || domain == "localhost"
        || domain.ends_with(".localhost")
        // A name that is a number (`2130706433`, `0x7f.1`) may be read as an address by a resolver.
        || domain.parse::<IpAddr>().is_ok()
        || domain
            .split('.')
            .next_back()
            .is_some_and(|label| {
                label.chars().all(|c| c.is_ascii_digit()) || label.starts_with("0x")
            }))
}

/// Resolves `host` like the system does and keeps only public addresses. A name with none fails.
pub async fn resolve_public(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await?
        .filter(|addr| is_public_ip(addr.ip()))
        .collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "no public address",
        ));
    }
    Ok(addrs)
}

/// A `reqwest` resolver that drops every address that is not public. A name with no public address
/// fails to resolve.
pub struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolve_public(&host, 0).await?;
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// [`PublicOnlyResolver`] restricted to a fixed list of host names: any other name fails before
/// a DNS query is made, so a client built with it can only ever connect to those hosts (Issue
/// #26a pins Spotify to `accounts.spotify.com` and `api.spotify.com`).
#[derive(Debug, Clone, Copy)]
pub struct PinnedPublicResolver {
    allowed: &'static [&'static str],
}

impl PinnedPublicResolver {
    #[must_use]
    pub const fn new(allowed: &'static [&'static str]) -> Self {
        Self { allowed }
    }

    /// Whether `host` (case-insensitive, without a trailing dot) is on the list.
    #[must_use]
    pub fn allows(&self, host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        self.allowed.iter().any(|allowed| allowed.eq_ignore_ascii_case(host))
    }
}

impl reqwest::dns::Resolve for PinnedPublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let allowed = self.allows(&host);
        Box::pin(async move {
            if !allowed {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "host is not pinned",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs = resolve_public(&host, 0).await?;
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_special_addresses_are_not_public() {
        for ip in [
            "127.0.0.1",
            "127.8.9.10",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fd00::1",
            "fe80::1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
        ] {
            assert!(!is_public_ip(ip.parse().expect("ip")), "{ip}");
            assert!(!is_public_host_str(ip), "{ip}");
        }
        assert!(is_public_ip("8.8.8.8".parse().expect("ip")));
        assert!(is_public_ip("2606:4700::1111".parse().expect("ip")));
    }

    #[test]
    fn local_names_are_not_public() {
        for host in [
            "localhost",
            "LOCALHOST.",
            "mail.localhost",
            "[::1]",
            "",
            " ",
            "2130706433",
            "0x7f.1",
            "127.1",
        ] {
            assert!(!is_public_host_str(host), "{host:?}");
        }
        assert!(is_public_host_str("imap.gmail.com"));
        assert!(is_public_host_str("imap.mail.me.com"));
        assert!(is_public_host_str("93.184.216.34"));
    }

    /// Names that resolve only to private addresses are not connected to.
    #[tokio::test]
    async fn resolution_drops_non_public_addresses() {
        use reqwest::dns::Resolve;
        assert!(resolve_public("localhost", 993).await.is_err());
        assert!(resolve_public("127.0.0.1", 993).await.is_err());
        let name: reqwest::dns::Name = "localhost".parse().expect("name");
        assert!(PublicOnlyResolver.resolve(name).await.is_err());
    }

    /// Issue #26a: a pinned resolver refuses every other name before any DNS query, including
    /// look-alikes and the loopback names a public-only resolver would also refuse.
    #[tokio::test]
    async fn pinned_resolver_refuses_names_off_its_list() {
        use reqwest::dns::Resolve;
        const HOSTS: &[&str] = &["accounts.spotify.com", "api.spotify.com"];
        let pinned = PinnedPublicResolver::new(HOSTS);
        assert!(pinned.allows("accounts.spotify.com"));
        assert!(pinned.allows("API.Spotify.com."));
        for host in [
            "evil.example",
            "accounts.spotify.com.evil.example",
            "evilaccounts.spotify.com",
            "spotify.com",
            "localhost",
            "127.0.0.1",
        ] {
            assert!(!pinned.allows(host), "{host}");
            let name: reqwest::dns::Name = host.parse().expect("name");
            assert!(pinned.resolve(name).await.is_err(), "{host}");
        }
    }
}
