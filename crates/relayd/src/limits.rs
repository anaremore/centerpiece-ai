use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use crate::RelayConfig;

/// Charged on top of each message's payload, so floods of tiny messages are limited too.
const MESSAGE_OVERHEAD: usize = 64;
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);

/// Connection, room and bandwidth accounting per client address.
pub(crate) struct IpLimits {
    max_connections: usize,
    max_rooms: usize,
    rate: f64,
    burst: f64,
    state: Mutex<State>,
}

struct State {
    usage: HashMap<IpAddr, Usage>,
    last_sweep: Instant,
}

struct Usage {
    connections: usize,
    rooms: usize,
    /// Bytes that may still be sent right away. Negative while a sender is being slowed down.
    allowance: f64,
    updated: Instant,
}

impl Usage {
    fn refill(&mut self, rate: f64, burst: f64) {
        let now = Instant::now();
        let earned = now.duration_since(self.updated).as_secs_f64() * rate;
        self.allowance = (self.allowance + earned).min(burst);
        self.updated = now;
    }
}

impl IpLimits {
    pub(crate) fn new(config: &RelayConfig) -> Arc<Self> {
        Arc::new(Self {
            max_connections: config.max_connections_per_ip,
            max_rooms: config.max_rooms_per_ip,
            rate: f64::from(config.bytes_per_sec_per_ip.max(1)),
            burst: f64::from(config.burst_bytes_per_ip),
            state: Mutex::new(State {
                usage: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a new connection, or returns `None` if the address has too many.
    pub(crate) fn connect(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        let ip = accounting_key(ip);
        let mut state = self.lock();
        if state.last_sweep.elapsed() >= SWEEP_INTERVAL {
            state.last_sweep = Instant::now();
            // Entries outlive their connections until the allowance has refilled; otherwise
            // reconnecting would reset the bandwidth limit.
            state.usage.retain(|_, usage| {
                usage.refill(self.rate, self.burst);
                usage.connections > 0 || usage.allowance < self.burst
            });
        }
        let usage = state.usage.entry(ip).or_insert_with(|| Usage {
            connections: 0,
            rooms: 0,
            allowance: self.burst,
            updated: Instant::now(),
        });
        if usage.connections >= self.max_connections {
            return None;
        }
        usage.connections += 1;
        Some(ConnectionGuard {
            limits: self.clone(),
            ip,
        })
    }

    fn with_usage<T>(&self, ip: IpAddr, f: impl FnOnce(&mut Usage) -> T) -> T {
        let mut state = self.lock();
        f(state
            .usage
            .get_mut(&ip)
            .expect("entries are kept while a guard for them exists"))
    }
}

/// An IPv6 subscriber controls at least a /64, so that is what gets counted.
fn accounting_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
        v4 => v4,
    }
}

/// One counted connection.
pub(crate) struct ConnectionGuard {
    limits: Arc<IpLimits>,
    ip: IpAddr,
}

impl ConnectionGuard {
    /// Records an inbound message and returns how long to wait before reading the next one.
    pub(crate) fn charge(&self, payload_len: usize) -> Duration {
        let (rate, burst) = (self.limits.rate, self.limits.burst);
        self.limits.with_usage(self.ip, |usage| {
            usage.refill(rate, burst);
            usage.allowance -= (payload_len + MESSAGE_OVERHEAD) as f64;
            Duration::from_secs_f64((-usage.allowance / rate).max(0.0))
        })
    }

    pub(crate) fn open_room(self: &Arc<Self>) -> Option<RoomGuard> {
        self.limits.with_usage(self.ip, |usage| {
            if usage.rooms >= self.limits.max_rooms {
                return None;
            }
            usage.rooms += 1;
            Some(RoomGuard(self.clone()))
        })
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limits
            .with_usage(self.ip, |usage| usage.connections -= 1);
    }
}

/// One counted room. Keeps its connection counted as well.
pub(crate) struct RoomGuard(Arc<ConnectionGuard>);

impl Drop for RoomGuard {
    fn drop(&mut self) {
        self.0
            .limits
            .with_usage(self.0.ip, |usage| usage.rooms -= 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Arc<IpLimits> {
        IpLimits::new(&RelayConfig {
            max_connections_per_ip: 2,
            bytes_per_sec_per_ip: 1000,
            burst_bytes_per_ip: 1000,
            ..RelayConfig::default()
        })
    }

    #[test]
    fn ipv6_addresses_share_a_budget_per_64() {
        let limits = limits();
        let _a = limits.connect("2001:db8::1".parse().unwrap()).unwrap();
        let _b = limits.connect("2001:db8::ffff:2".parse().unwrap()).unwrap();
        assert!(limits.connect("2001:db8::3".parse().unwrap()).is_none());
        assert!(limits.connect("2001:db8:0:1::3".parse().unwrap()).is_some());
    }

    #[test]
    fn mapped_ipv4_is_the_same_client() {
        let limits = limits();
        let _a = limits.connect("192.0.2.1".parse().unwrap()).unwrap();
        let _b = limits.connect("::ffff:192.0.2.1".parse().unwrap()).unwrap();
        assert!(limits.connect("192.0.2.1".parse().unwrap()).is_none());
    }

    #[test]
    fn reconnecting_does_not_reset_the_bandwidth_budget() {
        let limits = limits();
        let ip = "192.0.2.1".parse().unwrap();
        let first = limits.connect(ip).unwrap();
        assert!(first.charge(1000 + 5000) > Duration::from_secs(4));
        drop(first);
        limits.lock().last_sweep -= SWEEP_INTERVAL;
        assert!(limits.connect(ip).unwrap().charge(0) > Duration::from_secs(4));
    }
}
