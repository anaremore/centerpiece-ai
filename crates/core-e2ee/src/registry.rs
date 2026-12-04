use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
};

use crate::{DeviceId, Error, IdentityPublicKey, Result, RoomId, RoutingSecret};

/// Persistable state of one paired device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: DeviceId,
    pub device_pk: IdentityPublicKey,
    /// `None` once revoked: the device's rooms can no longer be derived.
    pub routing_secret: Option<RoutingSecret>,
    pub paired_at: u64,
    pub revoked_at: Option<u64>,
}

struct Entry {
    record: DeviceRecord,
    live: Vec<Weak<TokenState>>,
}

/// The daemon's authority on which devices may connect.
///
/// Handshakes consult it under `&mut`, so a device is either refused or its session is already
/// tracked when a later [`revoke`](Self::revoke) runs. Revoked entries are kept as tombstones, so
/// a revoked key can never be paired again.
#[derive(Default)]
pub struct DeviceRegistry {
    devices: BTreeMap<DeviceId, Entry>,
    generation: u64,
}

impl DeviceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores persisted records. Fails on duplicates, on ids that do not match their key, and on
    /// records that are neither cleanly active nor cleanly revoked.
    pub fn from_records(records: impl IntoIterator<Item = DeviceRecord>) -> Result<Self> {
        let mut registry = Self::new();
        for record in records {
            let id = record.device_id;
            let consistent = id == DeviceId::from(&record.device_pk)
                && record.routing_secret.is_some() == record.revoked_at.is_none();
            let entry = Entry {
                record,
                live: Vec::new(),
            };
            if !consistent || registry.devices.insert(id, entry).is_some() {
                return Err(Error::InvalidDeviceRecord);
            }
        }
        Ok(registry)
    }

    pub fn records(&self) -> impl Iterator<Item = &DeviceRecord> {
        self.devices.values().map(|entry| &entry.record)
    }

    pub fn get(&self, id: &DeviceId) -> Option<&DeviceRecord> {
        self.devices.get(id).map(|entry| &entry.record)
    }

    /// Rooms in which the daemon should currently be waiting, for every active device.
    pub fn listen_rooms(&self, now: u64) -> Vec<(DeviceId, [RoomId; 2])> {
        self.records()
            .filter_map(|r| Some((r.device_id, r.routing_secret.as_ref()?.rooms(now))))
            .collect()
    }

    /// Revokes a device and aborts its live sessions. Returns `false` if it was already revoked.
    pub fn revoke(&mut self, id: &DeviceId, now: u64) -> Result<bool> {
        let entry = self.devices.get_mut(id).ok_or(Error::UnknownDevice)?;
        Ok(entry.revoke(now))
    }

    /// Panic button: revokes every device and cancels every pairing offer and unfinished pairing.
    /// Returns how many devices were active.
    pub fn revoke_all(&mut self, now: u64) -> usize {
        self.generation += 1;
        self.devices
            .values_mut()
            .map(|entry| entry.revoke(now))
            .filter(|revoked| *revoked)
            .count()
    }

    /// Counts calls to [`revoke_all`](Self::revoke_all). Offers are valid only in the generation
    /// they were issued in, and only for this registry instance: after a restart, issue new ones.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The active device that currently owns a room.
    pub(crate) fn room_owner(&self, room: &RoomId, now: u64) -> Option<(DeviceId, &RoutingSecret)> {
        self.records().find_map(|record| {
            let secret = record.routing_secret.as_ref()?;
            secret
                .rooms(now)
                .contains(room)
                .then_some((record.device_id, secret))
        })
    }

    pub(crate) fn register(
        &mut self,
        device_pk: IdentityPublicKey,
        routing_secret: RoutingSecret,
        now: u64,
    ) -> Result<()> {
        let device_id = DeviceId::from(&device_pk);
        match self.devices.get(&device_id) {
            Some(entry) if entry.record.revoked_at.is_some() => Err(Error::DeviceRevoked),
            Some(_) => Err(Error::DeviceAlreadyPaired),
            None => {
                let record = DeviceRecord {
                    device_id,
                    device_pk,
                    routing_secret: Some(routing_secret),
                    paired_at: now,
                    revoked_at: None,
                };
                self.devices.insert(
                    device_id,
                    Entry {
                        record,
                        live: Vec::new(),
                    },
                );
                Ok(())
            }
        }
    }

    /// Checks that a device may connect and starts tracking its new session.
    pub(crate) fn authorize(&mut self, device_pk: &IdentityPublicKey) -> Result<RevocationToken> {
        let device_id = DeviceId::from(device_pk);
        let entry = self
            .devices
            .get_mut(&device_id)
            .filter(|entry| entry.record.device_pk == *device_pk)
            .ok_or(Error::UnknownDevice)?;
        if entry.record.revoked_at.is_some() {
            return Err(Error::DeviceRevoked);
        }
        let state = Arc::new(TokenState::default());
        entry.live.retain(|token| token.strong_count() > 0);
        entry.live.push(Arc::downgrade(&state));
        Ok(RevocationToken { device_id, state })
    }
}

impl Entry {
    fn revoke(&mut self, now: u64) -> bool {
        if self.record.revoked_at.is_some() {
            return false;
        }
        self.record.revoked_at = Some(now);
        self.record.routing_secret = None;
        for token in self.live.drain(..).filter_map(|weak| weak.upgrade()) {
            token.fire();
        }
        true
    }
}

#[derive(Default)]
struct TokenState(Mutex<TokenInner>);

#[derive(Default)]
struct TokenInner {
    revoked: bool,
    wakers: Vec<Waker>,
}

impl TokenState {
    fn lock(&self) -> MutexGuard<'_, TokenInner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn fire(&self) {
        let wakers = {
            let mut inner = self.lock();
            inner.revoked = true;
            std::mem::take(&mut inner.wakers)
        };
        wakers.into_iter().for_each(Waker::wake);
    }
}

/// Ties one live session to its device's revocation.
///
/// [`crate::Session`] refuses all work once this fires. Connection tasks should also select on
/// [`revoked`](Self::revoked) so that an idle connection is dropped at once.
#[derive(Clone)]
pub struct RevocationToken {
    device_id: DeviceId,
    state: Arc<TokenState>,
}

impl RevocationToken {
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn is_revoked(&self) -> bool {
        self.state.lock().revoked
    }

    /// Resolves when the device is revoked. Works on any executor.
    pub fn revoked(&self) -> Revoked {
        Revoked(self.clone())
    }
}

/// Future returned by [`RevocationToken::revoked`].
pub struct Revoked(RevocationToken);

impl Future for Revoked {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut inner = self.0.state.lock();
        if inner.revoked {
            return Poll::Ready(());
        }
        if !inner.wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
            inner.wakers.push(cx.waker().clone());
        }
        Poll::Pending
    }
}
