use std::{
    collections::{hash_map::Entry, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
};

use tokio::sync::mpsc;

use crate::limits::{ConnectionGuard, RoomGuard};

/// Frames queued per direction. A full queue stops reading from the sender's socket, so a slow
/// receiver costs the relay at most this many frames of memory.
const QUEUE_FRAMES: usize = 4;

/// A blinded room id in its 43-character base64url form. The relay attaches no meaning to it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RoomKey([u8; 43]);

impl RoomKey {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let bytes: [u8; 43] = s.as_bytes().try_into().ok()?;
        bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            .then_some(Self(bytes))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Role {
    Daemon,
    Client,
}

pub(crate) enum JoinError {
    NoSuchRoom,
    Occupied,
    TooManyRooms,
}

type Frame = Vec<u8>;

/// One side's place in a room. Dropping it closes both queues, which is how the other side learns
/// that this one left.
pub(crate) struct Seat {
    pub(crate) outgoing: mpsc::Sender<Frame>,
    joined: Arc<AtomicBool>,
    _room: Option<OpenRoom>,
}

impl Seat {
    /// Whether a client has taken its seat. Until then there is nobody to send to.
    pub(crate) fn has_peer(&self) -> bool {
        self.joined.load(Ordering::SeqCst)
    }
}

/// A seat and the frames arriving at it.
pub(crate) type Place = (Seat, mpsc::Receiver<Frame>);

/// Open rooms, each holding the client's place until someone takes it.
#[derive(Clone, Default)]
pub(crate) struct Rooms(Arc<Mutex<HashMap<RoomKey, Option<Place>>>>);

impl Rooms {
    fn lock(&self) -> MutexGuard<'_, HashMap<RoomKey, Option<Place>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }

    pub(crate) fn join(
        &self,
        key: RoomKey,
        role: Role,
        connection: &Arc<ConnectionGuard>,
    ) -> Result<Place, JoinError> {
        let mut rooms = self.lock();
        match (role, rooms.entry(key)) {
            (Role::Client, Entry::Vacant(_)) => Err(JoinError::NoSuchRoom),
            (Role::Client, Entry::Occupied(mut room)) => {
                let place = room.get_mut().take().ok_or(JoinError::Occupied)?;
                place.0.joined.store(true, Ordering::SeqCst);
                Ok(place)
            }
            (Role::Daemon, Entry::Occupied(_)) => Err(JoinError::Occupied),
            (Role::Daemon, Entry::Vacant(room)) => {
                let permit = connection.open_room().ok_or(JoinError::TooManyRooms)?;
                let (to_client, from_daemon) = mpsc::channel(QUEUE_FRAMES);
                let (to_daemon, from_client) = mpsc::channel(QUEUE_FRAMES);
                let joined = Arc::new(AtomicBool::new(false));
                let client = Seat {
                    outgoing: to_daemon,
                    joined: joined.clone(),
                    _room: None,
                };
                room.insert(Some((client, from_daemon)));
                let daemon = Seat {
                    outgoing: to_client,
                    joined,
                    _room: Some(OpenRoom {
                        rooms: self.clone(),
                        key,
                        _permit: permit,
                    }),
                };
                Ok((daemon, from_client))
            }
        }
    }
}

/// Owned by the daemon's seat: the room exists exactly as long as that seat does.
struct OpenRoom {
    rooms: Rooms,
    key: RoomKey,
    _permit: RoomGuard,
}

impl Drop for OpenRoom {
    fn drop(&mut self) {
        // Bound to a name so that an unclaimed place is dropped after the lock is released.
        let _unclaimed = self.rooms.lock().remove(&self.key);
    }
}
