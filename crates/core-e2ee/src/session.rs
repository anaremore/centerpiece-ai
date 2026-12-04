use core::fmt;

use crate::{
    crypto::{self, Secret},
    Error, Result, RevocationToken, FRAME_HEADER_LEN, MAX_FRAME_LEN, MAX_PLAINTEXT_LEN,
    PROTOCOL_VERSION, REKEY_AFTER_FRAMES, REKEY_AFTER_SECS, SUITE_ID,
};

const FRAME_DATA: u8 = 0x10;
const FRAME_CLOSE: u8 = 0x11;
/// Set on the first frame that is encrypted under the sender's next key.
const FLAG_REKEY: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    ClientToDaemon = 1,
    DaemonToClient = 2,
}

/// Result of opening a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Data(Vec<u8>),
    /// The peer has finished sending. Nothing after this frame is accepted.
    Close,
}

/// State of one direction: its key, and its position in the stream.
struct Channel {
    direction: Direction,
    key: Secret,
    next_seq: u64,
    frames_under_key: u32,
    key_since: u64,
    closed: bool,
}

impl Channel {
    fn new(direction: Direction, key: Secret, now: u64) -> Self {
        Self {
            direction,
            key,
            next_seq: 0,
            frames_under_key: 0,
            key_since: now,
            closed: false,
        }
    }

    /// One-way ratchet: the old key is wiped and cannot be recomputed from the new one.
    fn ratchet(&mut self) {
        self.key = crypto::expand(&self.key, &[b"core-e2ee/v1 rekey"]);
        self.frames_under_key = 0;
    }

    /// `version || suite_id || session_id || direction || seq || frame_type`: both the wire header
    /// and the AEAD associated data.
    fn header(&self, session_id: &[u8; 16], frame_type: u8) -> [u8; FRAME_HEADER_LEN] {
        let mut header = [0u8; FRAME_HEADER_LEN];
        header[0] = PROTOCOL_VERSION;
        header[1] = SUITE_ID;
        header[2..18].copy_from_slice(session_id);
        header[18] = self.direction as u8;
        header[19..27].copy_from_slice(&self.next_seq.to_be_bytes());
        header[27] = frame_type;
        header
    }

    fn advance(&mut self) {
        self.next_seq += 1;
        self.frames_under_key += 1;
    }
}

/// An established, mutually authenticated connection.
///
/// Fails closed: the first frame that is not exactly the next expected one wipes the keys, and
/// every later call fails. The transport must then be dropped.
pub struct Session {
    id: [u8; 16],
    send: Channel,
    recv: Channel,
    aborted: Option<Error>,
    revocation: Option<RevocationToken>,
}

impl Session {
    pub(crate) fn new(
        sends: Direction,
        traffic_secret: &[u8; 32],
        revocation: Option<RevocationToken>,
        now: u64,
    ) -> Self {
        let key = |label: &[u8]| crypto::expand(traffic_secret, &[b"core-e2ee/v1 ", label]);
        let c2d = Channel::new(Direction::ClientToDaemon, key(b"k_c2d"), now);
        let d2c = Channel::new(Direction::DaemonToClient, key(b"k_d2c"), now);
        let (send, recv) = match sends {
            Direction::ClientToDaemon => (c2d, d2c),
            Direction::DaemonToClient => (d2c, c2d),
        };
        let mut id = [0u8; 16];
        id.copy_from_slice(&key(b"session id")[..16]);
        Self {
            id,
            send,
            recv,
            aborted: None,
            revocation,
        }
    }

    /// Public identifier, equal on both sides and unique per connection.
    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    /// Present on the daemon side; fires when the peer device is revoked.
    pub fn revocation(&self) -> Option<&RevocationToken> {
        self.revocation.as_ref()
    }

    /// Encrypts one message into one frame.
    pub fn seal(&mut self, plaintext: &[u8], now: u64) -> Result<Vec<u8>> {
        self.seal_frame(FRAME_DATA, plaintext, now)
    }

    /// Produces the authenticated end-of-stream frame. The peer's stream stays readable until its
    /// own close arrives.
    pub fn close(&mut self, now: u64) -> Result<Vec<u8>> {
        let frame = self.seal_frame(FRAME_CLOSE, &[], now)?;
        self.send.closed = true;
        Ok(frame)
    }

    fn seal_frame(&mut self, kind: u8, plaintext: &[u8], now: u64) -> Result<Vec<u8>> {
        self.ensure_live()?;
        if self.send.closed {
            return Err(Error::SessionClosed);
        }
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::MessageTooLarge);
        }
        if self.send.next_seq == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        let mut frame_type = kind;
        if self.send.frames_under_key >= REKEY_AFTER_FRAMES
            || now.saturating_sub(self.send.key_since) >= REKEY_AFTER_SECS
        {
            self.send.ratchet();
            self.send.key_since = now;
            frame_type |= FLAG_REKEY;
        }
        let header = self.send.header(&self.id, frame_type);
        let mut frame = header.to_vec();
        frame.extend(crypto::seal(
            &self.send.key,
            self.send.next_seq,
            &header,
            plaintext,
        ));
        self.send.advance();
        Ok(frame)
    }

    /// Authenticates and decrypts the next frame from the peer.
    pub fn open(&mut self, frame: &[u8]) -> Result<Event> {
        self.ensure_live()?;
        self.open_frame(frame).map_err(|error| self.abort(error))
    }

    fn open_frame(&mut self, frame: &[u8]) -> Result<Event> {
        if self.recv.closed {
            return Err(Error::UnexpectedFrame);
        }
        if frame.len() < FRAME_HEADER_LEN + crypto::TAG_LEN || frame.len() > MAX_FRAME_LEN {
            return Err(Error::Malformed);
        }
        if frame[..2] != [PROTOCOL_VERSION, SUITE_ID] {
            return Err(Error::UnsupportedVersion);
        }
        let (header, ciphertext) = frame.split_at(FRAME_HEADER_LEN);
        let frame_type = header[FRAME_HEADER_LEN - 1];
        let kind = frame_type & !FLAG_REKEY;
        if kind != FRAME_DATA && kind != FRAME_CLOSE {
            return Err(Error::Malformed);
        }
        // The expected header is rebuilt from our own state; the wire copy only has to match it.
        let expected = self.recv.header(&self.id, frame_type);
        if header != expected || self.recv.next_seq == u64::MAX {
            return Err(Error::UnexpectedFrame);
        }
        if frame_type & FLAG_REKEY != 0 {
            // Acting on an unauthenticated flag is safe: if it was forged, decryption fails and the
            // session is aborted anyway.
            self.recv.ratchet();
        } else if self.recv.frames_under_key >= REKEY_AFTER_FRAMES {
            return Err(Error::RekeyRequired);
        }
        let plaintext = crypto::open(&self.recv.key, self.recv.next_seq, &expected, ciphertext)?;
        self.recv.advance();
        if kind == FRAME_DATA {
            return Ok(Event::Data(plaintext));
        }
        if !plaintext.is_empty() {
            return Err(Error::Malformed);
        }
        self.recv.closed = true;
        Ok(Event::Close)
    }

    /// Must be called when the transport ends. Succeeds only if the peer's authenticated close was
    /// received, so the relay cannot pass off a truncated stream as a complete one.
    pub fn on_transport_eof(&mut self) -> Result<()> {
        self.ensure_live()?;
        if self.recv.closed {
            Ok(())
        } else {
            Err(self.abort(Error::Truncated))
        }
    }

    /// The error that ended the session, if any.
    pub fn abort_reason(&self) -> Option<Error> {
        self.aborted
    }

    fn ensure_live(&mut self) -> Result<()> {
        if self.aborted.is_some() {
            return Err(Error::SessionAborted);
        }
        if self
            .revocation
            .as_ref()
            .is_some_and(RevocationToken::is_revoked)
        {
            return Err(self.abort(Error::DeviceRevoked));
        }
        Ok(())
    }

    fn abort(&mut self, reason: Error) -> Error {
        self.aborted = Some(reason);
        self.send.key = Secret::default();
        self.recv.key = Secret::default();
        reason
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("sends", &self.send.direction)
            .field("aborted", &self.aborted)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    fn pair() -> (Session, Session) {
        let secret = [7u8; 32];
        (
            Session::new(Direction::ClientToDaemon, &secret, None, T0),
            Session::new(Direction::DaemonToClient, &secret, None, T0),
        )
    }

    #[test]
    fn header_is_the_specified_associated_data() {
        let (mut client, _) = pair();
        client.seal(b"", T0).unwrap();
        let frame = client.seal(b"", T0).unwrap();
        let mut expected = vec![1, 1];
        expected.extend(client.id());
        expected.push(1);
        expected.extend(1u64.to_be_bytes());
        expected.push(FRAME_DATA);
        assert_eq!(&frame[..FRAME_HEADER_LEN], expected);
    }

    /// Both directions count from zero, so a shared key would also mean reused nonces.
    #[test]
    fn directions_never_share_a_key() {
        let (client, daemon) = pair();
        assert!(client.send.key != client.recv.key);
        assert!(client.send.key == daemon.recv.key);
        assert!(client.recv.key == daemon.send.key);
    }

    #[test]
    fn rekeys_after_the_frame_limit() {
        let (mut client, mut daemon) = pair();
        let first_key = client.send.key.clone();
        for _ in 0..REKEY_AFTER_FRAMES {
            let frame = client.seal(b"x", T0).unwrap();
            assert_eq!(frame[27], FRAME_DATA);
            daemon.open(&frame).unwrap();
        }
        assert!(client.send.key == first_key);
        let frame = client.seal(b"next key", T0).unwrap();
        assert_eq!(frame[27], FRAME_DATA | FLAG_REKEY);
        assert!(client.send.key != first_key);
        assert_eq!(daemon.open(&frame), Ok(Event::Data(b"next key".to_vec())));
        assert!(daemon.recv.key == client.send.key);
        // The other direction has its own schedule.
        assert_eq!(daemon.seal(b"", T0).unwrap()[27], FRAME_DATA);
    }

    #[test]
    fn rekeys_after_the_time_limit_before_sending() {
        let (mut client, mut daemon) = pair();
        let frame = client.seal(b"", T0 + REKEY_AFTER_SECS - 1).unwrap();
        assert_eq!(frame[27], FRAME_DATA);
        daemon.open(&frame).unwrap();
        let close = client.close(T0 + REKEY_AFTER_SECS).unwrap();
        assert_eq!(close[27], FRAME_CLOSE | FLAG_REKEY);
        assert_eq!(daemon.open(&close), Ok(Event::Close));
        assert_eq!(daemon.on_transport_eof(), Ok(()));
    }

    #[test]
    fn receiver_enforces_the_frame_limit() {
        let (mut client, mut daemon) = pair();
        daemon.recv.frames_under_key = REKEY_AFTER_FRAMES;
        let frame = client.seal(b"", T0).unwrap();
        assert_eq!(daemon.open(&frame), Err(Error::RekeyRequired));
    }

    #[test]
    fn forged_rekey_flag_is_rejected() {
        let (mut client, mut daemon) = pair();
        let mut frame = client.seal(b"", T0).unwrap();
        frame[27] |= FLAG_REKEY;
        assert_eq!(daemon.open(&frame), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn sequence_never_wraps() {
        let (mut client, _) = pair();
        client.send.next_seq = u64::MAX - 1;
        client.seal(b"", T0).unwrap();
        assert_eq!(client.seal(b"", T0), Err(Error::SequenceExhausted));
    }

    #[test]
    fn abort_wipes_keys() {
        let (_, mut daemon) = pair();
        assert_eq!(daemon.on_transport_eof(), Err(Error::Truncated));
        assert_eq!(*daemon.send.key, [0; 32]);
        assert_eq!(*daemon.recv.key, [0; 32]);
        assert_eq!(daemon.seal(b"", T0), Err(Error::SessionAborted));
        assert_eq!(daemon.abort_reason(), Some(Error::Truncated));
    }
}
