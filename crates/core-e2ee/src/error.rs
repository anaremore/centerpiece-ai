/// Everything that can go wrong. No variant carries secret or attacker-controlled data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid pairing URL: {0}")]
    InvalidPairingUrl(&'static str),
    #[error("a pairing code looks like 4821-739204")]
    InvalidPairingCode,
    #[error("invalid encoding")]
    InvalidEncoding,
    #[error("malformed or unexpected message")]
    Malformed,
    #[error("unsupported protocol version or suite")]
    UnsupportedVersion,
    /// Wrong key, wrong code, wrong identity or tampered bytes. Deliberately not more specific.
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("pairing offer expired")]
    PairingExpired,
    #[error("pairing offer already used")]
    PairingConsumed,
    /// `revoke_all` ran after the offer was issued.
    #[error("pairing was cancelled")]
    PairingCancelled,
    #[error("no active device or offer uses this room")]
    UnknownRoom,
    #[error("device is not paired")]
    UnknownDevice,
    #[error("device key is already registered")]
    DeviceAlreadyPaired,
    #[error("device has been revoked")]
    DeviceRevoked,
    #[error("inconsistent device record")]
    InvalidDeviceRecord,
    #[error("frame is out of order, replayed, reflected or from another session")]
    UnexpectedFrame,
    #[error("peer exceeded the per-key frame limit")]
    RekeyRequired,
    #[error("message exceeds the maximum frame size")]
    MessageTooLarge,
    #[error("sequence numbers exhausted")]
    SequenceExhausted,
    #[error("this side already closed the session")]
    SessionClosed,
    #[error("session was aborted by an earlier error")]
    SessionAborted,
    #[error("transport ended without an authenticated close")]
    Truncated,
}

pub type Result<T> = core::result::Result<T, Error>;
