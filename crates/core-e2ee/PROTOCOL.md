# `core-e2ee` protocol, version 1

This is the wire-level specification behind `docs/ARCHITECTURE.md` §3.2. The test
`wire_format_is_frozen` pins it: if that test fails, the change needs a new `protocol_version`.

Conventions: integers are big-endian, `||` is concatenation, `HKDF` is HKDF-SHA256, `AEAD` is
ChaCha20-Poly1305 with nonce `00000000 || u64`. Base64 is unpadded base64url. Times are unix seconds.

## 1. Threat model

The relay and the network are fully malicious: they can read, drop, inject, modify, reorder and
replay everything, and run handshakes of their own towards both sides.

They must not be able to read or alter data, impersonate either side, pass off a truncated stream as
complete, or guess a 6-digit code more than once per code the user requests.

They can always deny service, and they see IP addresses, timing, frame sizes, which mode a handshake
uses, and that two connections within one hour used the same room.

Out of scope: a compromised endpoint, and a web app origin that serves malicious code.

## 2. Primitives

| Purpose | Primitive | Crate |
|---|---|---|
| Key exchange | X25519 and ML-KEM-768, both always used | `x25519-dalek`, `ml-kem` |
| Code pairing | SPAKE2 over edwards25519 | `spake2` |
| Identity | Ed25519, strict verification | `ed25519-dalek` |
| KDF, AEAD | HKDF-SHA256, ChaCha20-Poly1305 | `hkdf`, `chacha20poly1305` |

`protocol_version = 1` and `suite_id = 1` are constants. A peer that sends anything else is refused;
there is nothing to negotiate and so nothing to downgrade.

## 3. Rooms

With `hour = u64(now / 3600)` and an empty HKDF salt:

- **QR pairing:** a random 32-byte id, created with the offer.
- **Code pairing:** `HKDF(ikm = nameplate, info = "core-e2ee/v1 pin-room" || hour)`, where `nameplate`
  is its 4 ASCII digits.
- **Reconnect:** `HKDF(ikm = routing_secret, info = "relay-room" || hour)`.

Each device gets its own random `routing_secret` when it pairs. The daemon waits in the rooms for
hours `t` and `t - 1`; the device tries its own `t`, then `t - 1`. They meet if their clocks fall in
the same or adjacent hours. Code pairing works the same way, with the daemon's two rooms fixed when
the offer is issued. Revoking a device deletes its secret, which retires its rooms without affecting
other devices.

A room belongs to one device. The daemon answers a reconnect only in a room that an active device owns
at that moment, and admits only that device there.

## 4. Pairing offers

**QR.** `https://<app>/pair#relay=<wss>&room=<id>&daemon_pk=<b64>&psk=<b64>&exp=<time>`

`psk` is 32 random bytes. The parser requires `https`, no `?` anywhere, and exactly these five
parameters. Plain `ws://` is accepted only for `127.0.0.1`, `[::1]` and `localhost`. The offer lasts
120 s by the daemon's clock and is spent by the first handshake that proves knowledge of `psk`.
Devices accept an `exp` up to 150 s ahead, to tolerate a clock that runs 30 s slow.

**Manual code.** The user types `<nameplate>-<pin>`, for example `4821-739204`.

- The 4-digit **nameplate** is public. It only locates the room. There are 10^4 of them, so anyone, the
  relay included, can compute every nameplate's room.
- The 6-digit **PIN** is the secret. Its digits are drawn independently of the nameplate, so knowing the
  nameplate or the room reveals 0 bits of it: the relay still faces 10^6 equally likely values.

The SPAKE2 password is `room_id || pin`, with identities `core-e2ee/v1 client` and
`core-e2ee/v1 daemon`. The PIN lasts 90 s and is burned **when an attempt starts**, in either room and
before the daemon sends anything derived from it. This is stricter than burning on the first failed
confirmation: it also covers a guesser who reads the daemon's confirmation and hangs up, and parallel
guesses.

On the device, starting an attempt consumes the PIN. If it fails, the user must ask for a new code.

**Cancellation.** The registry counts calls to `revoke_all`. An offer, and any handshake started from
it, is valid only while that count is what it was when the offer was issued. "Revoke all" therefore
also stops a pairing that is displayed, scanned or half finished. Revoking a single device does not.

## 5. Handshake

Every message starts with `version || suite_id || message || mode`, one byte each. Modes: 1 QR, 2
code, 3 reconnect. Lengths are exact.

```
1  device → daemon   x25519_pk(32) || mlkem_ek(1184) [|| spake2(33)]
2  daemon → device   x25519_pk(32) || mlkem_ct(1088) [|| spake2(33)] || sealed(daemon_pk || signature)
3  device → daemon   sealed(device_pk || signature)
4  daemon → device   sealed(routing_secret)          empty payload on reconnect
```

`[spake2]` is present in code mode only.

**Transcript.** A SHA-256 over fields that are each prefixed with their `u64` length:
`"core-e2ee/v1 transcript"`, `version || suite_id || mode`, room id, pinned `daemon_pk` (empty in code
mode), message 1 in full, message 2 after its header and before the sealed part. Each sealed part is
then appended as it is sent or opened. `T` below is the hash at that moment.

**Keys.**

```
auth     = psk                                                    QR
         | SPAKE2 output                                          code
         | HKDF(routing_secret, "core-e2ee/v1 reconnect")         reconnect
prk      = HKDF-Extract(salt = T, ikm = mlkem_secret || x25519_secret || auth)
key(n)   = HKDF-Expand(prk, "core-e2ee/v1 handshake" || n)        seals message n, nonce 0, AAD = T
traffic  = HKDF-Expand(prk, "core-e2ee/v1 traffic" || T)          after message 4
```

**Signatures** cover `"core-e2ee/v1 identity proof" || n || T || own public key`.

**Order of checks.** The device reveals its identity only after authenticating the daemon against the
pinned key (QR, reconnect) or the code. The daemon then checks seal and signature, and after that: for
a pairing, cancellation, expiry, single use and that the key is new; for a reconnect, that the device
owns the room and is not revoked.

**Unlinkability.** Message 2 opens only for someone who holds the mode's `auth` secret. Knowing the
daemon's public key and a room is therefore not enough to find out whether that daemon is in it.

All-zero X25519 results and ML-KEM keys that fail the FIPS 203 check are
refused.

## 6. Transport

```
k_c2d, k_d2c, session_id(16) = HKDF-Expand(traffic, "core-e2ee/v1 " || "k_c2d" | "k_d2c" | "session id")

frame  = header || AEAD(k_direction, nonce = seq, AAD = header, plaintext)
header = version(1) || suite_id(1) || session_id(16) || direction(1) || seq(8) || frame_type(1)
```

- Directions: 1 device to daemon, 2 daemon to device. `seq` starts at 0 per direction and never wraps.
- Types: `0x10` data, `0x11` close (empty plaintext). Bit `0x80` means "this frame is the first under
  the next key", where `next = HKDF-Expand(key, "core-e2ee/v1 rekey")`.
- The sender moves to the next key after 2^16 frames or 60 minutes. The receiver enforces the frame
  limit. `seq` continues across keys.
- The receiver builds the header it expects and accepts only that. Any error wipes the keys and ends
  the session.
- Frames are at most 64 KiB including header and tag.
- **End of stream:** each side sends a close. A transport that ends before the peer's close arrived is
  reported as truncated, however politely the relay closed it.

Rekeying protects past frames if a key leaks. It does not heal a session after a compromise; the fresh
key exchange on every reconnect does.

## 7. What callers must do

- Pass a cryptographically secure RNG and the real time.
- On a connection task, wait on `RevocationToken::revoked()` next to the socket and drop the socket
  when it fires. `Session` refuses to work after a revocation on its own, but cannot close a socket.
- Call `Session::on_transport_eof()` when the transport ends, and treat its error as data loss.
- Persist a newly paired device before sending message 4, and persist revocations before reporting
  success.
- Issue a new manual code only when the user asks. Automatic renewal would hand out a guess every 90 s.
- For a manual code, wait in both of the offer's rooms. If the relay reports one as occupied, another
  daemon is using the nameplate: issue a new offer.
- Reopen reconnect rooms when the hour changes; the daemon refuses handshakes in older ones.
- Issue offers from the registry that will finish the handshake, and drop them when it is reloaded.
- Put a deadline on handshakes.

## 8. Known limits

- If message 4 is lost, the daemon has registered a device that does not know it is paired. The user
  pairs again and can revoke the leftover entry.
- Authentication (Ed25519, SPAKE2) is not post-quantum; confidentiality against recorded traffic is.
- `spake2` 0.4 does not wipe its scalar and password copy from memory. The code is worthless by then,
  and the session keys also depend on the X25519 and ML-KEM secrets. `hkdf` likewise leaves
  intermediate hash state on the stack.
- The RustCrypto `spake2` and `ml-kem` crates state that they have had no independent audit.
- Because nameplates can be enumerated, any stranger, not just the relay, can find a waiting daemon and
  start an attempt. That burns the code, so it can deny manual pairing, and it is one guess with a
  10^-6 chance. QR pairing has neither problem.
- Two daemons that draw the same nameplate in the same hour collide at the relay. The second one has to
  issue a new offer.
- **RUSTSEC-2026-0620: build with stable Rust.** The advisory covers wrong results from the AVX-512
  backend of `curve25519-dalek` 4.1.3. According to the advisory, that version uses the backend only on
  nightly, so stable builds are unaffected. The fix is in 5.1, which `spake2` 0.4 cannot use because it
  requires version 4. Revisit when `spake2` moves on.
