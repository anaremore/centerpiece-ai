# Spotify speakers and voice ducking

Your assistant can play, pause and move Spotify music, and it pauses your music while you talk to
it, the way a smart speaker does. This guide covers which speaker the music plays on.

## 1. The zero-setup default (most people stop here)

You do not need any extra software.

1. Open **Setup** and connect Spotify (Spotify Premium is needed for playback control).
2. Open Spotify on any device you already have: your PC, your phone, a Sonos, a smart TV or a smart
   speaker. Play something once so Spotify knows the device is there.
3. In **Setup**, pick that device as your **Preferred Speaker**.

That's it. Voice commands ("play some jazz", "skip this", "turn it down") play on that speaker.

**Automatic ducking.** When you hold Push-to-Talk in Quick Chat while music is playing, the music
pauses so you can be heard. When the turn ends, it comes back:

| What happened | What the music does |
|---|---|
| You asked about something else (weather, calendar, lights) | Resumes once the spoken reply finishes |
| You let go without saying anything, or pressed Escape | Resumes right away |
| You asked to pause, stop, skip or play something else | Stays the way you asked |
| You (or someone else) already started music again | Left alone |
| More than two minutes passed | Left paused; it never starts by surprise |

There is nothing to switch on. If Spotify is not connected, nothing is playing, or the daemon cannot
be reached, ducking quietly does nothing and Push-to-Talk is not slowed down.

## 2. Optional: a dedicated always-on speaker

If you want a speaker that is always available, even when your PC and phone are off, you can turn
a Raspberry Pi, a Linux mini-PC or an old laptop with speakers into a Spotify Connect speaker using
the open-source [`librespot`](https://github.com/librespot-org/librespot) (or
[`spotifyd`](https://github.com/Spotifyd/spotifyd), which is built on it).

You will need: a Linux machine on the same home network, speakers plugged into it, and Spotify
Premium.

### Install librespot

Pick one:

- **Debian / Raspberry Pi OS / Ubuntu:** install the `librespot` package if your release has one,
  or a community package such as `raspotify`.
- **Any Linux with Rust:** `cargo install librespot` (installs to `~/.cargo/bin/librespot`).

Check it runs: `librespot --version`.

### Run it as a background service

The repository ships a hardened systemd user unit,
[`deploy/systemd/spotify-speaker.service.example`](../../deploy/systemd/spotify-speaker.service.example).
It holds no passwords or tokens.

```sh
mkdir -p ~/.config/systemd/user
cp deploy/systemd/spotify-speaker.service.example ~/.config/systemd/user/spotify-speaker.service
```

Edit the copy:

- Replace `<Your Assistant> Speaker` in `SPEAKER_NAME` with the name you want to see in Spotify,
  for example `Kitchen Speaker`.
- If you used `cargo install`, change `/usr/bin/librespot` to `%h/.cargo/bin/librespot`.
- If you hear nothing later, add `--backend alsa` (speakers wired to the machine) or
  `--backend pulseaudio` (desktops running PipeWire or PulseAudio) to the `ExecStart` line.

Then start it, and keep it running when nobody is logged in:

```sh
systemctl --user daemon-reload
systemctl --user enable --now spotify-speaker.service
loginctl enable-linger "$USER"
systemctl --user status spotify-speaker.service
```

If the status shows `Failed to set up user namespacing`, your distribution does not allow one of the
hardening lines for user services: comment that line out and run the two `systemctl` commands again.

### Pick it as your Preferred Speaker

1. On your phone or PC, open Spotify, tap the **devices** icon and choose your new speaker once.
   This signs it in; it remembers that in `~/.cache/spotify-speaker`, readable only by you.
2. In **Setup**, choose it as your **Preferred Speaker**.

Your assistant now plays music on that speaker, and Push-to-Talk ducking works with it exactly as it
does with any other Spotify device.

### Remove it

```sh
systemctl --user disable --now spotify-speaker.service
rm ~/.config/systemd/user/spotify-speaker.service
rm -rf ~/.cache/spotify-speaker
```

## Privacy notes

- Ducking talks only to your own daemon on this computer (loopback), which talks to Spotify with
  the account you connected in Setup.
- librespot talks directly to Spotify. It is not part of your assistant and never sees your
  conversations.
