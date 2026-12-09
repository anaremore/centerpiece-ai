# Waveshare ESP32-S3-Audio-Board Voice Satellite & Spotify Speaker Guide

Turn a **Waveshare ESP32-S3-Audio-Board** (`ESP32-S3R8` with 8 MB octal PSRAM, ES8311 audio DAC + speaker amp, ES7210 dual-mic ADC, TCA9555 I/O expander, and 7-LED WS2812 ring) into a private LAN-only voice satellite that also plays Spotify directly through its speaker.

- **LAN-only & Noise-encrypted:** Your hub connects outbound to the satellite over ESPHome's encrypted `Noise_NNpsk0_25519_ChaChaPoly_SHA256` API and verifies the device's MAC inside the encrypted session on every reconnect. Plaintext ESPHome API connections are refused unconditionally.
- **RAM-only voice & streaming pipeline:** Microphone capture, TTS replies, test chimes, and live decoded PCM stay strictly in bounded RAM buffers (`<= 512 KiB` per active satellite); Spotify credentials and audio cache are never persisted on disk (upstream `librespot-audio` may use transient encrypted temp files during streaming).
- **Built-in Spotify Connect receiver (zero CLI setup):** Your hub embeds a pure-Rust Spotify Connect receiver directly inside the daemon—no terminal commands, no external installs, no downloads, and zero persisted Spotify credentials or persistent audio cache on disk.

---

## 1. Hardware Overview (Waveshare ESP32-S3-Audio-Board)

| Subsystem | Chip / Pinout |
|---|---|
| MCU & RAM | `ESP32-S3R8` (16 MB Flash, 8 MB Octal PSRAM) |
| I2C Bus | `SDA = GPIO11`, `SCL = GPIO10` |
| I2S Audio Bus | `MCLK = GPIO12`, `BCLK = GPIO13`, `LRCLK = GPIO14`, `DOUT = GPIO16`, `DIN = GPIO15` |
| Speaker DAC | `ES8311` (I2C `0x18`) + onboard amplifier enabled via `TCA9555` (`0x20`, pin `8`) |
| Dual-Mic ADC | `ES7210` (I2C `0x40`) |
| Status LED Ring | 7 × WS2812 RGB LEDs on `GPIO38` |

> Connect a 4 Ω / 8 Ω speaker to the board's JST speaker header (or plug powered speakers into the headphone/line output) before testing audio.

---

## 2. Flash ESPHome Firmware

Install [ESPHome](https://esphome.io/guides/installing_esphome/) (`pipx install esphome` or `pip install esphome`), then generate a unique 32-byte Noise encryption key:

```sh
python3 -c "import os, base64; print(base64.b64encode(os.urandom(32)).decode())"
```

Save the following configuration as `waveshare-kitchen-satellite.yaml` (replace the Wi-Fi credentials, room name, and generated `api.encryption.key`):

```yaml
esphome:
  name: kitchen-satellite
  friendly_name: Kitchen Satellite
  min_version: 2025.5.0

esp32:
  board: esp32-s3-devkitc-1
  variant: esp32s3
  flash_size: 16MB
  framework:
    type: esp-idf

psram:
  mode: octal
  speed: 80MHz

logger:
  level: INFO

# REQUIRED: plaintext ESPHome API is refused by the hub.
api:
  encryption:
    key: "REPLACE_WITH_YOUR_44_CHAR_BASE64_KEY="

ota:
  - platform: esphome

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password

i2c:
  id: bus_a
  sda: GPIO11
  scl: GPIO10
  scan: true

tca9555:
  - id: io_expander
    address: 0x20

# Enables the onboard speaker amplifier on the Waveshare ESP32-S3-Audio-Board.
output:
  - platform: gpio
    id: speaker_amp_enable
    pin:
      tca9555: io_expander
      number: 8
      mode: OUTPUT

switch:
  - platform: output
    id: amp_switch
    name: "Speaker Amplifier"
    output: speaker_amp_enable
    restore_mode: ALWAYS_ON

i2s_audio:
  - id: i2s_bus
    i2s_lrclk_pin: GPIO14
    i2s_bclk_pin: GPIO13
    i2s_mclk_pin: GPIO12

audio_dac:
  - platform: es8311
    id: es8311_dac
    bits_per_sample: 16bit
    sample_rate: 48000

audio_adc:
  - platform: es7210
    id: es7210_adc
    bits_per_sample: 16bit
    sample_rate: 16000

microphone:
  - platform: i2s_audio
    id: board_mic
    i2s_audio_id: i2s_bus
    i2s_din_pin: GPIO15
    adc_type: external
    pdm: false
    bits_per_sample: 16bit
    sample_rate: 16000

speaker:
  - platform: i2s_audio
    id: board_speaker
    i2s_audio_id: i2s_bus
    dac_type: external
    i2s_dout_pin: GPIO16
    audio_dac: es8311_dac
    bits_per_sample: 16bit
    sample_rate: 48000
    channel: stereo
    buffer_duration: 100ms

  # Dual-source software mixer so announcements/voice replies mix cleanly with media playback.
  - platform: mixer
    id: speaker_mixer
    output_speaker: board_speaker
    num_channels: 2
    source_speakers:
      - id: announcement_mixing_input
        timeout: never
      - id: media_mixing_input
        timeout: never

  - platform: resampler
    id: announcement_resampler
    output_speaker: announcement_mixing_input
    sample_rate: 48000
    bits_per_sample: 16

  - platform: resampler
    id: media_resampler
    output_speaker: media_mixing_input
    sample_rate: 48000
    bits_per_sample: 16

media_player:
  - platform: speaker
    id: external_media_player
    name: "Kitchen Speaker"
    volume_increment: 0.05
    volume_min: 0.2
    volume_max: 0.95
    announcement_pipeline:
      speaker: announcement_resampler
      format: WAV
    media_pipeline:
      speaker: media_resampler
      format: WAV
    on_announcement:
      - mixer_speaker.apply_ducking:
          id: media_mixing_input
          decibel_reduction: 20
          duration: 0.0s
    on_state:
      - if:
          condition:
            not:
              media_player.is_announcing: external_media_player
          then:
            - mixer_speaker.apply_ducking:
                id: media_mixing_input
                decibel_reduction: 0
                duration: 0.5s

micro_wake_word:
  id: mww
  microphone: board_mic
  models:
    - model: okay_nabu
  on_wake_word_detected:
    - voice_assistant.start:
        wake_word: !lambda return wake_word;

voice_assistant:
  id: va
  microphone: board_mic
  speaker: announcement_resampler
  noise_suppression_level: 2
  auto_gain: 31dBFS
  volume_multiplier: 2.0
  on_listening:
    - light.turn_on:
        id: led_ring
        blue: 100%
        red: 15%
        green: 40%
  on_tts_start:
    - light.turn_on:
        id: led_ring
        red: 85%
        green: 65%
        blue: 15%
  on_end:
    - light.turn_off: led_ring

light:
  - platform: esp32_rmt_led_strip
    id: led_ring
    name: "Status Ring"
    pin: GPIO38
    num_leds: 7
    rgb_order: GRB
    chipset: WS2812
```

Flash over USB-C:

```sh
esphome run waveshare-kitchen-satellite.yaml
```

Note the device's LAN IP address and MAC address printed in the ESPHome log after it joins Wi-Fi.

---

## 3. Pair & Test the Speaker in Your Hub

1. Open the web app on your hub computer (`http://localhost:8420`).
2. Go to **Settings → Devices → Voice satellites**.
3. Click **Scan LAN** (or **Add by IP** if the satellite is on another private subnet).
4. Click **Pair**, assign a **Room** (for example `Kitchen`), paste the 44-character `api.encryption.key`, and submit.
5. Once the status pill shows **Connected** and the **Media player ready** badge appears:
   - Click **Test speaker** to play a pure-Rust 400 ms dual-tone chime over the RAM-only LAN WAV stream through ESPHome's `media_player`.
   - Click **Chime / Test** to verify the `voice_assistant` audio path.

---

## 4. Native Spotify Connect Playback on the ESP32-S3 Speaker (Zero-CLI Built-In)

You have two ways to associate a Spotify speaker with this room:

1. **On-device ESP32-S3 speaker (built-in, ready out of the box):** Stream Spotify directly out of the ESP32-S3's speaker using your hub's embedded pure-Rust Spotify Connect receiver (zero CLI setup, zero external installs, zero persisted credentials or disk audio cache, real-time paced RAM-only LAN WAV stream).
2. **Existing Spotify Connect speaker:** In the satellite's **Room Spotify speaker** dropdown, pick any Sonos, desktop, phone, or dedicated speaker already linked to Spotify to record this room's preferred speaker.

> **Privacy note (ADR-057):** Satellite voice turns remain strictly local-only (`force_local`) and never send microphone transcripts to cloud services — including Spotify's Web API (`spotify__play` / `spotify__control`). Start and control Spotify playback on `"<Room> Speaker"` from the Spotify app or from your hub app; on the satellite itself, wake-word ducking automatically pauses the ESP32-S3 speaker locally on the LAN while listening and keeps it paused if you say `"pause"`, `"stop"`, or `"mute"`.
>
> **LAN visibility note:** When the on-device speaker bridge is enabled, your hub advertises `_spotify-connect._tcp.local.` on your local LAN with the plaintext speaker name (for example `Kitchen Speaker`) so Spotify apps on the same Wi-Fi network can discover and cast to it.

### Enable the On-Device Speaker

1. Open **Settings → Devices → Voice satellites**.
2. Under **Room Spotify speaker** for your satellite, choose **On-device ESP32 speaker (Kitchen Speaker)**.
3. On your phone or PC, open Spotify, tap **Connect to a device**, and choose **Kitchen Speaker** (uses zero-conf LAN discovery—Spotify credentials are held strictly in RAM and dropped when the bridge stops).
4. Play a track. Your hub decodes Spotify audio in pure Rust and pipes 44.1 kHz stereo PCM directly in RAM over a 256-bit token-authenticated LAN-only WAV stream (`GET /lan/satellite-audio/:token`) to the ESP32-S3's `media_player`.
5. Say your wake word while music is playing: your hub immediately pauses (`MediaPlayerCommand::Pause`) the ESP32-S3 speaker so it hears you clearly, then resumes (`MediaPlayerCommand::Play`) once your voice turn finishes (unless you asked it to pause or stop).

### Optional: Advanced `config.toml` Overrides

No configuration is needed for the built-in receiver. Power users (or custom builds compiled without `embedded-spotify-bridge`) can optionally pin a fixed LAN audio port or point to an external `librespot` binary in `config.toml`:

```toml
[daemon.satellites]
# Optional: override the built-in receiver with an external librespot binary.
librespot_path = "/path/to/librespot"
# Optional: pin a fixed LAN port (>= 1024) for firewall rules; 0 chooses an ephemeral port.
audio_port = 0
```
