# Deploying `relayd` (Zero-Trust E2EE WebSocket Relay)

`relayd` is a stateless, zero-knowledge WebSocket rendezvous relay. It holds no database, no keys, and never sees plaintext (all traffic is end-to-end encrypted with X25519 + ML-KEM-768 + Noise).

## PaaS / Docker Deploy (Clank, Coolify, Fly, Railway, etc.)

- **Repository:** `anaremore/centerpiece-ai` (`main`)
- **Dockerfile path:** `deploy/relayd/Dockerfile`
- **Build context:** `.` (repo root)
- **Container port:** `8787`
- **Health check:** `GET /healthz` (`204 No Content`)
- **TLS / Ingress:** Terminate TLS (`https://` / `wss://`) at your reverse proxy (Caddy / platform ingress) and forward WebSocket upgrades to port `8787`.

### Environment Variables

| Variable | Default | Notes |
|---|---|---|
| `RELAYD_LISTEN` | `0.0.0.0:8787` | Bind address inside the container |
| `RELAYD_TRUSTED_PROXIES` | *(empty)* | Comma-separated reverse proxy IP(s) trusted for `X-Forwarded-For` per-IP rate limits |
| `RELAYD_MAX_CONNECTIONS` | `256` | Max concurrent WebSocket connections |
| `RELAYD_MAX_CONNECTIONS_PER_IP` | `16` | Max concurrent connections per client IP |
| `RELAYD_MAX_ROOMS_PER_IP` | `8` | Max concurrent rooms per client IP |
| `RELAYD_IDLE_TIMEOUT_SECS` | `90` | Idle socket timeout (seconds) |
| `RELAYD_LOG` | `info` | `off`, `error`, `warn`, `info`, `debug`, `trace` |

## Wiring Your Home Daemon

Once deployed at `https://relay.yourdomain.com`, set your home daemon's relay URL to `wss://relay.yourdomain.com` (in `config.toml` or Settings → Devices) and scan the pairing QR code from the mobile companion app.
