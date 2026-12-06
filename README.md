# tg-telemetry-agent

A standalone, zero-dependency Zig sidecar / local collector agent for Telegram bots that forwards telemetry to `telegram-bot-dashboard`.

## Features

- **Local HTTP collector** (`POST /collect` or `POST /events`) returning `202 Accepted` immediately from an in-memory bounded ring buffer (`QUEUE_CAPACITY`).
- **Built-in HMAC-SHA-256 pseudonymization**: bots can send `telegram_user_id` locally and the agent computes the 64-char hex `user_key` using `BOT_HMAC_SECRETS` / `BOT_USER_HMAC_SECRET` before forwarding—raw Telegram IDs never leave the host.
- **Idempotent retries**: generates `event_id` (UUID v4) and `occurred_at` (UTC RFC 3339) once at ingestion and reuses the exact payload on exponential-backoff retries (`500ms` to `30s`).
- **Automatic heartbeats**: emits `heartbeat` events every `HEARTBEAT_INTERVAL_SEC` (default `60s`) for all configured bots in `BOT_TOKENS`.
- **Health endpoint**: `GET /healthz` reports queue depth, capacity, sent, retried, and dropped counters.

## Build & Test

Requires Zig `0.16.0`:

```sh
zig build test --summary all
zig build -Doptimize=ReleaseSafe
```

The compiled binary is written to `zig-out/bin/tg_telemetry_agent` (or `.exe` on Windows).

## Configuration (Environment Variables)

| Variable | Default | Description |
|---|---|---|
| `BOT_TOKENS` | *(required)* | JSON object mapping `bot_id` to dashboard bearer token (`32+` chars). |
| `DASHBOARD_URL` | `http://127.0.0.1:8000` | Base URL of the dashboard ingestion server. |
| `AGENT_BIND` | `127.0.0.1` | Local IPv4 bind address. |
| `AGENT_PORT` | `8090` | Local HTTP port. |
| `BOT_HMAC_SECRETS` | *(optional)* | JSON object mapping `bot_id` to per-bot HMAC secret (`32+` chars). |
| `BOT_USER_HMAC_SECRET` | *(optional)* | Fallback HMAC secret (`32+` chars) if not set in `BOT_HMAC_SECRETS`. |
| `HEARTBEAT_INTERVAL_SEC` | `60` | Auto-heartbeat interval in seconds (`0` disables). |
| `QUEUE_CAPACITY` | `4096` | Max buffered events in memory. |
| `FLUSH_INTERVAL_MS` | `200` | Idle poll interval for sender thread. |

## Example

```sh
export BOT_TOKENS='{"bot-a":"replace-with-random-token-at-least-32-chars"}'
export BOT_USER_HMAC_SECRET='replace-with-random-hmac-secret-32-chars'
./zig-out/bin/tg_telemetry_agent
```

Send an event from any bot:

```sh
curl -X POST http://127.0.0.1:8090/collect \
  -H "Content-Type: application/json" \
  -d '{"bot_id":"bot-a","event_type":"start","telegram_user_id":123456789}'
```

Check agent health:

```sh
curl http://127.0.0.1:8090/healthz
```
