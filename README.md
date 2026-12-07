# Dune 1.0

Linux network anomaly observatory written in Python, using only the standard library. GPLv3. Python 3.10 or later.

## Run

```sh
python3 main.py --exclude-loopback --interval 2
python3 main.py --selftest-mode --selftest-interfaces 3
python3 main.py --quiet --sqlite-path events.db --event-log-path events.jsonl
python3 -m unittest -v
```

The API binds to 127.0.0.1:8080 by default. Keep it local or behind an authenticated reverse proxy. It exposes interface addresses and operational data. No root privileges are normally needed.

## API

`/health` reports stale sampling with HTTP 503; `/metrics` retains legacy JSON; `/prometheus` exposes aggregate text metrics. `/v1/status`, `/v1/summary`, `/v1/interfaces`, `/v1/interfaces/{iface}`, `/v1/events`, and `/v1/config` retain their existing roles.

```sh
curl http://127.0.0.1:8080/v1/summary
curl http://127.0.0.1:8080/prometheus
```

## Implementation

Monotonic counter deltas, interface indices, Welford statistics, rolling baselines, severity escalation, cooldown-independent baseline freezing, SQLite WAL, JSONL, synthetic samples and replay. Legacy rx_bps and tx_bps fields represent bytes per second. Undefined ratios are JSON null and SQLite -1 (legacy NOT NULL schema). Replay uses the configured original sample interval, independently of playback speed. Terminal output uses a sand and moonlight palette on interactive terminals; set NO_COLOR=1 to disable it.

## Limitations

SQLite writes remain synchronous, retention is manual, and rolling statistics rebuild on eviction. The API is unauthenticated; bounded connections and timeouts are not a substitute for access control. Replay assumes equally spaced samples. No claim of production load testing. See --help for configuration flags.
