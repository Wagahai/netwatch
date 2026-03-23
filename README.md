# netwatch

A statically-compiled Go binary that passively monitors network traffic for anomalies and alerts via syslog, webhooks, and stdout/stderr. No active probing — all detection is based on real observed traffic.

## Features

- **TCP Handshake Latency** — alerts on slow SYN→SYN-ACK times and unanswered SYNs
- **TCP Retransmissions** — per-flow and aggregate retransmission rate detection
- **RST Flood** — detects RST floods per source/destination IP
- **Half-Open Connections** — detects incomplete TCP handshakes (SYN floods, resource exhaustion)
- **Packet Anomalies** — invalid TCP flags (SYN+FIN, Christmas tree, NULL scan), zero-TTL, IP fragmentation floods
- Alert deduplication with per-detector cooldowns
- Async webhook delivery (non-blocking)
- Syslog output (LOG_DAEMON)
- Systemd integration with CAP_NET_RAW

## Requirements

- Linux (AF_PACKET sockets)
- `CAP_NET_RAW` capability or root
- Go 1.22+

## Build

```sh
# Standard build
make build

# Static binary (no CGO, no libpcap)
make static

# Install to /usr/local/bin + create netwatch user
sudo make install
```

## Running

```sh
# As root
netwatch --config /etc/netwatch/config.yaml

# With capability (recommended)
sudo setcap cap_net_raw+ep /usr/local/bin/netwatch
netwatch --config /etc/netwatch/config.yaml --verbose
```

## Privilege Setup

Two options:

**Option 1 — run as root** (simple, less secure):
```sh
sudo netwatch ...
```

**Option 2 — capability on binary** (recommended):
```sh
sudo setcap cap_net_raw+ep /usr/local/bin/netwatch
sudo useradd -r -s /sbin/nologin netwatch
sudo -u netwatch netwatch --config /etc/netwatch/config.yaml
```

## systemd

```sh
sudo cp netwatch.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netwatch
sudo journalctl -u netwatch -f
```

## Configuration

Copy `config.example.yaml` to `/etc/netwatch/config.yaml` and edit:

```yaml
interfaces:
  - name: "eth0"
    snaplen: 128

detectors:
  tcp_handshake:
    enabled: true
    threshold: 1000ms
    syn_timeout: 5000ms
```

See `config.example.yaml` for all options and defaults.

### BPF Filters

The `bpf_filter` field in interface config is accepted but currently has no effect — kernel-level BPF filter compilation from a filter string requires libpcap (CGO), which conflicts with the static-binary requirement. The default of capturing all traffic at `snaplen: 128` bytes (headers only) keeps CPU overhead low.

## CLI Flags

| Flag | Description |
|---|---|
| `--config <path>` | Config file (default `/etc/netwatch/config.yaml`) |
| `--verbose` | Log to stdout/stderr in addition to syslog |
| `--dry-run` | Validate config and probe interfaces, then exit |
| `--version` | Print version and exit |
| `--interfaces <i1,i2>` | Override configured interfaces |

## Memory Usage

Approximate per-interface memory overhead:

| Component | Per-entry | Max entries | Max memory |
|---|---|---|---|
| Handshake flow table | ~128 bytes | 100,000 | ~12 MB |
| Retransmission flows | ~256 bytes | 100,000 | ~25 MB |
| RST flood counters | ~64 bytes | varies | ~few MB |
| Half-open table | ~96 bytes | 100,000 | ~9 MB |

**Total: ~50–100 MB per interface** at the default 100,000 flow cap. Reduce `max_flows_per_interface` in memory-constrained environments.

## Webhook Payload

```json
{
  "timestamp": "2026-03-21T14:30:00Z",
  "hostname": "web01",
  "interface": "eth0",
  "detector": "tcp_handshake",
  "severity": "warning",
  "message": "Slow TCP handshake: 10.0.0.5:44312 → 10.0.0.1:443 took 1523ms (threshold: 1000ms)",
  "flow": {
    "src_ip": "10.0.0.5",
    "src_port": 44312,
    "dst_ip": "10.0.0.1",
    "dst_port": 443,
    "protocol": "tcp"
  },
  "measured_value": 1523,
  "threshold": 1000,
  "unit": "ms"
}
```

## SIGHUP — Config Reload

Send SIGHUP to reload the config file:

```sh
systemctl reload netwatch
# or
kill -HUP $(pidof netwatch)
```

Threshold and alert settings are updated. Interface changes require a full restart.

## Development

```sh
go test ./...
go test -bench=. -benchmem ./...
```
