# fleetinv

fleetinv is a read-only inventory of installed software and OS patch status for Windows and Linux servers.

## Quick start

Production — Docker Compose is the only requirement on the server,
no Rust or Node on the host:

```bash
git clone https://github.com/PhishyBongwaters/fleetinv
cd fleetinv
cp server.env.example server.env   # set a real password + SANs
docker compose up -d --build
```

Manual build:

```bash
git clone https://github.com/PhishyBongwaters/fleetinv
cd fleetinv
cargo build --release
cd web && npm install && npm run build
```

## Register a host

```bash
# 1. Create a token in the web UI, then on the host:
fleetinv-agent --server-url https://1070-d.tail8977ff.ts.net:8444 \
  --data-dir /var/lib/fleetinv-agent --enroll <TOKEN>

# 2. Send a report:
fleetinv-agent --server-url https://1070-d.tail8977ff.ts.net:8444 \
  --data-dir /var/lib/fleetinv-agent
```

See [docs/enroll.md](docs/enroll.md) for the full steps, including Windows. The fleet CA is embedded in the agent binary — distribution is the binary alone.

## Features

- Read-only agent: software and patch status only, no installs, no changes
- Offline queue: reports are queued encrypted and sent on the next run
- mTLS enrollment: one-time token, per-host client certificate
- Web UI: hosts, software search, patch status, tokens, certificates, audit log, CSV export

## Documentation

- [docs/install.md](docs/install.md) — install and run the server
- [docs/enroll.md](docs/enroll.md) — register a host
- [docs/configuration.md](docs/configuration.md) — server and agent options
- [docs/troubleshooting.md](docs/troubleshooting.md) — common errors

## Development

```bash
cargo test --workspace
```
