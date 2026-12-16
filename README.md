# fleetinv

fleetinv is a read-only inventory of installed software and OS patch status for Windows and Linux servers.

## Quick start

Production — Docker Compose is the only requirement on the server,
no Rust or Node on the host:

```bash
git clone https://github.com/PhishyBongwaters/fleetinv
cd fleetinv
cp server.env.example server.env   # set a real password (min 16 chars) + SANs
chmod 600 server.env
docker compose up -d --build
```

Then open `https://<server>:8443/` and sign in as `admin`.

Manual build (no Docker):

```bash
git clone https://github.com/PhishyBongwaters/fleetinv
cd fleetinv
cargo build --release
cd web && npm install && npm run build
```

## Register a host

```bash
# 1. Create a token in the web UI, then on the host:
fleetinv-agent --server-url https://<server>:8443 \
  --data-dir /var/lib/fleetinv-agent --enroll <TOKEN>

# 2. Send a report:
fleetinv-agent --server-url https://<server>:8443 \
  --data-dir /var/lib/fleetinv-agent
```

See [docs/enroll.md](docs/enroll.md) for the full steps, including Windows. The fleet CA is embedded in the agent binary — distribution is the binary alone. If the fleet CA is renewed, run the existing agent with `--ca-file <new ca.pem>` instead of rebuilding it (see [docs/configuration.md](docs/configuration.md)).

## Features

- Read-only agent: software and patch status only, no installs, no changes
- Offline queue: reports are queued encrypted and sent on the next run
- mTLS enrollment: one-time token, per-host client certificate
- Web UI: hosts, software search, patch status, tokens, certificates, audit log, CSV export
- Optional CVE module (`FLEETINV_CVE_ENABLED=1`): NVD lookup for mapped products, findings graded confirmed / possible / unknown with evidence, grouped by upgrade action — see [docs/configuration.md](docs/configuration.md)

## Documentation

- [docs/install.md](docs/install.md) — install and run the server (Docker Compose, manual build, and building both agents in a container with `Dockerfile.agent`)
- [docs/enroll.md](docs/enroll.md) — register a host
- [docs/configuration.md](docs/configuration.md) — server and agent options
- [docs/payloads.md](docs/payloads.md) — full Linux and Windows report payload examples, and how the agent acquires each part
- [docs/troubleshooting.md](docs/troubleshooting.md) — common errors

## Development

```bash
cargo test --workspace
```
