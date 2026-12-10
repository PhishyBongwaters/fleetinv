# Install

## Production: Docker Compose (recommended)

Docker is the only requirement on the server. No Rust, no Node, no
cargo on the host — the image builds the server and the web UI
inside the container.

```bash
git clone https://github.com/PhishyBongwaters/fleetinv
cd fleetinv
cp server.env.example server.env   # 0600, set a real password + SANs
chmod 600 server.env
docker compose up -d --build
```

`server.env` needs two things before first run:

- `FLEETINV_ADMIN_PASSWORD` — at least 16 characters. Required on
  first run only; it creates the break-glass `admin` account. There
  is no password reset in v1.
- `FLEETINV_SERVER_SANS` — comma-separated DNS names and IPs the
  server certificate must cover, the real hostname/IP clients use
  (for example `fleetinv.example.com,10.0.0.5`). No hosts-file edits
  on clients.

Then open `https://<host>:8443/` and sign in as `admin`.

Data (database, CA, certificates) lives in the `fleetinv-data`
Docker volume. Back it up — see [Backup](#backup) below.

## Manual build (no Docker)

## Requirements

- Rust (stable) and Cargo
- Node.js 18 or later, for the web UI build
- Linux for the server; the agent also runs on Windows

## Build

```bash
git clone https://github.com/PhishyBongwaters/fleetinv
cd fleetinv
cargo build --release
cd web && npm install && npm run build
```

This produces `target/release/fleetinv-server` and `target/release/fleetinv-agent`, and the web UI in `web/dist`.

Static binaries (musl, no libc dependency):

```bash
rustup target add x86_64-unknown-linux-musl
sudo apt install musl-tools   # Debian/Ubuntu, provides x86_64-linux-musl-gcc
cargo build --release --target x86_64-unknown-linux-musl
```

Verify with `file target/x86_64-unknown-linux-musl/release/fleetinv-agent` — it must say `statically linked`.

## Run the server

```bash
FLEETINV_ADMIN_PASSWORD='<at-least-16-chars>' \
  ./target/release/fleetinv-server \
  --data-dir ./data --addr 0.0.0.0:8444 --web-dir ./web/dist
```

The admin password is required on first run only, minimum 16 characters. It creates the break-glass `admin` account. There is no password reset in v1.

On first run the server also generates a private internal CA in the data directory (`ca.pem` and `ca-key.pem`) and a server certificate.

## Build the agent (CA embedded)

The agent binary carries the fleet CA, so build it on the server host after the first server run:

```bash
./deploy/build-embedded-agent.sh ~/fleetinv-data/ca.pem
```

That builds a static musl binary (`target/x86_64-unknown-linux-musl/release/fleetinv-agent`)
with the CA baked in. Distribution is the binary alone — no `ca.pem` to copy.
Rebuild it whenever the fleet CA changes. A dev/test build without
`FLEETINV_CA_PEM` falls back to reading `<data_dir>/ca.pem` at runtime.

### Agent builds in a container (no Rust on any host)

Both agents — Windows exe and Linux musl binary — are cross-compiled
on Linux inside a container. No Windows build machine, no Rust
installed anywhere except inside the container:

```bash
cp ~/fleetinv-data/ca.pem ./ca.pem   # public CA cert, not the key
docker build -f Dockerfile.agent -t fleetinv-agents .
docker create --name fleetinv-agents-out fleetinv-agents
docker cp fleetinv-agents-out:/fleetinv-agent.exe ./dist-agents/
docker cp fleetinv-agents-out:/fleetinv-agent ./dist-agents/
docker rm fleetinv-agents-out
rm ./ca.pem
```

Verified on 1070-d: the container-built Windows exe is a PE32+ binary
with the CA embedded, the Linux agent is static-pie with the CA
embedded, and the Linux agent reported 2046 software / 99 patches
against the live server. This works with the legacy Docker builder —
no buildx required.

For a CA renewal you do not need to rebuild at all: run the existing
agent with `--ca-file <new ca.pem>` (see `docs/configuration.md`).

## Run as a service

On 1070-d the server runs as a systemd user service:

- App: `~/fleetinv`
- Data: `~/fleetinv-data`
- Unit: `~/.config/systemd/user/fleetinv-server.service`
- Env file: `~/fleetinv/server.env` (0600), holding `FLEETINV_ADMIN_PASSWORD`, `FLEETINV_ADDR=0.0.0.0:8444`, and `FLEETINV_SERVER_SANS`

```bash
systemctl --user daemon-reload
systemctl --user enable --now fleetinv-server
systemctl --user status fleetinv-server
```

The live server is at https://1070-d.tail8977ff.ts.net:8444/

## Backup

Back up the server data directory, including `fleetinv.db`, `ca.pem`, `ca-key.pem`, `server-cert.pem`, and `server-key.pem`.

Store `ca-key.pem` separately from the server. If it is lost, every host must be re-enrolled.
