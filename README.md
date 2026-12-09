# fleetinv — read-only software + patch inventory

Visibility only. Not a patch manager, not a vulnerability scanner.
It does not change host state.

## Framing (confirmed 2026-12-09)

- **Standalone project.** Sits beside everything else — not LibreChat,
  not the Dell server, not a watcher replacement.
- **Audience:** a handful of small-org admins (Google Workspace org).
- **Scope v1:** read-only inventory of installed software and OS patch
  status for Windows and Linux servers. Many hosts are sometimes
  offline / email-only, so the agent queues offline and sends later.
- **CVE association: later, not v1.** v1 keeps raw + normalised names,
  versions, publisher, OS build and timestamps so CVE matching can be
  added later. No CVE code in v1.
- **Credentials v1:** just a break-glass admin for the web UI — one
  local admin account (`admin`), strong password, Argon2 hashed,
  8-hour sessions, every admin action audit-logged. Proper per-admin
  accounts / SSO later. **Trade-off, stated plainly:** a handful of
  admins sharing one account means the audit log shows the account,
  not which person used it. That is accepted for v1; it is not proper
  multi-admin auth.
- **Agent credentials:** per-host mTLS client certificates, issued
  only in exchange for a single-use enrollment token. See
  "CA and enrollment" below.

## Stack — why Rust, not the spec's C++/Go

Rob said: do not feel confined to the previous (Grok) agent's choices;
keep scope and intent, pick the better tool. The spec's C++ agent was
the risky choice — cross-platform C++, TLS and JSON dependencies,
memory-safety care, slow to build correctly. Rust is better here:

- **Agent: Rust.** Memory-safe single static binary, no runtime on
  hosts, cross-compiles Windows + Linux from one codebase, `rustls`
  for TLS, `serde_json` for the payload. Same toolchain as the server.
- **Server: Rust** (`axum` + `rusqlite` + `rustls` + `rcgen`).
  Go was in the spec, but a Rust server keeps one language and one
  toolchain for the whole project. No Go needed anywhere.
- **Web UI: TypeScript/React (Vite),** as in the spec — that part was fine.
- **SQLite** for storage, single file, backup = copy the file + config.

## Hard rules (enforced, not just documented)

- Read-only: no install / remove / update, no service control, no
  registry writes except the agent's own config/state.
- No execution of inventory data: inventory strings are data, never code.
- Fail soft: log locally, keep the last good report, never block
  boot/shutdown. A collector that cannot read something reports
  `unknown` with its source tag — never assumed patched.
- Least privilege: dedicated low-privilege service account, no admin/root.
  Tested on Linux here: `dpkg-query`, `apt list --upgradable` and
  `/etc/os-release` all work unprivileged; `/sys/class/dmi/id/product_uuid`
  is root-only on most systems, so hardware UUID is usually `unknown`
  for a low-priv agent — that is by design, not a bug.
- No secrets in inventory: no passwords, keys, tokens, env vars,
  connection strings or file contents are collected. The server
  re-checks every incoming report with a secret scan and rejects it
  if it looks like it carries a secret.
- TLS everywhere, no plaintext fallback, no `disable TLS` path even
  behind an env var — in any binary, script or config.

## CA and enrollment

Private internal CA, generated on first server run:

- CA: 10 years, `ca.pem` + `ca-key.pem` in the server data dir (0600).
  **Back up `ca-key.pem` separately, off the server** — losing it
  means re-enrolling every host. Never commit it, never put it in the DB.
- Server cert: from the same CA, 2 years. SANs are configurable
  via `--server-sans` / `FLEETINV_SERVER_SANS` (comma-separated DNS
  names or IPs, default `localhost,fleetinv,127.0.0.1`). The SAN list
  must cover the real hostname/IP clients use — **no hosts-file
  edits are ever required**; if the client URL is not in the SAN
  list, hostname verification fails. Rotate by deleting
  `server-cert.pem` + `server-key.pem` and restarting; an existing
  server cert is reused as-is, so a changed SAN list only takes
  effect after that delete + restart.
- Agents pin the **CA, not the leaf** — leaf rotation does not break them.
- Client certs: 90 days, CN = enrolled hostname, ClientAuth only.
  Issued only in exchange for a single-use enrollment token.
- Enrollment tokens: single-use, default 24 h expiry (max 7 days),
  stored only as SHA-256 hashes, plaintext shown once at creation.
- Revocation: issued certs are recorded in SQLite (SHA-256 fingerprint
  + serial). Revoke in the UI (Tokens tab) or
  `POST /api/v1/admin/certs/:fingerprint/revoke` — the report handler
  checks the blocklist on every report. No CRL file in v1; the
  server-side blocklist is the revocation mechanism.
- Cert dates are dynamic (now + 90 d / 2 y / 10 y), not hard-coded.

## Offline queue encryption

Queue key: a random 256-bit key generated on the agent's first run,
stored at `<data_dir>/queue.key` (0600 on Unix). It never leaves the
host, is never sent to the server, and is never stored in the
inventory. Queued reports are AES-256-GCM files under
`<data_dir>/queue/`. If the key is lost, queued reports are
unrecoverable — intentional: the queue holds only inventory data,
so loss is safe, and a new key is generated on next run.

## Deployment on 1070-d (live, 2026-12-09)

- Port **8444** — 8443 on 1070-d is already taken by the certbot
  nginx/docker proxy (answers 404). Listen `0.0.0.0:8444`.
- Systemd **user** service: `~/.config/systemd/user/fleetinv-server.service`
  (see `deploy/fleetinv-server-user.service`), app `~/fleetinv`,
  data `~/fleetinv-data`, web `~/fleetinv/web/dist`.
- Env file `~/fleetinv/server.env` (0600) holds
  `FLEETINV_ADMIN_PASSWORD` (generated on 1070-d, min 16 chars,
  first run only) and
  `FLEETINV_SERVER_SANS=localhost,fleetinv,127.0.0.1,1070-d.tail8977ff.ts.net,192.168.2.20,100.119.58.122`.
- **Client URL: `https://1070-d.tail8977ff.ts.net:8444`** — the
  tailnet name is in the server cert SANs, so clients connect
  directly with the CA pinned and no hosts-file edits.
- Back up `~/fleetinv-data/ca-key.pem` separately, off the server.

## Quickstart (Linux, verified live 2026-12-09 — see `docs/LIVE-VERIFY.md`)

```bash
# 1. Build
cargo build --release          # server + agent
cd web && npm install && npm run build && cd ..

# 2. Start the server (first run creates the CA + break-glass admin)
FLEETINV_ADMIN_PASSWORD='<at-least-16-chars>' \
  ./target/release/fleetinv-server \
  --data-dir ./data --addr 127.0.0.1:8443 --web-dir ./web/dist

# 3. In the UI (https://127.0.0.1:8443, accept the private-CA cert),
#    sign in as admin, Tokens tab -> Create one-time token (24h).
#    Copy the token — it is shown once.

# 4. On a host: copy the server's data/ca.pem to the agent data dir,
#    then enroll (once) and report:
mkdir -p /var/lib/fleetinv-agent
cp ca.pem /var/lib/fleetinv-agent/ca.pem
./fleetinv-agent --server-url https://<server>:8443 \
  --data-dir /var/lib/fleetinv-agent --enroll <TOKEN>
./fleetinv-agent --server-url https://<server>:8443 \
  --data-dir /var/lib/fleetinv-agent
# Run the agent daily + on boot via the systemd timer in deploy/
# (or a Windows Scheduled Task — see deploy/windows.md).
```

Admin password: set `FLEETINV_ADMIN_PASSWORD` (min 16 chars) on first
run only. There is no password reset in v1 — if it is lost, delete the
`admins` row in SQLite and restart with a new password (documented
in `deploy/`).

## API (all under `/api/v1`, HTTPS only)

- `GET /api/v1/health` — no auth, `{status: ok}`.
- `POST /api/v1/enroll` — `{token, hostname}` → client cert + key + CA.
- `POST /api/v1/report` — mTLS required, CN must match hostname.
- Admin (session cookie, break-glass admin): `POST /api/v1/admin/login`,
  `POST /api/v1/admin/logout`, token CRUD, cert list/revoke.
- Queries: `GET /api/v1/hosts`, `GET /api/v1/hosts/:hostname`,
  `GET /api/v1/software?q=`, `GET /api/v1/patches?status=`,
  `GET /api/v1/audit`, `GET /api/v1/export.csv`.

## Web UI

Dashboard (host count, pending/unknown patches), host list/detail,
fleet-wide software search, patch-status filters, enrollment-token
admin, client-cert list/revoke, audit view, CSV export. Read-only
except enrollment-token management.

## Testing

```bash
cargo test --workspace   # common 9, agent 4, server 1 (CA round-trip)
```

Unit tests cover normalisers, fake Windows/Linux data (dpkg/rpm/
apt parsers, Windows-shaped reports), TLS/enrollment (CA + client
cert round-trip), and the no-secrets-in-payload scan. See
`docs/LIVE-VERIFY.md` for the live end-to-end check.

## Backup

Stop the server (or use the SQLite backup API), copy
`<data_dir>/fleetinv.db` + `<data_dir>/*.pem` + config. Retention is
configurable in the server (default: latest report per host is the
current view; report rows are kept for history — see SPEC §14).

## Open items — resolved in v1

- TLS backend: `rustls` (agent + server), no OpenSSL dependency in
  the Rust code. OpenSSL is used only by the optional deploy scripts.
- Snap: ships in v1.0 (read-only collector, payload already supports
  optional sources). Flatpak also collected.
- HKCU uninstall keys: **no** (default) — per-user, noisy, not a
  reliable fleet source.
- Per-host interval override: **no** in v1 — scheduling is host-local
  (systemd timer / Scheduled Task). Add via API later if needed.

## What was NOT tested here

- Windows agent: code paths are present and cross-compile for
  `x86_64-pc-windows-gnu` (see `docs/LIVE-VERIFY.md`), but there is
  no Windows host in this VM, so Windows collection was **not** run
  live. The Linux agent was run live end-to-end.
- Real fleet scale: tested with one host; SQLite is fine for a
  handful of admins and a small fleet, which is the stated scope.
