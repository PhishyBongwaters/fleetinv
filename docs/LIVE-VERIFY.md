# fleetinv v1 — live verification log

Date: 2026-12-09, on this VM (`htch-runtime`, Ubuntu 24.04, x86_64).
All commands run from `~/workspace/fleetinv/`. Test server only —
data in `/tmp/fleetinv-live/`, test admin password (a throwaway
test-instance password, server/data in /tmp only, now deleted).

## Test suites (cargo test --workspace)

```
common: 9 passed (normalisers, dpkg/rpm/apt parsers, os-release,
        secret scan pass + block)
agent:  4 passed (Linux collect, Windows-shaped report, queue round-trip,
        Windows normalisation)
server: 1 passed (CA + server cert + client cert round-trip)
Total: 14 passed, 0 failed.
```

## Release build

```
cargo build --release
  target/release/fleetinv-agent   4.9M
  target/release/fleetinv-server  6.5M
```

Two build bugs found and fixed during verification (both in the log
because they matter for the next build):

1. axum 0.8 route syntax: `:param` / `/*path` panic at startup —
   fixed to `{param}` / `{*path}`.
2. rustls CryptoProvider: panicked at startup ("could not automatically
   determine the process-level CryptoProvider") — fixed by installing
   the ring provider explicitly in `main()`.

## End-to-end (live)

Server started:
```
FLEETINV_ADMIN_PASSWORD='fleetinv-test-admin-password-1' \
  ./target/release/fleetinv-server \
  --data-dir /tmp/fleetinv-live/server-data --addr 127.0.0.1:8443 \
  --web-dir ./web/dist
```
Observed: `break-glass admin 'admin' created`, `generated new private
CA`, `listening on https://127.0.0.1:8443`.

- `GET /api/v1/health` → `{"service":"fleetinv-server","status":"ok","version":"1.0.0"}`
- `GET /` → React UI HTML served (Vite build, `dist/index.html` +
  `assets/index-*.js`, 234 kB).
- `GET /api/v1/hosts` unauthenticated → `{"error":"not logged in"}` HTTP 401.
- Login with wrong password → HTTP 401 `invalid credentials`.
- Login with the test password → HTTP 200 `{"status":"ok","username":"admin"}`.
- `POST /api/v1/admin/tokens` → token created (id 1, label `test-host`,
  24 h expiry, plaintext shown once).
- Agent enroll:
  ```
  cp server-data/ca.pem agent-data/ca.pem
  fleetinv-agent --server-url https://127.0.0.1:8443 \
    --data-dir agent-data --enroll <TOKEN>
  ```
  Observed: `enrolled — client certificate saved (expires 2027-03-09…)`.
  Second enroll with the same token → HTTP 401 `token already used`
  (single-use enforced).
- Agent report:
  ```
  fleetinv-agent --server-url https://127.0.0.1:8443 --data-dir agent-data
  ```
  Observed: `report sent for htch-runtime (793 software, 122 patches;
  0 queued flushed)`.
- `GET /api/v1/hosts` → one host: `htch-runtime`, Ubuntu 24.04,
  x86_64, `software_count: 793`, `patch_count: 122`,
  `pending_patches: 122`.
- `GET /api/v1/software?q=openssl` → `openssl 3.0.13-0ubuntu3.16`,
  source `dpkg`.
- `GET /api/v1/patches` → 122 pending (e.g. `binutils 2.42-4ubuntu2.11
  available`, source `apt`).
- `GET /api/v1/hosts/htch-runtime` → 793 software, 122 patches.
- `GET /api/v1/export.csv` → CSV with header + 793 rows.
- `GET /api/v1/audit` → login_ok, login_failed, token_created,
  enroll_ok, report_ok, each with actor, time and source IP.

## Negative tests (all passed)

1. Report **without** a client cert → HTTP 401 `client certificate required`.
2. Report **with** a client cert but a secret in the payload
   (`password=…` in a version field) → HTTP 400, rejected by the
   secret scan. The host's real report was unaffected.
3. Agent pointed at a dead port (`127.0.0.1:9999`) → exit 0,
   `queued (1 reports pending)`, one AES-GCM file in `queue/`.
   Pointed back at the live server → `1 queued flushed`, queue empty.
4. Cert revoked in the UI (`POST /api/v1/admin/certs/:fingerprint/revoke`
   → `{"status":"ok","updated":1}`), then agent report → HTTP 401
   `client certificate revoked`.
   - Bug found here: the agent queued a permanently-rejected report
     forever. Fixed in the agent: 4xx is now a permanent rejection —
     it is not queued, queued copies are dropped, and the agent prints
     `re-enroll this host`. Re-tested: revoked cert → 0 queue files.
5. Re-enroll with a fresh token after revocation → new cert issued,
   agent report sent again, host `last_seen` updated.

## Windows agent

- `cargo build --release -p fleetinv-agent --target x86_64-pc-windows-gnu`
  → `fleetinv-agent.exe` produced (see build output; mingw linker
  installed via apt for this).
- **Not run live:** there is no Windows host in this VM. Windows
  collection code paths (HKLM uninstall keys, Get-HotFix) are present
  and compile, and Windows-shaped data is exercised in unit tests,
  but no Windows report was ever sent to a server here.

## Low-privilege collection (Linux)

The live agent ran as root in this test (the VM user), but the
collectors used are all unprivileged reads: `dpkg-query`,
`apt list --upgradable`, `/etc/os-release`, `uname`. The one
privileged read, `/sys/class/dmi/id/product_uuid`, fails soft to
`unknown` for a low-priv account — by design, per SPEC §7.1.
A dedicated low-priv service account is configured in
`deploy/fleetinv-agent.service`; that account was not exercised live
here (single-user VM).

## Known limitations (v1)

- One shared break-glass admin: audit shows the account, not the person.
- Revocation is a server-side blocklist, no CRL file.
- Retention: latest report per host is the current view; report rows
  are kept for history, no age-based purge yet.
- Windows agent: compiled only, not run live (above).
