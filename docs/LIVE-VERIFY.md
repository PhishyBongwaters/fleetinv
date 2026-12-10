# fleetinv v1 — live verification log
#
# NOTE: this is a dated record of the 2026-12-09 verification run, not
# a current guide. Test counts and the Windows live-test status in it
# are as they stood then (14 tests passed at the time; the suite has
# since grown, and the Windows agent has since been run live).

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

### Windows live test — NOT YET RUN (Rob only, on god)

The first live Windows run must be done by Rob on god — autonomous
commands there are forbidden, so no agent run has been attempted.
Script: `deploy/windows-live-test.ps1`. It enrolls once with a
one-time token from the UI, then sends one report, and prints the
counts. Run it as a normal user, not admin:

```powershell
.\windows-live-test.ps1 -Token <TOKEN> -AgentPath C:\Users\Rob\Downloads\fleetinv-test\fleetinv-agent.exe
```

Check after: the script prints `report sent for <hostname> (<N> software, <M> patches`,
and the web UI Hosts list shows the same host with the same counts.
A failed enroll does not spend the token; a successful one does.
**Do not claim Windows works until this has run and the host is visible in the UI.**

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

## Fix verification run — 2026-12-09 (audit fixes, unpushed)

Test server in `/tmp/fleetinv-fix/`, musl static server binary,
fresh data dir, throwaway admin password. All commands on this VM.

Note on VM state: the VM restarted between the v1 verify and this
run. `/var/log/dpkg.log` then contained only the musl install
(3 `status installed` events) and `/var/log/apt/history.log` no
longer existed. Counts below are the real numbers from that state,
not the earlier 793/122 run.

### 1. CA embedded in the agent binary

- Built the musl agent with `FLEETINV_CA_PEM=/tmp/fleetinv-fix/server-data/ca.pem`.
  Binary: static-pie linked, contains 1 `BEGIN CERTIFICATE` string.
- Enrolled with **no `ca.pem` file in the agent data dir** (dir
  contained only the client cert/key after enroll):
  `enrolled — client certificate saved (expires 2027-03-09T19:52:31Z)`.
- Report sent: `htch-runtime (787 software, 3 patches)`.
- Fallback, gnu agent built **without** `FLEETINV_CA_PEM` (0 cert
  strings in the binary):
  - No `ca.pem` → exit 1, `Error: no CA in this agent binary
    (rebuild with FLEETINV_CA_PEM=<ca.pem>) and no ca.pem in data
    dir — run --enroll is impossible without a trusted CA`. The
    token was **not** spent: the same token enrolled successfully
    after copying `ca.pem` in.
  - With `ca.pem` copied → enrolled + report sent (787 software,
    3 patches). Fallback works, no trust-on-first-use anywhere.

### 2. Static binaries

- `cargo build --release --target x86_64-unknown-linux-musl`
  (rust std target added via rustup; `x86_64-linux-musl-gcc` from
  musl-tools 1.2.4-2, installed from the .deb directly because
  `apt-get update` hung on the cogentco mirror — that mirror was
  removed from `/etc/apt/sources.list.d/ubuntu.sources`, after
  which `apt-get update` finished in ~10s).
- `file` on both binaries: `ELF 64-bit LSB pie executable, x86-64,
  static-pie linked`. `ldd` on the agent: `statically linked`.
- Agent 4,775,056 bytes (embedded-CA build). Windows exe rebuilt
  too after the VM restart wiped the mingw linker:
  `fleetinv-agent.exe` 4,485,544 bytes, PE32+.

### 3. Windows live test — still NOT YET RUN

Script `deploy/windows-live-test.ps1` is ready for Rob to run on
god (enroll once + one report, normal user, not admin). No Windows
report has reached any server. Do not claim Windows works.

### 4. Least privilege — run as `nobody`

- Enrolled and reported as user `nobody` (data dir owned by
  nobody, binary copied to a world-readable path): enroll exit 0,
  `report sent for htch-runtime (787 software, 3 patches)` —
  **identical counts to the root run**. No collector failed
  low-priv in a way that changed the result; the only privileged
  read (`/sys/class/dmi/id/product_uuid`) fails soft to `unknown`
  by design. Client cert/key and `queue.key` are 0600, owned by
  nobody.
- For reference (not re-claimed here): the 1070-d agent already
  runs as user `phishy` (non-root) and reported 2046 software /
  99 patches on 2026-12-09.

### 5. Linux installed patches

- New collectors: `/var/log/dpkg.log` (`status installed`, latest
  per package), fallback `/var/log/apt/history.log`. Both logs
  rotate, so the list is bounded by log retention.
- Live: 3 installed patches, all source `dpkg-log` —
  `musl 1.2.4-2`, `musl-dev 1.2.4-2`, `musl-tools 1.2.4-2`,
  `installed_on 2026-12-09 19:45:22` — exactly the 3 `status
  installed` events in the current `/var/log/dpkg.log`.
  Pending patches: 0 (`apt list --upgradable` returned nothing).
- Unit tests added: `parse_apt_history_basic`,
  `parse_dpkg_log_basic` (both pass; latest-entry-per-package wins).

### Test suites (after fixes)

`cargo test --workspace`: common 11 passed, agent 4 passed,
server 3 passed — **18 passed, 0 failed** (was 16; +2 new parser
tests). Web UI rebuilt (`npm run build`, asset
`index-BeVysAU-.js`); the served JS contains the new token text
("embedded in it").
