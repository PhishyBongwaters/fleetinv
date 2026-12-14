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
     `re-enroll this host` (a 401 is the case where that advice applies; the
     413 wording is in §5.2). Re-tested: revoked cert → 0 queue files.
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
one-time token from the UI, sends one report, prints the counts, and then
records the cumulative-update checks (see the template below). Run it as a
normal user, not admin:

```powershell
.\windows-live-test.ps1 -Token <TOKEN> `
  -AgentPath C:\Users\Rob\Downloads\fleetinv-test\fleetinv-agent.exe `
  -ServerUrl https://<server>:8443
```

Check after: the script prints `report sent for <hostname> (<N> software, <M> patches`,
and the web UI Hosts list shows the same host with the same counts.
A failed enroll does not spend the token; a successful one does.
**Do not claim Windows works until this has run and the host is visible in the UI.**

The script's last step is the cumulative-update check. It prints a block and
saves the same lines to `live-test-<hostname>-<YYYY-MM-DD-HHmm>.txt` next to the
script. Replace the `<…>` placeholders below with the real lines of that file,
add the date to the heading, and keep the block under a real heading. Do not
invent a value: if a line is missing, record that it is missing.

The template, which is the shape the script prints:

```
host: <HOSTNAME>  user: <DOMAIN>\<USER>  at: <YYYY-MM-DD HH:MM:SS> UTC

-- what the agent reports (--dry-run payload; writes no data dir, no log) --
payload: <path to the saved dry-run JSON>
os.build: <build.revision, or <absent>>
collectors os-build: <ok (build.revision), or unknown: ...>
collectors cbs-rollup: <ok (rollup build ...), or unknown: ...>
cbs-rollup patch row: id=<build.revision> installed_on=<YYYY-MM-DD HH:MM:SS> installed=<True|False> status=<status>

-- what CBS says (raw CurrentState values, newest build revision first) --
CBS rollup packages: <count>
  <Package_for_RollupFix~...~~build.revision.x.y>  CurrentState 0x<hex>  install <YYYY-MM-DD HH:MM:SS>
CBS installed (newest CurrentState 0x70): <build.revision, or <none>>
CBS not installed (other CurrentState): <count>

-- Get-HotFix, to see whether it lists the same update --
hotfix count: <count>
hotfix KBs: <KB1, KB2, ..., or <none, or not permitted>>
```

What to check in that block:

- `cbs-rollup patch row: id=` and the build in `collectors cbs-rollup` both equal
  `CBS installed (newest CurrentState 0x70)`.
- No package listed with a state other than `0x70` appears as the reported row.
- `os.build` equals the build revision from `CurrentState 0x70`, and the last
  digits of `cmd /C ver` agree with it.
- If `collectors cbs-rollup` starts with `unknown:`, record what the CBS block
  shows for the same host: no rollup package at all, an unreadable key, or only
  packages in another state. That tells the next reader which case was real.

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
report has reached any server. Do not claim Windows works. Its last
step records the cumulative-update checks; put the output under the
fill-in template in "Windows live test — NOT YET RUN (Rob only, on
god)" above, which is the only place a Windows capture belongs.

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

## §2 collector observability — 2026-12-14

Added on top of `1f7ae53` (working tree, not committed):
`reports.agent_version` and `reports.collectors_json` behind
`PRAGMA user_version = 2`; `GET /api/v1/hosts/<hostname>` returns
`agent_version` and `collectors`; `snap`, `flatpak` and `dnf` now record a
status in every case. Docs updated in the same change (`docs/configuration.md`
collector-status vocabulary, SPEC §7.4.1 sentinel decision).

### Test suites (cargo test --workspace)

agent 4 passed, common 11 passed, server 8 passed — **23 passed, 0 failed**
(was 21; +2 new tests: `store_report_persists_agent_version_and_collectors`,
`migrate_v1_to_v2_adds_report_meta_columns`). `migrate_legacy_v0_db` now
asserts `user_version = 2` for a v0 database opened by the current code.

### Migration

- Exercised by unit test: `migrate_v1_to_v2_adds_report_meta_columns` builds a
  hand-made v1 database (events tables, `user_version = 1`, one report row),
  opens it, and asserts `user_version = 2`, the old row kept, and
  `agent_version = ''` / `collectors_json = '{}'` for that old row.
- **Not** exercised against a real `fleetinv.db` from a deployed pre-§2
release. Do that before shipping.

### §4 retention — 2026-12-14

Added on top of the §2 work: `user_version = 3` creates
`idx_reports_received`, `idx_reports_host_latest` and `idx_audit_at`;
`Db::purge_older_than()` deletes old reports with their `software`, `patches`,
`software_events` and `patch_events` rows, plus old `audit_log` rows on their
own window; `start_retention_task()` runs it every 6 hours with the first tick
at startup.

- `cargo test --workspace`: **25 passed, 0 failed** (was 23; +2 tests:
  `migrate_v3_adds_retention_indexes`, `purge_keeps_latest_report_per_host_and_hosts_rows`).
- The purge test seeds a database with reports from 2020 and 2099, purges at
  `2021-01-01`, and asserts the exact per-table counts, that only the
  non-newest old report is removed, that `hosts` and current `software` rows
  survive, and that a second purge removes nothing.
- **Not** measured: purge duration, and whether a report that arrives during a
  purge is delayed noticeably. Both used to share one `Mutex<Connection>`, so the wait
  is real by construction; the size is unknown.
- **Not** measured under concurrent load. The design bounds a report's wait to
  one 500-row batch, but no load test was run.

### §2/§4 follow-ups — 2026-12-14

- `dpkg` and `rpm` now record their own status, so a zero-package answer is not
  mistaken for a failure. Checked with fake binaries: `dpkg-query` exit 0 with
  no output → `dpkg: ok (0 packages)` (rpm is not tried); exit 1 →
  `dpkg: unknown: dpkg-query failed (exit 1)` with `rpm: not installed`; no dpkg
  and one rpm package → `dpkg: not installed`, `rpm: ok (1 packages)`; neither
  tool → `dpkg: not installed`, `rpm: not installed`. This host reports
  `dpkg: ok (257 packages)`. The `dpkg/rpm` summary key was dropped: each tried
  tool now has its own key, so the summary only repeated them.
- The retention purge now opens its own connection and deletes in 500-row
  batches. Live check: aged a real report to 2020, added a second old report
  that is the newest for the host, then started the server with
  `--retention-days 1`. Startup log:
  `retention purge in 8 ms: reports=1 software=257 patches=257 software_events=258 patch_events=257 audit_log=1`.
  Afterwards: `reports [2]` (the newest, still old, report kept), `software` 1
  row, `hosts` 1, and the old audit row gone. The timer path is now observed in
  a live log, not only in a unit test.
- `cargo test --workspace`: 26 passed, 0 failed (+1 test:
  `purge_runs_on_its_own_connection_for_a_file_db`).

### End-to-end (live, debug build)

Server on `127.0.0.1:9443`, data in `/tmp/fi/`, throwaway admin password, dev
build of the agent (no embedded CA, so `ca.pem` was copied into the agent data
dir — the documented dev path).

- `GET /api/v1/health` → `{"service":"fleetinv-server","status":"ok","version":"1.0.0"}`
- login → `{"status":"ok","username":"admin"}`; token created (64 chars);
  agent enrolled (`client certificate saved`); report sent —
  `257 software, 257 patches`.
- `GET /api/v1/hosts/<host>` → `agent_version: "1.0.0"`,
  `collectors: {"apt":"ok","dpkg":"ok","dpkg-log":"ok (257 installed)","snap":"not installed"}`,
  `software: 257`, `patches: 257`.
- `GET /api/v1/hosts` shape unchanged (`hostname`, `os_*`, counts,
  `pending_patches`), and still returns only current state.
- Database after the run: `user_version: 2`; newest `reports` row
  `('1.0.0', '{"apt":"ok","dpkg":"ok","dpkg-log":"ok (257 installed)","snap":"not installed"}')`.

### Collector status cases (fake binaries on `PATH`)

| Case | Result in `collectors` |
|---|---|
| `snap list` header only | `snap: ok (0 snaps)` |
| `snap list` exit 2 | `snap: unknown: snap list failed (exit 2)` |
| no `snap` binary | `snap: not installed` |
| `flatpak list` one app | `flatpak: ok (1 apps)` |
| `flatpak list` empty, exit 0 | `flatpak: ok (0 apps)` |
| `flatpak list` exit 3 | `flatpak: unknown: flatpak list failed (exit 3)` |
| no `flatpak` binary | `flatpak: not installed` |
| `dnf check-update` exit 100, one line | `dnf: ok (1 pending)` |
| `dnf check-update` exit 0 | `dnf: ok (0 pending)` |
| `dnf check-update` exit 1 | `dnf: unknown: dnf check-update failed (exit 1)` + the `patch-status` unknown row |
| `apt list --upgradable` one pending line | `apt: ok` + 1 pending row |
| `apt list` exit 1, `dnf` exit 0 | `apt: unknown: apt list failed (exit 1)`, `dnf: ok (0 pending)` |
| no `apt` binary, `dnf` exit 100, one line | `apt: not installed`, `dnf: ok (1 pending)` |
| no `apt`, no `dnf` | `apt: not installed`, `dnf: not installed`, `patch-status: unknown: …` |
| `apt` exit 1, no `dnf` | `apt: unknown: apt list failed (exit 1)`, `dnf: not installed`, `patch-status: unknown: …` |

The cases for "no `apt`/`no `dnf`" need a `PATH` without `/usr/bin` (a fake
binary of the same name is not enough — the real one would still be found).

### §2 gap closed the same day

At the first pass `apt` wrote no key when `apt list --upgradable` failed, so the
reason was lost. It now reports `unknown: apt list failed (exit n)`, and a host
without `apt` reports `apt: not installed`. Decision: a missing tool is reported
as `not installed` rather than omitted, so "not present" and "failed" never look
alike. `dnf` follows the same rule and reports `not installed` when absent.

Host detail in the web UI now shows `agent_version` and a "Collector status"
table (added the same day). Both states were rendered in jsdom: with data the
three rows appear and the `unknown` row is red; with `collectors: {}` the table
is replaced by a "No collector status for this host yet" note. The React component was rendered in jsdom against
canned API data: the four rows appeared in key order and the `unknown: …` row
was coloured. It was **not** viewed in a real browser — no browser was
available in this VM that could reach the server (no system libraries for a
headless Chromium, no root to install them, and the cloud browser cannot reach
`127.0.0.1`). Treat the UI as render-checked, not visually checked.

### §5.2 per-request connections — 2026-12-14

- `Db::conn()` gives each request its own connection (pooled, at most 16 idle);
  a `:memory:` database keeps the one shared connection. `store_report` and each
  purge batch are immediate transactions with `busy_timeout = 5000`. Without
  the immediate flag, four concurrent ingests returned
  `500 database is locked` on a deferred lock upgrade.
- Probe: send one `GET /api/v1/hosts` 20 ms into a running ingest of a
  1200-package report, 8 trials, same payload and same 2-core VM for both
  builds. Old = HEAD `1f7ae53`, new = this working tree.

| Server | write p50 | read sent mid-write p50 | max |
|---|---|---|---|
| one `Mutex<Connection>` (old) | 93 ms | 28.5 ms | 98.9 ms |
| per-request pooled (new) | 94 ms | 2.8 ms | 5.1 ms |

  The old build shows the wait plainly: single reads took 54.2, 55.5, 78.4 and
  98.9 ms, each waiting for the rest of the ingest. The new build never passed
  5.1 ms.
- Sequential reads are unchanged: 200 keep-alive GETs, p50 1.13 ms before and
  1.38 ms after.
- Caveat, measured: 4 writers plus 8 readers on 2 cores is slower than before
  for both reads and writes (new: 4 writes 575–827 ms, read max 283–537 ms;
  old: 4 writes 275–386 ms, read max 212–300 ms). Reads no longer park on the
  mutex, so they now compete for CPU. The lock is gone; the box is too small to
  show a win in that shape.
- Found while measuring, then fixed: a report body over 256 KB was rejected
  with `413 Failed to buffer the request body: length limit exceeded`, because
  axum's default body limit was never raised. `/api/v1/report` now takes 8 MiB.
  Live check on a fresh build with the enrolled test cert:
  - 3,253,111-byte report (20000 packages): `HTTP 200`,
    `{"host":"64nl2jzmsr","status":"ok"}`, 20000 software rows in the DB.
  - 8,955,331-byte report: `HTTP 413`, same message — the limit still exists.
- Agent side, tested end to end against a fake TLS server that answers 413
  (real agent binary, enrolled test cert): exit 0, 0 queue files, and
  `report rejected, not queueing — HTTP 413 Payload Too Large: …` followed by
  `the report is larger than the server accepts — cut the package list, or
  raise the server's report body limit`. The same fake server answering 401
  still prints the re-enroll advice. Before this, every 4xx printed the
  re-enroll line.
- `cargo test --workspace`: 32 passed (+6:
  `conn_gives_each_request_its_own_connection`,
  `memory_db_keeps_one_shared_database`,
  `concurrent_store_reports_on_a_file_db_both_succeed`,
  the agent's `only_a_rejection_carries_advice` /
  `a_413_advice_names_size_not_the_certificate`, and
  `ca::tests::stored_cert_san_mismatch_is_reported`). The concurrency test runs two
  threads on a file database with 2000-package reports; with `store_report`
  changed back to a deferred transaction it fails with `database is locked`.

### §5.5 server-cert SAN warning — 2026-12-14

- Fresh data dir, first start (default SANs) creates the certificate, no
  warning. Second start with `--server-sans
  localhost,fleetinv,127.0.0.1,fleet.example.com` reuses the stored certificate
  and prints, then serves normally:

```
fleetinv-server: WARNING: the stored server certificate SANs differ from --server-sans
fleetinv-server:   certificate: localhost, fleetinv, 127.0.0.1
fleetinv-server:   configured:  localhost, fleetinv, 127.0.0.1, fleet.example.com
fleetinv-server:   NOT in the certificate: fleet.example.com — clients using these names fail with "certificate not valid for name …"
fleetinv-server: to apply the configured list: stop the server, delete server-cert.pem and server-key.pem, start again. Agents pin the CA, so they do not re-enroll
```

- The client side of the same failure, run for real: a server started with
  `--server-sans localhost` on `127.0.0.1:9453`, then the agent pointed at
  `https://127.0.0.1:9453`. Agent stderr:
  `server unreachable (error sending request for url (…): client error
  (Connect): invalid peer certificate: certificate not valid for name
  "127.0.0.1"; certificate is only valid for DnsName("localhost")); queueing
  report`, 1 queue file. Before this change the agent printed only the URL.
- Test: `ca::tests::stored_cert_san_mismatch_is_reported` — same list in another
  order and another case gives no warning; an added name is reported as missing;
  a dropped name is reported as extra; the stored certificate is not rewritten.
- Docs: `docs/troubleshooting.md` row, `docs/configuration.md` paragraph, SPEC
  cert lifecycle.

### §5.7 troubleshooting rows — 2026-12-14

Docs-only change. Every new row quotes a message copied from a real run, not
from the source text. Reproduced with the debug agent binary and a test server:

- Dead port, agent data dir with `ca.pem` only:
  `fleetinv-agent: server unreachable (error sending request for url (...): client
  error (Connect): tcp connect error: Connection refused (os error 111)); queueing
  report`, then `queued (1 reports pending)`.
- A 40-byte file named `19700101T000000.000Z.json.enc` in `queue/`, then a run:
  `fleetinv-agent: dropping undecryptable queued report
  /tmp/qdrop/queue/19700101T000000.000Z.json.enc`. The file was deleted and the
  two real queued reports stayed, followed by `queued report still unsendable:
  ... Connection refused` and `queued (2 reports pending)`.
- Server up on `127.0.0.1:9460` (`/tmp/perf/server` data, `--retention-days 0`),
  agent with a trusted `ca.pem` but no client certificate, 2 queued reports:
  `queued report rejected, dropping it — HTTP 401 Unauthorized: {"error":"client
  certificate required"}` and the re-enroll advice, twice, then `report rejected,
  not queueing — HTTP 401 ...` for the new report. `queue files left: 0`.
- The collector strings in the new rows (`snap: unknown: snap list failed (exit
  n)`, `dnf: unknown: dnf check-update failed (exit n)`, `hotfix: unknown:
  Get-HotFix failed or unavailable`, `registry-hklm-32: unknown: cannot open
  uninstall key`) come from the fake-binary run above and from the code; no new
  collector run was needed.
- **Not run:** the two Windows rows. There is still no Windows host (§3), so
  `Get-ScheduledTaskInfo` and the `agent.cmd` redirect are documented from the
  PowerShell docs, not observed.

No source file changed, so the suite is unchanged: `cargo test --workspace` →
32 passed, 0 failed. The rows point at the tool that emits the message, and
`docs/configuration.md` documents the same collector vocabulary; its collector
table had a paragraph in the middle of it, which broke the table — moved below.

### §5.6 agent log file — 2026-12-14

New `agent/src/log.rs`: `log::init(<data-dir>)` appends to `agent.log` and
rotates at 1 MiB to `agent.log.1`. `log_say!` (stdout) and `log_warn!` (stderr)
keep the stream each line already used and also write
`"<UTC timestamp> <line>"`. Every `println!`/`eprintln!` in `agent/src/main.rs`
and the one in `agent/src/queue.rs` go through them. `main` was split into
`main` (create the data dir, open the log) and `run` (the work), so a fatal
`Err` is logged too.

Runs on this VM, debug agent, data dir `/tmp/aglog` (`ca.pem` only), dead port:

```
  stdout/stderr: fleetinv-agent: server unreachable (error sending request for url (https://127.0.0.1:9998/api/v1/report): client error (Connect): tcp connect error: Connection refused (os error 111)); queueing report
  stdout/stderr: fleetinv-agent: queued (1 reports pending)
--- agent.log after the run:
2026-12-14T09:32:54Z fleetinv-agent: server unreachable (error sending request for url (https://127.0.0.1:9998/api/v1/report): client error (Connect): tcp connect error: Connection refused (os error 111)); queueing report
2026-12-14T09:32:54Z fleetinv-agent: queued (1 reports pending)
```

Fatal path, same data dir, no `server_url` anywhere: exit code 1, and the log
gained `2026-12-14T09:32:54Z fleetinv-agent: server_url is required: set
FLEETINV_SERVER_URL, --server-url, or server_url= in agent.conf`.

`--dry-run` with a fresh data dir: `ls /tmp/agdry` → `No such file or directory`.
No data dir and no log, as documented.

`cargo test -p fleetinv-agent`: 7 passed (+1:
`log::tests::the_log_file_keeps_the_lines_and_rotates`, which checks the
timestamp on every line, both streams, the 1 MiB rotation and that the new
`agent.log` is empty).

**Not run on Windows.** There is no Windows host (§3). The log code has no
`cfg(windows)`, so the Scheduled Task path runs this same code, but no task on a
real host has written one. `deploy/windows.md` says "not run live yet" and
documents the file; its old claim of a successful live Windows run is gone.

The stdout path too: with a client certificate in the same data dir and the test
server on `127.0.0.1:9461`, the console printed
`report sent for 64nl2jzmsr (257 software, 257 patches; 1 queued flushed)` and
`agent.log` gained the same line with its timestamp. So a send that worked, a
send that was queued and a fatal error all leave a record.

Simplification pass on the same change: the dry-run output now uses the same two
helpers as the rest of the agent (it had its own `println!`/`eprintln!` pair),
`enroll` no longer re-creates the data dir that `main` has created, and the
rotation branch builds the `agent.log.1` path only when it rotates. Re-checked
with the rebuilt binary: `--dry-run` still prints pure JSON on stdout and
`fleetinv-agent: dry run — 257 software, 257 patches; nothing sent, nothing queued`
on stderr; a dead-port run still wrote both fail-soft lines to `agent.log` with
timestamps. `cargo test -p fleetinv-agent`: 7 passed.

`docs/payloads.md` now states the origin of each example: the Linux one is a
shortened real report, the Windows one is hand-written from
`agent/src/collect_windows.rs` and its heading says "hand-written, not captured",
because no Windows report has ever reached a server.

The hand-written Windows example was then checked value by value against
`agent/src/collect_windows.rs`, and the Linux example against
`collect_linux.rs`/`common/src/lib.rs`. Corrected: `registry-hklm-*` report
`ok (n entries)` (not `ok`); `publisher` is the normalised form, so
`Google LLC` becomes `Google` (the allow-list strips ` llc`); `package_id` is
the registry key name with case kept, so an MSI entry is `{GUID}`, not a
lower-cased display name; `name_normalized` keeps the case of `DisplayName`;
`dpkg` reports `ok (n packages)`; a `flatpak` item keeps `org.mozilla.firefox`
in `name_raw`; the `dpkg-log` patch title ends in `installed` and `installed_on`
is the log's `YYYY-MM-DD HH:MM:SS`. The Windows acquisition table gained the
hardware-UUID line (not collected on Windows in v1) and the field rules. Both
JSON blocks parse and their keys match the `Report` types, with collector keys
in the sorted order a `BTreeMap` writes.

Found while checking, then fixed: `collect_linux.rs` took a snap item's
`publisher` from `parts.get(2)`, which is the `Rev` column of `snap list`, not
the `Publisher` column. The parser is now `parse_snap_list`, and it reads the
column positions from the header line, so a publisher name with a space stays
whole and `Rev` can never take its place. A `-` publisher (a snap installed
from a local file) becomes `null`, and a header of another shape leaves
`publisher` unknown instead of guessing a column. New tests:
`snap_items_take_the_publisher_column`,
`snap_publisher_is_empty_when_snap_shows_a_dash`,
`snap_list_edge_cases_stay_honest` (header only, non-ASCII name, two spaces
inside the publisher name),
`snap_list_without_the_usual_header_keeps_unknown_publisher`.
Not run here: this VM has no `snap`, so the parser was tested on tables built
to the `snap list` layout, not on output from a real snapd.

`docs/payloads.md` now states the snap field rule (publisher is the
`Publisher` column as printed, so `canonical**` keeps the verified mark; `-`
becomes `null`).

## 2026-12-14 — a busy server no longer drops the report

Every 4xx used to be a `SendError::Rejected`, so a `408` (the server timed out
reading the request) or a `429` (too many requests) dropped the queued report.
Those two are now `SendError::Retry` in `is_retryable_status`, so the report
stays queued and the next run tries again. The choice moved into
`send_failure`, so the split is tested without a server:
`a_busy_server_keeps_the_report_queued` checks 408/429 as `Retry` with no
advice, 400/401/403/413/422 as `Rejected`, and 502 as `Retry`.

Proved end to end as well, then. Debug agent (real binary, the enrolled test
cert in the data dir, `ca.pem` from `/tmp/perf/agent`) against a fake TLS server
on `127.0.0.1:9470`: python `http.server` over `ssl`, the test server's own
certificate and key, client certificate optional, and every
`POST /api/v1/report` answered `429` with body
`{"error":"server busy, try again later"}`.

```
=== 1. dead port 9998, so one report is queued
fleetinv-agent: send failed (error sending request for url (https://127.0.0.1:9998/api/v1/report): client error (Connect): tcp connect error: Connection refused (os error 111)); queueing report
fleetinv-agent: queued (1 reports pending)
queue files: 1
=== 2. fake TLS server answers 429 on 9470
fake-server: POST /api/v1/report -> 429
fleetinv-agent: queued report still unsendable: server rejected report: HTTP 429 Too Many Requests: {"error":"server busy, try again later"}
fleetinv-agent: send failed (server rejected report: HTTP 429 Too Many Requests: {"error":"server busy, try again later"}); queueing report
fleetinv-agent: queued (2 reports pending)
queue files after 429: 2
```

`ls -l /tmp/q429/queue` still showed both files, and the fake server logged two
`POST /api/v1/report -> 429` lines, so the requests did reach it:

```
total 161
-rw------- 1 … 81940 Dec 14 11:26 20261214T112642.506Z.json.enc
-rw------- 1 … 81940 Dec 14 11:26 20261214T112644.758Z.json.enc
```

A `408` on `127.0.0.1:9471` behaved the same way — `queued report still
unsendable: server rejected report: HTTP 408 Request Timeout: …`, then
`queued (3 reports pending)` and 3 files. The data dir's own `agent.log` kept
the same lines with timestamps:

```
2026-12-14T11:26:53Z fleetinv-agent: queued report still unsendable: server rejected report: HTTP 408 Request Timeout: {"error":"server busy, try again later"}
2026-12-14T11:26:53Z fleetinv-agent: send failed (server rejected report: HTTP 408 Request Timeout: {"error":"server busy, try again later"}); queueing report
2026-12-14T11:26:53Z fleetinv-agent: queued (3 reports pending)
```

Contrast, to show the split is not "keep everything": a copy of the same data
dir against a server answering `400` on `127.0.0.1:9472` dropped all three
queued reports and did not queue the new one — `queued report rejected,
dropping it — HTTP 400 Bad Request: …` three times with the
`report rejected, not queueing — HTTP 400 Bad Request: …` line, then
`queue files in /tmp/q400 after 400: 0`, while `/tmp/q429` still held its 3
files. The fake servers were stopped with `fuser -k <port>/tcp`.

The message printed when a new report cannot be sent changed from
`server unreachable (…)` to `send failed (…)`, because in the 408/429 case the
server did answer. The sample log in `deploy/windows.md` uses the new wording.
The captures earlier in this file, and the lines quoted in `REVIEW.md`, are as
they were recorded, so they still show `server unreachable`.

`docs/troubleshooting.md`: the `server unreachable` row is now `send failed` and
names 408/429; the two reject rows say that a 408/429 queues the report instead;
the `queued report still unsendable` row names 408/429 as retryable causes.

## 2026-12-14 — where Windows keeps the last monthly cumulative update

Asked to confirm the key. Three public sources agree, and they answer different
questions:

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` — `CurrentBuild` (or
  `CurrentBuildNumber`, REG_SZ) plus `UBR` (REG_DWORD) give build and update
  revision, e.g. `19045` + `4412` = `19045.4412`. That pair is the
  cumulative-update level of the host. Two sources: the registry build check on
  ite-notes.com, and the OS build script on garytown.com.
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages\Package_for_RollupFix~31bf3856ad364e35~amd64~~19045.4780.1.11`
  — one package per monthly rollup, with `InstallTimeHigh` and `InstallTimeLow`
  (the halves of one FILETIME: ticks = high × 2^32 + low, 100 ns each since
  1601) and `CurrentState` `0x70` when installed. This is the key that names the
  last monthly cumulative update that installed, and when. Sources: the BigFix
  forum thread on patch install dates, and the Ivanti article "Check and
  Troubleshoot Windows Patch Installations in the Registry".
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install`
  — `LastSuccessTime`, a `YYYY-MM-DD HH:MM:SS` UTC string. It records the last
  successful Windows Update *install*, not a KB or a build, and a WSUS or
  third-party push does not always update it (the BigFix thread says so). So it
  is not used.

The Windows collector now reads the first two. Only a rollup package whose
`CurrentState` is exactly `0x70` (installed) counts: a staged (`0x20`),
resolved (`0x10`), install-pending (`0x60`), not-applied (`0x0`) or any other
entry is skipped, so a cumulative
update that has not completed cannot be reported as installed, and a newer
staged revision never wins over an older installed one. `os-build` becomes `os.build`
(`ok (26300.6099)`), and the newest installed rollup package becomes a patch row with
`source: "cbs-rollup"`, `id` = build revision, `installed_on` from the FILETIME
(`ok (rollup build 26300.6099, installed 2026-11-12 08:14:52)`). The rollup
package name carries no KB number, so the KB rows still come from `Get-HotFix`.
`docs/payloads.md`, `docs/configuration.md` and `docs/troubleshooting.md` are
updated to match; the Windows payload example now has the `build` field, the
`cbs-rollup` row and the two new collector keys.

Not run live and not compiled here. There is still no Windows host in this VM,
and no mingw toolchain either: `cargo check --target x86_64-pc-windows-gnu`
stops inside a C dependency (`failed to find tool "x86_64-w64-mingw32-gcc"`)
before it reaches the agent. So the `winreg` calls are unchecked by a compiler
as well as by a run, and the first Windows build (`Dockerfile.agent`, or
`cargo build --release -p fleetinv-agent --target x86_64-pc-windows-gnu` with
mingw installed) is their first real check. Nothing here is captured output.
What is tested on Linux are the two pure functions —
`rollup_package_names_give_the_cu_level` (name → build revision, and a per-KB or
short name → `None`), `a_staged_or_failed_rollup_is_never_reported_as_installed`
(0x70 installed; 0x0/0x10/0x20/0x30/0x50/0x60/0x71/0xf0 not; a newer staged,
install-pending or failed revision loses to
an older installed one, and a staged-only host gives `None`),
`a_skipped_rollup_names_the_states_it_saw` (the `unknown:` line names the skipped
states once each, in registry order, with a singular noun for one package, a
count and `+N more` after four states, and the plain sentence when no rollup
exists) and `cbs_install_time_is_a_readable_utc_stamp`
(FILETIME 31124898/2308664192 → `2024-08-13 17:02:11`, and `0` → `None`). The
`winreg` reads themselves run only on Windows and have not run yet.

## 2026-12-14 — `/events`: 404 for an unknown host, error for a broken read

Two gaps from the §1 audit. `events_for_host` returned `vec![]` for an unknown
host and swallowed query errors, so "no such host", "the read broke" and "no
changes" all came back as `200` with `"events": []`.

Now `events_for_host` returns `Result<Option<Vec<row>>>`: `None` means the host
is not in the table, `Err` means the read failed. `host_events` answers `404`
for `None` and `500` (with the error text) for `Err`.

Live check: a fresh data dir `/tmp/evtest`, `fleetinv-server` on
`127.0.0.1:9480`, break-glass admin session, then two requests:

```
$ curl -sk -b cookies -w "\nHTTP %{http_code}\n" https://127.0.0.1:9480/api/v1/hosts/ghost/events
{"error":"host not found"}
HTTP 404

$ curl -sk -b cookies -w "\nHTTP %{http_code}\n" https://127.0.0.1:9480/api/v1/hosts/quiet01/events
{"events":[],"hostname":"quiet01"}
HTTP 200
```

`quiet01` was a `hosts` row inserted straight into the DB, so it has no events
and the answer is a real `200` with an empty list — which is now different from
the `404`.

Then the read was broken on the running server: `DROP TABLE software_events` on
`/tmp/evtest500/fleetinv.db` from another connection, server still up. The same
request now answers `500`, and the unknown-host answer stays `404`:

```
$ python3 -c "...; c.execute('DROP TABLE software_events')"
tables now: ['patch_events']

$ curl -sk -b cookies -w "\nHTTP %{http_code}\n" https://127.0.0.1:9481/api/v1/hosts/quiet01/events
{"error":"could not read the change history: no such table: software_events"}
HTTP 500

$ curl -sk -b cookies -w "\nHTTP %{http_code}\n" https://127.0.0.1:9481/api/v1/hosts/ghost/events
{"error":"host not found"}
HTTP 404
```

A broken read is therefore not "no changes" and not "no such host": the three
answers are `500`, `404` and `200` with `"events": []`. The tests
`a_broken_read_is_an_error_not_an_empty_history` (drops `software_events`, needs
`Err`) and `an_unknown_host_is_not_an_empty_history` (`None` versus
`Some(vec![])`) cover the same split without a server. The server was stopped
after the check.

### The other read handlers, same rule (2026-12-14)

The eight other handlers that list rows were still doing
`.unwrap().filter_map(|r| r.ok())`, so a failed read or a row that did not
decode was sent as a shorter list. They now go through one helper (`query_rows`
and the `db_rows!` macro): a failed prepare, query or decode answers `500` with
the cause. `host_detail` also reads `latest_report_meta`, which returned `None`
for both "no report yet" and "the read broke"; it now returns
`Result<Option<…>>` and the handler answers `500` for the error.

Live check: a fresh data dir `/tmp/evread`, `fleetinv-server` on
`127.0.0.1:9482`, admin session, one `hosts` row. Every endpoint answered `200`
first, then each table was dropped under the running server with
`DROP TABLE` and the same request was repeated:

```
baseline (nothing broken):
/api/v1/hosts 200   /api/v1/hosts/quiet01 200   /api/v1/software?q=x 200
/api/v1/patches 200 /api/v1/audit 200          /api/v1/export.csv 200
/api/v1/admin/certs 200                        /api/v1/admin/tokens 200

after DROP TABLE software:
/api/v1/hosts 500        /api/v1/hosts/quiet01 500
/api/v1/software?q=x 500 /api/v1/export.csv 500
  body: {"error":"could not read the database: no such table: software"}

after DROP TABLE patches:            /api/v1/patches 500
after DROP TABLE audit_log:          /api/v1/audit 500
after DROP TABLE client_certs:       /api/v1/admin/certs 500
after DROP TABLE enrollment_tokens:  /api/v1/admin/tokens 500
after DROP TABLE reports:            /api/v1/hosts/quiet01 500
```

The last one went through the `software` read first, which was already dropped,
so it shows the same message. The `latest_report_meta` error path has no live
capture of its own. Test `a_failed_row_read_is_an_error_not_an_empty_list`
covers the helper: an empty table gives an empty list, a missing table gives an
error, and a row that does not decode gives an error instead of one fewer row.
The server was stopped after the check.

### The revoke writes, same rule (2026-12-14)

`revoke_token` and `revoke_cert` ended in `.unwrap_or(0)`, so a failed write
went out as `200` with `"deleted": 0` / `"updated": 0` — the same body as "no
such token or cert". They now go through the `db_write!` macro and answer `500`
with the cause; a write that changes no row is still `200` with `0`, because
that is the truth.

Live check: a fresh data dir `/tmp/evwrite`, `fleetinv-server` on
`127.0.0.1:9483` (HTTPS only, so `curl -k`), admin session, one enrollment
token and one `client_certs` row:

```
revoke token id=1         200  {"deleted":1,"status":"ok"}
revoke cert ff00          200  {"status":"ok","updated":1}
revoke token id=1 again   200  {"deleted":0,"status":"ok"}

after DROP TABLE enrollment_tokens
  revoke token id=1       500  {"error":"could not write the database: no such table: enrollment_tokens"}

after DROP TABLE client_certs
  revoke cert ff00        500  {"error":"could not write the database: no such table: client_certs"}
```

A failed write returns before the audit call, so no `token_revoked` or
`cert_revoked` row is written for it. Test `a_failed_database_call_answers_500`
covers the `db_write!` 500 arm without a server: a delete that changes nothing
is `200`, a missing table is `500`. The server was stopped after the check.

### Enroll and login/logout writes, same rule (2026-12-14)

`enroll`, `login` and `logout` used `let _ = conn.execute(...)`, so a failed
write was silent: enrollment answered `200` with a cert that was never
recorded, and login handed out a session cookie for a session that does not
exist. They now go through `db_write!` and answer `500` with the cause.
Enrollment also does both writes in one immediate transaction, so a failure
leaves the token unused.

Live check: a fresh data dir `/tmp/evwrite2`, `fleetinv-server` on
`127.0.0.1:9484` (HTTPS only, so `curl -k`), two enrollment tokens:

```
login                                         200  {"status":"ok",...}
enroll with token 1                           200  (certificate body)
drop client_certs, enroll with token 2        500  {"error":"could not write the database: no such table: client_certs"}
  enrollment_tokens rows after that            [('t1', used, 'quiet01'), ('t2', NULL, NULL)]
block DELETE on sessions with a trigger, logout  500  {"error":"could not write the database: write blocked"}
logout again, trigger dropped                 200  {"status":"ok"}
drop sessions, login                          500
```

The `t2` row is still unused, which shows the transaction rolled the token
update back when the cert insert failed. The logout failure path was forced
with `CREATE TRIGGER no_delete BEFORE DELETE ON sessions … RAISE(ABORT, …)`,
because a dropped `sessions` table fails the session read first and logout
then answers `200` to clear a cookie for a session that cannot exist. The
successful paths answer the same as before. The server was stopped after the
check.

### The three single-row lookups, same rule (2026-12-14)

The enrollment token lookup, the admin session lookup in `require_admin` and
the host lookup in `host_detail` ended in `.ok()`, so a broken read came out as
`401 "invalid enrollment token"`, `401 "session expired or invalid"` or
`404 "host not found"` — the answers for a row that really is missing. They now
share the `db_row!` macro and answer `500` with the cause; a missing row keeps
its old answer.

Live check: a fresh data dir `/tmp/evread2`, `fleetinv-server` on
`127.0.0.1:9485` (HTTPS only, so `curl -k`), one token, one `hosts` row:

```
login                                      200
enroll with the token                      200
GET /hosts/nosuchhost                      404  {"error":"host not found"}
enroll with a made-up token                401  {"error":"invalid enrollment token"}
GET /hosts                                200
GET /hosts/quiet01                        200

after DROP TABLE hosts
  GET /hosts/quiet01                       500  {"error":"could not read the database: no such table: hosts"}
after DROP TABLE enrollment_tokens
  enroll                                   500  {"error":"server error, try again later"}
after DROP TABLE sessions
  GET /hosts with the cookie               500  {"error":"server error, try again later"}
  GET /hosts with no cookie                401  {"error":"not logged in"}
```

The last line matters: a request with no cookie still answers `401` before any
database read, so the `500` above is the read and not the missing login. The
`sessions` failure is the public rule (see the last section): the session is
not verified yet, so the table name is in the log and not the body. Test
`a_failed_database_call_answers_500` covers the `db_row!` 500 arm without a
server: no matching row is `200` with `null`, a missing table is `500`. The
`enroll` line is the answer after the public-route rule below: the cause is now
in the server log, not in the body. The server was stopped after the check.

### The audit write and the ingest host read (2026-12-14)

`Db::audit` dropped the `INSERT` result and `store_report` looked the host up
with `.ok()`. A failed audit write therefore vanished, and a broken host read
inside the ingest went on to create the host row. Now `audit` prints the cause
to the server log with its actor and action, and the ingest returns the read
error, so `/api/v1/report` answers `500`.

Live check: a fresh data dir `/tmp/evaudit`, `fleetinv-server` on
`127.0.0.1:9486` (HTTPS only, so `curl -k`), an admin session and one enrolled
client cert:

```
login                                       200   audit_log rows: 1
blocked INSERT on audit_log, login again    200
  server log: fleetinv-server: audit write failed (actor=admin action=login_ok): audit blocked
POST /api/v1/report with the cert           200   {"host":"quiet01","status":"ok"}
after DROP TABLE hosts (child rows cleared)
POST /api/v1/report again                   500   {"error":"server error, try again later"}
```

The login kept its `200` while the audit write was blocked, which is the
intended split: the login itself succeeded, and the failure now appears in the
log instead of disappearing. The report answered `500`; the read error is in the
server log now, not the body (the last section below explains why), so no host
row was created. This last code path cannot be told apart from the old
one in a live run (a dropped `hosts` table also fails the `INSERT`), so the
change rests on the error now coming from the read: the unit tests
`a_failed_audit_write_is_an_error_not_a_dropped_row` and
`a_failed_host_read_is_an_error_not_a_new_host` cover both without a server.
The server was stopped after the check.

### Public routes get a generic 500 (2026-12-14)

`/api/v1/enroll` has no admin session, and the token lookup there now answers
`500` on a failed read. With the detailed cause in the body, any anonymous
caller could read table names from a broken database. The reply is now one
fixed message, `server error, try again later`, and the cause goes to the
server log. The admin login does the same for its session write. Admin routes
keep the cause, because the caller already has a session.

Live check: a fresh data dir `/tmp/evpublic`, `fleetinv-server` on
`127.0.0.1:9489` (HTTPS only, so `curl -k`), one admin session and one token:

```
login                                 200
GET /hosts (admin)                    200
enroll                                200

after DROP TABLE enrollment_tokens
  enroll                              500  {"error":"server error, try again later"}

after DROP TABLE hosts
  GET /hosts (admin)                  500  {"error":"could not read the database: no such table: hosts"}

after DROP TABLE sessions
  login                               500  {"error":"server error, try again later"}
```

The server log had both causes:

```
fleetinv-server: database read failed (public route): no such table: enrollment_tokens
fleetinv-server: database write failed (public route): no such table: sessions
```

Test `a_public_route_does_not_leak_the_database_error` checks the response body
of the public 500: it holds the fixed message and not the table name from the
error. The server was stopped after the check.

### The report ingest, same rule (2026-12-14)

`/api/v1/report` answers any enrolled agent, not an admin. Its failed ingest
still sent `store failed: <cause>`, so an agent could read table names from the
reply. It now answers the same generic `500` as the other non-admin routes,
`server error, try again later`, and the cause goes to the server log. The
successful path is unchanged.

Live check: a fresh data dir `/tmp/evreport`, `fleetinv-server` on
`127.0.0.1:9490` (HTTPS only, so `curl -k`), one enrolled client cert:

```
report                                      200  {"host":"quiet01","status":"ok"}

after clearing the child rows and DROP TABLE hosts
report                                      500  {"error":"server error, try again later"}
```

The server log held the cause:

```
fleetinv-server: database write failed (public route): no such table: hosts
```

`public_error` now takes any error that can be printed, because the ingest
returns `anyhow::Error` and not a `rusqlite::Error`. Test
`a_public_route_does_not_leak_the_database_error` covers both: the body of a
`rusqlite::Error` case and of an `anyhow::Error` case holds no table name. The
server was stopped after the check.

### Certificate issuance on `/enroll`, same rule (2026-12-14)

A failed `ca::issue_client_cert` sent `cert issuance failed: <cause>` to an
anonymous caller. The cause can carry a file path, so `/enroll` now answers the
generic `500` for this case too and prints
`fleetinv-server: cert issuance failed (public route): <cause>` to the server
log. The successful path is unchanged.

This one has no live capture: the CA key and the hostname are already validated
before the call, and the issuance works on the CA held in memory, so the test
VM has no way to make it fail through the HTTP route. Test
`a_public_route_does_not_leak_the_database_error` feeds a `std::io::Error` with
a path in it (`permission denied: /data/ca-key.pem`) and asserts the body holds
the fixed message and no part of the path.

### The session lookup before an admin route (2026-12-14)

`require_admin` runs before every admin handler and reads the session row before
any session is verified. A caller can reach that read with a made-up cookie, so
its failures belong to the public rule, not the admin one: a broken session read
answers the generic `500` and the table name goes to the log. It also covers a
failed database open, which `db_conn!(state, public)` now reports the same way on
`/enroll` and the admin login.

Live check: a fresh data dir `/tmp/evgap`, `fleetinv-server` on
`127.0.0.1:9491` (HTTPS only, so `curl -k`), one admin session:

```
login                                       200
GET /hosts (admin session)                  200

after DROP TABLE hosts
  GET /hosts (admin session)                500  {"error":"could not read the database: no such table: hosts"}

after DROP TABLE sessions
  GET /hosts (admin session)                500  {"error":"server error, try again later"}
  GET /hosts (cookie "made-up")             500  {"error":"server error, try again later"}
  GET /hosts (no cookie)                    401  {"error":"not logged in"}
```

The log held `fleetinv-server: database read failed (public route): no such
table: sessions` twice, once for the real cookie and once for the made-up one.
An admin request that gets as far as a handler still shows the cause, as the
`hosts` line above does. The failed database open could not be forced on a live
server (SQLite creates the file again), so that arm rests on the code and not on
a capture. The server was stopped after the check.

### The certificate check on `/api/v1/report` (2026-12-14)

`Db::is_cert_revoked` and `Db::cert_expired` ended in `.ok()`, so a failed read
of `client_certs` answered `false` — the same answer as "in the table and not
revoked". A revoked certificate was therefore admitted whenever that read
broke. Both now return `Result<bool>`, and `/api/v1/report` answers the generic
`500` and logs `fleetinv-server: certificate check failed (public route):
<cause>`. A revoked or expired certificate still gets its `401`.

Live check: a fresh data dir `/tmp/evcert`, `fleetinv-server` on
`127.0.0.1:9492` (HTTPS only, so `curl -k`), one enrolled client cert:

```
report, healthy cert       200  {"host":"quiet01","status":"ok"}
report, cert revoked       401  {"error":"client certificate revoked"}
report, cert expired       401  {"error":"client certificate expired — re-enroll"}
after DROP TABLE client_certs
report                     500  {"error":"server error, try again later"}
```

The log held `fleetinv-server: certificate check failed (public route): no such
table: client_certs`. The three `401`/`200` answers are the same as before the
change, so only the failure path moved. Test
`a_failed_certificate_check_is_an_error_not_not_revoked` covers it without a
server: a revoked row is `true`, a live row and a missing row are `false`, and a
dropped table is an `Err` for both checks. The server was stopped after the
check.

### The History tab in the web UI (2026-12-14)

The UI had no view of the change events, so the issue's questions ("when was
curl upgraded") needed `curl` with a session cookie. `web/src/App.tsx` now has a
History tab: a host picker, then one row per change with the from/to version,
the source and the time, newest first, up to 200. A host in the detail panel has
a "Show history" button that opens the tab on that host. `api()` also shows the
server's `error` message for a failed call, instead of the raw JSON body.

Check: `npm run build` in `web/` passes (`tsc -b` and `vite build`). The built
UI was served by `fleetinv-server` on `127.0.0.1:9493` from a data dir with two
hosts and five seeded event rows, then opened in the browser:

```
Hosts tab          2 host(s), web01 selected
Show history       History tab on web01
Change history     web01, 5 event(s)
rows              added git 2.40 dpkg · removed openssl 3.0.16 dpkg
                  changed curl 8.14.1-2 → 8.14.2-1 dpkg (software)
                  changed curl 8.14.1-2 → 8.14.2-1 apt (patch)
                  added finger 2.1 dpkg
```

The screenshot was taken from that run. The browser console held one message,
the usual "input should have autocomplete attributes" hint, and no errors. The
server was stopped after the check.

The tab was then simplified (one effect instead of two, a derived host instead
of a default written into state, `null` meaning "loading" so the previous host's
rows cannot show, and one label/colour helper per cell). The build was run
again, the page reloaded and the picker used with the keyboard: the History tab
opened on `db01` with `No change events for this host yet.`, and choosing `web01`
listed the same five rows. The server was stopped after that second run.

### Fleet-wide change events (2026-12-14)

The history endpoint took one hostname, so "which hosts gained or lost a package
this week" needed one request per host. `GET /api/v1/events` now answers it with
`from`, `to`, `kind`, `event`, `q` and `limit` filters (`Db::fleet_events`, one
statement over `software_events` and `patch_events` joined to `hosts`). The
History tab has a scope picker: "One host" as before, and "All hosts" with a
from/to date range, a kind of change and a name box, which shows the hostname as
the first column.

Tests: `cargo test -p fleetinv-server` => 24 passed, including
`fleet_events_filters_across_hosts`, which filters by kind, by id substring and
by event, shows that a range with nothing in it is an empty list and not an
error, and that a dropped table is an `Err`.

Check: the server ran on `127.0.0.1:9493` over the two-host data dir with six
event rows (five on `web01`, one seeded `nginx` row on `db01`):

```
all events, 2026-12-01..2026-12-31   6 events, each with hostname
event=removed                       1 event (web01 openssl 3.0.16, dpkg)
kind=patch                          1 event (web01 curl apt, 8.14.1-2 -> 8.14.2-1)
q=curl                              2 events (web01 curl, software and patch)
range 2025-01-01..2025-01-02        {"events":[]}
from=yesterday                      400 "from must be an RFC 3339 timestamp, ..."
kind=driver                         400 "kind must be software or patch"
no session cookie                   401 {"error":"not logged in"}
```

The tab was then checked in the browser: sign in, History, scope "All hosts",
dates 2026-12-08 to 2026-12-14, "Any change" => 6 rows with `web01` and `db01` in
the Host column, newest first. Choosing "Removed" reloaded on its own and left
one row (`web01`, openssl, 3.0.16). The browser console held no errors. The
server and the throwaway HTTP front were stopped after the check.

The `from`/`to` bounds were compared as raw strings, so an offset shifted the
range: `2026-12-11T10:00:00+02:00` is `08:00Z`, but as a string it sorts after
`2026-12-11T08:00:00Z`, so the row at that time dropped out of a `from` range
and an early `to` still kept it. `utc_seconds()` now parses the bound and writes
it back as `to_rfc3339_opts(SecondsFormat::Secs, true)`, the shape the rows
store. Test: `an_event_query_normalises_the_bounds_and_rejects_typos` shows
that the raw string sorts later, that `+02:00`, `-02:00`, `Z` and a `.750`
fraction all give one string, and that a bare date is not a timestamp. Live
check on the same data, with `%2B` for the plus sign:

```
from 2026-12-11T10:00:00+02:00 (=08:00Z)   6 events, db01 08:00Z included
from 2026-12-11T08:00:00Z                  6 events, same rows
to   2026-12-11T09:59:59+02:00 (=07:59:59Z) 0 events
to   2026-12-11T07:59:59Z                   0 events
from 2026-12-11T11:00:00+02:00 (=09:00Z)    5 events, db01 row gone
from 2026-12-11T10:00:00+02:00 (bare +)     400, because `+` is a space in a query
```

`cargo test -p fleetinv-server` => 25 passed.

### Review pass on the fleet events code (2026-12-14)

Three pieces carried weight badly, so they are simpler now:

- The fleet read repeated its five filters and its `ORDER BY` in both halves of a
  `UNION ALL`. Both queries now read one shared stream, `EVENTS_SQL`, which
  aliases the columns of the two tables to the same names; the per-host query
  adds `WHERE host_id = ?1`, the fleet query joins that stream to `hosts` and
  writes the filters once (`WHERE (?1 IS NULL OR e.at >= ?1) ...`).
- Both reads returned anonymous tuples — eight and nine unnamed `String`s, where
  swapping two of them still compiles. They return `db::ChangeEvent` now, and
  the fleet read returns `(hostname, ChangeEvent)`. One `event_from_row()` and
  one `event_json()` decode and render it, so the JSON keys exist in one place.
- The handler validated and normalised in the middle of its own body, which
  could not be tested without a server. `parse_event_query()` returns an
  `EventQuery` (bounds already in UTC seconds, the `%term%` pattern, the clamped
  limit) or a ready 400, so the handler is: check the session, parse, read,
  answer.

The web types went from four (`ChangeEvent`, `HistoryResponse`, `FleetEvent`,
`FleetResponse`, `HistoryRow`) to two: `ChangeEvent` with an optional
`hostname`, and `EventsResponse`, used by both endpoints. That edit is types
only; `npm run build` passes and I did not open the browser again for it.

Check: `cargo test -p fleetinv-server` => 25 passed. The server was run again on
`127.0.0.1:9493` and the answers compared with the earlier run:

```
fleet, 2026-12-01..2026-12-31   same 6 events, each with its hostname
event=removed, kind=patch, q=CURL   same single rows (q is case-insensitive)
from=to=2026-12-11T10:00:00+02:00   the db01 row at 08:00Z, so the normalisation holds
from=yesterday                  400 with the reason
limit=0                         one row (the clamp is 1)
per-host /api/v1/hosts/web01/events?limit=2   2 rows, no hostname in the rows
unknown host                    404
```

### CSV download of the fleet change events (2026-12-14)

The History tab could show a week of changes, but the table stops at 500 rows and
a screenshot is not something to hand to someone else. `GET /api/v1/events.csv`
now answers the same query as `GET /api/v1/events` — same filters, same rows,
same order — as a download in the style of `/api/v1/export.csv`: every field
quoted, doubled quotes inside, `text/csv` and
`attachment; filename="fleetinv-events.csv"`. The two endpoints share
`parse_event_query` and `csv_field`; only the limit differs, 20000 by default and
100000 at most, so a week of a large fleet is not cut off without a word. The
"Download CSV" link in the All-hosts controls builds its query from the form,
so the file matches the table even before Refresh.

Check: `cargo test -p fleetinv-server` => 26 passed, including
`an_event_csv_field_is_quoted_and_escapes_quotes`. Live on `127.0.0.1:9493`:

```
GET /api/v1/events.csv?from=2026-12-08..&to=2026-12-14..
  200, text/csv, attachment; filename="fleetinv-events.csv"
  header + 6 rows, e.g. "web01","2026-12-14T10:00:05Z","version_changed","patch","curl","apt","8.14.1-2","8.14.2-1"
  an empty from_version is "" (added), an empty to_version is "" (removed)
event=removed                       1 data row (web01 openssl)
q=NGINX                             1 data row (db01 nginx), so the name filter is case-insensitive
from=nope                           400 with the reason
no session cookie                   401 {"error":"not logged in"}
GET /api/v1/export.csv              200, same header and rows as before
```

In the browser: sign in, History, "All hosts". The link reads
`/api/v1/events.csv?from=2026-12-08T00%3A00%3A00Z&to=2026-12-14T23%3A59%3A59Z`;
fetching it gives `text/csv` and the header plus 6 rows. Choosing "Removed"
turns the link into `...&event=removed`, and its body is the header plus the one
`openssl` row, matching the table, which showed one row. The server and the
throwaway HTTP front were stopped after the check.
