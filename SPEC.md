# fleetinv — SPEC (as built, v1.0.0)

Status: **Implemented, live-verified on Linux 2026-12-09** (see
`docs/LIVE-VERIFY.md`). This is a cleaned-up copy of the spec from
Rob's Proton mail (`full spec`, 2026-12-09 1:43 PM, `SPEC.md —
fleetinv.md`, 19 sections), with the stack change Rob authorised
(Rust instead of C++/Go) and the gaps found in review now closed.
Where this document differs from the original, the difference is
marked **CHANGED**.

Scope: read-only software and OS patch inventory for Windows and
Linux servers. Primary consumers: a handful of small-org admins.
It is not a patch manager, not a vulnerability scanner, and does
not change host state.

## 1. Purpose

fleetinv is a read-only inventory of installed software and OS patch
status for Windows/Linux servers. Visibility only. CVE association
is a later add-on, not v1 — but v1 keeps raw + normalised names,
versions, publisher, OS build and timestamps so CVE matching can be
added later without re-collecting.

## 2. Hard rules

- Read-only. No install/remove/update, no service control, no
  registry writes except the agent's own config/state.
- No execution of inventory data. Inventory strings are data, never code.
- Fail soft. Log locally, keep the last good report, never block
  boot/shutdown.
- Least privilege. Dedicated low-privilege service account, no admin/root.
- No secrets in inventory. No passwords, keys, tokens, env vars,
  connection strings, file contents. The server re-checks every
  report with a secret scan and rejects it if it carries a secret.
- TLS everywhere. No plaintext fallback. No `disable TLS` path even
  behind an env var, in any binary or script.

## 3. Architecture

Agent → HTTPS `POST /api/v1/report` (mTLS after enrollment) →
server → SQLite → web UI.

- Agent collects, normalises, sends; if offline, queues encrypted
  at rest and retries next run.
- Server stores, deduplicates, serves UI/API.
- UI is read-only except admin enrollment-token management.

## 4. Components

- **fleetinv-agent (Rust)** — single static binary (musl target,
  `cargo build --release --target x86_64-unknown-linux-musl`),
  Windows Service / Linux systemd service (one-shot, run by a timer /
  Scheduled Task), runs on schedule and on demand, offline queue.
  The fleet CA is embedded in the agent binary at build time
  (§6.4.1), so distribution is the binary alone.
  **CHANGED:** was C++17 in the original spec. Rust was chosen on
  Rob's instruction ("do not feel confined to the previous agent's
  choices") — memory-safe, no runtime on hosts, one toolchain.
- **fleetinv-server (Rust, axum + rusqlite + rustls)** — single binary,
  SQLite, HTTPS API + static web UI.
  **CHANGED:** was Go in the original spec. Rust keeps one language
  and one toolchain for the whole project.
- **fleetinv-web (TypeScript/React, Vite)** — admin login, host
  list/detail, software search, patch-status views, CSV export.
  Unchanged from the spec.

## 5. Repository layout

```
fleetinv/
  agent/    Rust agent (collect_linux.rs, collect_windows.rs, queue.rs)
  server/   Rust server (ca.rs, db.rs, main.rs)
  web/      React UI (src/App.tsx)
  common/   shared payload types, normalisation, secret scan
  deploy/   systemd units, Windows notes, config examples, CA backup
  docs/     live verification log
  README.md SPEC.md
```

## 6. Agent specification

### 6.1 Language / dependencies

Rust (stable), `rustls`, `serde_json`, `reqwest`, `aes-gcm` for the
queue. No OpenSSL dependency in the Rust code.

### 6.2 Runtime behaviour

Start, load config, check server reachability, collect, normalise,
send if online else queue encrypted-at-rest locally, exit. Exit code
is 0 even when the server is unreachable (queued) — the agent never
blocks boot/shutdown.

### 6.3 Configuration

Config file only (`agent.conf`: `server_url`, plus `FLEETINV_*` env /
CLI flags). No secrets in config beyond paths — the enrollment token
is CLI-only, never stored. `server_url` must be `https://`; anything
else is rejected.

### 6.4 Enrollment

Admin creates a one-time enrollment token in the UI. The agent
presents it once over TLS (CA pinned — the CA cert is **embedded in
the agent binary** at build time, see §6.4.1) to obtain a client
certificate / per-host credential. The token is single-use, default
24 h expiry, stored only as a SHA-256 hash, and is never stored in
the inventory. Client cert: 90 days, CN = hostname, ClientAuth only.
Distribution is the binary alone — there is no `ca.pem` file to
copy to the host.

#### 6.4.1 Embedded CA (per-fleet build)

The CA is generated per-server at first run, so there is no generic
CA to compile in. Each fleet gets its own agent build:

```bash
FLEETINV_CA_PEM=/path/to/ca.pem cargo build --release -p fleetinv-agent
```

`agent/build.rs` bakes that PEM into the binary via `include_bytes!`.
The agent trusts only that CA. A `ca.pem` file in the data dir is
only a fallback for dev/test builds made without an embedded CA.
There is no trust-on-first-use: an agent with no embedded CA and
no `ca.pem` refuses to enroll or report, instead of trusting an
unknown server.

CA renewal does not need a rebuild: `--ca-file <path>` (also
`FLEETINV_CA_FILE` or `ca_file=` in `agent.conf`) supplies an external
CA certificate that overrides the embedded one, for enroll and report.
Copy the new `ca.pem` to the host and pass `--ca-file`; no re-enrollment
is needed.

### 6.5 Scheduling

Default daily + on-boot with jitter (systemd timer:
`OnBootSec=5min`, `OnCalendar=daily`, `RandomizedDelaySec=15min`;
Windows: Scheduled Task daily + at startup). Manual run supported
(`fleetinv-agent` with no timer). Per-host interval override: **not
in v1** — scheduling stays host-local (open item resolved).

## 7. Collection

### 7.1 Host identity

Hostname, OS name/version/arch, agent version, first/last seen,
hardware UUID where available without privilege escalation.
(On Linux, `/sys/class/dmi/id/product_uuid` is usually root-only,
so a low-priv agent reports it as `unknown` — by design.)

### 7.2 OS

Windows: version/build/edition via registry + OS APIs. `os.build` is
`CurrentBuild` (or `CurrentBuildNumber`) plus `UBR` from
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, for example
`19045.4780`; `UBR` is the revision a cumulative update adds, so that pair
is the cumulative-update level of the host. Linux: `/etc/os-release`,
kernel, arch.

### 7.3 Installed software

- Windows: HKLM uninstall keys (64-bit and 32-bit views),
  DisplayName/DisplayVersion/Publisher/InstallDate.
  **HKCU is NOT read** (open item resolved: default no — per-user,
  noisy, not a reliable fleet source).
- Linux: `dpkg-query` / `rpm -qa` read-only queries, plus flatpak
  and snap as optional sources. **Snap ships in v1.0** (open item
  resolved — the payload already supports optional sources and the
  collectors are read-only).

### 7.4 Patch status

- Windows: KB list (`Get-HotFix`) + reboot-pending flag (CBS markers),
  plus the cumulative-update level and the last monthly cumulative
  update that installed:
  - `os.build` is the level from §7.2. `collectors` carries it as
    `os-build`.
  - The newest CBS `Package_for_RollupFix~…` package whose `CurrentState`
    is exactly `0x70` (installed) gives one patch row: `id` is the build
    revision in the package name (`19045.4780`), `installed_on` is the
    `InstallTimeHigh`/`InstallTimeLow` FILETIME as a UTC timestamp,
    `source` is `cbs-rollup` and `status` is `installed`. `collectors`
    carries it as `cbs-rollup`.
  - A staged (`0x20`), install-pending (`0x60`), uninstall-pending
    (`0x50`), resolved (`0x10`), not-applied (`0x0`) or any other state is
    skipped, so an update that has not completed is never reported as
    installed, and a newer skipped revision never wins over an older
    installed one. When rollup packages exist but none is installed, the
    `cbs-rollup` collector value names the states it skipped.
  - The package name carries no KB number, so the KB rows still come from
    `Get-HotFix`. Pending updates are still not reported on Windows in
    v1 (recorded in `docs/payloads.md`). **Decision (issue #1 §3): accepted
    for v1.** `Get-HotFix` has no pending-update query, so a Windows
    patches array lists installed updates only. An operator must read that
    as "not collected", not "nothing pending", and cannot compare its
    pending count with a Linux host's.
  - **Unverified:** the `winreg` reads have not run on a Windows host and
    have not been compiled in the build VM (no mingw), so the key paths
    and the `CurrentState` values a real host writes are unchecked. Only
    the pure helpers are tested (package name → build revision, the state
    choice, the skipped-state text, FILETIME → UTC). The first real check
    is `deploy/windows-live-test.ps1` on a host, recorded in
    `docs/LIVE-VERIFY.md`.
- Linux: pending updates from `apt` / `dnf` / `yum` check-only modes
  where available, otherwise `unknown` — never assume patched.
  Installed patches are also reported, from read-only logs:
  `/var/log/dpkg.log` (`status installed` events, latest per package)
  with `/var/log/apt/history.log` as fallback. Both logs rotate, so
  the installed list is bounded by log retention. If neither log is
  readable, installed-patch status is `unknown` — never invented.

#### 7.4.1 Unknown status is carried as a visible row (decided)

When pending-update status cannot be determined, the agent reports it in
`collectors` as `patch-status = unknown: …` **and** pushes one inventory row:
`PatchItem { id: "patch-status", source: "unknown", status: Some("unknown") }`.
The Windows agent uses the same row when `Get-HotFix` fails.

That row deliberately reaches `reports.patch_count`, `GET /api/v1/patches`,
host detail and `/api/v1/export.csv`. It looks like an inventory item, and it
is one: the alternative is a silent absence, which reads as "fully patched"
and is exactly what this spec forbids. The row is self-labelling — id
`patch-status`, source `unknown`, status `unknown` — so a consumer can filter
it out of a count, but cannot miss it.

Decision recorded for issue #1 §2: the carrier stays the sentinel row — no
separate "unknown" column. A consumer that counts patches shows the row, or
subtracts the `source = 'unknown'` rows.

### 7.5 Integrity rules

Every field tagged with its source. Unknown/unavailable is explicit,
not blank. Timestamps in UTC ISO-8601.

### 7.6 Normalisation

Lower-case package IDs where OS-appropriate (dpkg/rpm/flatpak/snap;
Windows registry IDs keep case), trim whitespace, strip publisher
marketing suffixes only via allow-list (`Inc.`, `LLC`, `Ltd.`,
`Corp.`, `Corporation`, `GmbH`, `Co.`, `Company`), keep raw +
normalised name.

## 8. Data model

SQLite tables: `hosts`, `reports`, `software`, `patches`,
`enrollment_tokens` (hashed), `client_certs` (fingerprint, serial,
revocation), `admins`, `sessions`, `audit_log`, plus
`software_events` and `patch_events` (append-only change history,
§1 Option B). Indexes on
`software(host_id)`, `software(name_normalized)`,
`software(package_id)`, `patches(host_id)`, `patches(status)`.
Foreign keys on. Latest report per host is the current view;
report rows are kept for history.

History (Option B): each ingest diffs the new report against the
host's current rows on `(package_id, source)` / `(patch_id,
source)` and appends one event per change — `added`,
`version_changed`, `removed` — with from/to versions, timestamp,
and report id. Re-reporting an unchanged host appends zero events.
Patches have no version field, so their from/to slots carry the
patch status (`installed` / `pending` / `unknown`). The snapshot
tables are never read as history; the event tables are.

Schema migrations: `PRAGMA user_version` gates upgrades. v1 adds
the event tables, v2 adds the per-report `agent_version` /
`collectors_json` columns, v3 adds the retention indexes on
`reports(received_at)`, `reports(host_id, id)` and `audit_log(at)`.
A fresh database is created at the current version; an existing
database is upgraded in place with its rows kept. WAL is enabled
(`PRAGMA journal_mode=WAL`) and every request gets its own connection
(`Db::conn()`, pooled, at most 16 idle), so a read never waits behind
an ingest write. A `:memory:` database keeps one shared connection
because a second one would be a different database. Writers use
immediate transactions and a 5 s busy timeout, so a second ingest
waits for the first instead of failing on a lock.

## 9. API

Versioned REST under `/api/v1`:

- `POST /api/v1/report` — host report ingestion (mTLS, CN = hostname).
  Largest body: 8 MiB (`REPORT_BODY_LIMIT` in `server/src/main.rs`), about
  50000 packages. axum's 256 KB default rejected a host with about 2000
  packages. A larger body gets `413` before parsing; the agent treats a 4xx as
  permanent and does not queue it, except `408` and `429` (the server was busy),
  which it queues and retries on the next run.
- `POST /api/v1/enroll` — one-time token → client cert.
- `GET /api/v1/hosts`, `GET /api/v1/hosts/:hostname`,
  `GET /api/v1/hosts/:hostname/events?limit=` (change events, newest
  first, default 100, max 1000; `404` for a host that is not in the table,
  `500` if the change history cannot be read — never `200` with `[]` for
  either case, because that is the answer for a host with no changes),
  `GET /api/v1/events?from=&to=&kind=&event=&q=&limit=` (the same change
  events for the whole fleet, newest first, each row with its hostname:
  `from` and `to` are RFC 3339 timestamps, normalised to UTC with whole
  seconds before the string comparison, so an offset such as `+02:00` selects
  the same range as the matching `Z` time, `kind` is
  `software` or `patch`, `event` is `added`, `removed` or `version_changed`,
  `q` is a case-insensitive substring of the package or patch id, and `limit`
  defaults to 200 with a maximum of 1000; a `from` or `to` that is not a
  timestamp, or an unknown `kind` or `event`, answers `400` with the reason,
  so a typo cannot be mistaken for "no changes"),
  `GET /api/v1/events.csv?` with the same filters and the same rows as a
  download (`hostname,at,event,kind,id,source,from_version,to_version`, every
  field quoted, `Content-Disposition: attachment; filename="fleetinv-events.csv"`;
  its `limit` defaults to 20000 and tops out at 100000, because it is a file to
  share and not a page on a screen),
  `GET /api/v1/software?q=`, `GET /api/v1/patches?status=`,
  `GET /api/v1/audit`, `GET /api/v1/export.csv` — admin session required.
  A read that fails answers `500` with the cause; it is never sent as an
  empty or short list, because that is the answer for "no rows". A write that
  fails answers `500` too; it is never sent as `"deleted": 0` or `"updated": 0`,
  because that is the answer for "no such row". A single-row lookup follows the
  same rule: `500` when the read fails, and `401`/`404` only when the row really
  is missing (enrollment token, admin session, host). Enrollment marks the token used
  and stores the cert row in one immediate transaction, so a failed write leaves
  the token usable; `POST /api/v1/enroll`, the admin login and the logout
  session write answer `500` with the cause when they fail. Ingest
  (`POST /api/v1/report`) stops with `500` when its own read of the host fails,
  instead of treating the host as new. An audit write that fails is printed to
  the server log with its actor and action and does not change the handler's
  answer: the action it records already happened. A route with no admin session
  (`/api/v1/enroll`, the admin login, `/api/v1/report`) answers a generic `500`
  — `server error, try again later` — and prints the cause to the server log, so
  a reply to an agent or an anonymous caller never names tables, columns or
  files. That covers a failed token lookup or certificate issuance on `/enroll`,
  the admin session write, the ingest write and the certificate revocation and
  expiry check that gates `/api/v1/report`, and also the session lookup in front
  of an admin route and a database open failure, because no session is verified
  at that point. Admin routes keep the cause in the body. A check that cannot
  read its row answers this `500` and never counts as "not revoked" or "not
  expired".
- Admin enrollment-token CRUD, client-cert list/revoke, login/logout.
- `GET /api/v1/health` — no auth.

## 10. Auth, authorisation, enrollment tokens

Admin (web) auth is separate from agent credentials. Admin: one
break-glass local account in v1 (`admin`, Argon2 hash, 8-hour
sessions, cookie `HttpOnly; Secure; SameSite=Lax`). Agent: mTLS
client certs (see §6.4). One-time enrollment tokens stored only as
hashes; token create/list/revoke; audit logging of every admin
action with timestamp + source IP.

**Known v1 trade-off:** one shared break-glass account for a
handful of admins means audit shows the account, not the person.
Accepted for v1; per-admin accounts / SSO later.

## 11. Report payload

Versioned JSON (`version: 1`) with `host`, `os`, `software[]` and
`patches[]` arrays, collector versions and per-source status, UTC
timestamps. Full Linux and Windows examples, with one line per part
explaining how the agent acquires it, are in
[docs/payloads.md](docs/payloads.md). The server rejects a payload that fails the
secret scan or has an unsupported version.

## 12. Web UI

Dashboard, host list/detail, per-host and fleet-wide change history (a date
range, the kind of change, a package name filter and a CSV download of the
same rows), fleet-wide software
search, patch-status views, enrollment-token admin, client-cert list/revoke,
audit view, CSV export. Read-only except token management.

## 13. Deployment

Single server binary + static web assets (`web/dist`, served by the
server — no separate web server), TLS termination in the server
itself (rustls, private CA). Production deployment is Docker Compose
(`docker-compose.yml`, `Dockerfile`); systemd unit examples are in
`deploy/`, config file examples there too. No hosts-file edits on any
client — the server certificate SANs must cover the real hostname/IP
clients use.

## 14. Operations

- Backup: copy the SQLite file + config + CA files (server stopped).
  CA key backup is separate — see `deploy/ca-backup.sh`.
- Structured logging without secrets (server logs to stdout; the agent
  prints to stdout/stderr and also appends every line, with a UTC
  timestamp, to `agent.log` in its data dir — a Windows Scheduled Task
  keeps no console output. Rotation at 1 MiB, one old file kept;
  `--dry-run` writes no log).
- Retention: latest report per host is the current view; older
  report rows are kept for history until the window passes.
  `--retention-days` / `FLEETINV_RETENTION_DAYS` (default 180, `0`
  keeps everything) purges old reports, their software/patches rows
  and their `software_events` / `patch_events` rows. `audit_log` has
  its own, longer window (`--audit-retention-days`, default 365)
  because it is a compliance artefact. The newest report per host is
  never purged. The purge runs on its own SQLite connection, never on
  the request path, and deletes in batches of 500 rows — one short
  transaction each, behind a busy timeout, so an ingest waits for a
  batch rather than for the whole run or for a lock error. Each run
  logs rows removed per table. No `VACUUM`: freed pages are reused, so
  the file stops growing but does not shrink.

## 15. Testing

- Unit tests for normalisers, dpkg/rpm/apt parsers, fake
  Windows/Linux data, TLS/enrollment (CA + client-cert round-trip),
  offline-queue round-trip, and a no-secrets-in-payload test.
- Live end-to-end on Linux: server start, enrollment, agent report,
  host + software + patches in the API/UI — see `docs/LIVE-VERIFY.md`.
- Windows agent: cross-compiled for `x86_64-pc-windows-gnu`, **not
  run live** (no Windows host in the build VM).

## 16. Acceptance criteria

- [x] TLS-only (no plaintext listener, no disable-TLS path).
- [x] Read-only (agent collects only; UI cannot change hosts).
- [x] Offline-tolerant (encrypted queue, retry next run).
- [x] Windows + Linux reporting (Linux live; Windows compiled, see §15).
- [x] Admin-only token management (session auth on every admin route).

## 17. Repository layout

Final tree — see §5 above.

## 18. Open items — resolved

- Exact TLS backend: **rustls** (agent + server).
- Snap in v1.0 or v1.1: **v1.0**.
- Windows agent reads HKCU uninstall keys: **no**.
- Per-host interval override in the API or host-local scheduling:
  **host-local in v1**.

## 19. Rules for the implementer

- Do not add a `disable TLS` path even behind an env var in any
  binary or script.
- Do not store secrets in plaintext logs, error strings or the
  database (tokens are hashes only; admin password is Argon2).
- Do not widen the API surface beyond §10 without updating the spec.
- Any new collector is optional until it meets the integrity rules
  in §7.5.
- Every security-relevant behaviour gets a test in §15 before it is
  called done.
- If a requirement is impossible as written, stop and report the
  conflict rather than silently deviating.

### Cert lifecycle (gap closed in v1 — was unspecified in the original)

- Private CA, 10 years, `ca.pem` / `ca-key.pem` (0600), backed up
  separately, never in repo or DB.
- Server cert from the same CA, 2 years, SANs configurable via
  `--server-sans` / `FLEETINV_SERVER_SANS` (default localhost /
  fleetinv / 127.0.0.1; set it to the real hostname/IP clients use,
  so clients need no hosts-file edits). An existing server cert is reused as-is — a
  changed SAN list takes effect only after deleting
  `server-cert.pem` + `server-key.pem` and restarting. At startup the
  server compares the stored certificate's SANs with the configured
  list and prints a warning when they differ, naming the missing and
  extra names and the regeneration steps. Agents pin the CA, not the
  leaf.
- Client certs 90 days, CN = hostname. Revocation is a server-side
  blocklist checked on every report (no CRL file in v1).
- Enrollment tokens single-use, default 24 h, max 7 days.

### Offline queue encryption (gap closed in v1 — was unspecified)

- Random 256-bit key generated on the agent's first run, stored at
  `<data_dir>/queue.key` (0600). Never leaves the host, never sent
  to the server. Queue files are AES-256-GCM. Key loss = queued
  reports unrecoverable (safe by design — inventory data only).
