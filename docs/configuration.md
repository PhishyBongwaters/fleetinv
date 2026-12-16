# Configuration

## Server

| Variable | Default | Description |
|---|---|---|
| `FLEETINV_DATA_DIR` | `./data` | Directory for the database, CA, and certificates |
| `FLEETINV_ADDR` | `127.0.0.1:8443` | Address and port to listen on |
| `FLEETINV_WEB_DIR` | `../web/dist` | Directory containing the built web UI |
| `FLEETINV_ADMIN_PASSWORD` | — | Break-glass admin password, required on first run only, minimum 16 characters |
| `FLEETINV_SERVER_SANS` | `localhost,fleetinv,127.0.0.1` | Comma-separated DNS names and IP addresses for the server certificate |
| `FLEETINV_TRUST_PROXY` | `false` | Trust `X-Forwarded-For` for the audit-log source IP. Only enable when a reverse proxy you control sets the header; otherwise the header is client-controlled and ignored. |
| `FLEETINV_RETENTION_DAYS` | `180` | Delete inventory history older than this many days: old reports, their software/patch rows and both change-event tables. Each host's newest report is kept. `0` keeps everything. |
| `FLEETINV_AUDIT_RETENTION_DAYS` | `365` | Delete audit-log rows older than this many days. Separate from inventory because the audit log is a compliance record. `0` keeps everything. |
| `FLEETINV_CVE_ENABLED` | `false` | Turn on the CVE module (below). While off, the server is exactly the visibility-only inventory. |
| `NVD_API_KEY` | — | NVD API key for the CVE module. Optional: without one it still works, paced to NVD's keyless rate limit (5 requests / 30 s instead of 50). Never logged or returned by the API. |
| `FLEETINV_CVE_REFRESH_HOURS` | `24` | Hours before a cached NVD answer is re-fetched. Also how new CVEs for unchanged packages get picked up. |

Set `FLEETINV_SERVER_SANS` to the real hostname/IP clients use (for example `fleetinv.example.com,10.0.0.5`) — the server certificate must cover it, so clients need no hosts-file edits.

The server certificate is created once and then reused. When the stored certificate's SANs differ from the configured list, the server prints a `WARNING: the stored server certificate SANs differ from --server-sans` line at startup and lists the missing names. To apply the new list, stop the server, delete `server-cert.pem` and `server-key.pem`, and start it again. Agents pin the CA, so they do not re-enroll.

## CVE module

Off unless `FLEETINV_CVE_ENABLED=1`. While on, a background task maps
installed packages to CPE names through curated mappings (a seed file
ships with the server; admin overrides live in the database), asks the
NVD API which CVEs name that exact CPE version, and stores findings
with evidence. Report ingest never waits on NVD: it only marks the
fleet dirty, and the sync task drains it, rate-limited. The web UI
gains a **vuln** tab; the same data is under `/api/v1/vuln/*`
(admin session required, like every other read):

| Endpoint | Answers |
|---|---|
| `GET /api/v1/vuln/summary` | Enabled, last sync, last error, finding counts by state/severity |
| `GET /api/v1/vuln/groups` | Findings grouped by product + fixed version — one row per upgrade action (`?state=unknown` for the ungraded pile) |
| `GET /api/v1/vuln/hosts/{hostname}` | Every open finding for one host, with evidence |
| `GET /api/v1/vuln/cve/{cve_id}` | Every host a CVE currently touches |
| `GET /api/v1/vuln/coverage` | How much of the fleet the mappings cover, and the top unmapped packages |
| `GET/POST /api/v1/vuln/mappings` | List mappings; add/replace an admin mapping |
| `POST /api/v1/vuln/mappings/{id}/enabled?enabled=0\|1` | Disable/enable a mapping |
| `POST /api/v1/vuln/sync` | Sync now (background; watch `summary`) |

Grading is deliberately conservative:

- **confirmed** — a vendor/upstream package inside a CVE's version range.
- **possible** — a distro-rebuilt package whose upstream version is in
  range. Debian backports fixes without changing the upstream version,
  so this is not proof of exposure; a pending patch for the same
  package is the actionable signal, and applying that pending distro
  revision resolves the finding.
- **unknown** — the CVE's NVD criteria carry no version range at all
  (version `*`). These are stored for inspection but never counted as
  exposure; without this rule a current Firefox "has" CVEs from 2007.

Zero CVEs for a mapped product means NVD named none for that version —
not proof the product is clean. That is why adding a mapping validates
the CPE name against the NVD CPE dictionary and rejects names that are
not in it (a wrong name returns zero forever and looks exactly like
clean). `force=true` on the POST stores a mapping unvalidated, for
offline installs; it is recorded as unvalidated.

Findings keep history: first/last seen, and a resolved stamp with a
reason when the installed version leaves the range or the pending
distro revision lands. A failed NVD fetch never resolves findings —
only an evaluated answer can.

## Retention

Old history is purged on a timer every 6 hours, and once when the server
starts. The purge opens its own SQLite connection, so it never waits for — or
holds — the connection that serves requests. It deletes in batches of 500 rows,
so the database write lock is held for one short batch at a time instead of for
the whole run, and the server sets a 5 s busy timeout so a report waits for a
batch instead of failing with "database is locked".

A purge deletes, from inventory older than `FLEETINV_RETENTION_DAYS`:

- report rows, and the `software` / `patches` rows that belong to them
- `software_events` and `patch_events` rows for those reports

The newest report per host is never deleted, even when it is older than the
window. That report is the current view, so a host that stopped reporting stays
visible instead of disappearing. `hosts` rows are never deleted.

`audit_log` has its own window (`FLEETINV_AUDIT_RETENTION_DAYS`) because it is a
compliance record, not inventory.

No `VACUUM` runs. SQLite reuses freed pages, so the file stops growing but does
not shrink. To reclaim the space, stop the server and run
`sqlite3 fleetinv.db 'VACUUM;'` yourself — it rewrites the whole file, so it is
deliberately not on a timer.

To regenerate the server certificate, delete `server-cert.pem` and `server-key.pem` from the data directory and restart the server.

## Agent

| Option | Default | Description |
|---|---|---|
| `--server-url` | — | Server URL, for example `https://<server>:8443` |
| `--data-dir` | `/var/lib/fleetinv-agent` | Directory for the client certificate, the queue and the log (`agent.log`) (the CA is embedded in the binary, not a file here) |
| `--enroll <TOKEN>` | — | Enroll the host with a one-time token, then exit |
| `--ca-file <PATH>` | — | Path to an external fleet CA certificate (PEM). Overrides the CA embedded in the binary. Also `FLEETINV_CA_FILE` env or `ca_file=` in `agent.conf`. Use it to renew the CA without rebuilding the agent: drop the new `ca.pem` on the host and pass `--ca-file`. Without it, the agent trusts its embedded CA. |
| `--dry-run` | — | Collect the report, print it as pretty JSON to stdout, and exit without contacting the server, enrolling, sending, or queueing anything. No `--server-url` needed. The same no-secrets check as a real send runs first. |

The agent also reads `server_url` from `<data-dir>/agent.conf`. See `deploy/agent.conf.example`.

### Agent log

The agent appends every line it prints to `<data-dir>/agent.log`, with a UTC
timestamp. stdout and stderr are both copied, so an interactive run and the log
show the same text. This exists because a Windows Scheduled Task keeps no
console output: without the file, a run that failed leaves no reason behind.

```
2026-12-14T09:32:54Z fleetinv-agent: report sent for web01 (257 software, 257 patches; 0 queued flushed)
```

- A fatal error is written there too, and the run exits with code 1.
- The file rotates at 1 MiB: a full file becomes `agent.log.1`, the next run
  starts a new `agent.log`, and one old file is kept.
- `--dry-run` writes no log, because it touches no data dir.
- The log holds no secrets: no enrollment token, no client key, no package data.

## Collected data

- Host: hostname, OS name, version, architecture, agent version, first and last seen
- Software: name, version, publisher, install date, source
  - Windows: HKLM uninstall keys, 64-bit and 32-bit views
  - Linux: dpkg/rpm, plus flatpak/snap where present
- Patches: installed patches, pending updates, reboot-pending flag. Where patch status cannot be determined, it is reported as `unknown`. The agent also adds one visible row with id `patch-status` and source `unknown`, so the unknown state cannot be mistaken for "patched" (see SPEC §7.4).

The agent does not collect passwords, keys, tokens, environment variables, connection strings, or file contents.

### Collector status (`collectors`)

Every collector records a status on every run. A missing key is a bug, not
"nothing to report": "zero installs" and "the query failed" have different
values.

| Value | Meaning |
|---|---|
| `ok` | The query ran and returned usable output. |
| `ok (n …)` | The query ran and found `n` items. `ok (0 snaps)` is a real result, not a failure. |
| `not installed` | The tool is not on the host (snap, flatpak, apt, dnf). |
| `unknown: <reason>` | The query could not be completed. The reason names the failure, for example `unknown: dnf check-update failed (exit 1)`. |

| Source key | Platform | Values it reports |
|---|---|---|
| `dpkg` | Linux | `ok (n packages)` (even `ok (0 packages)`), `not installed`, `unknown: dpkg-query failed (exit n)` |
| `rpm` | Linux | `ok (n packages)` when dpkg did not answer, `not installed`, `unknown: rpm failed (exit n)` |
| `flatpak` | Linux | `ok (n apps)`, `not installed`, `unknown: flatpak list failed (exit n)` |
| `snap` | Linux | `ok (n snaps)`, `not installed`, `unknown: snap list failed (exit n)` |
| `apt` | Linux | `ok` (query ran), `not installed`, `unknown: apt list failed (exit n)` |
| `dnf` | Linux | `ok (n pending)` for exit 0 or 100, `unknown: dnf check-update failed (exit n)` for anything else, `not installed` |
| `dpkg-log` / `apt-history` | Linux | `ok (n installed)` |
| `installed-patches` | Linux | `unknown: no dpkg.log or apt history.log readable` |
| `patch-status` | Linux, Windows | `unknown: no check-only update query available` |
| `reboot-required` | Linux | `pending reboot` (the marker file exists) |
| `registry-hklm-64` / `registry-hklm-32` | Windows | `ok (n entries)`, `unknown: cannot open uninstall key` |
| `hotfix` | Windows | `ok (n KBs)`, `unknown: Get-HotFix failed or unavailable` |
| `os-build` | Windows | `ok (<build>.<UBR>)`, for example `ok (26300.6099)`; `unknown: no CurrentBuild value`, `unknown: cannot open CurrentVersion key` |
| `cbs-rollup` | Windows | `ok (rollup build <level>, installed <date>)` for the newest monthly cumulative update whose `CurrentState` is exactly `0x70` (installed); a staged, install-pending or failed package is ignored. `unknown: no installed rollup package found` when the key holds no rollup package at all, `unknown: no installed rollup package found; skipped 2 rollup packages: CurrentState 0x20, 0x60` when rollups exist but none is installed (each distinct state is named once, up to four, then `+N more`), `unknown: cannot open CBS Packages key` |

Every tool that was tried has its own key, so there is no summary key: a host
with neither tool shows `dpkg: not installed` and `rpm: not installed`, and a
host whose dpkg failed shows the failure under `dpkg` and the rpm result under
`rpm`.

One key is conditional by design: `reboot-required` appears only when a reboot
is pending. It reports a flag, not an inventory, so its absence is not a gap.

`apt` is tried first, so `dnf` only appears when the apt query did not succeed.
A host with neither tool shows both as `not installed` plus one
`patch-status: unknown: …` row. A host where `apt` fails shows
`apt: unknown: apt list failed (exit n)` and, if `dnf` is absent,
`dnf: not installed` — a missing tool is never left out, so "not present" and
"failed" always look different.

The status map is stored with every report, together with the agent version,
and returned by host detail (`GET /api/v1/hosts/<hostname>` gives `agent_version`
and `collectors`). It answers "why does this host show 0 snap packages?"
without logging in to the host.
