# fleetinv — review against issue #1 ("Feature Requests", pre-1.0 hardening epic)

Reviewed commit: `1f7ae53` (2026-12-10, "Server: fix event-log diff for multi-arch
duplicate rows"), branch `main` as cloned from
`https://github.com/PhishyBongwaters/fleetinv`.
Files read: `SPEC.md`, `README.md`, all of `docs/`, `server/` (`db.rs`, `main.rs`,
`ca.rs`), `agent/` (`main.rs`, `collect_linux.rs`, `collect_windows.rs`),
`common/src/lib.rs`, `deploy/windows.md`, `web/src/App.tsx`.

**Update (working tree, 2026-12-14): §2 is now implemented.** The §2 section,
the §5.3 note, the verdict counts and "What to do first" below are updated to
match the code as it now stands; every other section still records `1f7ae53`.
The §2 run and its evidence are logged in `docs/LIVE-VERIFY.md`. Two later
changes are not issue items and do not change the counts: the Windows
cumulative-update collection and the 408/429 retry split. They are recorded in
"Later work (2026-12-14)" below.

## Verdict

32 checkable items (6 in §1, 6 in §2, 8 in §3, 5 in §4, 7 in §5):

| Result | Count |
|---|---|
| DONE | 26 |
| PARTLY | 0 |
| NOT DONE | 6 |

§1 (per-package history), §2 (collector observability), §4 (retention), §5.2
(per-request connections), §5.5 (the SAN warning), §5.6 (the agent log) and §5.7
(troubleshooting rows) are complete. §5.3 (migrations), §5.4 and §5.1 are
finished too, and §3 item 7 (the Windows pending-update limitation) is recorded
and decided. What remains open is §3 (zero live Windows verification), so the
tracker is 26 of 32 by item count and every open item is in §3, which needs
hardware.

---

## §1 Per-package state history — DONE (6/6)

Option B was chosen and implemented: the delete-and-reinsert snapshot stays,
and a diff pass appends events in the same transaction.

1. **Re-reporting an unchanged host gives an answerable "no change" — DONE.**
   `server/src/db.rs::store_report` comments the rule: *"Re-reporting an
   unchanged host appends zero events: 'no change' is an answerable result,
   not a silent gap."* The comparison `(Some(o), Some(n)) if o != n => ...`
   falls through to `_ => 0` when nothing differs. Test
   `history_events_option_b` proves it: third identical report, then
   `assert!(!ev.iter().any(|e| e.7 == 3));`.
2. **An endpoint returns per-package change events — DONE.**
   `server/src/main.rs` routes `.route("/api/v1/hosts/{hostname}/events",
   get(host_events))`; `host_events()` calls `state.db.events_for_host(...)`
   and returns `{"kind", "id", "source", "event", "from_version",
   "to_version", "at", "report_id"}`. `limit` is `unwrap_or(100).clamp(1, 1000)`,
   matching SPEC §9. The issue allows "a new, spec-approved endpoint"; SPEC §9
   was updated to list it.
3. **A version bump is distinguishable from remove+add — DONE.**
   Three separate arms in `store_report`: `'added'`, `'removed'`, and
   `'version_changed', from_version, to_version`. Test asserts
   `curl.3 == "version_changed"`, `curl.4 == Some("8.14.1")`,
   `curl.5 == Some("8.14.2")`.
4. **Existing view endpoints unchanged in shape, current state only — DONE.**
   `DELETE FROM software WHERE host_id = ?1` / `DELETE FROM patches WHERE
   host_id = ?1` are still in `store_report`, so the snapshot tables hold only
   the latest report. `list_hosts`, `host_detail`, `search_software`,
   `list_patches`, `export_csv` have the same SQL and JSON shape as before and
   need no `report_id` filter.
5. **Migration path documented and exercised against an existing DB — DONE,
   with a caveat.** `db.rs::migrate()` is gated on `PRAGMA user_version`, and
   test `migrate_legacy_v0_db` builds a v0 database by hand, calls `open(&path)`,
   then asserts `assert_eq!(version, 1)` and `assert_eq!(kept, "legacy-host")`.
   Documented in SPEC §8 (*"Schema migrations: `PRAGMA user_version` gates
   upgrades"*). Caveat: no `docs/` page tells an operator how to upgrade an
   existing deployment, and the "existing fleetinv.db" in the test is
   hand-built, not a file from a real earlier release.
6. **Test: ingest A then B (upgraded / removed / added), exact event set — DONE.**
   `history_events_option_b` in `server/src/db.rs`: report A = curl 8.14.1,
   openssl, vim; report B = curl 8.14.2, vim, git. It asserts 4 events for
   report 2, `openssl` removed, `git` added, and
   `assert!(!new.iter().any(|e| e.1 == "vim"));` (unchanged package silent).

Extra credit beyond the criteria: `history_events_multiarch_duplicates`
handles the multi-arch case correctly by comparing **sorted version vectors per
`(package_id, source)` key**, so an identical re-report of an amd64+i386 pair
adds nothing and a one-arch bump is one event. The dedup key keeps `source`
(`old_sw.entry((p, s))`), as the issue requires. Patch events compare `status`
in the from/to slots and `patch_events` has its own table.

Gaps in §1 that the issue's "notes for the implementer" ask for and that are
still open:

- The per-source stable patch identity (Linux package name vs Windows KB id;
  apt-pending vs dpkg-log-installed being different rows with the same id) is
  explained in a long comment in `store_report`, but nowhere in `docs/` or
  SPEC. It is a code comment only.
- The change history is API-only: nothing in `web/src/App.tsx` calls
  `/events`, so "when was curl upgraded on web01?" cannot be answered in the
  UI, only by curl. The issue does not require UI, but the tracker text
  implies the admin can ask that question.
- ~~`GET /api/v1/hosts/{hostname}/events` returns 200 with an empty list for an
  unknown host, and `events_for_host` swallows query errors, so "no such
  host", "the read broke" and "no changes" looked alike.~~ **Fixed
  2026-12-14.** `events_for_host` returns `Result<Option<Vec<row>>>` and
  `host_events` answers `404` for `None` and `500` for `Err`; live check and
  the two tests are in `docs/LIVE-VERIFY.md`.

## §2 Persist and surface `collectors{}` and `agent_version` — DONE (6/6)

1. **`agent_version` and `collectors` stored per report and returned by an admin
   API — DONE.** `migrate()` adds both columns behind `user_version = 2`:
   `ALTER TABLE reports ADD COLUMN agent_version TEXT NOT NULL DEFAULT ''` and
   `... collectors_json TEXT NOT NULL DEFAULT '{}'`. `store_report` writes them
   (`report.host.agent_version`, `collectors_json`); `latest_report_meta()`
   reads the newest report; `host_detail` returns `"agent_version"` and
   `"collectors"`. Verified live: `GET /api/v1/hosts/<host>` returned
   `agent_version: "1.0.0"` and the collector map, and the DB row held the same
   JSON.
2. **Every collector on both platforms emits an entry on success and failure —
   DONE.** `snap`, `flatpak` and `apt` report through one helper,
   `collect_with_status()`, which writes `not installed` for a missing binary
   and `unknown: <label> failed (exit N)` for a failed query, and leaves
   `ok (0 …)` to the caller. `dnf` keeps its own 0/100 handling and adds
   `not installed` / `unknown: …` for the missing and error cases. `dpkg` and
   `rpm` report their own `ok (n packages)` / `not installed` / `unknown: …`, so
   a zero-package answer is no longer mistaken for a failed query, each tried
   tool always gets its own key, and the old `dpkg/rpm` summary key is gone
   because it only repeated what those keys say. Windows
   `registry-hklm-64/32` and `hotfix` covered both paths already, as did
   `dpkg-log`, `apt-history`, `installed-patches` and `patch-status`. Decision recorded here and in the docs: a missing tool reports
   `not installed` rather than being left out, so "not present" and "failed"
   never look alike. Verified with fake binaries: `apt` failing gives
   `apt: unknown: apt list failed (exit 1)` and a host with neither tool gives
   `apt: not installed`, `dnf: not installed` plus one `patch-status` row.
3. **"Zero installs of an optional source" distinguishable from "collector
   failed" in the API response — DONE.** The map is returned by host detail, and
   the three cases are distinct strings: `snap: ok (0 snaps)`,
   `snap: not installed`, `snap: unknown: snap list failed (exit 2)`. Confirmed
   live and with fake binaries on `PATH`.
4. **Patch-status sentinel decision recorded, and reflected in code + SPEC
   §7.4 — DONE.** SPEC §7.4.1 ("Unknown status is carried as a visible row
   (decided)") names the row, says it deliberately reaches `reports.patch_count`,
   `GET /api/v1/patches`, host detail and `/api/v1/export.csv`, and states that
   the carrier stays — no separate "unknown" column. The code keeps
   `PatchItem { id: "patch-status", source: "unknown", status: Some("unknown") }`
   in `collect_linux.rs` and `collect_windows.rs`.
5. **`collectors` values run through `check_no_secrets` at ingest — DONE.**
   `server/src/main.rs::report()` scans the whole raw body before parsing:
   `if let Err(e) = check_no_secrets(&body)`. The `collectors` strings are part
   of that body, so they are covered (same keyword scan as everything else).
6. **`docs/configuration.md` "Collected data" updated with the per-source status
   vocabulary — DONE.** New "Collector status (`collectors`)" subsection: the
   four value forms (`ok`, `ok (n …)`, `not installed`, `unknown: <reason>`)
   plus a table for every source key (`dpkg`, `rpm`, `flatpak`,
   `snap`, `apt`, `dnf`, `dpkg-log`/`apt-history`, `installed-patches`,
   `patch-status`, `reboot-required`, `registry-hklm-64/32`, `hotfix`). The
   Patches bullet now also names the `patch-status` row.

Net effect: "why does host X show 0 snap packages?" is now answerable from the
API and from the docs, without a `--dry-run` on the host, and every collector
that could fail now says why. All six §2 criteria are met.

## §3 Windows validation — NOT DONE (2/8)

1. **One real Windows host enrolled, reported, visible with non-zero counts —
   NOT DONE.** `docs/LIVE-VERIFY.md` says *"**Not run live:** there is no
   Windows host in this VM"* and *"Windows live test — still NOT YET RUN"*, and
   the second run section repeats *"No Windows report has reached any server.
   Do not claim Windows works."* No host row, no payload, no date.
2. **`--dry-run` payload on that host recorded in `docs/payloads.md`, or the docs
   corrected — DONE, by correcting the docs.** `docs/payloads.md` held a full
   Windows example (`"hostname": "GOD"`, `KB5048685`, `"hotfix": "ok (9 KBs)"`)
   with no statement of origin, while LIVE-VERIFY says no Windows report was
   ever sent, so it read as captured data. The file now says where each example
   comes from: the Linux one is a shortened real report, the Windows one is
   hand-written from `agent/src/collect_windows.rs`, and its heading is
   *"Windows example (hand-written, not captured)"*. The example stays because
   the shape is useful; what it claims does not.
   Its values were then checked against the collectors, which found real drift:
   `registry-hklm-64` / `registry-hklm-32` report `ok (n entries)` (the example
   said `ok`), `publisher` is the normalised form (`Google LLC` → `Google`),
   `package_id` is the registry key name — case kept, so an MSI entry looks like
   `{GUID}` — and not the lower-cased display name. The Linux example had the
   same kind of errors: `dpkg` reports `ok (n packages)`, a `flatpak` item keeps
   `org.mozilla.firefox` in `name_raw`, and the `dpkg-log` patch title is
   `"<pkg> <ver> installed"` with `installed_on` in the log's own
   `YYYY-MM-DD HH:MM:SS` form. Both examples now parse, and their collector keys
   are in the sorted order a `BTreeMap` serialises.
3. **HKLM `…\Uninstall` read under the actual service account, 32-bit view
   confirmed present (`registry-hklm-32` sane count) — NOT DONE.** The code
   does open both views —
   `(KEY_READ | KEY_WOW64_64KEY, "registry-hklm-64")` and
   `(KEY_READ | KEY_WOW64_32KEY, "registry-hklm-32")` — but there is no live
   observation under a low-privilege account. LIVE-VERIFY §"Least privilege"
   only covers Linux (`nobody`).
4. **`Get-HotFix` behaviour recorded (works low-priv, or reports `unknown`) —
   NOT DONE.** The fallback exists in code
   (`_ => report.collectors.insert("hotfix".into(), "unknown: Get-HotFix failed or unavailable".into())`)
   but no result is recorded anywhere.
5. **Scheduled Task + boot trigger verified — NOT DONE.** `deploy/windows.md`
   gives the `Register-ScheduledTask` commands (`-Daily -At 03:00`,
   `-AtStartup`) and nothing records that they were run or that the task fired.
6. **`docs/LIVE-VERIFY.md` gains a Windows section with date and host details —
   NOT DONE.** There is a Windows section, but it is a "NOT YET RUN" notice
   with no date and no host details of a real run.
7. **Known limitation recorded: Windows reports installed KBs only, pending
   updates not reported; decide if acceptable — DONE.** Recorded in
   `docs/payloads.md`: *"Pending patches | Not reported on Windows in v1 —
   `Get-HotFix` lists installed updates only"*. The two gaps this item named
   are closed. `SPEC.md` §7.4 used to describe Windows patch status as only
   *"KB list (`Get-HotFix`) + reboot-pending flag"*, which overstated parity
   with Linux; it now states that pending updates are not reported on Windows
   in v1. It also records the decision (accepted for v1, because `Get-HotFix`
   has no pending-update query), so a Windows patches array reads as installed
   updates only and its pending count is not comparable with a Linux host's.
   `docs/payloads.md` names the same decision. Not observed on a Windows host
   (§3), but the item asks for a recorded limitation and a decision, not a
   live check.
8. **`hardware_uuid` hard-coded `None`: decide and record — NOT DONE.**
   `collect_windows.rs` still has
   `let host = HostIdentity { hostname, …, hardware_uuid: None };` and no
   decision appears in SPEC or `docs/`.

## §4 Retention and growth bounds — DONE (5/5)

Implemented after this audit, behind `user_version = 3`.

1. **Retention configurable and documented in `docs/configuration.md` and SPEC
   §14 — DONE.** `--retention-days` / `FLEETINV_RETENTION_DAYS` (default 180,
   `0` keeps everything) and `--audit-retention-days` /
   `FLEETINV_AUDIT_RETENTION_DAYS` (default 365) in `Args`. The server table has
   both rows plus a "Retention" section, and SPEC §14 describes the behaviour
   instead of calling it a follow-up.
2. **Purge never removes the latest report per host (`SELECT MAX(id)` guard) —
   DONE.** `DELETE FROM reports WHERE received_at < ?1 AND id <> (SELECT
   MAX(id) FROM reports r2 WHERE r2.host_id = reports.host_id)`. The test keeps
   report 3, which is older than the cutoff but is its host's only report.
3. **Purge runs in a transaction and does not block ingestion for long —
   DONE.** The purge opens its own `Connection` when the database is a file, so
   it never touches the `Mutex<Connection>` that handlers use. It deletes in
   batches of 500 reports per transaction (`purge_on`), so the write lock is held
   for one short batch, and both connections set `PRAGMA busy_timeout = 5000` so
   a report waits instead of failing with "database is locked". Measured live: a
   run over 258 stale rows took 8 ms.
   `purge_runs_on_its_own_connection_for_a_file_db` covers the path.
4. **Test: seeded DB older than the window → purge → current rows and hosts
   rows survive — DONE.** `purge_keeps_latest_report_per_host_and_hosts_rows`
   seeds 3 hosts and 4 reports, asserts the exact `PurgeStats`, the surviving
   report ids `[2, 3, 4]`, `hosts == 3`, `software == 2`, `audit_log == 1`, and
   that a second run removes nothing.
5. **VACUUM policy documented, or explicit decision to skip — DONE.** Recorded
   in SPEC §14 and `docs/configuration.md`: no `VACUUM` on a timer, freed pages
   are reused, the file stops growing but does not shrink, and an operator can
   stop the server and run `sqlite3 fleetinv.db 'VACUUM;'` if they want the
   space back.

Growth is now bounded by age rather than unbounded, but the bound is by time,
not by size: the tables still grow with hosts × reports per day × retention
days. Nothing is measured under concurrent load — the design bounds a report's
wait to one 500-row batch, but the worst case is unquantified.

## §5.1 X-Forwarded-For trusted unconditionally — DONE

`server/src/main.rs` gained `trust_proxy: bool` on `AppState` from
`#[arg(long, env = "FLEETINV_TRUST_PROXY", default_value_t = false)]`, and
`fn source_ip(headers, connect, trust_proxy)` only reads the header
`if trust_proxy { if let Some(v) = headers.get("x-forwarded-for") … }`,
otherwise falling back to `ConnectInfo`. Every call site passes
`state.trust_proxy`. Documented in `docs/configuration.md` (*"Only enable this
when a reverse proxy you control sets the header"*). Residual note: when
enabled, the first comma-separated value is taken with no proxy allowlist, so a
proxy that appends to a client-supplied header is still spoofable. The
criterion — gate on a flag, default off — is met.

## §5.2 Single `Mutex<Connection>` serialises reads behind writes — DONE

`Db` no longer hands every handler one shared connection. It keeps the path and
an idle pool (at most 16), and `Db::conn()` gives each request its own `Conn`:
a pooled file connection, or the shared one for `:memory:` (where a second
connection would be an empty database). `Conn` returns its connection to the
pool on `Drop`, so the ~1 ms open cost is paid only when the pool is empty.
`store_report` and each purge batch use `TransactionBehavior::Immediate`, so two
writers queue on `busy_timeout = 5000`; without that, four concurrent ingests
returned 500 on a deferred lock upgrade.

Measured on this 2-core VM with one 1200-package report (median 93 ms) and a
single `GET /api/v1/hosts` sent 20 ms into it, 8 trials each:

| Server | read mid-write p50 | max |
|---|---|---|
| HEAD `1f7ae53` (one `Mutex<Connection>`) | 28.5 ms | 98.9 ms |
| per-request pooled connections | 2.8 ms | 5.1 ms |

Sequential reads are unchanged (p50 1.1 ms before, 1.4 ms after, 200
keep-alive requests). Under saturating load (4 writers plus 8 readers on 2
cores) both reads and writes are slower than before, because reads no longer
park on the mutex and instead compete for CPU — the mutex was acting as a
throttle. The item's complaint is fixed; that trade-off is recorded rather than
hidden. Residual: the `PRAGMA journal_mode=WAL` result is still discarded with
`let _ =`, so a filesystem where WAL fails runs silently without it.
`conn_gives_each_request_its_own_connection` and
`memory_db_keeps_one_shared_database` cover the two paths.
`concurrent_store_reports_on_a_file_db_both_succeed` runs two threads that
write 2000-package reports to one file database at the same time and requires
all six ingests to succeed. It catches the bug: with `store_report` changed back
to a deferred transaction it fails with `database is locked`.

## §5.3 No schema migration path — DONE

`db.rs::open()` now ends with `migrate(&conn)?`, and `fn migrate(conn) -> Result<()>`
reads `PRAGMA user_version` and upgrades:
`if version < 1 { CREATE TABLE IF NOT EXISTS software_events (…) … PRAGMA user_version = 1; }`,
and now `if version < 2 { ALTER TABLE reports ADD COLUMN agent_version … ; }
… PRAGMA user_version = 2; }` for §2, guarded per column by `has_column()`.
Doc comment: *"Every migration is idempotent … an existing DB is upgraded in
place and its rows are kept."* `migrate_legacy_v0_db` builds a v0 schema, opens
it, and asserts version 2 plus the surviving `legacy-host` row;
`migrate_v1_to_v2_adds_report_meta_columns` builds a v1 database and asserts
the upgrade, the kept report row and the `''` / `'{}'` defaults. SPEC §8
documents it. Minor: it is a chain of `if version < N` blocks rather than a
list of steps, and each block's DDL runs outside an explicit transaction
(`execute_batch` autocommits), so a crash mid-migration leaves a partial schema
— recoverable only because every statement is `IF NOT EXISTS` and every column
is checked first.

## §5.4 `random_token()` comment says base64url, code emits hex — DONE

`server/src/main.rs::random_token()` now reads
`// hex (64 chars, 256 bits of entropy) for simplicity + URL safety` above
`hex::encode(b)`. Comment and code agree.

## §5.5 `--server-sans` change should warn when stored SANs ≠ configured — DONE

`ca.rs` still reuses an existing `server-cert.pem` as it is, but now reads it
first: `cert_sans()` pulls the DNS names and IPs out of the SAN extension with
`x509-parser`, and `san_diff()` compares them with the configured list as sets
(order does not matter, DNS names compare without case). On a difference,
startup prints a warning to stderr and keeps serving:

```
fleetinv-server: WARNING: the stored server certificate SANs differ from --server-sans
fleetinv-server:   certificate: localhost, fleetinv, 127.0.0.1
fleetinv-server:   configured:  localhost, fleetinv, 127.0.0.1, fleet.example.com
fleetinv-server:   NOT in the certificate: fleet.example.com — clients using these names fail with "certificate not valid for name …"
fleetinv-server: to apply the configured list: stop the server, delete server-cert.pem and server-key.pem, start again. Agents pin the CA, so they do not re-enroll
```

Names configured but absent from the certificate are listed separately from
names in the certificate that are no longer configured, because only the first
kind breaks clients. The warning is a warning, not a rotation: replacing the
leaf is a deliberate step, and the message gives it. A certificate that cannot
be parsed warns and does not stop startup. `stored_cert_san_mismatch_is_reported`
covers the same list in another order (and another case) as no change, an added
name as missing, a dropped name as extra, and that the stored certificate is not
rewritten. `docs/troubleshooting.md` now has the `certificate is not valid for`
row. Live run logged in `docs/LIVE-VERIFY.md`.

The operator-facing half was broken too: the agent printed only
`error sending request for url (...)` and hid the TLS cause, so the new row would
not have matched anything they saw. `SendError` now prints the error chain
(`{e:#}`), so the same failure reads `invalid peer certificate: certificate not
valid for name "127.0.0.1"; certificate is only valid for DnsName("localhost")`.

## §5.6 Windows agent logs to stderr only — DONE (now also appends to `agent.log`)

New module `agent/src/log.rs`. `log::init(<data-dir>)` opens `agent.log` for
append and rotates at 1 MiB to `agent.log.1` (the stale `.1` is removed first —
`rename` fails over an existing file on Windows). Two macros keep the streams
that already existed: `log_say!` writes a normal result to stdout, `log_warn!`
writes a problem to stderr, and both append `"<UTC timestamp> <line>"` to the
file and flush it. The macro is called `log_warn` because a macro named `warn`
collides with the built-in attribute. Every console line in `main.rs` and the one
in `queue.rs` goes through them. The only direct `eprintln!` left is the one that
reports a data dir that cannot be created — no log can exist at that point.

`main` was split into `main` (create the data dir, open the log) and `run` (the
work), so a fatal `Err` is logged and the process exits 1. Before, a run that
died on `server_url is required` printed `Error: …` to stderr and nothing else —
the exact silence the issue describes.

Observed on this VM (the log code has no `cfg(windows)`, so this is the same
code path a Scheduled Task runs), dead port:

```
2026-12-14T09:32:54Z fleetinv-agent: server unreachable (error sending request … Connection refused (os error 111)); queueing report
2026-12-14T09:32:54Z fleetinv-agent: queued (1 reports pending)
```

A run without `server_url` exited 1 and appended
`… fleetinv-agent: server_url is required: set FLEETINV_SERVER_URL, --server-url, or server_url= in agent.conf`;
`--dry-run` created no data dir and no log.

A fresh-eyes pass cut three small redundancies: the dry-run output now goes
through the same two helpers instead of a second `println!`/`eprintln!` path,
`enroll` no longer re-creates the data dir that `main` has just created, and the
rotation branch only builds the `agent.log.1` path when it rotates. After the
pass, `--dry-run` still printed pure JSON on stdout and the note on stderr, and
the log file still held both fail-soft lines. Test
`log::tests::the_log_file_keeps_the_lines_and_rotates` covers the timestamp on
every line, both streams reaching the file, the 1 MiB rotation and the empty
new file. `--dry-run` stays unlogged by design: it writes nothing at all.

`deploy/windows.md` now has a "Logs" section (path, `Get-Content -Tail`, what a
fatal line looks like, rotation, no redirection needed in the task) and its
false claim *"It has been run live on Windows and reported successfully"* is
replaced by a "not run live yet" status that matches `docs/LIVE-VERIFY.md`.

**Not observed on Windows** — no Windows host (§3). The honest claim is that
the shared code writes and rotates the file, not that a Scheduled Task has
written one.

## §5.7 `docs/troubleshooting.md` had no coverage for the new failure modes — DONE

At `1f7ae53` the table had 7 rows: three token errors, revoked cert, expired
cert, `no CA in this agent binary`, `send failed` (then called `server
unreachable`). The row set is now 18,
and every one of the three missing groups has a row:

- **Collector failures.** `snap: not installed` / `snap: unknown: snap list
  failed (exit n)` (the "0 snaps" symptom), `dnf: unknown: dnf check-update
  failed (exit 1)` with its lock-held cause and the `patch-status` `unknown` row,
  `hotfix: unknown: Get-HotFix failed or unavailable`, and
  `registry-hklm-32: unknown: cannot open uninstall key`. Each row points at the
  `collectors` map, not at a second run on the host.
- **Windows.** A "no report at all, and no error anywhere" row: read
  `Get-ScheduledTaskInfo -TaskName fleetinv-agent` (`LastRunTime`,
  `LastTaskResult`) and read `<data dir>\agent.log`, which the agent now writes
  itself (§5.6). That row was written before the log existed and pointed at an
  `agent.cmd` wrapper with `>> agent.log 2>&1`; it now names the agent's own
  file instead.
- **The dropped queued report.** Three rows, each quoting a message that the
  agent really prints: `report rejected, not queueing — HTTP <4xx>`,
  `queued report rejected, dropping it — HTTP <4xx>`, `queued report still
  unsendable: <cause>`, plus `dropping undecryptable queued report <path>` for
  the lost-`queue.key` case. The 4xx rows tell the reader to use the advice line
  (401/403 re-enroll, 413 size, 400/422 contents) instead of guessing.

The table rows quote output copied from real runs on 2026-12-14, not the source
text: a dead port queued a report and then a 40-byte fake `.enc` file was dropped
with its path and removed; a live server on `127.0.0.1:9460` answered 401
`client certificate required` and the agent printed `queued report rejected,
dropping it — HTTP 401 ...` twice, then dropped the new report too, leaving
`queue files left: 0`. Logged in `docs/LIVE-VERIFY.md`.

A new **"Collector status"** section explains how to read the map
(`GET /api/v1/hosts/<hostname>` or the host page), and the "Host not in the UI"
section no longer stops at *"read its output"*: it sends the reader to the
`collectors` map, and says that a Windows task keeps no output unless it is
redirected. `docs/configuration.md` had a paragraph inside its collector table
that broke the table; it now sits below it.

Later fix: the agent used to drop a `408`/`429` (4xx but retryable), so the
`send failed` row now names both, and the reject rows say that a `408`/`429`
keeps the report queued instead (see "Later work (2026-12-14)" below). The two
Windows rows are documented but not observed — there is still no Windows host
(§3).

---

## Later work (2026-12-14), not one of the 32 issue items

Neither change below comes from issue #1, so the verdict counts stay at 26 DONE
/ 0 PARTLY / 6 NOT DONE.

### Windows cumulative-update collection — added, NOT verified on Windows

- `os-build` reads `CurrentBuild` (or `CurrentBuildNumber`) and `UBR` from
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` and sets `os.build`,
  for example `26300.6099`.
- `cbs-rollup` reads the CBS `Package_for_RollupFix~…` packages and takes the
  newest one whose `CurrentState` is exactly `0x70` (installed). It adds one
  patch row: `id` is the build revision from the package name (`19045.4780`),
  `source` is `"cbs-rollup"`, and `installed_on` comes from
  `InstallTimeHigh`/`InstallTimeLow` as a FILETIME.
- A staged (`0x20`), install-pending (`0x60`), resolved (`0x10`),
  uninstall-pending (`0x50`) or not-applied (`0x0`) package is skipped, so a
  cumulative update that has not completed is never reported as installed, and
  a newer staged build does not beat an older installed one.
- When rollup packages exist but none is installed, the `unknown:` line names
  the skipped states, for example
  `unknown: no installed rollup package found; skipped 2 rollup packages:
  CurrentState 0x20, 0x60`. Each distinct state is named once, up to four, then
  `+N more`.
- The package name holds no KB number, so the KB rows still come from
  `Get-HotFix`; the new row adds the CU level and its install time, not a KB id.
- **What is still unverified:** all of it that needs a Windows host. The
  `winreg` code was never compiled in this VM (no mingw) and never run, so these
  are unchecked: the key paths, `CurrentState` values a real host writes, read
  rights under the low-privilege service account, whether `Get-HotFix` already
  lists the same CU, and whether `UBR` is always present. Only the pure helpers
  are tested: `rollup_package_names_give_the_cu_level`,
  `a_staged_or_failed_rollup_is_never_reported_as_installed`,
  `a_skipped_rollup_names_the_states_it_saw`,
  `cbs_install_time_is_a_readable_utc_stamp`. The docs say the same:
  `docs/payloads.md`, `docs/configuration.md`, `docs/troubleshooting.md` and
  `docs/LIVE-VERIFY.md`.

### 408/429 keep the queued report — added and proven live

- Before, every 4xx was a rejection, so a busy server answering `408` or `429`
  made the agent drop the report. Now `send_failure` sends those two statuses to
  `SendError::Retry`, so the report stays queued and goes on the next run.
  `400`, `401`, `403`, `413` and `422` still reject and drop it, because the same
  body would fail again.
- Test: `a_busy_server_keeps_the_report_queued` covers both sides of the split.
- Proven end to end with a fake TLS server on this VM: `429` (:9470) and `408`
  (:9471) left all queued files in place, and `400` (:9472) on a copy emptied
  its queue. The captured lines are in `docs/LIVE-VERIFY.md`.
- The line for a new report that cannot be sent is now `send failed (…)`
  instead of `server unreachable (…)`, because the server did answer in these
  two cases. No stale `server unreachable` string remains outside dated
  captures.

---

## What the issue claims that the code contradicts

1. **Windows has been run live — contradicted by the repo itself. Fixed.**
   `deploy/windows.md` used to state: *"It has been run live on Windows and
   reported successfully."* `docs/LIVE-VERIFY.md`, twice, says the opposite:
   *"Windows live test — still NOT YET RUN"*, *"No Windows report has reached
   any server. Do not claim Windows works."* `SPEC.md` §15 also says the
   Windows agent is *"cross-compiled … **not run live**"* and
   *"no Windows host in the build VM"*. Nothing in the repo (no dated log, no
   host row, no payload with an origin) supported the `windows.md` claim, so
   the claim was wrong. §5.6 replaced it with a "**Status: not run live yet**"
   block that sends the reader to `docs/LIVE-VERIFY.md` and to the live-test
   script. `docs/payloads.md` (item 2) had the same problem and is now corrected:
   its Windows example is labelled hand-written, not captured.
2. **`docs/payloads.md` presents a Windows payload as captured data.** It is
   the only Windows "evidence" in the repo, and it conflicts with LIVE-VERIFY
   as above. This is exactly the case §3 criterion 2 says to fix by correcting
   the docs.
3. **SPEC §8/§9 describe features as implemented** (`user_version` migrations,
   the `/events` endpoint) that no live verification covers — LIVE-VERIFY's
   newest section is dated 2026-12-09 and predates commits `27972a9` and
   `1f7ae53` (2026-12-10). The §1 work is proven by unit tests only, not by a
   live run, contrary to SPEC §15's "Every security-relevant behaviour gets a
   test … before it is called done" and the definition-of-done item
   *"docs/LIVE-VERIFY.md extended for anything live-tested"*.
4. **§2's claim "store_report() persists neither"** was exactly true at
   `1f7ae53` and is now false: both columns are written and returned. That file
   bullet is now stale, not wrong about the original code.
5. **§1's opening claim "store_report deletes history"** is now only true of
   the snapshot tables; change history is kept in `software_events` /
   `patch_events`. The issue text is stale on that point but the acceptance
   criteria were met.

## Things that are worse than the issue describes

1. **Growth needed retention, and §4 now supplies it.** At `1f7ae53` four
   tables grew without limit (`reports`, `software_events`, `patch_events`,
   `audit_log`). They are now bounded by age — but by time, not by size: the
   tables still grow with hosts × reports per day × retention days, which is
   why the window is configurable.
2. **WAL alone did not deliver what its comment claimed — now fixed.** The
   comment *"reads no longer block behind the ingest write lock"* was false
   while one `Mutex<Connection>` serialised every handler. §5.2 gives each
   request its own connection, so the comment is true; the discarded
   `let _ =` on the pragma result remains.
3. **The Windows Scheduled Task records nothing — fixed locally, not centrally.**
   §5.6 gives the agent a log file in its data dir, so a failed run leaves its
   reason on the host. Nothing collects those files, though: an operator still
   has to open `agent.log` on the host to see why it is silent, and the whole
   path is unverified on Windows (§3). A host that was never installed and a
   host whose task fails still look the same in the UI.
4. **The change-history endpoint hid its own errors — fixed, and so do the
   other read handlers now.** `events_for_host` unwrapped
   `prepare`/`query_map` and filtered out decode failures, and `host_events`
   returned 200/empty for an unknown host, so "no changes", "something broke"
   and "no such host" were the same response. It now returns
   `Result<Option<Vec<row>>>`, so the handler answers `404` for a missing host
   and `500` for a failed read (`docs/LIVE-VERIFY.md`). The other eight row
   handlers did the same `.unwrap().filter_map(|r| r.ok())` and sent a shorter
   or empty list on failure; they now share `query_rows`/`db_rows!` and answer
   `500`. `latest_report_meta` also returned `None` for "no report" and for a
   failed read, and now returns an error for the second case. The two revoke
   handlers had the same problem on the write side: `.unwrap_or(0)` sent
   `"deleted": 0` / `"updated": 0` for a failed write, which reads as "no such
   row"; they now answer `500` (`docs/LIVE-VERIFY.md`). Enrollment, login and
   logout still used `let _ = conn.execute(...)`; they now answer `500` too, and
   enrollment writes the token and the cert row in one immediate transaction, so
   a failure leaves the token unused instead of burning it. Three lookups still
   used `.ok()` and turned a broken read into `401` or `404` — the enrollment
   token, the admin session and the host in `host_detail`; they now share
   `db_row!` and answer `500`, while a missing row keeps its old answer. Two database helpers still hid their errors: `Db::audit` dropped the
   `INSERT` result, so a failed audit write vanished, and `store_report` looked
   the host up with `.ok()`, so a broken read meant "new host" inside the ingest
   transaction. The audit write now prints the cause to the server log with the
   actor and action (the request keeps its own answer, because the action it
   audits already happened), and the ingest stops with the read error, so
   `/api/v1/report` answers `500` instead of creating a row for a host that may
   already exist. The helpers were then collapsed (one 500 arm inside
   `db_fail!`, one `query_rows`, no wrapper functions) and split by route: a
   route with no admin session (`/enroll`, the admin login) answers a generic
   `500` and logs the cause, so an anonymous caller cannot learn table names
   from the reply; admin routes keep the cause. The session lookup in
   `require_admin` and the connection open were still sending
   `database unavailable: <cause>` to a caller who is not logged in — a cookie
   with any value in it reaches that code — and now follow the public rule too. `/api/v1/report` joined that set: its
   `store failed: <cause>` body went to any enrolled agent, and it now answers
   the same generic `500` with the cause in the server log. The certificate
   issuance on `/enroll` still sent `cert issuance failed: <cause>` to an
   anonymous caller, where the cause can carry a file path; it now answers the
   generic message and logs the cause. Last, `Db::is_cert_revoked` and
   `Db::cert_expired` answered `false` when their read failed, so a revoked
   certificate passed as "not revoked" whenever the `client_certs` read broke.
   They return `Result<bool>` now and `/api/v1/report` answers the generic `500`
   with the cause in the log, while a revoked or expired certificate still gets
   its `401`.
5. **No UI for history — fixed.**
   The issue's motivating questions ("when was curl upgraded", "which hosts
   gained a package this week") needed `curl` against an admin-session cookie.
   The web UI now has a History tab with two scopes. One host: a host picker,
   then one row per change (added, removed, changed) with the from/to version,
   the source and the time, newest first, up to 200. All hosts: a from/to date
   range, the kind of change and a package or patch name filter, with the
   hostname as the first column, up to 500 rows, and a "Download CSV" link that
   builds the same query from the form, so the file says what the table says. A
   host in the detail panel has a "Show history" button. The same fleet question
   works over `curl` with
   `GET /api/v1/events?from=&to=&kind=&event=&q=`, which `Db::fleet_events`
   answers with one statement over the two event tables joined to `hosts`.
6. **The report body limit rejected large hosts — fixed.** axum's default was
   256 KB, so a 3.2 MB report got `413 Failed to buffer the request body:
   length limit exceeded` and a host with about 2000 packages could not report
   at all. `/api/v1/report` now allows 8 MiB (`REPORT_BODY_LIMIT`). Live check:
   the 3.2 MB / 20000-package report stored 20000 rows, an 8.95 MB body still
   got 413.
   The agent's answer is fixed too: `send_report` now returns `SendError`
   (`Retry` or `Rejected { status, body }`), so the printed advice matches the
   status. A 413 says the report is too large; only 401/403 say re-enroll; a
   400 says to check the report contents. A    rejected report is still dropped,
   not queued, because the same body would fail again. 408 (timeout) and 429
   (too many requests) are 4xx but a retry can work, so they are the two
   exceptions: `send_failure` sends them to `SendError::Retry`, the report stays
   queued, and `a_busy_server_keeps_the_report_queued` covers both sides of the
   split. The line printed when a new report cannot be sent is now
   `send failed (…)` rather than `server unreachable (…)`, because the server
   did answer in the 408/429 case.
7. **`check_no_secrets` covers `collectors` only by accident.** It is a keyword
   scan of the raw body, so a collector string like
   `"unknown: authentication failed for token ..."` would be rejected at
   ingest as a secret. This is now live rather than hypothetical: collector
   values carry free-form failure text (`unknown: dnf check-update failed
   (exit 1)`), so a new reason wording that happens to contain a scanned keyword
   would reject the whole report. Worth a test when the wording is next touched.

---

## What to do first

In the order the issue itself gives (§5.3 first, then §1, §2, §4):

1. **§5.3 migration mechanism — done, and §2 now rides on it.** The v2 step
   and `migrate_v1_to_v2_adds_report_meta_columns` exist. §4 must add its own
   `if version < 3` step the same way. One gap: the v1→v2 test builds its
   database by hand, so no real deployed `fleetinv.db` has been upgraded yet —
   do that once by hand before shipping.
2. **§1 — finish the edges, not the core.** The model is done; the loose ends
   are (a) an events view or at least an "History" panel in `App.tsx`,
   (b) ~~404 on unknown host~~ and (c) ~~replace the `unwrap()`/`filter_map` in
   `events_for_host`~~ — both done 2026-12-14 (`Result<Option<…>>`; `404` and
   `500` verified live) — plus (d) document the per-source patch identity in
   `docs/` or SPEC §8 instead of only in a code comment, and (e) an operator
   note for upgrading an existing `fleetinv.db`.
3. **§2 — done, all six criteria.** `apt` now reports
   `unknown: apt list failed (exit n)` and `not installed`, the same as
   `snap`/`flatpak`/`dnf`. Two nice-to-haves remain, neither a criterion: the
   issue's proposed direction also listed `os_json` for `reports` (so per-report
   OS build/edition is still not stored), and the UI's host detail now shows
   `agent_version` and the collector table.
4. **§4 retention — done.** Both windows, the per-host guard, the timer, the
   per-run log line, the VACUUM decision and the separate purge connection are
   in. What is left is a load test, not code.
5. **§5.7 troubleshooting rows and §5.6 agent log — both done.** Every new row
   quotes real output, and the Windows row now points at the `agent.log` the
   agent writes itself. `deploy/windows.md` no longer claims a live Windows run.
   Nothing is left in §5 except §3, which needs a Windows host.

---

## `cargo test --workspace`

`cargo` was **not installed** in the review environment at first (`cargo:
command not found`). I installed the stable toolchain with `rustup` (minimal
profile) and then ran the suite from the repo root:

```
cargo test --workspace   →  EXIT=0
```

| Crate | Result |
|---|---|
| `fleetinv-agent` | 7 passed, 0 failed |
| `fleetinv-common` | 11 passed, 0 failed |
| `fleetinv-server` | 15 passed, 0 failed |
| `fleetinv-common` doc-tests | 0 tests |
| **Total** | **33 passed, 0 failed** |

The §1, §2, §4, §5.3 and §5.5 tests are among the passing ones:
`db::tests::history_events_option_b`,
`db::tests::history_events_multiarch_duplicates`,
`db::tests::an_unknown_host_is_not_an_empty_history`,
`db::tests::a_broken_read_is_an_error_not_an_empty_history`,
`db::tests::migrate_legacy_v0_db`,
`db::tests::migrate_v1_to_v2_adds_report_meta_columns`,
`db::tests::migrate_v3_adds_retention_indexes`,
`db::tests::store_report_persists_agent_version_and_collectors`,
`db::tests::purge_keeps_latest_report_per_host_and_hosts_rows`,
`db::tests::purge_runs_on_its_own_connection_for_a_file_db`,
`db::tests::concurrent_store_reports_on_a_file_db_both_succeed`,
`ca::tests::stored_cert_san_mismatch_is_reported`,
`log::tests::the_log_file_keeps_the_lines_and_rotates`.

The concurrency test was checked against the bug: with `store_report` changed
back to a deferred `conn.transaction()`, it fails with `database is locked`
(exit 101); with the immediate transaction it passes.

What the suite does *not* cover: there is no test for the `/events` or
`host_detail` HTTP handlers (the row helpers, the 500 arm of `db_rows!`,
`db_row!` and `db_write!` (`a_failed_database_call_answers_500`) and
`events_for_host` are tested below the handler, and all were checked with a live
server), no test for
retention (§4 has no code to test),
and no test for the collector status strings themselves — those were checked by
running the agent with fake `snap`/`flatpak`/`dnf`/`apt` binaries on `PATH`
(logged in `docs/LIVE-VERIFY.md`). Passing tests therefore do not contradict any
NOT DONE above.

This review started on a clean checkout and changed no source file. The §2 work
came after it: `git status` now shows modified `SPEC.md`,
`agent/src/collect_linux.rs`, `docs/configuration.md`, `server/src/db.rs`,
`server/src/main.rs`, plus this untracked `REVIEW.md`. Nothing is committed.
