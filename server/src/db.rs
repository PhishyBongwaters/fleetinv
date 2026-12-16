//! SQLite schema and queries. One file, `fleetinv.db`, in the data dir.
//! Backup = copy the file + config (server stopped, or SQLite backup).
use anyhow::Result;
use fleetinv_common::Report;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Pragmas for every connection. Foreign keys keep the schema honest; the
/// busy timeout lets a writer wait for the other one instead of failing with
/// "database is locked" — the retention purge writes on its own connection
/// (§4), so two writers can meet.
const PRAGMAS: &str = "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";

/// How many idle connections to keep. More than the worker threads can use, so
/// a request does not wait for an open, and few enough to stay small.
const IDLE_MAX: usize = 16;

/// SQLite handle. Every request gets its own connection (§5.2), so a read does
/// not wait behind an ingest write. Connections are pooled: a request that gets
/// one back for the next request, because opening costs about a millisecond on
/// a slow disk. `shared` covers `:memory:` databases, where a second connection
/// would be an empty database.
pub struct Db {
    shared: Mutex<Connection>,
    path: Option<PathBuf>,
    idle: Mutex<Vec<Connection>>,
}

/// One request's connection: a pooled file connection, or the shared one for a
/// `:memory:` database. Derefs to `Connection`, so callers use it as one, and
/// returns a pooled connection to `Db` when it is dropped.
pub enum Conn<'a> {
    Pooled { db: &'a Db, conn: Option<Connection> },
    Shared(std::sync::MutexGuard<'a, Connection>),
}

impl std::ops::Deref for Conn<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            Conn::Pooled { conn, .. } => conn.as_ref().expect("connection taken"),
            Conn::Shared(g) => g,
        }
    }
}
impl std::ops::DerefMut for Conn<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        match self {
            Conn::Pooled { conn, .. } => conn.as_mut().expect("connection taken"),
            Conn::Shared(g) => g,
        }
    }
}
impl Drop for Conn<'_> {
    fn drop(&mut self) {
        if let Conn::Pooled { db, conn } = self {
            if let Some(c) = conn.take() {
                let mut idle = db.idle.lock().unwrap();
                if idle.len() < IDLE_MAX { idle.push(c); }
            }
        }
    }
}

pub fn open(path: &Path) -> Result<Db> {
    let conn = Connection::open(path)?;
    // WAL (§5.2): with a connection per request, reads do not block behind an
    // ingest write.
    let _ = conn.execute_batch("PRAGMA journal_mode=WAL;");
    let _ = conn.execute_batch(PRAGMAS);
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS hosts (
           id INTEGER PRIMARY KEY,
           hostname TEXT NOT NULL UNIQUE,
           os_name TEXT NOT NULL DEFAULT '',
           os_version TEXT NOT NULL DEFAULT '',
           arch TEXT NOT NULL DEFAULT '',
           hardware_uuid TEXT,
           first_seen TEXT NOT NULL,
           last_seen TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS reports (
           id INTEGER PRIMARY KEY,
           host_id INTEGER NOT NULL REFERENCES hosts(id),
           collected_at TEXT NOT NULL,
           received_at TEXT NOT NULL,
           software_count INTEGER NOT NULL DEFAULT 0,
           patch_count INTEGER NOT NULL DEFAULT 0,
           cert_fingerprint TEXT
         );
         CREATE TABLE IF NOT EXISTS software (
           id INTEGER PRIMARY KEY,
           report_id INTEGER NOT NULL REFERENCES reports(id),
           host_id INTEGER NOT NULL REFERENCES hosts(id),
           name_raw TEXT NOT NULL,
           name_normalized TEXT NOT NULL,
           package_id TEXT NOT NULL,
           version TEXT,
           publisher TEXT,
           install_date TEXT,
           source TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_software_host ON software(host_id);
         CREATE INDEX IF NOT EXISTS idx_software_name ON software(name_normalized);
         CREATE INDEX IF NOT EXISTS idx_software_pkg ON software(package_id);
         CREATE TABLE IF NOT EXISTS patches (
           id INTEGER PRIMARY KEY,
           report_id INTEGER NOT NULL REFERENCES reports(id),
           host_id INTEGER NOT NULL REFERENCES hosts(id),
           patch_id TEXT NOT NULL,
           title TEXT,
           installed INTEGER NOT NULL DEFAULT 0,
           installed_on TEXT,
           reboot_pending INTEGER NOT NULL DEFAULT 0,
           source TEXT NOT NULL,
           status TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_patches_host ON patches(host_id);
         CREATE INDEX IF NOT EXISTS idx_patches_status ON patches(status);
         CREATE TABLE IF NOT EXISTS enrollment_tokens (
           id INTEGER PRIMARY KEY,
           token_hash TEXT NOT NULL UNIQUE,
           label TEXT NOT NULL DEFAULT '',
           created_at TEXT NOT NULL,
           expires_at TEXT NOT NULL,
           used_at TEXT,
           used_by_hostname TEXT
         );
         CREATE TABLE IF NOT EXISTS client_certs (
           id INTEGER PRIMARY KEY,
           fingerprint_sha256 TEXT NOT NULL UNIQUE,
           serial_hex TEXT NOT NULL,
           hostname TEXT NOT NULL,
           issued_at TEXT NOT NULL,
           expires_at TEXT NOT NULL,
           revoked_at TEXT,
           revoked_reason TEXT
         );
         CREATE TABLE IF NOT EXISTS admins (
           id INTEGER PRIMARY KEY,
           username TEXT NOT NULL UNIQUE,
           password_hash TEXT NOT NULL,
           created_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS sessions (
           id INTEGER PRIMARY KEY,
           token_hash TEXT NOT NULL UNIQUE,
           username TEXT NOT NULL,
           created_at TEXT NOT NULL,
           expires_at TEXT NOT NULL,
           source_ip TEXT
         );
         CREATE TABLE IF NOT EXISTS audit_log (
           id INTEGER PRIMARY KEY,
           at TEXT NOT NULL,
           actor TEXT NOT NULL,
           action TEXT NOT NULL,
           detail TEXT NOT NULL DEFAULT '',
           source_ip TEXT
         );",
    )?;
    migrate(&conn)?;
    let path = if path == Path::new(":memory:") {
        None
    } else {
        Some(path.to_path_buf())
    };
    Ok(Db { shared: Mutex::new(conn), path, idle: Mutex::new(Vec::new()) })
}

/// Schema migrations, gated on PRAGMA user_version (§5.3).
///
/// v0 is the original schema (no events tables). v1 adds the
/// append-only change-event tables for §1 Option B. v2 adds the
/// per-report `agent_version` / `collectors_json` columns for §2.
/// v3 adds the retention indexes for §4. v4 adds the CVE module tables
/// (`vuln_*`, see vuln.rs); they stay empty while the module is off.
/// Every migration is idempotent: a fresh DB gets the current version
/// directly, an existing DB is upgraded in place and its rows are kept.
fn migrate(conn: &Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version < 1 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS software_events (
               id INTEGER PRIMARY KEY,
               host_id INTEGER NOT NULL REFERENCES hosts(id),
               package_id TEXT NOT NULL,
               source TEXT NOT NULL,
               event TEXT NOT NULL,
               from_version TEXT,
               to_version TEXT,
               at TEXT NOT NULL,
               report_id INTEGER NOT NULL REFERENCES reports(id)
             );
             CREATE INDEX IF NOT EXISTS idx_software_events_host ON software_events(host_id, at);
             CREATE TABLE IF NOT EXISTS patch_events (
               id INTEGER PRIMARY KEY,
               host_id INTEGER NOT NULL REFERENCES hosts(id),
               patch_id TEXT NOT NULL,
               source TEXT NOT NULL,
               event TEXT NOT NULL,
               from_version TEXT,
               to_version TEXT,
               at TEXT NOT NULL,
               report_id INTEGER NOT NULL REFERENCES reports(id)
             );
             CREATE INDEX IF NOT EXISTS idx_patch_events_host ON patch_events(host_id, at);
             PRAGMA user_version = 1;",
        )?;
    }
    // v2 (§2): keep the agent version and the collector status map with
    // every report, so "why does host X show 0 snap packages?" is
    // answerable from the API instead of only from --dry-run on the host.
    // Existing report rows get the column defaults ('' and '{}').
    if version < 2 {
        if !has_column(conn, "reports", "agent_version")? {
            conn.execute_batch(
                "ALTER TABLE reports ADD COLUMN agent_version TEXT NOT NULL DEFAULT '';",
            )?;
        }
        if !has_column(conn, "reports", "collectors_json")? {
            conn.execute_batch(
                "ALTER TABLE reports ADD COLUMN collectors_json TEXT NOT NULL DEFAULT '{}';",
            )?;
        }
        conn.execute_batch("PRAGMA user_version = 2;")?;
    }
    // v3 (§4): retention. These indexes make "old reports" and "old audit
    // rows" cheap to find, so a purge run reads an index range instead of
    // scanning the whole file.
    if version < 3 {
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_reports_received ON reports(received_at);
             CREATE INDEX IF NOT EXISTS idx_reports_host_latest ON reports(host_id, id);
             CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
             PRAGMA user_version = 3;",
        )?;
    }
    // v4: the CVE module (vuln.rs). The tables exist whether or not the
    // module is enabled, so turning it on never needs a migration and
    // turning it off leaves the findings history intact. A finding is
    // one (host, mapping, CVE, upstream version) row with first/last
    // seen and a resolved stamp; `pending_version_seen` remembers the
    // distro revision that was offered as a pending patch, so a
    // backported fix resolves the finding instead of flagging forever.
    if version < 4 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vuln_mappings (
               id INTEGER PRIMARY KEY,
               label TEXT NOT NULL UNIQUE,
               match_source TEXT,
               match_package_id TEXT,
               match_name_exact TEXT,
               match_name_prefix TEXT,
               cpe TEXT NOT NULL,
               version_rule TEXT NOT NULL DEFAULT 'raw',
               direct INTEGER NOT NULL DEFAULT 0,
               min_cve_year INTEGER,
               origin TEXT NOT NULL DEFAULT 'seed',
               enabled INTEGER NOT NULL DEFAULT 1,
               cpe_validated_at TEXT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vuln_cache (
               cpe_name TEXT PRIMARY KEY,
               response_json TEXT NOT NULL,
               fetched_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vuln_findings (
               id INTEGER PRIMARY KEY,
               host_id INTEGER NOT NULL REFERENCES hosts(id),
               mapping_id INTEGER NOT NULL REFERENCES vuln_mappings(id),
               label TEXT NOT NULL,
               package_id TEXT NOT NULL,
               source TEXT NOT NULL,
               installed_version TEXT NOT NULL,
               upstream_version TEXT NOT NULL,
               cve_id TEXT NOT NULL,
               state TEXT NOT NULL,
               cvss REAL,
               severity TEXT,
               fixed_version TEXT,
               criteria TEXT NOT NULL DEFAULT '',
               published TEXT,
               pending_patch INTEGER NOT NULL DEFAULT 0,
               pending_version_seen TEXT,
               first_seen TEXT NOT NULL,
               last_seen TEXT NOT NULL,
               resolved_at TEXT,
               resolved_reason TEXT,
               UNIQUE (host_id, mapping_id, cve_id, upstream_version)
             );
             CREATE INDEX IF NOT EXISTS idx_vuln_findings_host
               ON vuln_findings(host_id, resolved_at);
             CREATE INDEX IF NOT EXISTS idx_vuln_findings_cve
               ON vuln_findings(cve_id, resolved_at);
             CREATE TABLE IF NOT EXISTS vuln_sync_state (
               key TEXT PRIMARY KEY,
               value TEXT NOT NULL
             );
             PRAGMA user_version = 4;",
        )?;
    }
    Ok(())
}

/// True when `table` already has a column called `column`. Used so a
/// migration that was interrupted half way can be re-run safely.
fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column { return Ok(true); }
    }
    Ok(false)
}

/// The purge itself, shared by the file and `:memory:` paths. Each loop
/// iteration deletes at most 500 reports (or audit rows) in one transaction,
/// so no single write lock covers the whole run.
fn purge_on(
    conn: &mut Connection, report_cutoff: Option<&str>, audit_cutoff: Option<&str>,
) -> Result<PurgeStats> {
    let mut stats = PurgeStats::default();
    if let Some(cutoff) = report_cutoff {
        // "Not this host's newest report" is the whole guard. Child rows go
        // first so the foreign keys stay satisfied.
        const OLD: &str = "SELECT id FROM reports r
             WHERE r.received_at < ?1
               AND r.id <> (SELECT MAX(id) FROM reports r2 WHERE r2.host_id = r.host_id)
             ORDER BY r.id LIMIT 500";
        loop {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            stats.software += tx.execute(
                &format!("DELETE FROM software WHERE report_id IN ({OLD})"), params![cutoff])?;
            stats.patches += tx.execute(
                &format!("DELETE FROM patches WHERE report_id IN ({OLD})"), params![cutoff])?;
            stats.software_events += tx.execute(
                &format!("DELETE FROM software_events WHERE report_id IN ({OLD})"), params![cutoff])?;
            stats.patch_events += tx.execute(
                &format!("DELETE FROM patch_events WHERE report_id IN ({OLD})"), params![cutoff])?;
            let reports = tx.execute(
                &format!("DELETE FROM reports WHERE id IN ({OLD})"), params![cutoff])?;
            tx.commit()?;
            stats.reports += reports;
            if reports == 0 { break; }
        }
    }
    if let Some(cutoff) = audit_cutoff {
        loop {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let n = tx.execute(
                "DELETE FROM audit_log WHERE id IN (
                   SELECT id FROM audit_log WHERE at < ?1 ORDER BY id LIMIT 500)",
                params![cutoff])?;
            tx.commit()?;
            stats.audit_log += n;
            if n == 0 { break; }
        }
    }
    Ok(stats)
}

/// Counts of rows removed by one [`Db::purge_older_than`] run (§4), so the
/// purge log line can report exactly what left the database.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct PurgeStats {
    pub reports: usize,
    pub software: usize,
    pub patches: usize,
    pub software_events: usize,
    pub patch_events: usize,
    pub audit_log: usize,
}

/// `(agent_version, collectors_json, received_at)` of the host's newest
/// report, or `None` when that host has no report yet (§2).
/// The newest report's meta, or `None` when the host has no report yet. A read
/// that fails is an `Err`: "no report" and "the read broke" are not the same
/// answer, and the caller must not show an empty collector map for both.
pub fn latest_report_meta(conn: &Connection, host_id: i64)
    -> Result<Option<(String, String, String)>>
{
    Ok(conn.query_row(
        "SELECT agent_version, collectors_json, received_at FROM reports WHERE host_id = ?1 ORDER BY id DESC LIMIT 1",
        params![host_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?)
}

/// The audit `INSERT`. `Db::audit` owns the logging of a failure; this split
/// keeps the failure path testable without a server.
fn write_audit(conn: &Connection, actor: &str, action: &str, detail: &str,
               source_ip: Option<&str>) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO audit_log (at, actor, action, detail, source_ip) VALUES (?1,?2,?3,?4,?5)",
        params![fleetinv_common::utc_now(), actor, action, detail, source_ip.unwrap_or("")],
    )?;
    Ok(())
}

/// One change between two reports. `kind` is "software" or "patch". `at` is
/// UTC with whole seconds, so a string comparison of `at` is a time comparison.
#[derive(Debug, Clone)]
pub struct ChangeEvent {
    pub kind: String,
    pub id: String,
    pub source: String,
    pub event: String,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
    pub at: String,
    pub report_id: i64,
}

/// Both event tables as one stream, with the same column names in both halves.
/// The per-host read filters this by `host_id`, the fleet read joins it to
/// `hosts` and filters by time, kind, change and name — so the two queries
/// share one definition of "a change event" and the filters exist only once.
const EVENTS_SQL: &str = "\
    SELECT host_id, 'software' AS kind, package_id AS id, source, event, from_version, to_version, at, report_id
    FROM software_events
    UNION ALL
    SELECT host_id, 'patch' AS kind, patch_id AS id, source, event, from_version, to_version, at, report_id
    FROM patch_events";

impl Db {
    /// A connection for one request (§5.2). It is held only by that request, so
    /// reads never queue behind an ingest write; a pooled one is reused instead
    /// of reopening the file.
    pub fn conn(&self) -> Result<Conn<'_>> {
        match &self.path {
            Some(path) => {
                if let Some(c) = self.idle.lock().unwrap().pop() {
                    return Ok(Conn::Pooled { db: self, conn: Some(c) });
                }
                let conn = Connection::open(path)?;
                conn.execute_batch(PRAGMAS)?;
                Ok(Conn::Pooled { db: self, conn: Some(conn) })
            }
            None => Ok(Conn::Shared(self.shared.lock().unwrap())),
        }
    }

    /// One audit row. A write that fails is reported in the server log, not
    /// dropped. The request keeps its own answer: the action it audits (a
    /// login, a stored report) already happened, so a 500 would be a lie and an
    /// agent retry would repeat the action.
    pub fn audit(&self, actor: &str, action: &str, detail: &str, source_ip: Option<&str>) {
        let result: Result<()> = self.conn().and_then(|conn| {
            write_audit(&conn, actor, action, detail, source_ip)?;
            Ok(())
        });
        if let Err(e) = result {
            eprintln!("fleetinv-server: audit write failed (actor={actor} action={action}): {e}");
        }
    }

    /// Store a report, replacing the host's previous software/patch rows
    /// for the *latest* view while keeping the report row for history.
    /// Rows are per installed package instance: a multi-arch package
    /// appears twice under one (package_id, source) key (amd64 + i386),
    /// so the key alone does not dedup — the §1 diff below compares
    /// sorted version vectors per key. The latest report is the
    /// current inventory.
    pub fn store_report(&self, report: &Report, cert_fingerprint: Option<&str>) -> Result<i64> {
        let mut conn = self.conn()?;
        // Immediate: take the write lock at BEGIN, so two ingests queue on
        // `busy_timeout` instead of failing on a deferred upgrade.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = fleetinv_common::utc_now();
        let host_id: i64 = {
            // A read that fails is an error: `.ok()` here made a broken read
            // look like "host not seen before" and sent the ingest on to create
            // a second host row for a host that already exists.
            let existing: Option<i64> = tx.query_row(
                "SELECT id FROM hosts WHERE hostname = ?1", params![report.host.hostname],
                |r| r.get(0)).optional()?;
            match existing {
                Some(id) => {
                    tx.execute("UPDATE hosts SET os_name=?1, os_version=?2, arch=?3, hardware_uuid=?4, last_seen=?5 WHERE id=?6",
                        params![report.host.os_name, report.host.os_version, report.host.arch, report.host.hardware_uuid, now, id])?;
                    id
                }
                None => {
                    tx.execute("INSERT INTO hosts (hostname, os_name, os_version, arch, hardware_uuid, first_seen, last_seen) VALUES (?1,?2,?3,?4,?5,?6,?6)",
                        params![report.host.hostname, report.host.os_name, report.host.os_version, report.host.arch, report.host.hardware_uuid, now])?;
                    tx.last_insert_rowid()
                }
            }
        };
        // §2: agent_version and collectors{} are stored with every report,
        // not dropped after parsing.
        let collectors_json = serde_json::to_string(&report.collectors)
            .unwrap_or_else(|_| "{}".to_string());
        tx.execute("INSERT INTO reports (host_id, collected_at, received_at, software_count, patch_count, cert_fingerprint, agent_version, collectors_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![host_id, report.collected_at, now, report.software.len() as i64, report.patches.len() as i64, cert_fingerprint.unwrap_or(""), report.host.agent_version, collectors_json])?;
        let report_id = tx.last_insert_rowid();
        // §1 Option B — snapshot + append-only event log. Before the
        // snapshot is replaced, read the host's current rows, then
        // diff old vs new and append one event row per change.
        // Re-reporting an unchanged host appends zero events: "no
        // change" is an answerable result, not a silent gap.
        //
        // Identity note: source is part of the key — a flatpak→dpkg
        // transition for the same package is not a phantom version
        // change, and apt pending vs dpkg-log installed rows for the
        // same package are different rows with the same id.
        // Patches have no version field; the from/to slots carry the
        // patch status (installed / pending / unknown).
        //
        // Multiset note: the same (package_id, source) key can appear
        // twice in one report — multi-arch dpkg rows (amd64 + i386)
        // share a package_id, because the agent drops the arch column.
        // The diff therefore compares SORTED VERSION VECTORS per key,
        // not single versions: a key present twice with the same
        // versions in both reports is unchanged, not "added" twice.
        fn versions(v: &[Option<String>]) -> Option<String> {
            if v.is_empty() { return None; }
            Some(v.iter().map(|x| x.clone().unwrap_or_default()).collect::<Vec<_>>().join(", "))
        }
        let mut old_sw: std::collections::BTreeMap<(String, String), Vec<Option<String>>> = Default::default();
        {
            let mut stmt = tx.prepare("SELECT package_id, source, version FROM software WHERE host_id = ?1")?;
            let rows = stmt.query_map(params![host_id], |r| Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?,
            )))?;
            for row in rows { let (p, s, v) = row?; old_sw.entry((p, s)).or_default().push(v); }
        }
        let mut old_pa: std::collections::BTreeMap<(String, String), Vec<Option<String>>> = Default::default();
        {
            let mut stmt = tx.prepare("SELECT patch_id, source, status FROM patches WHERE host_id = ?1")?;
            let rows = stmt.query_map(params![host_id], |r| Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?,
            )))?;
            for row in rows { let (p, s, v) = row?; old_pa.entry((p, s)).or_default().push(v); }
        }
        let mut new_sw: std::collections::BTreeMap<(String, String), Vec<Option<String>>> = Default::default();
        for s in &report.software {
            new_sw.entry((s.package_id.clone(), s.source.clone())).or_default().push(s.version.clone());
        }
        let mut new_pa: std::collections::BTreeMap<(String, String), Vec<Option<String>>> = Default::default();
        for p in &report.patches {
            new_pa.entry((p.id.clone(), p.source.clone())).or_default().push(p.status.clone());
        }
        for v in old_sw.values_mut().chain(old_pa.values_mut()).chain(new_sw.values_mut()).chain(new_pa.values_mut()) {
            v.sort();
        }
        // Latest view: drop this host's old software/patch rows, insert new.
        tx.execute("DELETE FROM software WHERE host_id = ?1", params![host_id])?;
        tx.execute("DELETE FROM patches WHERE host_id = ?1", params![host_id])?;
        for s in &report.software {
            tx.execute("INSERT INTO software (report_id, host_id, name_raw, name_normalized, package_id, version, publisher, install_date, source) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![report_id, host_id, s.name_raw, s.name_normalized, s.package_id, s.version, s.publisher, s.install_date, s.source])?;
        }
        for p in &report.patches {
            tx.execute("INSERT INTO patches (report_id, host_id, patch_id, title, installed, installed_on, reboot_pending, source, status) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![report_id, host_id, p.id, p.title, p.installed as i64, p.installed_on, p.reboot_pending as i64, p.source, p.status])?;
        }
        let mut all_sw: std::collections::BTreeSet<(String, String)> = Default::default();
        all_sw.extend(old_sw.keys().cloned());
        all_sw.extend(new_sw.keys().cloned());
        for (pkg, src) in all_sw {
            let old = old_sw.get(&(pkg.clone(), src.clone()));
            let new = new_sw.get(&(pkg.clone(), src.clone()));
            match (old, new) {
                (None, Some(n)) => tx.execute(
                    "INSERT INTO software_events (host_id, package_id, source, event, from_version, to_version, at, report_id) VALUES (?1,?2,?3,'added',NULL,?4,?5,?6)",
                    params![host_id, pkg, src, versions(n), now, report_id])?,
                (Some(o), None) => tx.execute(
                    "INSERT INTO software_events (host_id, package_id, source, event, from_version, to_version, at, report_id) VALUES (?1,?2,?3,'removed',?4,NULL,?5,?6)",
                    params![host_id, pkg, src, versions(o), now, report_id])?,
                (Some(o), Some(n)) if o != n => tx.execute(
                    "INSERT INTO software_events (host_id, package_id, source, event, from_version, to_version, at, report_id) VALUES (?1,?2,?3,'version_changed',?4,?5,?6,?7)",
                    params![host_id, pkg, src, versions(o), versions(n), now, report_id])?,
                _ => 0,
            };
        }
        let mut all_pa: std::collections::BTreeSet<(String, String)> = Default::default();
        all_pa.extend(old_pa.keys().cloned());
        all_pa.extend(new_pa.keys().cloned());
        for (pid, src) in all_pa {
            let old = old_pa.get(&(pid.clone(), src.clone()));
            let new = new_pa.get(&(pid.clone(), src.clone()));
            match (old, new) {
                (None, Some(n)) => tx.execute(
                    "INSERT INTO patch_events (host_id, patch_id, source, event, from_version, to_version, at, report_id) VALUES (?1,?2,?3,'added',NULL,?4,?5,?6)",
                    params![host_id, pid, src, versions(n), now, report_id])?,
                (Some(o), None) => tx.execute(
                    "INSERT INTO patch_events (host_id, patch_id, source, event, from_version, to_version, at, report_id) VALUES (?1,?2,?3,'removed',?4,NULL,?5,?6)",
                    params![host_id, pid, src, versions(o), now, report_id])?,
                (Some(o), Some(n)) if o != n => tx.execute(
                    "INSERT INTO patch_events (host_id, patch_id, source, event, from_version, to_version, at, report_id) VALUES (?1,?2,?3,'version_changed',?4,?5,?6,?7)",
                    params![host_id, pid, src, versions(o), versions(n), now, report_id])?,
                _ => 0,
            };
        }
        tx.commit()?;
        Ok(report_id)
    }

    /// Delete history older than the cutoffs (§4). `report_cutoff` removes
    /// report rows and their child/event rows; `audit_cutoff` removes audit
    /// rows separately, because the audit log is a compliance artefact with
    /// its own lifetime. `None` disables that half.
    ///
    /// The newest report per host is never deleted, even when it is older
    /// than the cutoff: it is the current view, so a host that stopped
    /// reporting must stay visible.
    ///
    /// Uses its own connection, like a request does (§5.2), so a purge never
    /// holds the connection that requests use. The deletes are batched, so each
    /// write lock is short: a report that arrives mid-purge waits for one batch,
    /// not for the whole run.
    ///
    /// No VACUUM. Freed pages are reused, so the file stops growing without
    /// shrinking — the recorded decision is in SPEC §14.
    pub fn purge_older_than(
        &self, report_cutoff: Option<&str>, audit_cutoff: Option<&str>,
    ) -> Result<PurgeStats> {
        let mut conn = self.conn()?;
        purge_on(&mut conn, report_cutoff, audit_cutoff)
    }

    /// Whether this certificate is revoked. A certificate that is not in the
    /// table is `false`: TLS already verified that it chains to the CA. A read
    /// that fails is an `Err`, because "the read broke" must never look like
    /// "not revoked" on the route that admits agents.
    pub fn is_cert_revoked(&self, fingerprint: &str) -> Result<bool> {
        let conn = self.conn()?;
        let revoked: Option<Option<String>> = conn.query_row(
            "SELECT revoked_at FROM client_certs WHERE fingerprint_sha256 = ?1",
            params![fingerprint], |r| r.get(0)).optional()?;
        Ok(revoked.flatten().is_some())
    }

    /// Whether this certificate has expired, by the same rules as
    /// `is_cert_revoked`: a missing row is `false`, a failed read is an `Err`.
    pub fn cert_expired(&self, fingerprint: &str) -> Result<bool> {
        let conn = self.conn()?;
        let exp: Option<Option<String>> = conn.query_row(
            "SELECT expires_at FROM client_certs WHERE fingerprint_sha256 = ?1",
            params![fingerprint], |r| r.get(0)).optional()?;
        Ok(match exp.flatten() {
            Some(e) => e < fleetinv_common::utc_now(),
            None => false,
        })
    }

    /// Change events for one host, newest first.
    ///
    /// `Ok(None)` means the host is not in the table, so the caller can answer
    /// 404. A query that fails is an `Err`, never an empty list: "no changes"
    /// and "the read broke" must not give the same answer.
    pub fn events_for_host(&self, hostname: &str, limit: i64) -> Result<Option<Vec<ChangeEvent>>> {
        let conn = self.conn()?;
        let host_id: Option<i64> = conn.query_row(
            "SELECT id FROM hosts WHERE hostname = ?1", params![hostname], |r| r.get(0))
            .optional()?;
        let Some(host_id) = host_id else { return Ok(None); };
        let sql = format!(
            "SELECT kind, id, source, event, from_version, to_version, at, report_id \
             FROM ({EVENTS_SQL}) WHERE host_id = ?1 \
             ORDER BY at DESC, report_id DESC LIMIT ?2");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![host_id, limit.max(1)], |r| event_from_row(r, 0))?;
        Ok(Some(rows.collect::<rusqlite::Result<Vec<_>>>()?))
    }

    /// Change events for the whole fleet, newest first, each with its hostname.
    ///
    /// Every filter is optional. `from` and `to` are normalised by the handler
    /// to UTC with whole seconds, which is how `at` is stored, so they compare
    /// as strings; `kind` is "software" or "patch", `event` is "added",
    /// "removed" or "version_changed", and `like` is a lower-case `%term%`
    /// pattern for the package or patch id. A failed read is an `Err`, never an
    /// empty list.
    pub fn fleet_events(&self, from: Option<&str>, to: Option<&str>, kind: Option<&str>,
                        event: Option<&str>, like: Option<&str>, limit: i64)
        -> Result<Vec<(String, ChangeEvent)>>
    {
        let conn = self.conn()?;
        let sql = format!(
            "SELECT h.hostname, e.kind, e.id, e.source, e.event, e.from_version, e.to_version, e.at, e.report_id \
             FROM ({EVENTS_SQL}) e JOIN hosts h ON h.id = e.host_id \
             WHERE (?1 IS NULL OR e.at >= ?1) AND (?2 IS NULL OR e.at <= ?2) \
               AND (?3 IS NULL OR e.kind = ?3) AND (?4 IS NULL OR e.event = ?4) \
               AND (?5 IS NULL OR lower(e.id) LIKE ?5) \
             ORDER BY e.at DESC, h.hostname, e.kind, e.id LIMIT ?6");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![from, to, kind, event, like, limit.max(1)],
            |r| Ok((r.get(0)?, event_from_row(r, 1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

/// Read one `ChangeEvent` from a row that starts at column `first`. The
/// per-host query starts at 0, the fleet query has the hostname at 0.
fn event_from_row(r: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<ChangeEvent> {
    Ok(ChangeEvent {
        kind: r.get(first)?,
        id: r.get(first + 1)?,
        source: r.get(first + 2)?,
        event: r.get(first + 3)?,
        from_version: r.get(first + 4)?,
        to_version: r.get(first + 5)?,
        at: r.get(first + 6)?,
        report_id: r.get(first + 7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleetinv_common::*;

    fn test_report(pkgs: &[(&str, &str)], patches: &[(&str, &str)]) -> Report {
        let host = HostIdentity {
            hostname: "web01".into(), os_name: "Debian GNU/Linux".into(),
            os_version: "13".into(), arch: "x86_64".into(),
            agent_version: "1.0.0".into(), hardware_uuid: None,
        };
        let os = OsInfo { name: "Debian GNU/Linux".into(), version: "13".into(),
            build: None, edition: None, arch: "x86_64".into(), kernel: None };
        let mut r = Report::new(host, os);
        for (name, ver) in pkgs {
            r.software.push(SoftwareItem {
                name_raw: name.to_string(), name_normalized: normalize_name(name),
                package_id: name.to_string(), version: Some(ver.to_string()),
                publisher: None, install_date: None, source: "dpkg".into(),
            });
        }
        for (id, status) in patches {
            r.patches.push(PatchItem {
                id: id.to_string(), title: None, installed: *status == "installed",
                installed_on: None, reboot_pending: false,
                source: "apt".into(), status: Some(status.to_string()),
            });
        }
        r
    }

    /// The events of a host the test just reported, or a panic that names the
    /// reason: `Err` is a broken read, `None` is a missing host.
    fn events(db: &Db, hostname: &str) -> Vec<ChangeEvent> {
        db.events_for_host(hostname, 100)
            .expect("the read failed")
            .expect("the host is missing")
    }

    #[test]
    fn an_unknown_host_is_not_an_empty_history() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        // No report for "ghost": the handler can answer 404.
        assert!(db.events_for_host("ghost", 100).unwrap().is_none());
        // A host that reported nothing has events [] — a different answer, and
        // the one that means "no changes".
        db.store_report(&test_report(&[], &[]), None).unwrap();
        assert_eq!(db.events_for_host("web01", 100).unwrap().map(|v| v.len()), Some(0));
    }

    #[test]
    fn a_broken_read_is_an_error_not_an_empty_history() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        db.store_report(&test_report(&[("curl", "8.14.1")], &[]), None).unwrap();
        // Take the table away: a read that cannot run must report the problem,
        // not drop the rows and look like a host with no changes.
        db.conn().unwrap().execute_batch("DROP TABLE software_events").unwrap();
        assert!(db.events_for_host("web01", 100).is_err());
    }

    #[test]
    fn fleet_events_filters_across_hosts() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        db.store_report(&test_report(&[("curl", "8.14.1")], &[("KB1", "pending")]), None).unwrap();
        let mut second = test_report(&[("vim", "9.1")], &[]);
        second.host.hostname = "db01".into();
        db.store_report(&second, None).unwrap();

        // No filter: every host, both kinds.
        let all = db.fleet_events(None, None, None, None, None, 100).unwrap();
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all.iter().any(|r| r.0 == "db01") && all.iter().any(|r| r.0 == "web01"));
        assert!(all.iter().any(|r| r.1.kind == "patch"));

        // One filter at a time: kind, id substring and event.
        let patches = db.fleet_events(None, None, Some("patch"), None, None, 100).unwrap();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].1.id, "KB1");
        let curl = db.fleet_events(None, None, None, None, Some("%curl%"), 100).unwrap();
        assert_eq!(curl.len(), 1);
        assert_eq!(curl[0].1.id, "curl");
        assert_eq!(db.fleet_events(None, None, None, Some("added"), None, 100).unwrap().len(), 3);

        // A range that excludes everything is empty, not an error.
        let future = db.fleet_events(Some("2999-01-01T00:00:00Z"), None, None, None, None, 100).unwrap();
        assert!(future.is_empty());
        let wide = db.fleet_events(Some("2000-01-01T00:00:00Z"), Some("2999-12-31T00:00:00Z"), None, None, None, 100).unwrap();
        assert_eq!(wide.len(), 3);

        // A broken read is an error, not an empty list.
        db.conn().unwrap().execute_batch("DROP TABLE patch_events").unwrap();
        assert!(db.fleet_events(None, None, None, None, None, 100).is_err());
    }

    #[test]
    fn a_failed_certificate_check_is_an_error_not_not_revoked() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        {
            let conn = db.conn().unwrap();
            conn.execute("INSERT INTO client_certs (fingerprint_sha256, serial_hex, hostname, issued_at, expires_at, revoked_at) VALUES ('ff','aa','web01','2026-12-01T00:00:00Z','2027-12-01T00:00:00Z','2026-12-02T00:00:00Z')", []).unwrap();
            conn.execute("INSERT INTO client_certs (fingerprint_sha256, serial_hex, hostname, issued_at, expires_at) VALUES ('ee','bb','web02','2026-12-01T00:00:00Z','2027-12-01T00:00:00Z')", []).unwrap();
        }
        // Real answers: revoked, not revoked, not expired, and a certificate
        // that is not in the table at all.
        assert!(db.is_cert_revoked("ff").unwrap());
        assert!(!db.is_cert_revoked("ee").unwrap());
        assert!(!db.cert_expired("ee").unwrap());
        assert!(!db.is_cert_revoked("nope").unwrap());
        assert!(!db.cert_expired("nope").unwrap());

        // Take the table away: both checks must report the problem, not answer
        // "revoked: no" to the route that admits agents.
        db.conn().unwrap().execute_batch("DROP TABLE client_certs").unwrap();
        assert!(db.is_cert_revoked("ff").is_err(), "a failed read must not look like not revoked");
        assert!(db.cert_expired("ff").is_err(), "a failed read must not look like not expired");
    }

    #[test]
    fn a_failed_audit_write_is_an_error_not_a_dropped_row() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        let conn = db.conn().unwrap();
        write_audit(&conn, "admin", "login_ok", "", None).unwrap();
        let stored: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'login_ok'", [], |r| r.get(0)).unwrap();
        assert_eq!(stored, 1);
        // Take the table away: the write must report the problem, so `audit`
        // can log it, instead of looking like a stored row.
        conn.execute_batch("DROP TABLE audit_log").unwrap();
        assert!(write_audit(&conn, "admin", "login_ok", "", None).is_err(),
            "a failed audit write must not be dropped");
    }

    #[test]
    fn a_failed_host_read_is_an_error_not_a_new_host() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        db.store_report(&test_report(&[("curl", "8.14.1")], &[]), None).unwrap();
        // Take the table away after clearing the rows that point at it. The
        // read that finds the host must fail the ingest, not look like "host
        // not seen before" and insert a second host row.
        db.conn().unwrap().execute_batch(
            "DELETE FROM software_events; DELETE FROM patch_events; DELETE FROM software;
             DELETE FROM patches; DELETE FROM reports; DROP TABLE hosts;").unwrap();
        let err = db.store_report(&test_report(&[("curl", "8.14.2")], &[]), None)
            .expect_err("a failed host read must fail the ingest");
        assert!(err.to_string().contains("hosts"), "the cause must name the table: {err}");
    }

    #[test]
    fn history_events_option_b() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        let a = test_report(
            &[("curl", "8.14.1"), ("openssl", "3.0.16"), ("vim", "9.1")],
            &[("curl", "pending")]);
        db.store_report(&a, None).unwrap();
        // First report: everything is "added".
        let ev = events(&db, "web01");
        assert_eq!(ev.len(), 4);
        assert!(ev.iter().all(|e| e.event == "added"));

        // Second report: curl upgraded, openssl removed, git added, vim unchanged.
        let b = test_report(
            &[("curl", "8.14.2"), ("vim", "9.1"), ("git", "2.40")],
            &[("curl", "installed")]);
        db.store_report(&b, None).unwrap();
        let ev = events(&db, "web01");
        // 4 added (first report) + 4 new events = 8 total: 3 software
        // (curl changed, openssl removed, git added) + 1 patch
        // (curl pending -> installed).
        assert_eq!(ev.len(), 8);
        let new: Vec<_> = ev.iter().filter(|e| e.report_id == 2).collect();
        assert_eq!(new.len(), 4);
        let curl = new.iter().find(|e| e.id == "curl" && e.kind == "software").unwrap();
        assert_eq!(curl.event, "version_changed");
        assert_eq!(curl.from_version.as_deref(), Some("8.14.1"));
        assert_eq!(curl.to_version.as_deref(), Some("8.14.2"));
        assert!(new.iter().any(|e| e.id == "openssl" && e.event == "removed"));
        assert!(new.iter().any(|e| e.id == "git" && e.event == "added"));
        assert!(!new.iter().any(|e| e.id == "vim"));

        // Third report, identical to the second: zero new events.
        db.store_report(&b, None).unwrap();
        let ev = events(&db, "web01");
        assert_eq!(ev.len(), 8);
        assert!(!ev.iter().any(|e| e.report_id == 3));
    }

    #[test]
    fn history_events_multiarch_duplicates() {
        // Same (package_id, source) twice in one report (amd64 + i386):
        // identical re-reports must produce zero events, and bumping
        // ONE arch variant must produce exactly one version_changed.
        let db = open(std::path::Path::new(":memory:")).unwrap();
        let mut a = test_report(&[("curl", "8.14.1")], &[]);
        a.software.push(SoftwareItem {
            name_raw: "curl".into(), name_normalized: "curl".into(),
            package_id: "curl".into(), version: Some("8.14.1".into()),
            publisher: None, install_date: None, source: "dpkg".into(),
        });
        db.store_report(&a, None).unwrap();
        db.store_report(&a, None).unwrap();
        let ev = events(&db, "web01");
        assert_eq!(ev.len(), 1, "duplicate rows must not re-add: {ev:?}");
        assert_eq!(ev[0].event, "added");

        let mut b = test_report(&[("curl", "8.14.2")], &[]);
        b.software.push(SoftwareItem {
            name_raw: "curl".into(), name_normalized: "curl".into(),
            package_id: "curl".into(), version: Some("8.14.1".into()),
            publisher: None, install_date: None, source: "dpkg".into(),
        });
        db.store_report(&b, None).unwrap();
        let ev = events(&db, "web01");
        assert_eq!(ev.len(), 2, "one arch bump = one event: {ev:?}");
        let ch = ev.iter().find(|e| e.report_id == 3).unwrap();
        assert_eq!(ch.event, "version_changed");
        assert_eq!(ch.from_version.as_deref(), Some("8.14.1, 8.14.1"));
        assert_eq!(ch.to_version.as_deref(), Some("8.14.1, 8.14.2"));
    }

    #[test]
    fn migrate_legacy_v0_db() {
        // Build a v0 database by hand (old schema, user_version 0),
        // then open() must upgrade it in place and keep its rows.
        let dir = std::env::temp_dir().join(format!("fleetinv-mig-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleetinv.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "PRAGMA user_version = 0;
                 CREATE TABLE hosts (id INTEGER PRIMARY KEY, hostname TEXT NOT NULL UNIQUE, os_name TEXT NOT NULL DEFAULT '', os_version TEXT NOT NULL DEFAULT '', arch TEXT NOT NULL DEFAULT '', hardware_uuid TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
                 CREATE TABLE reports (id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL REFERENCES hosts(id), collected_at TEXT NOT NULL, received_at TEXT NOT NULL, software_count INTEGER NOT NULL DEFAULT 0, patch_count INTEGER NOT NULL DEFAULT 0, cert_fingerprint TEXT);
                 CREATE TABLE software (id INTEGER PRIMARY KEY, report_id INTEGER NOT NULL REFERENCES reports(id), host_id INTEGER NOT NULL REFERENCES hosts(id), name_raw TEXT NOT NULL, name_normalized TEXT NOT NULL, package_id TEXT NOT NULL, version TEXT, publisher TEXT, install_date TEXT, source TEXT NOT NULL);
                 CREATE TABLE patches (id INTEGER PRIMARY KEY, report_id INTEGER NOT NULL REFERENCES reports(id), host_id INTEGER NOT NULL REFERENCES hosts(id), patch_id TEXT NOT NULL, title TEXT, installed INTEGER NOT NULL DEFAULT 0, installed_on TEXT, reboot_pending INTEGER NOT NULL DEFAULT 0, source TEXT NOT NULL, status TEXT);
                 CREATE TABLE enrollment_tokens (id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, label TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT, used_by_hostname TEXT);
                 CREATE TABLE client_certs (id INTEGER PRIMARY KEY, fingerprint_sha256 TEXT NOT NULL UNIQUE, serial_hex TEXT NOT NULL, hostname TEXT NOT NULL, issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT, revoked_reason TEXT);
                 CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
                 CREATE TABLE sessions (id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, username TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, source_ip TEXT);
                 CREATE TABLE audit_log (id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', source_ip TEXT);
                 INSERT INTO hosts (id, hostname, first_seen, last_seen) VALUES (1, 'legacy-host', '2026-12-01T00:00:00Z', '2026-12-09T00:00:00Z');",
            ).unwrap();
        }
        let db = open(&path).unwrap();
        let version: i64 = db.shared.lock().unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(version, 4);
        let kept: String = db.shared.lock().unwrap()
            .query_row("SELECT hostname FROM hosts WHERE id = 1", [], |r| r.get(0)).unwrap();
        assert_eq!(kept, "legacy-host");
        // Events tables exist and accept a row via a fresh report.
        db.store_report(&test_report(&[("curl", "8.14.1")], &[]), None).unwrap();
        assert_eq!(events(&db, "web01").len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn store_report_persists_agent_version_and_collectors() {
        // §2: the collector status map and agent version must survive ingest,
        // so "ok (0 snaps)" can be told apart from a failed collector.
        let db = open(std::path::Path::new(":memory:")).unwrap();
        let mut r = test_report(&[("curl", "8.14.1")], &[]);
        r.collectors.insert("snap".into(), "ok (0 snaps)".into());
        r.collectors.insert("dnf".into(),
            "unknown: dnf check-update failed (exit 1)".into());
        db.store_report(&r, None).unwrap();

        let conn = db.shared.lock().unwrap();
        let host_id: i64 = conn.query_row(
            "SELECT id FROM hosts WHERE hostname = 'web01'", [], |row| row.get(0)).unwrap();
        let (agent_version, collectors_json, received_at) =
            latest_report_meta(&conn, host_id).expect("the read failed")
                .expect("report meta must be stored");
        assert_eq!(agent_version, "1.0.0");
        assert!(!received_at.is_empty());
        let map: std::collections::BTreeMap<String, String> =
            serde_json::from_str(&collectors_json).unwrap();
        assert_eq!(map.get("snap").map(String::as_str), Some("ok (0 snaps)"));
        assert_eq!(map.get("dnf").map(String::as_str),
            Some("unknown: dnf check-update failed (exit 1)"));
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn migrate_v1_to_v2_adds_report_meta_columns() {
        // An existing v1 database (events tables already present, no
        // agent_version / collectors_json) must upgrade in place, keep its
        // report row, and get empty metadata for that old row.
        let dir = std::env::temp_dir().join(format!("fleetinv-mig-v2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleetinv.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "PRAGMA user_version = 1;
                 CREATE TABLE hosts (id INTEGER PRIMARY KEY, hostname TEXT NOT NULL UNIQUE, os_name TEXT NOT NULL DEFAULT '', os_version TEXT NOT NULL DEFAULT '', arch TEXT NOT NULL DEFAULT '', hardware_uuid TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
                 CREATE TABLE reports (id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL REFERENCES hosts(id), collected_at TEXT NOT NULL, received_at TEXT NOT NULL, software_count INTEGER NOT NULL DEFAULT 0, patch_count INTEGER NOT NULL DEFAULT 0, cert_fingerprint TEXT);
                 INSERT INTO hosts (id, hostname, first_seen, last_seen) VALUES (1, 'v1-host', '2026-12-01T00:00:00Z', '2026-12-09T00:00:00Z');
                 INSERT INTO reports (id, host_id, collected_at, received_at, software_count, patch_count) VALUES (1, 1, '2026-12-09T00:00:00Z', '2026-12-09T00:00:05Z', 3, 1);",
            ).unwrap();
        }
        let db = open(&path).unwrap();
        let conn = db.shared.lock().unwrap();
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(version, 4);
        let (agent_version, collectors_json, received_at) =
            latest_report_meta(&conn, 1).expect("the read failed")
                .expect("the old report row must survive");
        assert_eq!(agent_version, "");
        assert_eq!(collectors_json, "{}");
        assert_eq!(received_at, "2026-12-09T00:00:05Z");
        drop(conn);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn migrate_v3_adds_retention_indexes() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        let conn = db.shared.lock().unwrap();
        let names: Vec<String> = {
            let mut s = conn.prepare(
                "SELECT name FROM sqlite_master WHERE type = 'index' ORDER BY name").unwrap();
            s.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
        };
        for want in ["idx_audit_at", "idx_reports_host_latest", "idx_reports_received"] {
            assert!(names.iter().any(|n| n == want), "missing {want}: {names:?}");
        }
    }

    /// Rows shared by both purge tests: two reports for host 1 (old), one old
    /// report for host 2, a fresh report for host 3, plus events and audit rows.
    fn seed_purge_fixture(db: &Db) {
        {
            let conn = db.shared.lock().unwrap();
            conn.execute_batch(
                "INSERT INTO hosts (id, hostname, first_seen, last_seen) VALUES
                   (1,'old-two','2020-01-01T00:00:00Z','2020-01-02T00:00:00Z'),
                   (2,'old-one','2020-01-01T00:00:00Z','2020-01-01T00:00:00Z'),
                   (3,'fresh','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z');
                 INSERT INTO reports (id, host_id, collected_at, received_at, software_count, patch_count) VALUES
                   (1,1,'2020-01-01T00:00:00Z','2020-01-01T00:00:00Z',1,1),
                   (2,1,'2020-01-02T00:00:00Z','2020-01-02T00:00:00Z',2,0),
                   (3,2,'2020-01-01T00:00:00Z','2020-01-01T00:00:00Z',0,0),
                   (4,3,'2099-01-01T00:00:00Z','2099-01-01T00:00:00Z',1,0);
                 INSERT INTO software (report_id, host_id, name_raw, name_normalized, package_id, version, source) VALUES
                   (1,1,'old','old','old','1','dpkg'),
                   (2,1,'new','new','new','2','dpkg'),
                   (4,3,'fresh','fresh','fresh','3','dpkg');
                 INSERT INTO patches (report_id, host_id, patch_id, source, status) VALUES
                   (1,1,'p1','apt','pending');
                 INSERT INTO software_events (host_id, package_id, source, event, at, report_id) VALUES
                   (1,'a','dpkg','added','2020-01-01T00:00:00Z',1),
                   (1,'b','dpkg','added','2020-01-01T00:00:00Z',1),
                   (1,'a','dpkg','version_changed','2020-01-02T00:00:00Z',2);
                 INSERT INTO patch_events (host_id, patch_id, source, event, at, report_id) VALUES
                   (1,'p1','apt','added','2020-01-01T00:00:00Z',1);
                 INSERT INTO audit_log (at, actor, action) VALUES
                   ('2020-01-01T00:00:00Z','admin','login_ok'),
                   ('2020-06-01T00:00:00Z','admin','login_ok'),
                   ('2099-01-01T00:00:00Z','admin','login_ok');",
            ).unwrap();
        }

    }

    fn assert_purged(db: &Db, stats: PurgeStats) {
        assert_eq!(stats, PurgeStats {
            reports: 1, software: 1, patches: 1,
            software_events: 2, patch_events: 1, audit_log: 2,
        });
        let conn = db.shared.lock().unwrap();
        let ids: Vec<i64> = {
            let mut s = conn.prepare("SELECT id FROM reports ORDER BY id").unwrap();
            s.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
        };
        // Report 1 is gone. Report 3 (host 2's only report) survives even
        // though it is older than the cutoff, because it is the latest there.
        assert_eq!(ids, vec![2, 3, 4]);
        let hosts: i64 = conn.query_row("SELECT COUNT(*) FROM hosts", [], |r| r.get(0)).unwrap();
        assert_eq!(hosts, 3, "hosts rows must survive a purge");
        let software: i64 = conn.query_row("SELECT COUNT(*) FROM software", [], |r| r.get(0)).unwrap();
        assert_eq!(software, 2, "current software rows must survive");
        let audit: i64 = conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0)).unwrap();
        assert_eq!(audit, 1);
    }

    #[test]
    fn conn_gives_each_request_its_own_connection() {
        // §5.2: two requests must not share one connection, and a returned one
        // is reused instead of reopened.
        let dir = std::env::temp_dir().join(format!("fleetinv-conn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = open(&dir.join("fleetinv.db")).unwrap();
        let a = db.conn().unwrap();
        let b = db.conn().unwrap();
        assert!(!std::ptr::eq(&*a, &*b), "two requests shared one connection");
        drop(b);
        assert_eq!(db.idle.lock().unwrap().len(), 1, "a dropped connection goes back to the pool");
        let c = db.conn().unwrap();
        assert_eq!(db.idle.lock().unwrap().len(), 0, "the pooled connection is reused");
        drop((a, c));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn memory_db_keeps_one_shared_database() {
        // A second connection to `:memory:` would be an empty database, so the
        // shared one is handed out — and only one caller can hold it.
        let db = open(std::path::Path::new(":memory:")).unwrap();
        {
            let conn = db.conn().unwrap();
            conn.execute(
                "INSERT INTO hosts (hostname, first_seen, last_seen) VALUES ('mem01','now','now')",
                []).unwrap();
        }
        let conn = db.conn().unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM hosts", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "the shared in-memory database must be the same one");
    }

    #[test]
    fn concurrent_store_reports_on_a_file_db_both_succeed() {
        // §5.2 regression: "database is locked" only showed up under load, when
        // two ingests met inside SQLite. Two threads on a file database must
        // both commit, round after round, and the file must hold both hosts.
        // A deferred transaction fails here: both threads read first, then one
        // upgrade meets the other's write and gets SQLITE_BUSY.
        let dir = std::env::temp_dir().join(format!("fleetinv-concurrent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = open(&dir.join("fleetinv.db")).unwrap();
        // A ~2000-package report — the size the old 256 KB limit rejected —
        // so each write is long enough that the two transactions do meet.
        let pkgs: Vec<(String, String)> =
            (0..2000).map(|i| (format!("pkg{i}"), format!("1.{i}"))).collect();
        let pkgs: Vec<(&str, &str)> =
            pkgs.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        let db = &db;
        let barrier = std::sync::Barrier::new(2);
        let results: Vec<Result<i64>> = std::thread::scope(|s| {
            let handles: Vec<_> = ["host-a", "host-b"].into_iter().map(|name| {
                let (barrier, pkgs) = (&barrier, &pkgs);
                s.spawn(move || {
                    let mut out = Vec::new();
                    for _ in 0..3 {
                        let mut r = test_report(pkgs, &[]);
                        r.host.hostname = name.to_string();
                        barrier.wait();
                        out.push(db.store_report(&r, None));
                    }
                    out
                })
            }).collect();
            handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(results.len(), 6);
        for r in &results {
            assert!(r.is_ok(), "concurrent store_report failed: {r:?}");
        }
        let conn = db.conn().unwrap();
        let hosts: i64 = conn.query_row("SELECT COUNT(*) FROM hosts", [], |r| r.get(0)).unwrap();
        let reports: i64 = conn.query_row("SELECT COUNT(*) FROM reports", [], |r| r.get(0)).unwrap();
        assert_eq!((hosts, reports), (2, 6), "both hosts must be stored");
        // The current view is the last report per host: 2000 rows each, with
        // no row lost or doubled by the other thread.
        let software: i64 = conn.query_row("SELECT COUNT(*) FROM software", [], |r| r.get(0)).unwrap();
        assert_eq!(software, 4000, "each host must end with its 2000 packages");
        drop(conn);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn purge_keeps_latest_report_per_host_and_hosts_rows() {
        // §4: seeded DB older than the window → purge → current rows and
        // hosts rows survive, and the newest report per host is never removed
        // even when it is the only (old) report a host ever sent.
        let db = open(std::path::Path::new(":memory:")).unwrap();
        seed_purge_fixture(&db);
        let stats = db
            .purge_older_than(Some("2021-01-01T00:00:00Z"), Some("2021-01-01T00:00:00Z"))
            .unwrap();
        assert_purged(&db, stats);

        // Nothing is eligible the second time: the purge is idempotent.
        assert_eq!(
            db.purge_older_than(Some("2021-01-01T00:00:00Z"), Some("2021-01-01T00:00:00Z")).unwrap(),
            PurgeStats::default());
    }

    #[test]
    fn purge_runs_on_its_own_connection_for_a_file_db() {
        // §4: a file database gives the purge its own connection, so it never
        // holds the mutex that requests use. The main connection must still
        // see the result — that proves it was the same database.
        let dir = std::env::temp_dir().join(format!("fleetinv-purge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleetinv.db");
        let db = open(&path).unwrap();
        assert!(db.path.is_some(), "a file database must expose its path to the purge");
        seed_purge_fixture(&db);

        let stats = db
            .purge_older_than(Some("2021-01-01T00:00:00Z"), Some("2021-01-01T00:00:00Z"))
            .unwrap();
        assert_purged(&db, stats);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
