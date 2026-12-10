//! SQLite schema and queries. One file, `fleetinv.db`, in the data dir.
//! Backup = copy the file + config (server stopped, or SQLite backup).
use anyhow::Result;
use fleetinv_common::Report;
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

pub struct Db(pub Mutex<Connection>);

pub fn open(path: &Path) -> Result<Db> {
    let conn = Connection::open(path)?;
    // WAL (§5.2): reads no longer block behind the ingest write lock.
    let _ = conn.execute_batch("PRAGMA journal_mode=WAL;");
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS hosts (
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
    Ok(Db(Mutex::new(conn)))
}

/// Schema migrations, gated on PRAGMA user_version (§5.3).
///
/// v0 is the original schema (no events tables). v1 adds the
/// append-only change-event tables for §1 Option B. Every migration
/// is idempotent: a fresh DB gets v1 directly, an existing DB is
/// upgraded in place and its rows are kept.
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
    Ok(())
}

impl Db {
    pub fn audit(&self, actor: &str, action: &str, detail: &str, source_ip: Option<&str>) {
        let now = fleetinv_common::utc_now();
        let _ = self.0.lock().unwrap().execute(
            "INSERT INTO audit_log (at, actor, action, detail, source_ip) VALUES (?1,?2,?3,?4,?5)",
            params![now, actor, action, detail, source_ip.unwrap_or("")],
        );
    }

    /// Store a report, replacing the host's previous software/patch rows
    /// for the *latest* view while keeping the report row for history.
    /// Rows are per installed package instance: a multi-arch package
    /// appears twice under one (package_id, source) key (amd64 + i386),
    /// so the key alone does not dedup — the §1 diff below compares
    /// sorted version vectors per key. The latest report is the
    /// current inventory.
    pub fn store_report(&self, report: &Report, cert_fingerprint: Option<&str>) -> Result<i64> {
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let now = fleetinv_common::utc_now();
        let host_id: i64 = {
            let existing: Option<i64> = tx.query_row(
                "SELECT id FROM hosts WHERE hostname = ?1", params![report.host.hostname],
                |r| r.get(0)).ok();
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
        tx.execute("INSERT INTO reports (host_id, collected_at, received_at, software_count, patch_count, cert_fingerprint) VALUES (?1,?2,?3,?4,?5,?6)",
            params![host_id, report.collected_at, now, report.software.len() as i64, report.patches.len() as i64, cert_fingerprint.unwrap_or("")])?;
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

    pub fn is_cert_revoked(&self, fingerprint: &str) -> bool {
        let conn = self.0.lock().unwrap();
        let revoked: Option<String> = conn.query_row(
            "SELECT revoked_at FROM client_certs WHERE fingerprint_sha256 = ?1",
            params![fingerprint], |r| r.get(0)).ok().flatten();
        revoked.is_some()
    }

    pub fn cert_expired(&self, fingerprint: &str) -> bool {
        let conn = self.0.lock().unwrap();
        let exp: Option<String> = conn.query_row(
            "SELECT expires_at FROM client_certs WHERE fingerprint_sha256 = ?1",
            params![fingerprint], |r| r.get(0)).ok().flatten();
        match exp {
            Some(e) => e < fleetinv_common::utc_now(),
            None => false, // unknown cert: TLS already verified it chains to the CA
        }
    }

    /// Change events for one host, newest first.
    /// Returns (kind, id, source, event, from_version, to_version, at, report_id)
    /// where kind is "software" or "patch".
    pub fn events_for_host(&self, hostname: &str, limit: i64) -> Vec<(String, String, String, String, Option<String>, Option<String>, String, i64)> {
        let conn = self.0.lock().unwrap();
        let host_id: Option<i64> = conn.query_row(
            "SELECT id FROM hosts WHERE hostname = ?1", params![hostname], |r| r.get(0)).ok();
        let Some(host_id) = host_id else { return vec![]; };
        let mut rows: Vec<(String, String, String, String, Option<String>, Option<String>, String, i64, i64)> = Vec::new();
        {
            let mut s = conn.prepare("SELECT 'software', package_id, source, event, from_version, to_version, at, report_id, id FROM software_events WHERE host_id = ?1").unwrap();
            for r in s.query_map(params![host_id], |r| Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?,
            ))).unwrap().filter_map(|r| r.ok()) { rows.push(r); }
        }
        {
            let mut s = conn.prepare("SELECT 'patch', patch_id, source, event, from_version, to_version, at, report_id, id FROM patch_events WHERE host_id = ?1").unwrap();
            for r in s.query_map(params![host_id], |r| Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?,
            ))).unwrap().filter_map(|r| r.ok()) { rows.push(r); }
        }
        rows.sort_by(|a, b| b.7.cmp(&a.7).then(b.8.cmp(&a.8)));
        rows.into_iter().take(limit.max(1) as usize)
            .map(|(k, id, src, ev, fv, tv, at, rid, _)| (k, id, src, ev, fv, tv, at, rid))
            .collect()
    }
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

    #[test]
    fn history_events_option_b() {
        let db = open(std::path::Path::new(":memory:")).unwrap();
        let a = test_report(
            &[("curl", "8.14.1"), ("openssl", "3.0.16"), ("vim", "9.1")],
            &[("curl", "pending")]);
        db.store_report(&a, None).unwrap();
        // First report: everything is "added".
        let ev = db.events_for_host("web01", 100);
        assert_eq!(ev.len(), 4);
        assert!(ev.iter().all(|e| e.3 == "added"));

        // Second report: curl upgraded, openssl removed, git added, vim unchanged.
        let b = test_report(
            &[("curl", "8.14.2"), ("vim", "9.1"), ("git", "2.40")],
            &[("curl", "installed")]);
        db.store_report(&b, None).unwrap();
        let ev = db.events_for_host("web01", 100);
        // 4 added (first report) + 4 new events = 8 total: 3 software
        // (curl changed, openssl removed, git added) + 1 patch
        // (curl pending -> installed).
        assert_eq!(ev.len(), 8);
        let new: Vec<_> = ev.iter().filter(|e| e.7 == 2).collect();
        assert_eq!(new.len(), 4);
        let curl = new.iter().find(|e| e.1 == "curl" && e.0 == "software").unwrap();
        assert_eq!(curl.3, "version_changed");
        assert_eq!(curl.4.as_deref(), Some("8.14.1"));
        assert_eq!(curl.5.as_deref(), Some("8.14.2"));
        assert!(new.iter().any(|e| e.1 == "openssl" && e.3 == "removed"));
        assert!(new.iter().any(|e| e.1 == "git" && e.3 == "added"));
        assert!(!new.iter().any(|e| e.1 == "vim"));

        // Third report, identical to the second: zero new events.
        db.store_report(&b, None).unwrap();
        let ev = db.events_for_host("web01", 100);
        assert_eq!(ev.len(), 8);
        assert!(!ev.iter().any(|e| e.7 == 3));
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
        let ev = db.events_for_host("web01", 100);
        assert_eq!(ev.len(), 1, "duplicate rows must not re-add: {ev:?}");
        assert_eq!(ev[0].3, "added");

        let mut b = test_report(&[("curl", "8.14.2")], &[]);
        b.software.push(SoftwareItem {
            name_raw: "curl".into(), name_normalized: "curl".into(),
            package_id: "curl".into(), version: Some("8.14.1".into()),
            publisher: None, install_date: None, source: "dpkg".into(),
        });
        db.store_report(&b, None).unwrap();
        let ev = db.events_for_host("web01", 100);
        assert_eq!(ev.len(), 2, "one arch bump = one event: {ev:?}");
        let ch = ev.iter().find(|e| e.7 == 3).unwrap();
        assert_eq!(ch.3, "version_changed");
        assert_eq!(ch.4.as_deref(), Some("8.14.1, 8.14.1"));
        assert_eq!(ch.5.as_deref(), Some("8.14.1, 8.14.2"));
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
        let version: i64 = db.0.lock().unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(version, 1);
        let kept: String = db.0.lock().unwrap()
            .query_row("SELECT hostname FROM hosts WHERE id = 1", [], |r| r.get(0)).unwrap();
        assert_eq!(kept, "legacy-host");
        // Events tables exist and accept a row via a fresh report.
        db.store_report(&test_report(&[("curl", "8.14.1")], &[]), None).unwrap();
        assert_eq!(db.events_for_host("web01", 10).len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
