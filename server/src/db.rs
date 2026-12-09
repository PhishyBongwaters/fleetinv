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
    Ok(Db(Mutex::new(conn)))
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
    /// Deduplication: one software row per (host, package_id, source)
    /// per report; the latest report is the current inventory.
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
}
