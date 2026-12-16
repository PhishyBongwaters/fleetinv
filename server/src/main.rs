//! fleetinv-server — Rust, single binary, SQLite, TLS + mTLS.
//!
//! Listens on one HTTPS port (default 8443):
//! - Web UI + admin API (session auth, break-glass admin)
//! - POST /api/v1/enroll (one-time token, no client cert yet)
//! - POST /api/v1/report (client cert REQUIRED — enforced by the
//!   custom acceptor + handler check, and revocation checked in DB)
//!
//! No plaintext listener anywhere. No "disable TLS" option.
mod ca;
mod db;
mod vuln;

use anyhow::{Context, Result};
use argon2::{password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString}, Argon2};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use axum_server::{accept::Accept, tls_rustls::{RustlsAcceptor, RustlsConfig}};
use clap::Parser;
use db::Db;
use fleetinv_common::{check_no_secrets, Report};
use futures_util::future::BoxFuture;
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use rustls::{pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer}, RootCertStore, ServerConfig};
use rustls::server::WebPkiClientVerifier;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::{collections::{BTreeMap, HashMap}, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio_rustls::server::TlsStream;
use tower::Layer;
use tower_http::add_extension::{AddExtension, AddExtensionLayer};

/// Largest report body accepted on `/api/v1/report`. axum's default is 256 KB,
/// which rejected a host with about 2000 packages (§5.2 measurement: a 3.2 MB
/// report for 20000 packages got 413). 8 MiB holds about 50000 packages.
const REPORT_BODY_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(name = "fleetinv-server", version)]
struct Args {
    #[arg(long, env = "FLEETINV_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,
    #[arg(long, env = "FLEETINV_ADDR", default_value = "127.0.0.1:8443")]
    addr: SocketAddr,
    /// Break-glass admin password, required on first run only.
    /// Min 16 chars. Never log it. Set via env, not on the command line
    /// in shared history if you can avoid it.
    #[arg(long, env = "FLEETINV_ADMIN_PASSWORD")]
    admin_password: Option<String>,
    #[arg(long, env = "FLEETINV_WEB_DIR", default_value = "../web/dist")]
    web_dir: PathBuf,
    /// Comma-separated SANs for the server certificate (DNS names or
    /// IPs). Default: localhost,fleetinv,127.0.0.1. Set this to cover
    /// the real hostname/IP clients use. No hosts-file edits are
    /// needed if the client URL is in this list. Only used when
    /// server-cert.pem is first generated; to change it later, delete
    /// server-cert.pem + server-key.pem and restart.
    #[arg(long, env = "FLEETINV_SERVER_SANS", default_value = "localhost,fleetinv,127.0.0.1")]
    server_sans: String,
    /// Trust X-Forwarded-For for the audit-log source IP. Default off:
    /// with no trusted reverse proxy in front of the server, the
    /// header is client-controlled and must not be trusted (§5.1).
    /// Only enable this when a proxy you control sets the header.
    #[arg(long, env = "FLEETINV_TRUST_PROXY", default_value_t = false)]
    trust_proxy: bool,
    /// Purge inventory history older than this many days: old reports, their
    /// software/patch rows and both change-event tables. The newest report per
    /// host is always kept. 0 keeps everything (§4).
    #[arg(long, env = "FLEETINV_RETENTION_DAYS", default_value_t = 180)]
    retention_days: i64,
    /// Purge the audit log older than this many days. Separate from inventory
    /// because the audit log is a compliance artefact. 0 keeps everything.
    #[arg(long, env = "FLEETINV_AUDIT_RETENTION_DAYS", default_value_t = 365)]
    audit_retention_days: i64,
    /// Turn on the CVE module (vuln.rs): NVD lookup for tracked
    /// software, findings under /api/v1/vuln/*. Off by default; while
    /// off the server is exactly the visibility-only v1.
    #[arg(long, env = "FLEETINV_CVE_ENABLED", default_value_t = false,
          value_parser = clap::builder::BoolishValueParser::new())]
    cve_enabled: bool,
    /// NVD API key. Optional: without one the module still works, paced
    /// to NVD's keyless rate limit. Never logged or returned by the API.
    #[arg(long, env = "NVD_API_KEY")]
    nvd_api_key: Option<String>,
    /// Hours before a cached NVD answer is re-fetched. This is also how
    /// new CVEs for unchanged packages get picked up.
    #[arg(long, env = "FLEETINV_CVE_REFRESH_HOURS", default_value_t = 24)]
    cve_refresh_hours: i64,
}

#[derive(Clone)]
struct AppState {
    db: Arc<Db>,
    ca: Arc<ca::Ca>,
    web_dir: PathBuf,
    trust_proxy: bool,
    vuln: vuln::VulnConfig,
    vuln_runtime: Arc<vuln::VulnRuntime>,
}

// ---- mTLS peer-cert acceptor -------------------------------------------
#[derive(Debug, Clone)]
struct PeerCerts(pub Vec<CertificateDer<'static>>);

#[derive(Debug, Clone)]
struct PeerCertAcceptor { inner: RustlsAcceptor }

impl PeerCertAcceptor {
    fn new(inner: RustlsAcceptor) -> Self { Self { inner } }
}

impl<I, S> Accept<I, S> for PeerCertAcceptor
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = TlsStream<I>;
    type Service = AddExtension<S, PeerCerts>;
    type Future = BoxFuture<'static, std::io::Result<(Self::Stream, Self::Service)>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let acceptor = self.inner.clone();
        Box::pin(async move {
            let (stream, service) = acceptor.accept(stream, service).await?;
            let (_, conn) = stream.get_ref();
            let certs: Vec<CertificateDer<'static>> = conn.peer_certificates()
                .map(|c| c.to_vec()).unwrap_or_default();
            let service = AddExtensionLayer::new(PeerCerts(certs)).layer(service);
            Ok((stream, service))
        })
    }
}

fn fingerprint(cert: &CertificateDer) -> String {
    hex::encode(sha2::Sha256::digest(cert.as_ref()))
}

fn cert_cn(cert: &CertificateDer) -> Option<String> {
    use x509_parser::prelude::*;
    let der: &[u8] = cert.as_ref();
    let (_, x509) = X509Certificate::from_der(der).ok()?;
    let cn = x509.subject().iter_common_name().next()?;
    std::str::from_utf8(cn.as_slice()).ok().map(|v| v.to_string())
}

// ---- helpers ------------------------------------------------------------
fn sha256_hex(s: &str) -> String { hex::encode(sha2::Sha256::digest(s.as_bytes())) }
fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    // hex (64 chars, 256 bits of entropy) for simplicity + URL safety
    hex::encode(b)
}
fn source_ip(headers: &HeaderMap, connect: Option<ConnectInfo<SocketAddr>>, trust_proxy: bool) -> String {
    // §5.1: X-Forwarded-For is client-controlled. Honor it only when
    // the server runs behind a trusted proxy (FLEETINV_TRUST_PROXY).
    if trust_proxy {
        if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            return v.split(',').next().unwrap_or("").trim().to_string();
        }
    }
    connect.map(|c| c.0.ip().to_string()).unwrap_or_else(|| "unknown".into())
}
pub(crate) fn err(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// Collect every row of one query. A failed prepare, query or row decode is an
/// `Err`, so the handler answers 500 instead of sending a short list: a broken
/// read must not look like "no rows" (§1, the `/events` lesson).
fn query_rows<T, P, F>(conn: &rusqlite::Connection, sql: &str, params: P, map: F)
    -> std::result::Result<Vec<T>, rusqlite::Error>
where
    P: rusqlite::Params,
    F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
{
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, map)?;
    rows.collect()
}

/// The 500 a failure answers on a route with no admin session (`/api/v1/enroll`,
/// the admin login, `/api/v1/report`). `what` names the step, e.g. "database
/// read". The cause goes to the server log and the caller gets one fixed
/// message, so a public reply never names tables, columns or files. It takes any
/// error that can be printed, because the ingest returns an `anyhow::Error`.
fn public_error(what: &str, e: &dyn std::fmt::Display) -> Response {
    eprintln!("fleetinv-server: {what} failed (public route): {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "server error, try again later")
}

/// The shared 500 arm of the three macros below, for an admin route (§9): the
/// caller already holds a session, so the cause may name tables and columns.
/// `db_fail!("read", e)` expands to a `return` of that response.
macro_rules! db_fail {
    ($verb:literal, $e:expr) => {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not {} the database: {}", $verb, $e),
        )
    };
}

/// Rows for a handler: a read that fails answers 500, never a short list.
/// Use as `let rows = db_rows!(conn, SQL, params![x], |r| Ok(json!({..})));`.
macro_rules! db_rows {
    ($conn:expr, $sql:expr, $params:expr, $map:expr) => {
        match query_rows(&$conn, $sql, $params, $map) {
            Ok(rows) => rows,
            Err(e) => db_fail!("read", e),
        }
    };
}

/// One row for a handler: a read that fails answers 500, and `None` still means
/// "no such row" for the caller to answer 401 or 404.
/// Use as `let row = db_row!(conn, SQL, params![x], |r| r.get(0));`.
macro_rules! db_row {
    ($conn:expr, $sql:expr, $params:expr, $map:expr) => {
        match (&$conn).query_row($sql, $params, $map).optional() {
            Ok(row) => row,
            Err(e) => db_fail!("read", e),
        }
    };
}

/// A write for a handler: a failed write answers 500, never "0 rows changed".
/// Use as `let n = db_write!(conn, SQL, params![x]);`.
macro_rules! db_write {
    ($conn:expr, $sql:expr, $params:expr) => {
        match (&$conn).execute($sql, $params) {
            Ok(n) => n,
            Err(e) => db_fail!("write", e),
        }
    };
}

/// One request's database connection (§5.2). An open failure is a 500 from the
/// handler, not a panic: the database file can disappear while the server runs.
/// Use `db_conn!(state)` on an admin route, which keeps the cause, and
/// `db_conn!(state, public)` where it goes to the log instead.
macro_rules! db_conn {
    ($state:expr, public) => {
        match $state.db.conn() {
            Ok(c) => c,
            Err(e) => return public_error("database open", &e),
        }
    };
    ($state:expr) => {
        match $state.db.conn() {
            Ok(c) => c,
            Err(e) => return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("database unavailable: {e}"),
            ),
        }
    };
}

pub(crate) async fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    let token = headers.get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').find_map(|p| {
            let p = p.trim();
            p.strip_prefix("fleetinv_session=").map(|s| s.to_string())
        }));
    let Some(token) = token else { return Err(err(StatusCode::UNAUTHORIZED, "not logged in")); };
    let hash = sha256_hex(&token);
    // No session is verified yet, so these two failures follow the public rule:
    // the cause goes to the log, the caller gets the fixed message. A broken
    // read is still a 500, not "not logged in", so the caller does not re-login
    // or drop its cookie because the database failed.
    let conn = state.db.conn().map_err(|e| public_error("database open", &e))?;
    let row: Option<(String, String)> = (&conn).query_row(
        "SELECT username, expires_at FROM sessions WHERE token_hash = ?1",
        params![hash], |r| Ok((r.get(0)?, r.get(1)?))).optional()
        .map_err(|e| public_error("database read", &e))?;
    match row {
        Some((user, exp)) if exp > fleetinv_common::utc_now() => Ok(user),
        _ => Err(err(StatusCode::UNAUTHORIZED, "session expired or invalid")),
    }
}

// ---- public / health ----------------------------------------------------
async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "service": "fleetinv-server", "version": env!("CARGO_PKG_VERSION") }))
}

// ---- enrollment ---------------------------------------------------------
#[derive(Deserialize)]
struct EnrollReq { token: String, hostname: Option<String> }

/// The two enrollment writes in one immediate transaction: a host must not end
/// up with a burned token and no cert row. A failure is the public 500, because
/// `/enroll` has no admin session (§9).
fn record_enrollment(conn: &mut rusqlite::Connection, token_id: i64, hostname: &str,
                     issued: &ca::IssuedClientCert) -> Result<(), Response> {
    let now = fleetinv_common::utc_now();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| public_error("database write", &e))?;
    // The used_at guard is what makes the token single-use: the caller's
    // earlier read can race a concurrent enroll with the same token, so the
    // claim itself must fail when the token is already spent.
    let claimed = tx.execute(
        "UPDATE enrollment_tokens SET used_at = ?1, used_by_hostname = ?2 WHERE id = ?3 AND used_at IS NULL",
        params![now, hostname, token_id]).map_err(|e| public_error("database write", &e))?;
    if claimed != 1 {
        return Err(err(StatusCode::UNAUTHORIZED, "token already used"));
    }
    tx.execute("INSERT INTO client_certs (fingerprint_sha256, serial_hex, hostname, issued_at, expires_at) VALUES (?1,?2,?3,?4,?5)",
        params![issued.fingerprint_sha256, issued.serial_hex, hostname, now, issued.expires_at])
        .map_err(|e| public_error("database write", &e))?;
    tx.commit().map_err(|e| public_error("database write", &e))?;
    Ok(())
}

async fn enroll(State(state): State<AppState>, headers: HeaderMap,
                ConnectInfo(addr): ConnectInfo<SocketAddr>,
                Json(req): Json<EnrollReq>) -> Response {
    let ip = source_ip(&headers, Some(ConnectInfo(addr)), state.trust_proxy);
    let hash = sha256_hex(&req.token);
    let row: Option<(i64, String, String)> = {
        let conn = db_conn!(state, public);
        let found = (&conn).query_row(
            "SELECT id, expires_at, used_at FROM enrollment_tokens WHERE token_hash = ?1",
            params![hash], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default())))
            .optional();
        match found {
            Ok(row) => row,
            Err(e) => return public_error("database read", &e),
        }
    };
    let Some((id, expires_at, used_at)) = row else {
        state.db.audit("enroll", "enroll_failed", "unknown token", Some(&ip));
        return err(StatusCode::UNAUTHORIZED, "invalid enrollment token");
    };
    if !used_at.is_empty() { return err(StatusCode::UNAUTHORIZED, "token already used"); }
    if expires_at < fleetinv_common::utc_now() { return err(StatusCode::UNAUTHORIZED, "token expired"); }
    let hostname = req.hostname.unwrap_or_else(|| "unknown-host".into());
    let hostname = hostname.trim().to_string();
    if hostname.is_empty() || hostname.len() > 253 { return err(StatusCode::BAD_REQUEST, "bad hostname"); }
    let issued = match ca::issue_client_cert(&state.ca, &hostname) {
        Ok(c) => c,
        // No admin session here: the cause goes to the log, not the reply.
        Err(e) => return public_error("cert issuance", &e),
    };
    {
        let mut conn = db_conn!(state, public);
        if let Err(r) = record_enrollment(&mut conn, id, &hostname, &issued) { return r; }
    }
    state.db.audit("enroll", "enroll_ok", &format!("host={hostname} fingerprint={}", issued.fingerprint_sha256), Some(&ip));
    Json(serde_json::json!({
        "client_cert_pem": issued.cert_pem,
        "client_key_pem": issued.key_pem,
        "ca_pem": state.ca.cert_pem,
        "expires_at": issued.expires_at,
        "hostname": hostname,
    })).into_response()
}

// ---- report ingestion (mTLS) --------------------------------------------
async fn report(State(state): State<AppState>, headers: HeaderMap,
                ConnectInfo(addr): ConnectInfo<SocketAddr>,
                peer: Option<Extension<PeerCerts>>,
                body: String) -> Response {
    let ip = source_ip(&headers, Some(ConnectInfo(addr)), state.trust_proxy);
    let Some(Extension(PeerCerts(certs))) = peer else {
        return err(StatusCode::UNAUTHORIZED, "client certificate required");
    };
    let Some(cert) = certs.first() else {
        return err(StatusCode::UNAUTHORIZED, "client certificate required");
    };
    let fp = fingerprint(cert);
    // A certificate check that cannot read the table answers the public 500: it
    // must not pass as "not revoked" or "not expired" and let an agent in.
    let revoked = match state.db.is_cert_revoked(&fp) {
        Ok(revoked) => revoked,
        Err(e) => return public_error("certificate check", &e),
    };
    if revoked {
        state.db.audit("agent", "report_rejected_revoked", &fp, Some(&ip));
        return err(StatusCode::UNAUTHORIZED, "client certificate revoked");
    }
    let expired = match state.db.cert_expired(&fp) {
        Ok(expired) => expired,
        Err(e) => return public_error("certificate check", &e),
    };
    if expired {
        return err(StatusCode::UNAUTHORIZED, "client certificate expired — re-enroll");
    }
    if let Err(e) = check_no_secrets(&body) {
        state.db.audit("agent", "report_rejected_secrets", &e, Some(&ip));
        return err(StatusCode::BAD_REQUEST, &format!("report rejected: {e}"));
    }
    let parsed: Result<Report, _> = serde_json::from_str(&body);
    let Ok(rep) = parsed else {
        return err(StatusCode::BAD_REQUEST, "invalid report JSON");
    };
    if rep.version != 1 { return err(StatusCode::BAD_REQUEST, "unsupported report version"); }
    // Bind cert to host: CN must match the reported hostname.
    if let Some(cn) = cert_cn(cert) {
        if cn != rep.host.hostname {
            state.db.audit("agent", "report_rejected_cn_mismatch", &format!("cn={cn} host={}", rep.host.hostname), Some(&ip));
            return err(StatusCode::UNAUTHORIZED, "certificate CN does not match hostname");
        }
    }
    match state.db.store_report(&rep, Some(&fp)) {
        Ok(_) => {
            state.vuln_runtime.dirty.store(true, std::sync::atomic::Ordering::SeqCst);
            state.db.audit("agent", "report_ok", &format!("host={} software={} patches={}", rep.host.hostname, rep.software.len(), rep.patches.len()), Some(&ip));
            Json(serde_json::json!({ "status": "ok", "host": rep.host.hostname })).into_response()
        }
        Err(e) => public_error("database write", &e),
    }
}

// ---- admin auth ---------------------------------------------------------
#[derive(Deserialize)]
struct LoginReq { username: String, password: String }

async fn login(State(state): State<AppState>, headers: HeaderMap,
               ConnectInfo(addr): ConnectInfo<SocketAddr>,
               Json(req): Json<LoginReq>) -> Response {
    let ip = source_ip(&headers, Some(ConnectInfo(addr)), state.trust_proxy);
    let stored: Option<String> = {
        let conn = db_conn!(state);
        conn.query_row("SELECT password_hash FROM admins WHERE username = ?1",
            params![req.username], |r| r.get(0)).ok()
    };
    let Some(hash) = stored else {
        state.db.audit(&req.username, "login_failed", "unknown user", Some(&ip));
        return err(StatusCode::UNAUTHORIZED, "invalid credentials");
    };
    let parsed = match PasswordHash::new(&hash) { Ok(p) => p, Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "bad stored hash") };
    if Argon2::default().verify_password(req.password.as_bytes(), &parsed).is_err() {
        state.db.audit(&req.username, "login_failed", "bad password", Some(&ip));
        return err(StatusCode::UNAUTHORIZED, "invalid credentials");
    }
    let token = random_token();
    let expires = (chrono::Utc::now() + chrono::Duration::hours(8)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    {
        let conn = db_conn!(state, public);
        let written = (&conn).execute(
            "INSERT INTO sessions (token_hash, username, created_at, expires_at, source_ip) VALUES (?1,?2,?3,?4,?5)",
            params![sha256_hex(&token), req.username, fleetinv_common::utc_now(), expires, ip]);
        if let Err(e) = written { return public_error("database write", &e); }
    }
    state.db.audit(&req.username, "login_ok", "", Some(&ip));
    let cookie = format!("fleetinv_session={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=28800");
    ([(header::SET_COOKIE, cookie)], Json(serde_json::json!({ "status": "ok", "username": req.username }))).into_response()
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Ok(user) = require_admin(&state, &headers).await {
        if let Some(tok) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok())
            .and_then(|c| c.split(';').find_map(|p| p.trim().strip_prefix("fleetinv_session=").map(|s| s.to_string()))) {
            let conn = db_conn!(state);
            db_write!(conn, "DELETE FROM sessions WHERE token_hash = ?1", params![sha256_hex(&tok)]);
            let _ = user;
        }
    }
    ([(header::SET_COOKIE, "fleetinv_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0")],
     Json(serde_json::json!({ "status": "ok" }))).into_response()
}

// ---- admin API ----------------------------------------------------------
#[derive(Deserialize)]
struct TokenCreateReq { #[serde(default)] label: String, #[serde(default = "default_exp")] expires_hours: i64 }
fn default_exp() -> i64 { 24 }
#[derive(Serialize)]
struct TokenRow { id: i64, label: String, created_at: String, expires_at: String, used_at: Option<String>, used_by_hostname: Option<String> }

async fn list_tokens(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let rows: Vec<TokenRow> = {
        let conn = db_conn!(state);
        db_rows!(conn, "SELECT id, label, created_at, expires_at, used_at, used_by_hostname FROM enrollment_tokens ORDER BY id DESC", [],
            |r| Ok(TokenRow { id: r.get(0)?, label: r.get(1)?, created_at: r.get(2)?, expires_at: r.get(3)?, used_at: r.get(4)?, used_by_hostname: r.get(5)? }))
    };
    Json(rows).into_response()
}

async fn create_token(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<TokenCreateReq>) -> Response {
    let Ok(user) = require_admin(&state, &headers).await else { return err(StatusCode::UNAUTHORIZED, "not logged in"); };
    let token = random_token();
    let now = fleetinv_common::utc_now();
    let expires = (chrono::Utc::now() + chrono::Duration::hours(req.expires_hours.max(1).min(24*7)))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let id: i64 = {
        let conn = db_conn!(state);
        match conn.execute("INSERT INTO enrollment_tokens (token_hash, label, created_at, expires_at) VALUES (?1,?2,?3,?4)",
            params![sha256_hex(&token), req.label, now, expires]) {
            Ok(_) => conn.last_insert_rowid(),
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        }
    };
    state.db.audit(&user, "token_created", &format!("id={id} label={}", req.label), None);
    // Plaintext token is returned ONCE, here. It is never stored.
    Json(serde_json::json!({ "id": id, "token": token, "label": req.label, "expires_at": expires })).into_response()
}

async fn revoke_token(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let Ok(user) = require_admin(&state, &headers).await else { return err(StatusCode::UNAUTHORIZED, "not logged in"); };
    let conn = db_conn!(state);
    let n = db_write!(conn, "DELETE FROM enrollment_tokens WHERE id = ?1", params![id]);
    drop(conn);
    state.db.audit(&user, "token_revoked", &format!("id={id}"), None);
    Json(serde_json::json!({ "status": "ok", "deleted": n })).into_response()
}

async fn list_certs(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let rows: Vec<serde_json::Value> = {
        let conn = db_conn!(state);
        db_rows!(conn, "SELECT fingerprint_sha256, serial_hex, hostname, issued_at, expires_at, revoked_at, revoked_reason FROM client_certs ORDER BY issued_at DESC", [], |r| Ok(serde_json::json!({
            "fingerprint": r.get::<_, String>(0)?, "serial": r.get::<_, String>(1)?,
            "hostname": r.get::<_, String>(2)?, "issued_at": r.get::<_, String>(3)?,
            "expires_at": r.get::<_, String>(4)?, "revoked_at": r.get::<_, Option<String>>(5)?,
            "revoked_reason": r.get::<_, Option<String>>(6)?,
        })))
    };
    Json(rows).into_response()
}

async fn revoke_cert(State(state): State<AppState>, headers: HeaderMap, Path(fp): Path<String>) -> Response {
    let Ok(user) = require_admin(&state, &headers).await else { return err(StatusCode::UNAUTHORIZED, "not logged in"); };
    let conn = db_conn!(state);
    let n = db_write!(conn,
        "UPDATE client_certs SET revoked_at = ?1, revoked_reason = 'revoked by admin' WHERE fingerprint_sha256 = ?2",
        params![fleetinv_common::utc_now(), fp]);
    drop(conn);
    state.db.audit(&user, "cert_revoked", &fp, None);
    Json(serde_json::json!({ "status": "ok", "updated": n })).into_response()
}

async fn list_hosts(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let rows: Vec<serde_json::Value> = {
        let conn = db_conn!(state);
        db_rows!(conn,
            "SELECT h.hostname, h.os_name, h.os_version, h.arch, h.first_seen, h.last_seen,
                    (SELECT COUNT(*) FROM software s WHERE s.host_id = h.id) AS sw,
                    (SELECT COUNT(*) FROM patches p WHERE p.host_id = h.id) AS pc,
                    (SELECT COUNT(*) FROM patches p WHERE p.host_id = h.id AND p.status = 'pending') AS pending
             FROM hosts h ORDER BY h.hostname", [], |r| Ok(serde_json::json!({
            "hostname": r.get::<_, String>(0)?, "os_name": r.get::<_, String>(1)?,
            "os_version": r.get::<_, String>(2)?, "arch": r.get::<_, String>(3)?,
            "first_seen": r.get::<_, String>(4)?, "last_seen": r.get::<_, String>(5)?,
            "software_count": r.get::<_, i64>(6)?, "patch_count": r.get::<_, i64>(7)?,
            "pending_patches": r.get::<_, i64>(8)?,
        })))
    };
    Json(rows).into_response()
}

async fn host_detail(State(state): State<AppState>, headers: HeaderMap, Path(hostname): Path<String>) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let conn = db_conn!(state);
    let host_id: Option<i64> = db_row!(conn, "SELECT id FROM hosts WHERE hostname = ?1", params![hostname], |r| r.get(0));
    let Some(host_id) = host_id else { return err(StatusCode::NOT_FOUND, "host not found"); };
    let software: Vec<serde_json::Value> = db_rows!(conn,
        "SELECT name_raw, name_normalized, package_id, version, publisher, install_date, source FROM software WHERE host_id = ?1 ORDER BY name_normalized",
        params![host_id], |r| Ok(serde_json::json!({
        "name_raw": r.get::<_, String>(0)?, "name_normalized": r.get::<_, String>(1)?,
        "package_id": r.get::<_, String>(2)?, "version": r.get::<_, Option<String>>(3)?,
        "publisher": r.get::<_, Option<String>>(4)?, "install_date": r.get::<_, Option<String>>(5)?,
        "source": r.get::<_, String>(6)?,
    })));
    let patches: Vec<serde_json::Value> = db_rows!(conn,
        "SELECT patch_id, title, installed, installed_on, reboot_pending, source, status FROM patches WHERE host_id = ?1 ORDER BY patch_id",
        params![host_id], |r| Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?, "title": r.get::<_, Option<String>>(1)?,
        "installed": r.get::<_, i64>(2)? != 0, "installed_on": r.get::<_, Option<String>>(3)?,
        "reboot_pending": r.get::<_, i64>(4)? != 0, "source": r.get::<_, String>(5)?,
        "status": r.get::<_, Option<String>>(6)?,
    })));
    // §2: the newest report's agent version and collector status map, so the
    // admin can see "snap = ok (0 snaps)" vs "unknown: ..." without running
    // --dry-run on the host. Empty for a host with no report yet.
    let (agent_version, collectors) = match db::latest_report_meta(&conn, host_id) {
        Ok(Some((agent_version, collectors_json, _))) => (
            agent_version,
            serde_json::from_str::<BTreeMap<String, String>>(&collectors_json)
                .unwrap_or_default(),
        ),
        Ok(None) => (String::new(), BTreeMap::new()),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not read the last report: {e}")),
    };
    Json(serde_json::json!({
        "hostname": hostname,
        "agent_version": agent_version,
        "collectors": collectors,
        "software": software,
        "patches": patches,
    })).into_response()
}

async fn host_events(State(state): State<AppState>, headers: HeaderMap,
    Path(hostname): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let limit: i64 = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(100).clamp(1, 1000);
    let rows = match state.db.events_for_host(&hostname, limit) {
        Ok(Some(rows)) => rows,
        // An unknown host is not a host with no changes.
        Ok(None) => return err(StatusCode::NOT_FOUND, "host not found"),
        // A read that broke is not "no changes" either: say so, do not send []
        // (the kind of silent answer this endpoint exists to avoid).
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not read the change history: {e}")),
    };
    let events: Vec<serde_json::Value> = rows.into_iter().map(event_json).collect();
    Json(serde_json::json!({ "hostname": hostname, "events": events })).into_response()
}

fn event_json(e: db::ChangeEvent) -> serde_json::Value {
    serde_json::json!({
        "kind": e.kind, "id": e.id, "source": e.source, "event": e.event,
        "from_version": e.from_version, "to_version": e.to_version,
        "at": e.at, "report_id": e.report_id,
    })
}

/// The validated query of `GET /api/v1/events`. `from` and `to` are already in
/// the shape the rows store (UTC, whole seconds), so the SQL string comparison
/// is a time comparison.
#[derive(Debug)]
struct EventQuery {
    from: Option<String>,
    to: Option<String>,
    kind: Option<String>,
    event: Option<String>,
    like: Option<String>,
    limit: i64,
}

const KIND_FILTERS: [&str; 2] = ["software", "patch"];
const CHANGE_FILTERS: [&str; 3] = ["added", "removed", "version_changed"];

/// Rows an endpoint returns when `limit` is not given, and its ceiling. The JSON
/// view is a page on a screen; the CSV is a download to share, so it takes more.
const EVENT_LIMIT: (i64, i64) = (200, 1000);
const EVENT_CSV_LIMIT: (i64, i64) = (20_000, 100_000);

/// Read the query string of the fleet endpoint. A bound is normalised to UTC
/// with whole seconds because the rows store `at` that way and the comparison is
/// a string one: left as they are, an offset such as `+02:00` would shift the
/// range. A bound that does not parse, an unknown kind and an unknown change
/// are all a 400 with the reason, so a typo cannot look like "no changes".
fn parse_event_query(q: &HashMap<String, String>, limits: (i64, i64)) -> Result<EventQuery, Response> {
    let (default_limit, max_limit) = limits;
    let pick = |key: &str| q.get(key).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let bound = |key: &str| -> Result<Option<String>, Response> {
        match pick(key) {
            None => Ok(None),
            Some(v) => utc_seconds(&v).map(Some).ok_or_else(|| err(StatusCode::BAD_REQUEST,
                &format!("{key} must be an RFC 3339 timestamp, e.g. 2026-12-01T00:00:00Z"))),
        }
    };
    let (kind, event) = (pick("kind"), pick("event"));
    if kind.as_deref().is_some_and(|k| !KIND_FILTERS.contains(&k)) {
        return Err(err(StatusCode::BAD_REQUEST, "kind must be software or patch"));
    }
    if event.as_deref().is_some_and(|e| !CHANGE_FILTERS.contains(&e)) {
        return Err(err(StatusCode::BAD_REQUEST, "event must be added, removed or version_changed"));
    }
    Ok(EventQuery {
        from: bound("from")?,
        to: bound("to")?,
        kind,
        event,
        // A case-insensitive substring of the package or patch id.
        like: pick("q").map(|v| format!("%{}%", v.to_lowercase())),
        limit: q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(default_limit).clamp(1, max_limit),
    })
}

/// Change events for the whole fleet, filtered by a time range, a kind, an
/// event and a name substring. The per-host endpoint answers "what changed on
/// this host"; this one answers "which hosts gained or lost a package".
async fn fleet_events_view(State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let f = match parse_event_query(&q, EVENT_LIMIT) { Ok(f) => f, Err(r) => return r };
    let rows = match fleet_rows(&state, &f) { Ok(rows) => rows, Err(r) => return r };
    let events: Vec<serde_json::Value> = rows.into_iter()
        .map(|(hostname, e)| {
            let mut v = event_json(e);
            v["hostname"] = hostname.into();
            v
        }).collect();
    Json(serde_json::json!({ "events": events })).into_response()
}

/// The same query as the JSON view, as a download. The filters and the date
/// range are the same, so a CSV says exactly what the tab shows.
async fn fleet_events_csv(State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let f = match parse_event_query(&q, EVENT_CSV_LIMIT) { Ok(f) => f, Err(r) => return r };
    let rows = match fleet_rows(&state, &f) { Ok(rows) => rows, Err(r) => return r };
    let mut out = String::from("hostname,at,event,kind,id,source,from_version,to_version\n");
    for (hostname, e) in rows {
        out.push_str(&format!("{},{},{},{},{},{},{},{}\n", csv_field(&hostname), csv_field(&e.at),
            csv_field(&e.event), csv_field(&e.kind), csv_field(&e.id), csv_field(&e.source),
            csv_field(e.from_version.as_deref().unwrap_or("")),
            csv_field(e.to_version.as_deref().unwrap_or(""))));
    }
    ([(header::CONTENT_TYPE, "text/csv"),
      (header::CONTENT_DISPOSITION, "attachment; filename=\"fleetinv-events.csv\"")], out).into_response()
}

fn fleet_rows(state: &AppState, f: &EventQuery) -> Result<Vec<(String, db::ChangeEvent)>, Response> {
    state.db.fleet_events(f.from.as_deref(), f.to.as_deref(), f.kind.as_deref(),
        f.event.as_deref(), f.like.as_deref(), f.limit)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not read the change history: {e}")))
}

/// One CSV field, always quoted, the shape `/api/v1/export.csv` already uses.
fn csv_field(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

async fn search_software(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let term = q.get("q").cloned().unwrap_or_default();
    let like = format!("%{}%", term.to_lowercase());
    let rows: Vec<serde_json::Value> = {
        let conn = db_conn!(state);
        db_rows!(conn,
            "SELECT h.hostname, s.name_raw, s.name_normalized, s.package_id, s.version, s.publisher, s.source
             FROM software s JOIN hosts h ON h.id = s.host_id
             WHERE lower(s.name_normalized) LIKE ?1 OR lower(s.package_id) LIKE ?1
             ORDER BY s.name_normalized, h.hostname LIMIT 500", params![like], |r| Ok(serde_json::json!({
            "hostname": r.get::<_, String>(0)?, "name_raw": r.get::<_, String>(1)?,
            "name_normalized": r.get::<_, String>(2)?, "package_id": r.get::<_, String>(3)?,
            "version": r.get::<_, Option<String>>(4)?, "publisher": r.get::<_, Option<String>>(5)?,
            "source": r.get::<_, String>(6)?,
        })))
    };
    Json(rows).into_response()
}

async fn list_patches(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let status = q.get("status").cloned();
    let rows: Vec<serde_json::Value> = {
        let conn = db_conn!(state);
        // One query for both cases: a NULL status means "any". Two copies of the
        // row mapping used to sit here and could drift apart.
        db_rows!(conn,
            "SELECT h.hostname, p.patch_id, p.title, p.installed, p.reboot_pending, p.source, p.status
             FROM patches p JOIN hosts h ON h.id = p.host_id
             WHERE (?1 IS NULL OR p.status = ?1)
             ORDER BY h.hostname, p.patch_id LIMIT 1000", params![status], |r| Ok(serde_json::json!({
            "hostname": r.get::<_, String>(0)?, "id": r.get::<_, String>(1)?,
            "title": r.get::<_, Option<String>>(2)?, "installed": r.get::<_, i64>(3)? != 0,
            "reboot_pending": r.get::<_, i64>(4)? != 0, "source": r.get::<_, String>(5)?,
            "status": r.get::<_, Option<String>>(6)?,
        })))
    };
    Json(rows).into_response()
}

async fn audit_view(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let rows: Vec<serde_json::Value> = {
        let conn = db_conn!(state);
        db_rows!(conn, "SELECT at, actor, action, detail, source_ip FROM audit_log ORDER BY id DESC LIMIT 200", [], |r| Ok(serde_json::json!({
            "at": r.get::<_, String>(0)?, "actor": r.get::<_, String>(1)?,
            "action": r.get::<_, String>(2)?, "detail": r.get::<_, String>(3)?,
            "source_ip": r.get::<_, String>(4)?,
        })))
    };
    Json(rows).into_response()
}

async fn export_csv(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    let mut out = String::from("hostname,os_name,os_version,arch,name_raw,name_normalized,package_id,version,publisher,source\n");
    let esc = csv_field;
    {
        let conn = db_conn!(state);
        let rows: Vec<(String, String, String, String, String, String, String, String, String, String)> = db_rows!(conn,
            "SELECT h.hostname, h.os_name, h.os_version, h.arch, s.name_raw, s.name_normalized, s.package_id, s.version, s.publisher, s.source FROM software s JOIN hosts h ON h.id = s.host_id ORDER BY h.hostname, s.name_normalized",
            [], |r| Ok((
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?,
            r.get::<_, String>(4)?, r.get::<_, String>(5)?, r.get::<_, String>(6)?,
            r.get::<_, Option<String>>(7)?.unwrap_or_default(), r.get::<_, Option<String>>(8)?.unwrap_or_default(), r.get::<_, String>(9)?,
        )));
        for row in rows {
            out.push_str(&format!("{},{},{},{},{},{},{},{},{},{}\n",
                esc(&row.0), esc(&row.1), esc(&row.2), esc(&row.3), esc(&row.4),
                esc(&row.5), esc(&row.6), esc(&row.7), esc(&row.8), esc(&row.9)));
        }
    }
    ([(header::CONTENT_TYPE, "text/csv"), (header::CONTENT_DISPOSITION, "attachment; filename=\"fleetinv-software.csv\"")], out).into_response()
}

// ---- static UI ----------------------------------------------------------
/// Resolve a UI request path inside `web_dir`, or `None` when it escapes.
/// The wildcard capture arrives percent-decoded, so `..` segments are literal:
/// joining without a check served files outside the web root (the admin
/// password file, the CA key) to unauthenticated callers. Canonicalizing both
/// sides also closes symlink escapes. A path that does not exist resolves to
/// `None`, and the caller falls back to the SPA index as before.
fn resolve_web_path(web_dir: &std::path::Path, path: &str) -> Option<PathBuf> {
    let root = web_dir.canonicalize().ok()?;
    let resolved = root.join(path.trim_start_matches('/')).canonicalize().ok()?;
    resolved.starts_with(&root).then_some(resolved)
}

async fn serve_ui(State(state): State<AppState>, Path(path): Path<String>) -> Response {
    let index = state.web_dir.join("index.html");
    let p = if path.is_empty() || path == "/" {
        index
    } else {
        match resolve_web_path(&state.web_dir, &path) {
            Some(p) if p.is_file() => p,
            _ => index,
        }
    };
    match std::fs::read(&p) {
        Ok(bytes) => {
            let ct = match p.extension().and_then(|e| e.to_str()) {
                Some("html") => "text/html", Some("js") => "text/javascript",
                Some("css") => "text/css", Some("json") => "application/json",
                Some("svg") => "image/svg+xml", Some("png") => "image/png",
                _ => "application/octet-stream",
            };
            ([(header::CONTENT_TYPE, ct)], bytes).into_response()
        }
        Err(_) => (StatusCode::OK, "fleetinv — web UI not built yet. Run `npm run build` in web/ (see README). The API is live at /api/v1/health.").into_response(),
    }
}
async fn serve_index(State(state): State<AppState>) -> Response {
    serve_ui(State(state), Path("".to_string())).await
}

// ---- main ---------------------------------------------------------------
fn ensure_admin(db: &Db, password: Option<String>) -> Result<()> {
    let count: i64 = {
        let conn = db.conn()?;
        conn.query_row("SELECT COUNT(*) FROM admins", [], |r| r.get(0))?
    };
    if count > 0 { return Ok(()); }
    let Some(pw) = password else {
        anyhow::bail!("no admin account yet: set FLEETINV_ADMIN_PASSWORD (min 16 chars) on first run to create the break-glass admin");
    };
    if pw.len() < 16 {
        anyhow::bail!("FLEETINV_ADMIN_PASSWORD must be at least 16 characters");
    }
    let mut salt_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    let hash = Argon2::default().hash_password(pw.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("{e}"))?.to_string();
    let conn = db.conn()?;
    conn.execute("INSERT INTO admins (username, password_hash, created_at) VALUES ('admin', ?1, ?2)",
        params![hash, fleetinv_common::utc_now()])?;
    println!("fleetinv-server: break-glass admin 'admin' created. Keep this password safe — there is no password reset in v1.");
    Ok(())
}

/// Parse an RFC 3339 timestamp and write it back in UTC with whole seconds,
/// the shape `fleetinv_common::utc_now()` writes into `at`. Only a normalised
/// string compares as a time: `2026-12-08T02:00:00+02:00` is the instant
/// `2026-12-08T00:00:00Z`. A fraction of a second is cut off, which is safe
/// because every stored `at` has whole seconds. `None` means the value is not
/// a timestamp.
fn utc_seconds(value: &str) -> Option<String> {
    chrono::DateTime::parse_from_rfc3339(value).ok()
        .map(|t| t.to_utc().to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// RFC-3339 UTC timestamp `days` before now, in the same shape as
/// `fleetinv_common::utc_now()`, so SQL string comparison works.
fn cutoff(days: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::days(days))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// §4: purge old history on a timer, never on the request path. The first
/// tick fires immediately, so a restarted server also trims once at startup.
fn start_retention_task(db: Arc<Db>, report_days: i64, audit_days: i64) {
    if report_days <= 0 && audit_days <= 0 {
        println!("fleetinv-server: retention disabled — all history is kept");
        return;
    }
    let show = |d: i64| if d > 0 { format!("{d} days") } else { "kept".to_string() };
    println!("fleetinv-server: retention — inventory {}, audit log {}",
        show(report_days), show(audit_days));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(6 * 60 * 60));
        loop {
            ticker.tick().await;
            let started = std::time::Instant::now();
            let report_cutoff = (report_days > 0).then(|| cutoff(report_days));
            let audit_cutoff = (audit_days > 0).then(|| cutoff(audit_days));
            match db.purge_older_than(report_cutoff.as_deref(), audit_cutoff.as_deref()) {
                Ok(s) => println!(
                    "fleetinv-server: retention purge in {} ms: reports={} software={} patches={} software_events={} patch_events={} audit_log={}",
                    started.elapsed().as_millis(), s.reports, s.software, s.patches,
                    s.software_events, s.patch_events, s.audit_log),
                Err(e) => eprintln!("fleetinv-server: retention purge failed: {e}"),
            }
        }
    });
}

#[tokio::main]
async fn main() -> Result<()> {
    // rustls needs exactly one CryptoProvider installed explicitly:
    // both ring and aws-lc-rs can end up enabled transitively, and
    // auto-detection then panics at startup.
    let _ = rustls::crypto::CryptoProvider::install_default(
        rustls::crypto::ring::default_provider());
    let args = Args::parse();
    std::fs::create_dir_all(&args.data_dir)?;
    let db = Arc::new(db::open(&args.data_dir.join("fleetinv.db"))?);
    ensure_admin(&db, args.admin_password.clone())?;
    let ca = Arc::new(ca::load_or_create_ca(&args.data_dir)?);
    let server_sans = ca::parse_server_sans(&args.server_sans)
        .context("parse --server-sans / FLEETINV_SERVER_SANS")?;
    let (server_cert_pem, server_key_pem) =
        ca::load_or_create_server_cert(&ca, &args.data_dir, &server_sans)?;
    start_retention_task(db.clone(), args.retention_days, args.audit_retention_days);

    let state = AppState {
        db: db.clone(), ca: ca.clone(), web_dir: args.web_dir.clone(),
        trust_proxy: args.trust_proxy,
        vuln: vuln::VulnConfig {
            enabled: args.cve_enabled,
            api_key: args.nvd_api_key.clone().filter(|k| !k.trim().is_empty()),
            refresh_hours: args.cve_refresh_hours,
        },
        vuln_runtime: Arc::new(vuln::VulnRuntime::default()),
    };
    vuln::start_sync_task(state.clone());

    let app = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/enroll", post(enroll))
        .route("/api/v1/report", post(report).layer(DefaultBodyLimit::max(REPORT_BODY_LIMIT)))
        .route("/api/v1/admin/login", post(login))
        .route("/api/v1/admin/logout", post(logout))
        .route("/api/v1/admin/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/admin/tokens/{id}/revoke", post(revoke_token))
        .route("/api/v1/admin/certs", get(list_certs))
        .route("/api/v1/admin/certs/{fingerprint}/revoke", post(revoke_cert))
        .route("/api/v1/hosts", get(list_hosts))
        .route("/api/v1/hosts/{hostname}", get(host_detail))
        .route("/api/v1/hosts/{hostname}/events", get(host_events))
        .route("/api/v1/events", get(fleet_events_view))
        .route("/api/v1/events.csv", get(fleet_events_csv))
        .route("/api/v1/software", get(search_software))
        .route("/api/v1/patches", get(list_patches))
        .route("/api/v1/audit", get(audit_view))
        .route("/api/v1/export.csv", get(export_csv))
        .route("/api/v1/vuln/summary", get(vuln::summary))
        .route("/api/v1/vuln/groups", get(vuln::groups))
        .route("/api/v1/vuln/hosts/{hostname}", get(vuln::host_vulns))
        .route("/api/v1/vuln/cve/{cve_id}", get(vuln::cve_hosts))
        .route("/api/v1/vuln/coverage", get(vuln::coverage))
        .route("/api/v1/vuln/mappings", get(vuln::list_mappings).post(vuln::upsert_mapping))
        .route("/api/v1/vuln/mappings/{id}/enabled", post(vuln::set_mapping_enabled))
        .route("/api/v1/vuln/sync", post(vuln::trigger_sync))
        .route("/", get(serve_index))
        .route("/{*path}", get(serve_ui))
        .with_state(state);

    // TLS: server cert from the private CA, client certs optional at
    // the TLS layer (enroll + admin have no client cert) but REQUIRED
    // by the /report handler, which also checks revocation + CN.
    let mut roots = RootCertStore::empty();
    {
        use rustls::pki_types::pem::PemObject;
        for cert in CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes()).flatten() {
            roots.add(cert)?;
        }
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build().context("build client verifier")?;
    let server_cert = CertificateDer::pem_slice_iter(server_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let server_key = PrivateKeyDer::from_pem_slice(server_key_pem.as_bytes())?;
    let tls_config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_cert, server_key)?;
    let rustls_config = RustlsConfig::from_config(Arc::new(tls_config));
    let acceptor = PeerCertAcceptor::new(RustlsAcceptor::new(rustls_config));

    println!("fleetinv-server: listening on https://{} (CA: {}, admin: break-glass 'admin')",
        args.addr, args.data_dir.join("ca.pem").display());
    println!("fleetinv-server: data dir {}", args.data_dir.display());
    axum_server::bind(args.addr)
        .acceptor(acceptor)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_row_read_is_an_error_not_an_empty_list() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (n TEXT NOT NULL)").unwrap();

        // An empty table is an empty list: a real "no rows".
        let empty: Vec<String> = query_rows(&conn, "SELECT n FROM t", [], |r| r.get(0)).unwrap();
        assert!(empty.is_empty());

        // A query that cannot run is an error, not an empty list.
        let broken: Result<Vec<String>, _> = query_rows(&conn, "SELECT n FROM missing", [], |r| r.get(0));
        assert!(broken.is_err(), "a failed prepare must not look like no rows");

        // A row that does not decode is an error too; the old filter_map dropped
        // it and returned a shorter list without saying so.
        conn.execute("INSERT INTO t (n) VALUES ('x')", []).unwrap();
        let undecodable: Result<Vec<i64>, _> = query_rows(&conn, "SELECT n FROM t", [], |r| r.get(0));
        assert!(undecodable.is_err(), "a bad row must not be dropped silently");

        let ok: Vec<String> = query_rows(&conn, "SELECT n FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(ok, vec!["x".to_string()]);
    }

    // Handler-shaped uses of the three helpers. What they share is the 500 arm,
    // so that arm is what this test puts under a server-free check.
    fn rows_handler(conn: &rusqlite::Connection) -> Response {
        let rows: Vec<String> = db_rows!(conn, "SELECT n FROM t", [], |r| r.get(0));
        Json(rows).into_response()
    }
    fn row_handler(conn: &rusqlite::Connection) -> Response {
        let row: Option<String> = db_row!(conn, "SELECT n FROM t WHERE n = 'x'", [], |r| r.get(0));
        Json(row).into_response()
    }
    fn write_handler(conn: &rusqlite::Connection) -> Response {
        let n = db_write!(conn, "DELETE FROM t WHERE n = 'x'", []);
        Json(n).into_response()
    }

    #[tokio::test]
    async fn a_public_route_does_not_leak_the_database_error() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        let err = (&conn).query_row("SELECT n FROM missing", [], |r| r.get::<_, i64>(0))
            .expect_err("the table is missing");
        let resp = public_error("database read", &err);
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), 8192).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(!body.contains("missing"), "the body must not name a table: {body}");
        assert!(body.contains("server error"), "the body keeps a generic message: {body}");

        // The ingest reports `anyhow::Error`, which is not a `rusqlite::Error`.
        let ingest: anyhow::Error = anyhow::anyhow!("no such table: reports");
        let resp = public_error("database write", &ingest);
        let body = axum::body::to_bytes(resp.into_body(), 8192).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(!body.contains("reports"), "an ingest cause must not leak either: {body}");

        // The certificate issuance on `/enroll` reports a file error, not a
        // database one.
        let io = std::io::Error::other("permission denied: /data/ca-key.pem");
        let resp = public_error("cert issuance", &io);
        let body = axum::body::to_bytes(resp.into_body(), 8192).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(!body.contains("ca-key"), "the body must not name a file: {body}");
        assert!(body.contains("server error"), "the body keeps a generic message: {body}");
    }

    fn event_query(pairs: &[(&str, &str)]) -> Result<EventQuery, Response> {
        let q: HashMap<String, String> = pairs.iter()
            .map(|(k, v)| (k.to_string(), v.to_string())).collect();
        parse_event_query(&q, EVENT_LIMIT)
    }

    #[test]
    fn an_event_csv_field_is_quoted_and_escapes_quotes() {
        assert_eq!(csv_field("curl"), "\"curl\"");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field(""), "\"\"");
    }

    #[test]
    fn an_event_query_normalises_the_bounds_and_rejects_typos() {
        // A row keeps `at` as UTC with whole seconds, the shape `utc_now()` writes.
        let at = "2026-12-11T08:00:00Z";
        // Compared as raw strings, `10:00+02:00` (the same instant) sorts after
        // `08:00Z`, so the row would drop out of a `from` range: that was the bug.
        assert!("2026-12-11T10:00:00+02:00" > at, "raw strings do not compare as times");

        // One instant, one string, whatever the offset or the fraction.
        for value in ["2026-12-11T10:00:00+02:00", "2026-12-11T06:00:00-02:00",
                      "2026-12-11T08:00:00Z", "2026-12-11T08:00:00.750Z"] {
            assert_eq!(event_query(&[("from", value)]).unwrap().from.as_deref(), Some(at), "{value}");
        }

        // A typo is a 400, not a silently different query.
        for pairs in [&[("from", "yesterday")][..], &[("to", "2026-12-11")][..],
                      &[("kind", "driver")][..], &[("event", "upgraded")][..]] {
            assert_eq!(event_query(pairs).unwrap_err().status(), StatusCode::BAD_REQUEST, "{pairs:?}");
        }

        // Defaults, clamps and the name pattern.
        let empty = event_query(&[]).unwrap();
        assert_eq!(empty.limit, 200);
        assert!(empty.from.is_none() && empty.to.is_none() && empty.kind.is_none());
        let wide = event_query(&[("q", " Curl "), ("limit", "99999")]).unwrap();
        assert_eq!(wide.like.as_deref(), Some("%curl%"));
        assert_eq!(wide.limit, 1000);
        assert_eq!(event_query(&[("limit", "0")]).unwrap().limit, 1);

        // The CSV takes many more rows than the JSON page, and still clamps.
        let csv: HashMap<String, String> = HashMap::new();
        assert_eq!(parse_event_query(&csv, EVENT_CSV_LIMIT).unwrap().limit, 20_000);
        let csv = [("limit".to_string(), "999999".to_string())].into_iter().collect();
        assert_eq!(parse_event_query(&csv, EVENT_CSV_LIMIT).unwrap().limit, 100_000);
    }

    #[test]
    fn a_failed_database_call_answers_500() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (n TEXT NOT NULL)").unwrap();

        // No rows, no matching row and no changed row are real answers.
        assert_eq!(rows_handler(&conn).status(), StatusCode::OK);
        assert_eq!(row_handler(&conn).status(), StatusCode::OK);
        assert_eq!(write_handler(&conn).status(), StatusCode::OK);

        // With the table gone each of them answers 500 with the cause.
        conn.execute_batch("DROP TABLE t").unwrap();
        assert_eq!(rows_handler(&conn).status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(row_handler(&conn).status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(write_handler(&conn).status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn web_paths_cannot_escape_the_web_root() {
        let base = std::env::temp_dir().join(format!("fleetinv-web-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let web = base.join("web");
        std::fs::create_dir_all(web.join("assets")).unwrap();
        std::fs::write(web.join("index.html"), "ui").unwrap();
        std::fs::write(web.join("assets/app.js"), "js").unwrap();
        std::fs::write(base.join("server.env"), "secret").unwrap();

        // Real files inside the root resolve, with or without a leading slash.
        assert!(resolve_web_path(&web, "index.html").is_some());
        assert!(resolve_web_path(&web, "/assets/app.js").is_some());
        // Traversal, in every spelling that reaches the handler decoded, does not.
        assert!(resolve_web_path(&web, "../server.env").is_none());
        assert!(resolve_web_path(&web, "assets/../../server.env").is_none());
        assert!(resolve_web_path(&web, "/../server.env").is_none());
        // Missing files stay missing, so the SPA fallback still applies.
        assert!(resolve_web_path(&web, "no-such-page").is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_enrollment_token_can_only_be_claimed_once() {
        let db = db::open(std::path::Path::new(":memory:")).unwrap();
        let mut conn = db.conn().unwrap();
        conn.execute(
            "INSERT INTO enrollment_tokens (token_hash, label, created_at, expires_at) VALUES ('h','t','2026-01-01T00:00:00Z','2999-01-01T00:00:00Z')",
            [],
        ).unwrap();
        let token_id = conn.last_insert_rowid();
        let issued = ca::IssuedClientCert {
            cert_pem: String::new(),
            key_pem: String::new(),
            fingerprint_sha256: "ab".repeat(32),
            serial_hex: "01".into(),
            expires_at: "2999-01-01T00:00:00Z".into(),
        };
        assert!(record_enrollment(&mut conn, token_id, "host-a", &issued).is_ok());
        // The second claim of the same token is refused, not a second cert.
        let second = record_enrollment(&mut conn, token_id, "host-b", &issued);
        assert_eq!(second.unwrap_err().status(), StatusCode::UNAUTHORIZED);
    }
}
