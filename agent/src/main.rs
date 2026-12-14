//! fleetinv-agent — read-only inventory agent (Rust).
//!
//! Runs once per invocation (systemd timer / Scheduled Task runs it
//! daily + on boot). Never blocks boot/shutdown: collection errors
//! are logged and reported as "unknown", a failed send is queued
//! encrypted at rest and retried next run. No plaintext, no
//! "disable TLS" option anywhere.
mod collect_linux;
mod collect_windows;
mod log;
mod queue;

use anyhow::{Context, Result};
use clap::Parser;
use fleetinv_common::*;
use log::{log_say, log_warn};
use queue::Queue;
use std::fs;
use std::path::{Path, PathBuf};

// CA certificate embedded at build time by agent/build.rs
// (FLEETINV_CA_PEM). Empty for dev/test builds with no CA baked in.
include!(concat!(env!("OUT_DIR"), "/embedded_ca.rs"));
// Default server URL embedded at build time (FLEETINV_DEFAULT_SERVER_URL).
// Empty for generic builds; a per-fleet build installs direct to host and
// needs nothing external — no URL, no cert file, no config.
include!(concat!(env!("OUT_DIR"), "/embedded_url.rs"));

/// Where the agent keeps its certs and offline queue when nothing
/// overrides it. Installs direct to host, per user: no root, no admin.
/// A legacy machine-wide directory that already holds a client cert
/// still wins, so an enrolled host does not orphan its identity when
/// the default moves.
fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    let (user_dir, legacy_dir) = {
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default\AppData\Local"));
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        (local.join("fleetinv-agent"), program_data.join("fleetinv-agent"))
    };
    #[cfg(not(windows))]
    let (user_dir, legacy_dir) = {
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .unwrap_or_else(|| PathBuf::from(".local/share"));
        (data_home.join("fleetinv-agent"), PathBuf::from("/var/lib/fleetinv-agent"))
    };
    if !user_dir.join("client-cert.pem").exists()
        && legacy_dir.join("client-cert.pem").exists()
    {
        return legacy_dir;
    }
    user_dir
}

#[derive(Parser, Debug)]
#[command(name = "fleetinv-agent", version, about = "Read-only software/patch inventory agent")]
struct Args {
    /// Server base URL, e.g. https://fleetinv.example:8443
    #[arg(long, env = "FLEETINV_SERVER_URL")]
    server_url: Option<String>,
    /// Directory for config, certs and the offline queue
    /// (default: per-user data dir, no root/admin needed)
    #[arg(long, env = "FLEETINV_DATA_DIR", default_value_os_t = default_data_dir())]
    data_dir: PathBuf,
    /// Enroll with a one-time token, then exit (does not send a report)
    #[arg(long)]
    enroll: Option<String>,
    /// Path to an external fleet CA certificate (PEM). Overrides the
    /// CA embedded in the binary, so a CA renewal does not need a
    /// rebuild: drop the new ca.pem on the host and pass --ca-file.
    #[arg(long, env = "FLEETINV_CA_FILE")]
    ca_file: Option<PathBuf>,
    /// Collect the report, print it as pretty JSON to stdout, and
    /// exit without contacting the server, enrolling, sending, or
    /// queueing anything. No --server-url needed. Use it to validate
    /// what the agent would send before a real run.
    #[arg(long)]
    dry_run: bool,
    /// Collect and send once (default). Kept explicit for service use.
    #[arg(long, default_value_t = true)]
    once: bool,
}

#[derive(Debug, Clone)]
struct Config {
    server_url: String,
    data_dir: PathBuf,
    ca_file: Option<PathBuf>,
}

fn load_config(args: &Args) -> Result<Config> {
    // Config file <data_dir>/agent.conf, key=value, one per line.
    // CLI / env win over the file. No secrets in this file beyond
    // paths — the enrollment token is CLI-only, never stored.
    let mut server_url = args.server_url.clone();
    let mut ca_file = args.ca_file.clone();
    let conf_path = args.data_dir.join("agent.conf");
    if let Ok(text) = fs::read_to_string(&conf_path) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "server_url" && server_url.is_none() {
                    server_url = Some(v.trim().to_string());
                }
                if k.trim() == "ca_file" && ca_file.is_none() {
                    ca_file = Some(PathBuf::from(v.trim()));
                }
            }
        }
    }
    // Last resort: the URL baked into a per-fleet build. CLI/env and
    // agent.conf above still win, so a server move needs no rebuild.
    let server_url = server_url
        .or_else(|| (!EMBEDDED_SERVER_URL.is_empty()).then(|| EMBEDDED_SERVER_URL.to_string()))
        .context(
            "server_url is required: set FLEETINV_SERVER_URL, --server-url, or server_url= in agent.conf")?;
    if !server_url.starts_with("https://") {
        anyhow::bail!("server_url must be https:// — plaintext is not allowed");
    }
    Ok(Config { server_url, data_dir: args.data_dir.clone(), ca_file })
}

fn ca_path(data_dir: &Path) -> PathBuf { data_dir.join("ca.pem") }
fn cert_path(data_dir: &Path) -> PathBuf { data_dir.join("client-cert.pem") }
fn key_path(data_dir: &Path) -> PathBuf { data_dir.join("client-key.pem") }

fn build_client(data_dir: &Path, ca_file: Option<&Path>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder();
    // Pin the fleetinv CA: the server cert must chain to it.
    // Precedence, highest first:
    //   1. --ca-file / FLEETINV_CA_FILE / agent.conf ca_file — an
    //      external CA, for renewal without rebuilding the binary.
    //   2. The CA embedded in the binary at build time (FLEETINV_CA_PEM).
    //   3. A ca.pem file in the data dir (dev/test builds with no
    //      embedded CA). The agent only trusts the fleet CA — never
    //      an unknown server.
    let ca_pem: Vec<u8> = if let Some(path) = ca_file {
        fs::read(path).with_context(|| format!("read CA file {}", path.display()))?
    } else if !EMBEDDED_CA_PEM.is_empty() {
        EMBEDDED_CA_PEM.to_vec()
    } else if ca_path(data_dir).exists() {
        fs::read(ca_path(data_dir)).context("read ca.pem")?
    } else {
        anyhow::bail!("no CA in this agent binary (rebuild with FLEETINV_CA_PEM=<ca.pem>) and no ca.pem in data dir — run --enroll is impossible without a trusted CA")
    };
    let ca = reqwest::Certificate::from_pem(&ca_pem).context("parse CA certificate")?;
    builder = builder.add_root_certificate(ca);
    if cert_path(data_dir).exists() && key_path(data_dir).exists() {
        let cert_pem = fs::read(cert_path(data_dir))?;
        let key_pem = fs::read(key_path(data_dir))?;
        let mut combined = cert_pem.clone();
        combined.extend_from_slice(&key_pem);
        let identity = reqwest::Identity::from_pem(&combined).context("parse client cert/key")?;
        builder = builder.identity(identity);
    }
    Ok(builder.build()?)
}

async fn enroll(config: &Config, token: &str) -> Result<()> {
    // The data dir already exists: main creates it before run().
    // Enrollment is over TLS with the CA pinned — the CA is embedded
    // in the agent binary (build_client above). There is no ca.pem
    // copy step: distribution is the binary alone.
    let client = build_client(&config.data_dir, config.ca_file.as_deref())?;
    #[cfg(target_os = "windows")]
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown-host".into());
    #[cfg(not(target_os = "windows"))]
    let hostname = collect_linux::hostname();
    let resp = client
        .post(format!("{}/api/v1/enroll", config.server_url))
        .json(&serde_json::json!({ "token": token, "hostname": hostname }))
        .send().await.context("enroll request failed")?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("enroll failed: HTTP {status}: {body}");
    }
    let v: serde_json::Value = serde_json::from_str(&body).context("parse enroll response")?;
    let cert = v["client_cert_pem"].as_str().context("enroll response missing client_cert_pem")?;
    let key = v["client_key_pem"].as_str().context("enroll response missing client_key_pem")?;
    fs::write(cert_path(&config.data_dir), cert)?;
    fs::write(key_path(&config.data_dir), key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [cert_path(&config.data_dir), key_path(&config.data_dir)] {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
        }
    }
    log_say!("fleetinv-agent: enrolled — client certificate saved (expires {})",
        v["expires_at"].as_str().unwrap_or("unknown"));
    log_say!("fleetinv-agent: token was single-use; it is now spent on the server.");
    Ok(())
}

/// A failed send, split by what the caller can do next: a `Rejected` report is
/// dropped, a `Retry` one stays queued. `send_failure` makes the choice.
enum SendError {
    Retry(anyhow::Error),
    Rejected { status: reqwest::StatusCode, body: String },
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // `{e:#}` keeps the cause chain: "error sending request ...: invalid
            // peer certificate: certificate not valid for name ..." says why,
            // while the bare message only says the request failed.
            SendError::Retry(e) => write!(f, "{e:#}"),
            SendError::Rejected { status, body } => write!(f, "HTTP {status}: {body}"),
        }
    }
}

impl SendError {
    /// What to do about a report the server will not take, or `None` when a
    /// retry can work. The advice must name the real cause: a 413 is a size
    /// problem, so "re-enroll" is wrong for it.
    fn advice(&self) -> Option<&'static str> {
        let SendError::Rejected { status, .. } = self else { return None };
        Some(match status.as_u16() {
            413 => "the report is larger than the server accepts — cut the package list, or raise the server's report body limit",
            401 | 403 => "re-enroll this host with a new token if its certificate was revoked or expired, and check that the certificate name matches the hostname",
            400 | 422 => "the server rejected the report contents — run --dry-run and check the agent and server versions",
            _ => "the server will not accept this report — check the server log",
        })
    }
}

/// Classify a non-2xx reply. Kept apart from the HTTP call so the split can be
/// tested without a server. A 4xx is permanent — the same body gets the same
/// answer — except 408 (the server timed out reading the request) and 429 (too
/// many requests): there the server was busy, not decisive, so the next run can
/// work and the report stays queued. Everything else (network, TLS, 5xx) is a
/// retry too.
fn send_failure(status: reqwest::StatusCode, body: String) -> SendError {
    let retryable = matches!(status.as_u16(), 408 | 429);
    if status.is_client_error() && !retryable {
        SendError::Rejected { status, body }
    } else {
        SendError::Retry(anyhow::anyhow!("server rejected report: HTTP {status}: {body}"))
    }
}

async fn send_report(client: &reqwest::Client, server_url: &str, payload: &[u8])
    -> std::result::Result<(), SendError> {
    let resp = client
        .post(format!("{server_url}/api/v1/report"))
        .header("Content-Type", "application/json")
        .body(payload.to_vec())
        .send().await.map_err(|e| SendError::Retry(e.into()))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(send_failure(status, resp.text().await.unwrap_or_default()));
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // The log lives in the data dir so a Scheduled Task — which keeps no console
    // output — still has the reasons. --dry-run writes nothing to the data dir,
    // so it is not logged there either.
    if !args.dry_run {
        if let Err(e) = fs::create_dir_all(&args.data_dir) {
            eprintln!("fleetinv-agent: cannot create data dir {}: {e}", args.data_dir.display());
            std::process::exit(1);
        }
        log::init(&args.data_dir);
    }
    if let Err(e) = run(args).await {
        // A fatal error must reach the log too: otherwise the run that failed
        // leaves the same empty trace this log exists to prevent.
        log_warn!("fleetinv-agent: {e:#}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<()> {
    // Collect. Fail-soft: collectors report "unknown" on error,
    // collection itself does not abort the run.
    #[cfg(target_os = "windows")]
    let report = collect_windows::collect();
    #[cfg(not(target_os = "windows"))]
    let report = collect_linux::collect();

    if args.dry_run {
        // Validate locally: same secret scan as a real send, then
        // the payload to stdout. No server, no queue, no data dir.
        let pretty = serde_json::to_string_pretty(&report)?;
        check_no_secrets(&pretty).map_err(|e| anyhow::anyhow!(e)).context("report failed the no-secrets check")?;
        // A dry run opens no log, so these two lines only reach the console.
        // The helpers still keep every console line on one path.
        log_say!("{pretty}");
        log_warn!("fleetinv-agent: dry run — {} software, {} patches; nothing sent, nothing queued",
            report.software.len(), report.patches.len());
        return Ok(());
    }

    let config = load_config(&args)?;

    if let Some(token) = &args.enroll {
        return enroll(&config, token).await;
    }

    let json = serde_json::to_string(&report)?;
    check_no_secrets(&json).map_err(|e| anyhow::anyhow!(e)).context("report failed the no-secrets check — not sending")?;

    let queue = Queue::open(&config.data_dir)?;
    let client = match build_client(&config.data_dir, config.ca_file.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            log_warn!("fleetinv-agent: no client cert/CA yet ({e}); queueing report, run --enroll first");
            queue.enqueue(json.as_bytes())?;
            return Ok(());
        }
    };

    // Flush the offline queue first (oldest first), then the new report.
    let mut queued = queue.list()?;
    let mut sent = 0usize;
    for (path, payload) in queued.drain(..) {
        match send_report(&client, &config.server_url, &payload).await {
            Ok(()) => { queue.remove(&path)?; sent += 1; }
            Err(e @ SendError::Rejected { .. }) => {
                log_warn!("fleetinv-agent: queued report rejected, dropping it — {e}");
                if let Some(advice) = e.advice() { log_warn!("fleetinv-agent: {advice}"); }
                queue.remove(&path)?;
            }
            Err(e) => { log_warn!("fleetinv-agent: queued report still unsendable: {e}"); break; }
        }
    }
    match send_report(&client, &config.server_url, json.as_bytes()).await {
        Ok(()) => {
            log_say!("fleetinv-agent: report sent for {} ({} software, {} patches; {} queued flushed)",
                report.host.hostname, report.software.len(), report.patches.len(), sent);
        }
        Err(e @ SendError::Rejected { .. }) => {
            log_warn!("fleetinv-agent: report rejected, not queueing — {e}");
            if let Some(advice) = e.advice() { log_warn!("fleetinv-agent: {advice}"); }
        }
        Err(e) => {
            log_warn!("fleetinv-agent: send failed ({e}); queueing report");
            queue.enqueue(json.as_bytes())?;
            log_say!("fleetinv-agent: queued ({} reports pending)", queue.count());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(status: reqwest::StatusCode) -> SendError {
        SendError::Rejected { status, body: "length limit exceeded".into() }
    }

    #[test]
    fn only_a_rejection_carries_advice() {
        // A network failure or 5xx is a retry, so there is nothing to advise.
        assert_eq!(SendError::Retry(anyhow::anyhow!("connection refused")).advice(), None);
        // A 400 is permanent and is about the report, not the certificate.
        let bad = rejected(reqwest::StatusCode::BAD_REQUEST);
        let advice = bad.advice().expect("400 is permanent");
        assert!(advice.contains("report contents"), "400 advice: {advice}");
        assert!(!advice.contains("re-enroll"), "400 is not a certificate problem: {advice}");
    }

    #[test]
    fn a_413_advice_names_size_not_the_certificate() {
        let too_big = rejected(reqwest::StatusCode::PAYLOAD_TOO_LARGE);
        let advice = too_big.advice().expect("413 is permanent");
        assert!(advice.contains("larger"), "413 advice must name size: {advice}");
        assert!(!advice.contains("re-enroll"), "413 is not a certificate problem: {advice}");
        assert_eq!(too_big.to_string(), "HTTP 413 Payload Too Large: length limit exceeded");

        // A revoked or expired certificate is the case where re-enrolling helps.
        let cert = rejected(reqwest::StatusCode::UNAUTHORIZED);
        assert!(cert.advice().unwrap().contains("re-enroll"));
    }

    #[test]
    fn a_busy_server_keeps_the_report_queued() {
        // 408 and 429 are 4xx, but a later run can work, so they are retries.
        for status in [reqwest::StatusCode::REQUEST_TIMEOUT, reqwest::StatusCode::TOO_MANY_REQUESTS] {
            let e = send_failure(status, "try again later".into());
            assert!(matches!(e, SendError::Retry(_)), "{status} must stay queued: {e}");
            assert_eq!(e.advice(), None, "a retry has no advice: {status}");
        }
        // The other client errors are permanent, so the report is dropped.
        for status in [
            reqwest::StatusCode::BAD_REQUEST, reqwest::StatusCode::UNAUTHORIZED,
            reqwest::StatusCode::FORBIDDEN, reqwest::StatusCode::PAYLOAD_TOO_LARGE,
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ] {
            let e = send_failure(status, String::new());
            assert!(matches!(e, SendError::Rejected { .. }), "{status} must be dropped: {e}");
        }
        // A 5xx was already a retry, and stays one.
        assert!(matches!(send_failure(reqwest::StatusCode::BAD_GATEWAY, String::new()), SendError::Retry(_)));
    }
}
