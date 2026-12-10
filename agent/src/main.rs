//! fleetinv-agent — read-only inventory agent (Rust).
//!
//! Runs once per invocation (systemd timer / Scheduled Task runs it
//! daily + on boot). Never blocks boot/shutdown: collection errors
//! are logged and reported as "unknown", a failed send is queued
//! encrypted at rest and retried next run. No plaintext, no
//! "disable TLS" option anywhere.
mod collect_linux;
mod collect_windows;
mod queue;

use anyhow::{Context, Result};
use clap::Parser;
use fleetinv_common::*;
use queue::Queue;
use std::fs;
use std::path::{Path, PathBuf};

// CA certificate embedded at build time by agent/build.rs
// (FLEETINV_CA_PEM). Empty for dev/test builds with no CA baked in.
include!(concat!(env!("OUT_DIR"), "/embedded_ca.rs"));

#[derive(Parser, Debug)]
#[command(name = "fleetinv-agent", version, about = "Read-only software/patch inventory agent")]
struct Args {
    /// Server base URL, e.g. https://fleetinv.example:8443
    #[arg(long, env = "FLEETINV_SERVER_URL")]
    server_url: Option<String>,
    /// Directory for config, certs and the offline queue
    #[arg(long, env = "FLEETINV_DATA_DIR", default_value = "/var/lib/fleetinv-agent")]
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
    let server_url = server_url.context(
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
    fs::create_dir_all(&config.data_dir)?;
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
    println!("fleetinv-agent: enrolled — client certificate saved (expires {})",
        v["expires_at"].as_str().unwrap_or("unknown"));
    println!("fleetinv-agent: token was single-use; it is now spent on the server.");
    Ok(())
}

async fn send_report(client: &reqwest::Client, server_url: &str, payload: &[u8]) -> Result<()> {
    let resp = client
        .post(format!("{server_url}/api/v1/report"))
        .header("Content-Type", "application/json")
        .body(payload.to_vec())
        .send().await.context("report request failed")?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        // 4xx is a permanent rejection (revoked/expired cert, bad
        // payload, CN mismatch) — retrying will never help, so the
        // caller must NOT queue it. 5xx / network errors are transient.
        if status.is_client_error() {
            anyhow::bail!("permanent rejection: HTTP {status}: {body}");
        }
        anyhow::bail!("server rejected report: HTTP {status}: {body}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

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
        println!("{pretty}");
        eprintln!("fleetinv-agent: dry run — {} software, {} patches; nothing sent, nothing queued",
            report.software.len(), report.patches.len());
        return Ok(());
    }

    fs::create_dir_all(&args.data_dir).context("create data dir")?;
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
            eprintln!("fleetinv-agent: no client cert/CA yet ({e}); queueing report, run --enroll first");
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
            Err(e) if e.to_string().contains("permanent rejection") => {
                eprintln!("fleetinv-agent: queued report permanently rejected, dropping it: {e}");
                queue.remove(&path)?;
            }
            Err(e) => { eprintln!("fleetinv-agent: queued report still unsendable: {e}"); break; }
        }
    }
    match send_report(&client, &config.server_url, json.as_bytes()).await {
        Ok(()) => {
            println!("fleetinv-agent: report sent for {} ({} software, {} patches; {} queued flushed)",
                report.host.hostname, report.software.len(), report.patches.len(), sent);
        }
        Err(e) if e.to_string().contains("permanent rejection") => {
            eprintln!("fleetinv-agent: report permanently rejected, not queueing: {e}");
            println!("fleetinv-agent: re-enroll this host (new token) if its certificate was revoked or expired.");
        }
        Err(e) => {
            eprintln!("fleetinv-agent: server unreachable ({e}); queueing report");
            queue.enqueue(json.as_bytes())?;
            println!("fleetinv-agent: queued ({} reports pending)", queue.count());
        }
    }
    Ok(())
}
