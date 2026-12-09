//! Shared types, normalisation and secret-scan for fleetinv.
//! Read-only inventory only: no passwords, keys, tokens, env vars,
//! connection strings or file contents are ever collected or sent.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const REPORT_VERSION: u32 = 1;
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn utc_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostIdentity {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub agent_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_uuid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OsInfo {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SoftwareItem {
    /// As reported by the OS source, verbatim (trimmed).
    pub name_raw: String,
    /// Normalised name, for search/dedup and future CVE matching.
    pub name_normalized: String,
    /// Lower-cased package id where the OS source is case-insensitive.
    pub package_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_date: Option<String>,
    /// Source tag, e.g. "dpkg", "rpm", "registry-hklm-64", "flatpak", "snap".
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PatchItem {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_on: Option<String>,
    #[serde(default = "default_false")]
    pub reboot_pending: bool,
    /// Source tag, e.g. "hotfix", "cbs", "apt", "dnf", "yum".
    /// "unknown" is explicit: the collector could not determine status.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}
fn default_false() -> bool { false }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Report {
    pub version: u32,
    pub host: HostIdentity,
    pub os: OsInfo,
    #[serde(default)]
    pub software: Vec<SoftwareItem>,
    #[serde(default)]
    pub patches: Vec<PatchItem>,
    /// collector name -> version / per-source status, e.g. "dpkg" -> "ok".
    #[serde(default)]
    pub collectors: BTreeMap<String, String>,
    pub collected_at: String,
}

impl Report {
    pub fn new(host: HostIdentity, os: OsInfo) -> Self {
        Self { version: REPORT_VERSION, host, os, software: vec![], patches: vec![],
               collectors: BTreeMap::new(), collected_at: utc_now() }
    }
}

/// Normalise a software name: trim, collapse internal whitespace.
/// Raw name is always kept alongside this in `SoftwareItem`.
pub fn normalize_name(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Package id: lower-case where the source is case-insensitive
/// (dpkg/rpm/flatpak/snap). Windows registry ids keep their case.
pub fn normalize_package_id(id: &str, lowercase: bool) -> String {
    let t = id.trim();
    if lowercase { t.to_lowercase() } else { t.to_string() }
}

/// Strip publisher marketing suffixes, allow-list only, case-insensitive.
/// e.g. "Acme Inc." -> "Acme", "Acme LLC" -> "Acme".
/// Anything not on the list is left alone.
pub fn normalize_publisher(raw: &str) -> String {
    const SUFFIXES: &[&str] = &[
        ", inc.", " inc.", " inc", ", llc", " llc", ", ltd.", " ltd.", " ltd",
        ", corp.", " corp.", " corp", ", corporation", " corporation",
        " gmbh", ", gmbh", " co.", " co", " company",
    ];
    let mut s = raw.trim().to_string();
    loop {
        let lower = s.to_lowercase();
        let mut stripped = false;
        for suf in SUFFIXES {
            if lower.ends_with(suf) {
                s = s[..s.len() - suf.len()].trim_end().to_string();
                stripped = true;
                break;
            }
        }
        if !stripped { break; }
    }
    s
}

/// Parse an /etc/os-release style file into (NAME, VERSION_ID / VERSION).
pub fn parse_os_release(text: &str) -> (String, String) {
    let mut name = String::new();
    let mut version = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("NAME=") { name = unquote(v); }
        if let Some(v) = line.strip_prefix("VERSION_ID=") { version = unquote(v); }
        if version.is_empty() {
            if let Some(v) = line.strip_prefix("VERSION=") { version = unquote(v); }
        }
    }
    (name, version)
}
fn unquote(s: &str) -> String {
    let s = s.trim();
    s.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(s).to_string()
}

/// Parse `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n'` output.
pub fn parse_dpkg_query(text: &str) -> Vec<SoftwareItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 2 || parts[0].trim().is_empty() { continue; }
        let raw = parts[0].trim();
        out.push(SoftwareItem {
            name_raw: raw.to_string(),
            name_normalized: normalize_name(raw),
            package_id: normalize_package_id(raw, true),
            version: Some(parts[1].trim().to_string()),
            publisher: None,
            install_date: None,
            source: "dpkg".to_string(),
        });
    }
    out
}

/// Parse `rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\n'` output.
pub fn parse_rpm_query(text: &str) -> Vec<SoftwareItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 2 || parts[0].trim().is_empty() { continue; }
        let raw = parts[0].trim();
        out.push(SoftwareItem {
            name_raw: raw.to_string(),
            name_normalized: normalize_name(raw),
            package_id: normalize_package_id(raw, true),
            version: Some(parts[1].trim().to_string()),
            publisher: None,
            install_date: None,
            source: "rpm".to_string(),
        });
    }
    out
}

/// Parse `apt list --upgradable` output (pending updates). Lines look like
/// `openssl/noble-updates 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3]`
/// Returns (package, available_version) pairs.
pub fn parse_apt_upgradable(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with("Listing") || line.trim().is_empty() { continue; }
        let first = line.split_whitespace().next().unwrap_or("");
        let pkg = first.split('/').next().unwrap_or("").trim();
        let ver = line.split_whitespace().nth(1).unwrap_or("").trim();
        if !pkg.is_empty() && !ver.is_empty() { out.push((pkg.to_string(), ver.to_string())); }
    }
    out
}

/// Parse `/var/log/apt/history.log` Install:/Upgrade: entries.
/// Returns (package, version, date) triples, in log order.
/// Entry shape: `Install: pkg:amd64 (1.2.3, automatic), other:all (4.5)`.
/// The log is only as complete as apt history retention; a missing or
/// unreadable log means "unknown", never invented rows.
pub fn parse_apt_history(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut date = String::new();
    for line in text.lines() {
        if let Some(d) = line.strip_prefix("Start-Date:") {
            date = d.split_whitespace().collect::<Vec<_>>().join(" ");
            continue;
        }
        let rest = line
            .strip_prefix("Install: ")
            .or_else(|| line.strip_prefix("Upgrade: "));
        let Some(rest) = rest else { continue };
        for entry in rest.split(", ") {
            let Some((name_arch, ver)) = entry.split_once(" (") else { continue };
            let version = ver.split([',', ')']).next().unwrap_or("").trim();
            let pkg = name_arch.split(':').next().unwrap_or("").trim();
            if pkg.is_empty() || version.is_empty() || date.is_empty() { continue; }
            out.push((pkg.to_string(), version.to_string(), date.clone()));
        }
    }
    out
}

/// Parse `/var/log/dpkg.log` "status installed" lines.
/// Returns (package, version, datetime) triples, latest entry per
/// package, in package order. Line shape:
/// `2026-12-09 18:34:32 status installed gcc-mingw-w64:amd64 13.2.0-1`
pub fn parse_dpkg_log(text: &str) -> Vec<(String, String, String)> {
    let mut latest: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 || parts[2] != "status" || parts[3] != "installed" { continue; }
        let pkg = parts[4].split(':').next().unwrap_or("").trim();
        let version = parts[5].trim();
        if pkg.is_empty() || version.is_empty() { continue; }
        let datetime = format!("{} {}", parts[0], parts[1]);
        latest.insert(pkg.to_string(), (version.to_string(), datetime));
    }
    latest
        .into_iter()
        .map(|(pkg, (version, datetime))| (pkg, version, datetime))
        .collect()
}

/// Secret scan for a serialised report. Fails (returns Err with the key)
/// if the payload looks like it carries a secret. This is a safety net:
/// the agent must never collect secrets in the first place.
/// Checks key=value / "key": "value" patterns and PEM markers only,
/// so ordinary software names (e.g. a package called "tokenizer") pass.
pub fn check_no_secrets(json: &str) -> Result<(), String> {
    const SECRET_KEYS: &[&str] = &[
        "password=", "password\":", "passwd=", "api_key=", "api_key\":", "apikey=",
        "api-key=", "secret=", "secret\":", "client_secret", "access_token=",
        "access_token\":", "refresh_token", "bearer ", "-----begin private key-----",
        "-----begin rsa private key-----", "-----begin ec private key-----",
        "connectionstring=", "connection_string",
    ];
    let lower = json.to_lowercase();
    for k in SECRET_KEYS {
        if lower.contains(k) {
            return Err(format!("payload appears to contain a secret (matched {k:?})"));
        }
    }
    // env-var style assignments in any string value
    for pat in ["export ", "setx "] {
        if lower.contains(pat) {
            // only flag if paired with a secret-looking key
            if lower.contains("password") || lower.contains("token") || lower.contains("secret") {
                return Err("payload appears to contain environment/secret material".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_name_trims_and_collapses() {
        assert_eq!(normalize_name("  Foo   Bar  "), "Foo Bar");
        assert_eq!(normalize_name("openssl"), "openssl");
    }

    #[test]
    fn normalize_package_id_lowercases_when_asked() {
        assert_eq!(normalize_package_id("OpenSSL", true), "openssl");
        assert_eq!(normalize_package_id("OpenSSL", false), "OpenSSL");
    }

    #[test]
    fn normalize_publisher_strips_allow_list_only() {
        assert_eq!(normalize_publisher("Acme Inc."), "Acme");
        assert_eq!(normalize_publisher("Acme LLC"), "Acme");
        assert_eq!(normalize_publisher("Acme Corporation"), "Acme");
        assert_eq!(normalize_publisher("Acme Widgets"), "Acme Widgets");
        assert_eq!(normalize_publisher("Incredible Inc"), "Incredible");
    }

    #[test]
    fn parse_os_release_ubuntu() {
        let (n, v) = parse_os_release("NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n");
        assert_eq!(n, "Ubuntu"); assert_eq!(v, "24.04");
    }

    #[test]
    fn parse_dpkg_query_basic() {
        let items = parse_dpkg_query("openssl\t3.0.13-0ubuntu3\tamd64\ncurl\t8.5.0-2\tamd64\n");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].package_id, "openssl");
        assert_eq!(items[0].version.as_deref(), Some("3.0.13-0ubuntu3"));
        assert_eq!(items[0].source, "dpkg");
    }

    #[test]
    fn parse_rpm_query_basic() {
        let items = parse_rpm_query("openssl\t3.0.13-1\n");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].package_id, "openssl");
    }

    #[test]
    fn parse_apt_upgradable_basic() {
        let v = parse_apt_upgradable("Listing... Done\nopenssl/noble-updates 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3]\n");
        assert_eq!(v, vec![("openssl".to_string(), "3.0.13-0ubuntu3.5".to_string())]);
    }

    #[test]
    fn parse_apt_history_basic() {
        let text = "Start-Date: 2026-12-09  18:34:24\nCommandline: apt-get install -y gcc-mingw-w64\nInstall: gcc-mingw-w64:amd64 (13.2.0-6ubuntu1, automatic), mingw-w64-common:amd64 (11.0.1-3build1, automatic)\nEnd-Date: 2026-12-09  18:34:32\nStart-Date: 2026-12-10  09:00:00\nUpgrade: openssl:amd64 (3.0.13-0ubuntu3.5)\nEnd-Date: 2026-12-10  09:00:05\n";
        let v = parse_apt_history(text);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0], ("gcc-mingw-w64".to_string(), "13.2.0-6ubuntu1".to_string(), "2026-12-09 18:34:24".to_string()));
        assert_eq!(v[2], ("openssl".to_string(), "3.0.13-0ubuntu3.5".to_string(), "2026-12-10 09:00:00".to_string()));
        assert!(parse_apt_history("").is_empty());
        assert!(parse_apt_history("Start-Date: 2026-12-09  18:34:24\nRemove: foo:amd64 (1.0)\n").is_empty());
    }

    #[test]
    fn parse_dpkg_log_basic() {
        let text = "2026-12-09 18:34:32 status installed gcc-mingw-w64:amd64 13.2.0-6ubuntu1\n2026-12-09 18:34:32 status unpacked gcc-mingw-w64:amd64 13.2.0-6ubuntu1\n2026-12-10 09:00:00 status installed gcc-mingw-w64:amd64 13.2.0-6ubuntu2\n2026-12-10 09:00:01 status installed openssl:amd64 3.0.13-0ubuntu3.5\n";
        let v = parse_dpkg_log(text);
        assert_eq!(v.len(), 2);
        // Latest entry per package wins.
        assert_eq!(v[0], ("gcc-mingw-w64".to_string(), "13.2.0-6ubuntu2".to_string(), "2026-12-10 09:00:00".to_string()));
        assert_eq!(v[1], ("openssl".to_string(), "3.0.13-0ubuntu3.5".to_string(), "2026-12-10 09:00:01".to_string()));
        assert!(parse_dpkg_log("").is_empty());
    }

    #[test]
    fn secret_scan_passes_clean_payload() {
        let r = Report::new(
            HostIdentity { hostname: "web01".into(), os_name: "Ubuntu".into(), os_version: "24.04".into(), arch: "x86_64".into(), agent_version: "1.0.0".into(), hardware_uuid: None },
            OsInfo { name: "Ubuntu".into(), version: "24.04".into(), build: None, edition: None, arch: "x86_64".into(), kernel: Some("6.8".into()) },
        );
        assert!(check_no_secrets(&serde_json::to_string(&r).unwrap()).is_ok());
        // A package legitimately named with "token" in it must not trip the scan.
        assert!(check_no_secrets(r#"{"software":[{"name_raw":"tokenizer","name_normalized":"tokenizer"}]}"#).is_ok());
    }

    #[test]
    fn secret_scan_blocks_password_and_pem() {
        assert!(check_no_secrets(r#"{"x":"password=hunter2"}"#).is_err());
        assert!(check_no_secrets(r#"{"x":"-----BEGIN PRIVATE KEY-----"}"#).is_err());
        assert!(check_no_secrets(r#"{"api_key":"abc"}"#).is_err());
    }
}
