//! Linux collection. Read-only, low-privilege where possible.
//! Anything a low-privilege account cannot read is reported as
//! "unknown" with its source tag — never assumed, never escalated.
use fleetinv_common::*;
use std::process::Command;

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    Command::new(cmd).args(args).output().ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
}

fn read_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

pub fn hostname() -> String {
    read_file("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown".to_string())
}

#[allow(dead_code)] // unused when cross-compiling for Windows
pub fn hardware_uuid() -> Option<String> {
    // Readable by root on most systems; low-priv reads fail -> None (unknown).
    read_file("/sys/class/dmi/id/product_uuid")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "Not Set" && !s.starts_with("00000000"))
}

#[allow(dead_code)] // unused when cross-compiling for Windows
pub fn collect() -> Report {
    let (os_name, os_version) = read_file("/etc/os-release")
        .map(|t| parse_os_release(&t))
        .unwrap_or_else(|| ("Linux".to_string(), String::new()));
    let arch = run("uname", &["-m"]).map(|s| s.trim().to_string()).unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let kernel = run("uname", &["-r"]).map(|s| s.trim().to_string());
    let os = OsInfo { name: os_name.clone(), version: os_version.clone(), build: None, edition: None, arch: arch.clone(), kernel };
    let host = HostIdentity {
        hostname: hostname(), os_name, os_version, arch,
        agent_version: AGENT_VERSION.to_string(), hardware_uuid: hardware_uuid(),
    };
    let mut report = Report::new(host, os);

    // --- installed software: dpkg first, rpm as fallback ---
    let mut software_found = false;
    if let Some(out) = run("dpkg-query", &["-W", "-f=${Package}\t${Version}\t${Architecture}\n"]) {
        let items = parse_dpkg_query(&out);
        if !items.is_empty() {
            report.collectors.insert("dpkg".into(), "ok".into());
            report.software.extend(items);
            software_found = true;
        }
    }
    if !software_found {
        if let Some(out) = run("rpm", &["-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\n"]) {
            let items = parse_rpm_query(&out);
            if !items.is_empty() {
                report.collectors.insert("rpm".into(), "ok".into());
                report.software.extend(items);
                software_found = true;
            }
        }
    }
    if !software_found {
        report.collectors.insert("dpkg/rpm".into(), "unknown: no dpkg or rpm query succeeded".into());
    }

    // --- optional sources: flatpak, snap (v1 includes both; spec open item
    // resolved: snap ships in v1.0 because the payload already supports
    // optional sources and the collectors are read-only) ---
    if let Some(out) = run("flatpak", &["list", "--app", "--columns=application,version"]) {
        let mut n = 0;
        for line in out.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.is_empty() || parts[0].trim().is_empty() { continue; }
            let raw = parts[0].trim();
            report.software.push(SoftwareItem {
                name_raw: raw.to_string(), name_normalized: normalize_name(raw),
                package_id: normalize_package_id(raw, true),
                version: parts.get(1).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                publisher: None, install_date: None, source: "flatpak".to_string(),
            });
            n += 1;
        }
        report.collectors.insert("flatpak".into(), format!("ok ({n} apps)"));
    }
    if let Some(out) = run("snap", &["list"]) {
        let mut n = 0;
        for line in out.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 2 { continue; }
            let raw = parts[0];
            report.software.push(SoftwareItem {
                name_raw: raw.to_string(), name_normalized: normalize_name(raw),
                package_id: normalize_package_id(raw, true),
                version: Some(parts[1].to_string()),
                publisher: parts.get(2).map(|s| s.to_string()), install_date: None,
                source: "snap".to_string(),
            });
            n += 1;
        }
        if n > 0 { report.collectors.insert("snap".into(), format!("ok ({n} snaps)")); }
    }

    // --- patch status: pending updates, check-only, never assume patched ---
    let mut patch_checked = false;
    if let Some(out) = run("apt", &["list", "--upgradable"]) {
        let pending = parse_apt_upgradable(&out);
        for (pkg, ver) in pending {
            report.patches.push(PatchItem {
                id: pkg.clone(), title: Some(format!("{pkg} {ver} available")),
                installed: false, installed_on: None, reboot_pending: false,
                source: "apt".into(), status: Some("pending".into()),
            });
        }
        report.collectors.insert("apt".into(), "ok".into());
        patch_checked = true;
    }
    if !patch_checked {
        // dnf check-update exits 100 when updates are available, 0 when none.
        if let Ok(output) = Command::new("dnf").args(["check-update", "--quiet"]).output() {
            let text = String::from_utf8_lossy(&output.stdout).to_string();
            let mut n = 0;
            for line in text.lines() {
                if line.trim().is_empty() || line.starts_with("Last metadata") { continue; }
                let pkg = line.split_whitespace().next().unwrap_or("");
                if !pkg.is_empty() {
                    report.patches.push(PatchItem { id: pkg.to_string(), title: None, installed: false, installed_on: None, reboot_pending: false, source: "dnf".into(), status: Some("pending".into()) });
                    n += 1;
                }
            }
            report.collectors.insert("dnf".into(), format!("ok ({n} pending)"));
            patch_checked = true;
        }
    }
    if !patch_checked {
        report.collectors.insert("patch-status".into(), "unknown: no check-only update query available".into());
        // Explicit unknown marker so the UI never shows "patched" by default.
        report.patches.push(PatchItem {
            id: "patch-status".into(), title: Some("pending-update status could not be determined".into()),
            installed: false, installed_on: None, reboot_pending: false,
            source: "unknown".into(), status: Some("unknown".into()),
        });
    }

    // --- installed patches: real install/upgrade events, read-only logs ---
    // /var/log/dpkg.log is world-readable and records every "status
    // installed" event with a timestamp. /var/log/apt/history.log is the
    // fallback (its directory is root-only on some systems, so a low-priv
    // agent cannot read it). Both logs rotate, so the list is bounded by
    // log retention — it is a history of install events, not a complete
    // inventory of every installed package. Unreadable/missing = unknown.
    let mut installed: Vec<(String, String, String, &'static str)> = Vec::new();
    if let Some(text) = read_file("/var/log/dpkg.log") {
        let rows = parse_dpkg_log(&text);
        if !rows.is_empty() {
            installed = rows.into_iter().map(|(p, v, d)| (p, v, d, "dpkg-log")).collect();
            report.collectors.insert("dpkg-log".into(), format!("ok ({} installed)", installed.len()));
        }
    }
    if installed.is_empty() {
        if let Some(text) = read_file("/var/log/apt/history.log") {
            let rows = parse_apt_history(&text);
            if !rows.is_empty() {
                // Latest entry per package wins.
                let mut latest: std::collections::BTreeMap<String, (String, String)> = std::collections::BTreeMap::new();
                for (p, v, d) in rows { latest.insert(p, (v, d)); }
                installed = latest.into_iter().map(|(p, (v, d))| (p, v, d, "apt-history")).collect();
                report.collectors.insert("apt-history".into(), format!("ok ({} installed)", installed.len()));
            }
        }
    }
    if installed.is_empty() {
        report.collectors.insert("installed-patches".into(), "unknown: no dpkg.log or apt history.log readable".into());
    } else {
        for (pkg, ver, date, source) in installed {
            report.patches.push(PatchItem {
                id: pkg.clone(), title: Some(format!("{pkg} {ver} installed")),
                installed: true, installed_on: Some(date),
                reboot_pending: false, source: source.to_string(),
                status: Some("installed".into()),
            });
        }
    }

    // Reboot pending (Debian/Ubuntu marker file, readable without privilege).
    let reboot_pending = std::path::Path::new("/var/run/reboot-required").exists();
    if reboot_pending {
        for p in report.patches.iter_mut() { p.reboot_pending = true; }
        report.collectors.insert("reboot-required".into(), "pending reboot".into());
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linux_collect_runs_and_is_read_only_shaped() {
        let r = collect();
        assert_eq!(r.version, 1);
        assert!(!r.host.hostname.is_empty());
        assert!(!r.os.name.is_empty());
        // Must not contain env vars or secrets.
        let json = serde_json::to_string(&r).unwrap();
        assert!(check_no_secrets(&json).is_ok(), "report failed secret scan");
        // Every software item keeps raw + normalized.
        for s in &r.software {
            assert!(!s.name_raw.is_empty());
            assert!(!s.name_normalized.is_empty());
            assert!(!s.source.is_empty());
        }
    }
}
