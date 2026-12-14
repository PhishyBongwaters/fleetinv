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

/// `ok (n packages)` for a package-list query that answered, including a valid
/// empty answer. The count keeps "ran and found nothing" distinct from "not
/// installed" and from "the query failed".
fn ok_count(n: usize) -> String {
    format!("ok ({n} package{})", if n == 1 { "" } else { "s" })
}

/// Run a read-only query and record its collector status (§2), so "not
/// installed" and "the query failed" are never the same answer. Returns the
/// command's stdout on success; the caller then adds its own "ok (n …)" value,
/// which keeps a real "zero results" result visible.
fn collect_with_status(
    report: &mut Report, key: &str, cmd: &str, args: &[&str], label: &str,
) -> Option<String> {
    match Command::new(cmd).args(args).output() {
        Ok(o) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).to_string()),
        Ok(o) => {
            let why = o.status.code().map(|c| format!("exit {c}"))
                .unwrap_or_else(|| "killed by signal".into());
            report.collectors.insert(key.into(), format!("unknown: {label} failed ({why})"));
            None
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            report.collectors.insert(key.into(), "not installed".into());
            None
        }
        Err(e) => {
            report.collectors.insert(key.into(), format!("unknown: {e}"));
            None
        }
    }
}

/// Character position of each word in the `snap list` header. snap pads every
/// column to the width of its longest cell, so the same positions hold for
/// every row below the header.
fn column_starts(header: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut in_word = false;
    for (i, ch) in header.chars().enumerate() {
        if ch == ' ' {
            in_word = false;
        } else if !in_word {
            starts.push(i);
            in_word = true;
        }
    }
    starts
}

/// Parse `snap list`. `publisher` is the `Publisher` column, cut at the header
/// positions, so `Rev` can never take its place and a name with a space stays
/// whole. A header of another shape (an older snapd) leaves `publisher`
/// unknown instead of guessing. `-` (a snap from a local file) means none.
fn parse_snap_list(text: &str) -> Vec<SoftwareItem> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else { return Vec::new() };
    let starts = column_starts(header);
    // The Publisher column runs from the fifth header word to the sixth (Notes).
    let publisher_column = (starts.len() == 6).then(|| (starts[4], starts[5]));
    let mut items = Vec::new();
    for line in lines {
        let mut fields = line.split_whitespace();
        let (Some(raw), Some(version)) = (fields.next(), fields.next()) else { continue };
        let publisher = publisher_column
            .map(|(from, to)| line.chars().skip(from).take(to - from).collect::<String>())
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty() && p != "-");
        items.push(SoftwareItem {
            name_raw: raw.to_string(), name_normalized: normalize_name(raw),
            package_id: normalize_package_id(raw, true),
            version: Some(version.to_string()),
            publisher, install_date: None, source: "snap".to_string(),
        });
    }
    items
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
    // Each tool records its own status (§2), so `ok (0 packages)` (ran, found
    // nothing) is distinct from `not installed` and from a failed query. A
    // valid answer ends the chain even when it is empty, and a key is always
    // present for each tool that was tried — so no summary key is needed.
    if let Some(out) = collect_with_status(&mut report, "dpkg", "dpkg-query",
        &["-W", "-f=${Package}\t${Version}\t${Architecture}\n"], "dpkg-query")
    {
        let items = parse_dpkg_query(&out);
        report.collectors.insert("dpkg".into(), ok_count(items.len()));
        report.software.extend(items);
    } else if let Some(out) = collect_with_status(&mut report, "rpm", "rpm",
        &["-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\n"], "rpm")
    {
        let items = parse_rpm_query(&out);
        report.collectors.insert("rpm".into(), ok_count(items.len()));
        report.software.extend(items);
    }

    // --- optional sources: flatpak, snap (v1 includes both; spec open item
    // resolved: snap ships in v1.0 because the payload already supports
    // optional sources and the collectors are read-only) ---
    // Both optional sources record a status in every case (§2): "ok (0 apps)"
    // / "ok (0 snaps)" is a real result, "not installed" means the binary is
    // absent, "unknown: …" means the query failed.
    if let Some(out) = collect_with_status(&mut report, "flatpak", "flatpak",
        &["list", "--app", "--columns=application,version"], "flatpak list")
    {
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
    if let Some(out) = collect_with_status(&mut report, "snap", "snap", &["list"], "snap list") {
        let items = parse_snap_list(&out);
        report.collectors.insert("snap".into(), format!("ok ({} snaps)", items.len()));
        report.software.extend(items);
    }

    // --- patch status: pending updates, check-only, never assume patched ---
    let mut patch_checked = false;
    // apt records its own status like the other collectors (§2): a failed
    // query keeps its reason in the payload, and a host without apt says so
    // instead of leaving a gap that reads as "nothing to report".
    if let Some(out) = collect_with_status(&mut report, "apt", "apt",
        &["list", "--upgradable"], "apt list")
    {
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
        // Any other exit is a failure (repo error, lock held, network), so it
        // must not be read as "ok" (§2). On failure patch_checked stays false
        // and the explicit unknown sentinel below is reported instead.
        // A missing dnf also says so, for the same reason as apt above.
        match Command::new("dnf").args(["check-update", "--quiet"]).output() {
            Ok(output) => match output.status.code() {
                Some(0) | Some(100) => {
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
                code => {
                    report.collectors.insert("dnf".into(), format!(
                        "unknown: dnf check-update failed ({})",
                        code.map(|c| format!("exit {c}")).unwrap_or_else(|| "killed by signal".into())));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                report.collectors.insert("dnf".into(), "not installed".into());
            }
            Err(e) => {
                report.collectors.insert("dnf".into(), format!("unknown: {e}"));
            }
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

    /// Build `snap list` output the way snap prints it: each column padded to
    /// the width of its longest cell, two spaces between columns.
    fn snap_table(rows: &[[&str; 6]]) -> String {
        let header = ["Name", "Version", "Rev", "Tracking", "Publisher", "Notes"];
        let mut widths = header.map(str::len);
        for row in rows {
            for (i, cell) in row.iter().enumerate() { widths[i] = widths[i].max(cell.len()); }
        }
        let mut out = String::new();
        for row in std::iter::once(&header).chain(rows.iter()) {
            for (i, cell) in row.iter().enumerate() {
                out.push_str(&format!("{cell:<width$}", width = widths[i]));
                out.push_str(if i == 5 { "\n" } else { "  " });
            }
        }
        out
    }

    #[test]
    fn snap_items_take_the_publisher_column() {
        let text = snap_table(&[
            ["core20", "20240416", "2318", "latest/stable", "canonical**", "base"],
            ["firefox", "128.0.3-1", "4650", "latest/stable", "Mozilla", "-"],
            ["some-tool", "1.2", "42", "latest/stable", "Igor Ljubuncic", "-"],
        ]);
        let items = parse_snap_list(&text);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].name_raw, "core20");
        assert_eq!(items[0].version.as_deref(), Some("20240416"));
        // Column 3 is Rev, column 5 is the publisher.
        assert_eq!(items[0].publisher.as_deref(), Some("canonical**"));
        assert_eq!(items[1].publisher.as_deref(), Some("Mozilla"));
        // A publisher name with a space stays whole.
        assert_eq!(items[2].publisher.as_deref(), Some("Igor Ljubuncic"));
        assert_ne!(items[2].publisher.as_deref(), Some("42"));
    }

    #[test]
    fn snap_list_edge_cases_stay_honest() {
        // A header alone is a real "no snaps" answer, not a row.
        assert!(parse_snap_list(&snap_table(&[])).is_empty());
        // A non-ASCII name must not shift the publisher column, and two spaces
        // inside the publisher name must survive.
        let text = snap_table(&[["café-tool", "2.0", "11", "latest/stable", "Some  Co", "-"]]);
        let items = parse_snap_list(&text);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name_raw, "café-tool");
        assert_eq!(items[0].publisher.as_deref(), Some("Some  Co"));
    }

    #[test]
    fn snap_publisher_is_empty_when_snap_shows_a_dash() {
        let text = snap_table(&[["locally-built", "0.1", "x1", "-", "-", "disabled"]]);
        let items = parse_snap_list(&text);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].publisher, None);
        assert_eq!(items[0].version.as_deref(), Some("0.1"));
    }

    #[test]
    fn snap_list_without_the_usual_header_keeps_unknown_publisher() {
        let items = parse_snap_list("Name  Version  Rev\nfoo  1.0  7\n");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name_raw, "foo");
        assert_eq!(items[0].publisher, None);
    }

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
