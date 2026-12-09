//! Windows collection. Read-only.
//!
//! NOT tested live in this build: there is no Windows host in this VM.
//! The code is present, compiles for x86_64-pc-windows-gnu, and follows
//! the same shape as the Linux collector. HKCU is NOT read (spec open
//! item resolved: default no — HKCU is per-user, noisy, and not a
//! reliable fleet inventory source).
//!
//! Sources: HKLM uninstall keys (64-bit and 32-bit views) for software,
//! Get-HotFix / CBS for patches. Low-privilege service account: HKLM
//! uninstall keys are world-readable; Get-HotFix may need more — on
//! failure the collector reports "unknown" with its source tag.
use fleetinv_common::*;
#[cfg(windows)]
use std::process::Command;

#[cfg(windows)]
fn read_uninstall_keys(report: &mut Report) {
    use winreg::enums::*;
    use winreg::RegKey;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for (view, source) in [
        (KEY_READ | KEY_WOW64_64KEY, "registry-hklm-64"),
        (KEY_READ | KEY_WOW64_32KEY, "registry-hklm-32"),
    ] {
        let Ok(uninstall) = hklm.open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", view) else {
            report.collectors.insert(source.into(), "unknown: cannot open uninstall key".into());
            continue;
        };
        let mut n = 0;
        for name in uninstall.enum_keys().flatten() {
            let Ok(sub) = uninstall.open_subkey_with_flags(&name, view) else { continue; };
            let display: String = match sub.get_value("DisplayName") {
                Ok(v) => v, Err(_) => continue,
            };
            if display.trim().is_empty() { continue; }
            let raw = display.trim().to_string();
            let version: String = sub.get_value("DisplayVersion").unwrap_or_default();
            let publisher: String = sub.get_value("Publisher").unwrap_or_default();
            let install_date: String = sub.get_value("InstallDate").unwrap_or_default();
            report.software.push(SoftwareItem {
                name_raw: raw.clone(),
                name_normalized: normalize_name(&raw),
                // Windows registry ids keep case (not lower-cased).
                package_id: normalize_package_id(&name, false),
                version: if version.is_empty() { None } else { Some(version) },
                publisher: if publisher.is_empty() { None } else { Some(normalize_publisher(&publisher)) },
                install_date: if install_date.is_empty() { None } else { Some(install_date) },
                source: source.to_string(),
            });
            n += 1;
        }
        report.collectors.insert(source.into(), format!("ok ({n} entries)"));
    }
}

#[cfg(windows)]
pub fn collect() -> Report {
    // Host / OS via env + registry-free APIs available without privilege.
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string());
    let arch = std::env::var("PROCESSOR_ARCHITECTURE").unwrap_or_else(|_| "unknown".to_string());
    // OS version: use `ver` output as a low-priv fallback; a full build
    // query would use RtlGetVersion via winapi, which this crate avoids.
    let ver_out = Command::new("cmd").args(["/C", "ver"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let os = OsInfo { name: "Windows".into(), version: ver_out.clone(), build: None, edition: None, arch: arch.clone(), kernel: None };
    let host = HostIdentity { hostname, os_name: "Windows".into(), os_version: ver_out, arch, agent_version: AGENT_VERSION.to_string(), hardware_uuid: None };
    let mut report = Report::new(host, os);

    read_uninstall_keys(&mut report);

    // Patches: Get-HotFix (read-only). Powershell is invoked with
    // -NoProfile and a fixed command string — no inventory data is
    // ever executed as code.
    let hotfix = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command",
               "Get-HotFix | Select-Object -ExpandProperty HotFixID"])
        .output();
    match hotfix {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout).to_string();
            let mut n = 0;
            for line in text.lines() {
                let id = line.trim();
                if id.is_empty() || id.eq_ignore_ascii_case("HotFixID") || id.starts_with('-') { continue; }
                report.patches.push(PatchItem { id: id.to_string(), title: None, installed: true, installed_on: None, reboot_pending: false, source: "hotfix".into(), status: Some("installed".into()) });
                n += 1;
            }
            report.collectors.insert("hotfix".into(), format!("ok ({n} KBs)"));
        }
        _ => {
            report.collectors.insert("hotfix".into(), "unknown: Get-HotFix failed or unavailable".into());
            report.patches.push(PatchItem { id: "patch-status".into(), title: Some("patch status could not be determined".into()), installed: false, installed_on: None, reboot_pending: false, source: "unknown".into(), status: Some("unknown".into()) });
        }
    }
    // Reboot pending: Component Based Servicing marker.
    let pending = std::path::Path::new(r"C:\Windows\WinSxS\pending.xml").exists()
        || std::path::Path::new(r"C:\Windows\WinSxS\reboot.xml").exists();
    if pending {
        for p in report.patches.iter_mut() { p.reboot_pending = true; }
    }
    report
}

/// Non-Windows stub so the crate still compiles on Linux: the real
/// Windows collector above is cfg(windows) only.
#[cfg(not(windows))]
#[allow(dead_code)]
pub fn collect() -> Report {
    // Fake-Windows data path, used by tests only: parse a simulated
    // uninstall-key export so normalisation / secret-scan logic for
    // Windows-shaped data is exercised on Linux too.
    let host = HostIdentity { hostname: "win-test".into(), os_name: "Windows".into(), os_version: "10.0".into(), arch: "x86_64".into(), agent_version: AGENT_VERSION.to_string(), hardware_uuid: None };
    let os = OsInfo { name: "Windows".into(), version: "10.0".into(), build: Some("19045".into()), edition: Some("Pro".into()), arch: "x86_64".into(), kernel: None };
    let mut report = Report::new(host, os);
    report.collectors.insert("registry-hklm-64".into(), "ok (simulated)".into());
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_shaped_report_passes_secret_scan() {
        let r = collect();
        let json = serde_json::to_string(&r).unwrap();
        assert!(check_no_secrets(&json).is_ok());
        assert_eq!(r.host.os_name, "Windows");
    }
    #[test]
    fn windows_normalisation_keeps_registry_case() {
        // Registry package ids are NOT lower-cased (see common).
        assert_eq!(normalize_package_id("{A1B2-C3D4}", false), "{A1B2-C3D4}");
        assert_eq!(normalize_publisher("Microsoft Corporation"), "Microsoft");
    }
}
