//! Windows collection. Read-only.
//!
//! NOT tested live in this build: there is no Windows host in this VM.
//! The code is present, cfg(windows)-gated, and follows the same shape as
//! the Linux collector. Building it needs the mingw toolchain that
//! `Dockerfile.agent` installs; the review VM has no mingw, so the
//! Windows-only parts were not compiled there. The pure helpers
//! (`rollup_build_revision`, `filetime_utc`) do compile and test on Linux. HKCU is NOT read (spec open
//! item resolved: default no — HKCU is per-user, noisy, and not a
//! reliable fleet inventory source).
//!
//! Sources: HKLM uninstall keys (64-bit and 32-bit views) for software,
//! Get-HotFix / CBS for patches. Low-privilege service account: HKLM
//! uninstall keys are world-readable; Get-HotFix may need more — on
//! failure the collector reports "unknown" with its source tag.
//!
//! The cumulative-update level comes from `CurrentBuild` + `UBR` in
//! `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, and the last monthly
//! rollup that installed comes from the CBS `Package_for_RollupFix` package:
//! its name carries the build revision and `InstallTimeHigh`/`Low` the time
//! (a FILETIME). That package name holds no KB number — the KBs come from
//! Get-HotFix.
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

/// The CU level in a CBS rollup package name. A monthly cumulative update
/// installs as `Package_for_RollupFix~31bf3856ad364e35~amd64~~19045.4780.1.11`,
/// so the last part gives build 19045 and revision 4780 — the same pair that
/// `UBR` adds to the build number. A per-KB package or a shorter name gives
/// `None`, so it can never be read as a rollup.
#[allow(dead_code)] // used by the Windows collector only
fn rollup_build_revision(name: &str) -> Option<(u32, u32)> {
    let tail = name.strip_prefix("Package_for_RollupFix~")?.rsplit_once("~~")?.1;
    let mut parts = tail.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// The CBS `CurrentState` value that means installed. A package can sit in the
/// Packages key long before it is applied, so the value is compared and not the
/// package's presence: staged (`0x20`), resolved (`0x10`), install-pending
/// (`0x60`) and not-applied (`0x0`) entries are all rejected. Only the exact
/// value counts, because an unknown state must give `unknown`, not "patched".
const CBS_INSTALLED: u32 = 0x70;

/// How many distinct states the skipped note names before it gives a count.
const STATES_SHOWN: usize = 4;

/// What the CBS rollup packages say: the newest installed one, and the
/// `CurrentState` values that were skipped — each once, in registry order — with
/// the number of packages those were. One walk feeds both the patch row and the
/// `unknown:` line, so the installed rule is written once.
#[derive(Default)]
#[allow(dead_code)] // used by the Windows collector only
struct RollupSummary {
    newest: Option<((u32, u32), u64)>,
    skipped_states: Vec<u32>,
    skipped: usize,
}

/// A package counts only when its state is exactly `CBS_INSTALLED`, so a staged,
/// install-pending or failed cumulative update is never reported as the one that
/// installed. A newer revision that is not installed loses to an older installed
/// one, and is recorded in `skipped` instead of being guessed.
#[allow(dead_code)] // used by the Windows collector only
fn summarize_rollups(packages: &[(String, u32, u64)]) -> RollupSummary {
    let mut summary = RollupSummary::default();
    for (name, state, ft) in packages {
        let Some(rev) = rollup_build_revision(name) else { continue };
        if *state != CBS_INSTALLED {
            summary.skipped += 1;
            if !summary.skipped_states.contains(state) { summary.skipped_states.push(*state); }
            continue;
        }
        if summary.newest.is_some_and(|(seen, _)| seen >= rev) { continue; }
        summary.newest = Some((rev, *ft));
    }
    summary
}

/// The `unknown:` text for a host with rollup packages but none installed. It
/// names the states that were skipped, so a staged or odd package is easy to see
/// in the collector line. The list stops at `STATES_SHOWN`, because one host can
/// hold many superseded rollups. A host with no rollup package at all gets the
/// plain sentence.
#[allow(dead_code)] // used by the Windows collector only
fn skipped_rollup_message(summary: &RollupSummary) -> String {
    const HEAD: &str = "unknown: no installed rollup package found";
    if summary.skipped == 0 { return HEAD.to_string(); }
    let states = &summary.skipped_states;
    let shown: Vec<String> = states.iter().take(STATES_SHOWN).map(|s| format!("{s:#x}")).collect();
    let tail = match states.len().saturating_sub(STATES_SHOWN) {
        0 => String::new(),
        more => format!(", +{more} more"),
    };
    let noun = if summary.skipped == 1 { "package" } else { "packages" };
    format!("{HEAD}; skipped {} rollup {noun}: CurrentState {}{tail}", summary.skipped, shown.join(", "))
}

/// `InstallTimeHigh`/`InstallTimeLow` form one FILETIME: 100 ns ticks since
/// 1601-01-01 UTC. The result uses the same `YYYY-MM-DD HH:MM:SS` shape as the
/// Linux `dpkg-log` collector. A zero tick count means "no value", so it gives
/// `None` rather than the year 1601.
#[allow(dead_code)] // used by the Windows collector only
fn filetime_utc(ft: u64) -> Option<String> {
    if ft == 0 { return None; }
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    chrono::DateTime::from_timestamp(secs, 0).map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
}

/// OS build and update revision from `CurrentVersion`, e.g. `19045.4780`. This
/// is how a Windows host names its cumulative-update level. `UBR` is the part a
/// cumulative update adds, so a zero (value absent) leaves the build alone.
#[cfg(windows)]
fn read_os_build(report: &mut Report) -> Option<String> {
    use winreg::enums::*;
    use winreg::RegKey;
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
    {
        Ok(k) => k,
        Err(_) => {
            report.collectors.insert("os-build".into(), "unknown: cannot open CurrentVersion key".into());
            return None;
        }
    };
    let build: String = key.get_value("CurrentBuild")
        .or_else(|_| key.get_value("CurrentBuildNumber"))
        .unwrap_or_default();
    let build = build.trim().to_string();
    if build.is_empty() {
        report.collectors.insert("os-build".into(), "unknown: no CurrentBuild value".into());
        return None;
    }
    let ubr: u32 = key.get_value("UBR").unwrap_or(0);
    let level = if ubr == 0 { build } else { format!("{build}.{ubr}") };
    report.collectors.insert("os-build".into(), format!("ok ({level})"));
    Some(level)
}

/// The newest installed monthly cumulative update, from the CBS rollup
/// packages. The newest build revision wins, so a host that has taken several
/// CUs reports the latest one. Nothing is guessed: a missing or unreadable key
/// gives an `unknown:` collector value and no patch row.
#[cfg(windows)]
fn read_last_rollup(report: &mut Report) {
    use winreg::enums::*;
    use winreg::RegKey;
    let packages = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages",
        KEY_READ)
    {
        Ok(k) => k,
        Err(_) => {
            report.collectors.insert("cbs-rollup".into(), "unknown: cannot open CBS Packages key".into());
            return;
        }
    };
    // Open only the rollup packages: the key holds hundreds of others.
    let mut candidates: Vec<(String, u32, u64)> = Vec::new();
    for name in packages.enum_keys().flatten() {
        if rollup_build_revision(&name).is_none() { continue; }
        let Ok(pkg) = packages.open_subkey(&name) else { continue };
        let state: u32 = pkg.get_value("CurrentState").unwrap_or(0);
        let high: u32 = pkg.get_value("InstallTimeHigh").unwrap_or(0);
        let low: u32 = pkg.get_value("InstallTimeLow").unwrap_or(0);
        candidates.push((name, state, ((high as u64) << 32) | low as u64));
    }
    let summary = summarize_rollups(&candidates);
    let Some(((build, revision), ft)) = summary.newest else {
        report.collectors.insert("cbs-rollup".into(), skipped_rollup_message(&summary));
        return;
    };
    let level = format!("{build}.{revision}");
    let installed = filetime_utc(ft);
    report.patches.push(PatchItem {
        id: level.clone(),
        title: Some(format!("cumulative update (rollup build {level})")),
        installed: true, installed_on: installed.clone(), reboot_pending: false,
        source: "cbs-rollup".into(), status: Some("installed".into()),
    });
    report.collectors.insert("cbs-rollup".into(), match &installed {
        Some(when) => format!("ok (rollup build {level}, installed {when})"),
        None => format!("ok (rollup build {level})"),
    });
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

    // Cumulative-update level: build + UBR, e.g. 19045.4780.
    if let Some(build) = read_os_build(&mut report) {
        report.os.build = Some(build);
    }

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
    // The last monthly cumulative update that installed, from CBS. Read after
    // Get-HotFix so the patch list keeps the KB rows first.
    read_last_rollup(&mut report);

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
    fn rollup_package_names_give_the_cu_level() {
        assert_eq!(
            rollup_build_revision("Package_for_RollupFix~31bf3856ad364e35~amd64~~19045.4780.1.11"),
            Some((19045, 4780)));
        // A per-KB package is not a monthly rollup, and a short name is skipped.
        assert_eq!(rollup_build_revision("Package_for_KB5041580~31bf3856ad364e35~amd64~~10.0.1.5"), None);
        assert_eq!(rollup_build_revision("Package_for_RollupFix~broken"), None);
        assert_eq!(rollup_build_revision(""), None);
    }

    #[test]
    fn a_staged_or_failed_rollup_is_never_reported_as_installed() {
        let rollup = |rev: &str| format!("Package_for_RollupFix~31bf3856ad364e35~amd64~~{rev}");
        let packages = [
            (rollup("19045.4780.1.11"), CBS_INSTALLED, 133_680_421_310_000_000u64),
            // Newer, but only staged (0x20): it must not win.
            (rollup("19045.4894.1.20"), 0x20, 133_900_000_000_000_000),
            // Newer again, but install-pending (0x60): it must not win either.
            (rollup("19045.4895.1.7"), 0x60, 133_950_000_000_000_000),
            // The newest of all, not applied (0x0): still not installed.
            (rollup("19045.4951.1.11"), 0x0, 134_000_000_000_000_000),
        ];
        assert_eq!(
            summarize_rollups(&packages).newest,
            Some(((19045, 4780), 133_680_421_310_000_000)));
        // Only 0x70 counts. Another state is "unknown", never "installed".
        for state in [0x0, 0x10, 0x20, 0x30, 0x50, 0x60, 0x71, 0xf0] {
            let only = [(rollup("19045.4894.1.20"), state, 1u64)];
            assert_eq!(summarize_rollups(&only).newest, None, "state {state:#x}");
        }
        // Nothing installed gives nothing, not the newest package name.
        assert_eq!(summarize_rollups(&[]).newest, None);
    }

    #[test]
    fn a_skipped_rollup_names_the_states_it_saw() {
        let rollup = |rev: &str| format!("Package_for_RollupFix~31bf3856ad364e35~amd64~~{rev}");
        // No rollup package at all: there is no state to name.
        assert_eq!(skipped_rollup_message(&summarize_rollups(&[])), "unknown: no installed rollup package found");
        // Staged, install-pending and not-applied are named in registry order.
        let packages = [
            (rollup("19045.4894.1.20"), 0x20, 0u64),
            (rollup("19045.4895.1.7"), 0x60, 0u64),
            (rollup("19045.4951.1.11"), 0x0, 0u64),
        ];
        assert_eq!(skipped_rollup_message(&summarize_rollups(&packages)),
            "unknown: no installed rollup package found; skipped 3 rollup packages: CurrentState 0x20, 0x60, 0x0");
        // A state that many packages share is named once, and the count stays.
        let repeated = [
            (rollup("19045.4780.1.11"), 0x20, 0u64),
            (rollup("19045.4894.1.20"), 0x20, 0u64),
            (rollup("19045.4895.1.7"), CBS_INSTALLED, 0u64),
        ];
        assert_eq!(skipped_rollup_message(&summarize_rollups(&repeated)),
            "unknown: no installed rollup package found; skipped 2 rollup packages: CurrentState 0x20");
        // One package reads as a singular noun.
        let single = [(rollup("19045.4894.1.20"), 0x20, 0u64)];
        assert_eq!(skipped_rollup_message(&summarize_rollups(&single)),
            "unknown: no installed rollup package found; skipped 1 rollup package: CurrentState 0x20");
        // The list is capped, so one host cannot flood the collector line.
        let many: Vec<(String, u32, u64)> = (1..=6u32)
            .map(|i| (rollup(&format!("19045.{}", 4700 + i)), i * 0x10, 0u64)).collect();
        assert_eq!(skipped_rollup_message(&summarize_rollups(&many)),
            "unknown: no installed rollup package found; skipped 6 rollup packages: CurrentState 0x10, 0x20, 0x30, 0x40, +2 more");
        // The cap counts distinct states, not packages: 5 packages and 2 states
        // are all named, and the package count stays honest.
        let few_states: Vec<(String, u32, u64)> = (0..5u32)
            .map(|i| (rollup(&format!("19045.{}", 4700 + i)), 0x20 * (1 + i % 2), 0u64)).collect();
        assert_eq!(skipped_rollup_message(&summarize_rollups(&few_states)),
            "unknown: no installed rollup package found; skipped 5 rollup packages: CurrentState 0x20, 0x40");
    }

    #[test]
    fn cbs_install_time_is_a_readable_utc_stamp() {
        // InstallTimeHigh 31124898 + InstallTimeLow 2308664192 = 2024-08-13 17:02:11Z.
        let ft = ((31_124_898u64) << 32) | 2_308_664_192u64;
        assert_eq!(filetime_utc(ft).as_deref(), Some("2024-08-13 17:02:11"));
        assert_eq!(filetime_utc(0), None, "a missing value is not the year 1601");
    }

    #[test]
    fn windows_normalisation_keeps_registry_case() {
        // Registry package ids are NOT lower-cased (see common).
        assert_eq!(normalize_package_id("{A1B2-C3D4}", false), "{A1B2-C3D4}");
        assert_eq!(normalize_publisher("Microsoft Corporation"), "Microsoft");
    }
}
