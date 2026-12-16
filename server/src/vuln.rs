//! The CVE module: NVD lookup for the software fleetinv already tracks.
//!
//! Off unless `FLEETINV_CVE_ENABLED=1`; while off, nothing here runs and
//! the server is exactly the visibility-only v1. While on, a background
//! task maps installed packages to CPE names through curated mappings
//! (seed file + admin overrides in `vuln_mappings`), asks NVD which CVEs
//! name that exact CPE version, and stores findings with evidence.
//!
//! The grading rules come from the 2026-12-16 offline spike against the
//! live fleet; they are what keeps the output honest:
//! - A CVE whose NVD criteria carry no version range (version `*`) is
//!   `unknown`, never counted as exposure. Without this, Firefox 162
//!   "has" a CVSS 10.0 CVE from 2007.
//! - A range match on a distro-rebuilt package is `possible`, not
//!   `confirmed`: Debian backports fixes without changing the upstream
//!   version, so "upstream in range" is not "vulnerable". Vendor
//!   packages (`direct`) grade `confirmed`.
//! - Findings group by product + fixed version in every view: 481 raw
//!   findings were about 26 upgrade actions.
//! - The distro revision of a pending patch is remembered, so applying
//!   a backported fix resolves the finding instead of flagging forever.
//! - Zero candidates from NVD is not "clean": a mapping is validated
//!   against the CPE dictionary when an admin adds it, because a wrong
//!   CPE name also returns zero.
//!
//! Ingest never waits on NVD. A report only sets a dirty flag; the sync
//! task drains it, rate-limited, and staleness is shown, not hidden.

use crate::{err, require_admin, AppState};
use anyhow::Result;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

const SEED_JSON: &str = include_str!("vuln_seed.json");
const NVD_CVES: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const NVD_CPES: &str = "https://services.nvd.nist.gov/rest/json/cpes/2.0";

/// Module settings, from the environment. The API key is never logged
/// and never returned by any endpoint; `summary` reports only whether
/// one is set.
#[derive(Clone)]
pub struct VulnConfig {
    pub enabled: bool,
    pub api_key: Option<String>,
    /// Hours before a cached NVD answer is re-fetched, which is also
    /// how new CVEs for unchanged packages get picked up.
    pub refresh_hours: i64,
}

impl VulnConfig {
    /// Pause between NVD requests. NVD allows 5 requests per 30 s
    /// without a key and 50 with one; stay under both.
    fn pace(&self) -> std::time::Duration {
        if self.api_key.is_some() {
            std::time::Duration::from_millis(700)
        } else {
            std::time::Duration::from_millis(6500)
        }
    }
}

/// Shared sync state: ingest and the sync endpoint set `dirty`, the
/// background task drains it. `running` keeps two syncs from overlapping.
#[derive(Default)]
pub struct VulnRuntime {
    pub dirty: AtomicBool,
    pub running: AtomicBool,
}

// ---- mappings -----------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Mapping {
    pub id: i64,
    pub label: String,
    pub match_source: Option<String>,
    pub match_package_id: Option<String>,
    pub match_name_exact: Option<String>,
    pub match_name_prefix: Option<String>,
    pub cpe: String, // vendor:product
    pub version_rule: String,
    pub direct: bool,
    pub min_cve_year: Option<i64>,
    pub origin: String,
    pub enabled: bool,
    pub cpe_validated_at: Option<String>,
}

impl Mapping {
    fn matches(&self, source: &str, package_id: &str, name_raw: &str) -> bool {
        if let Some(pid) = &self.match_package_id {
            return pid == package_id
                && self.match_source.as_deref().is_none_or(|s| s == source);
        }
        if let Some(exact) = &self.match_name_exact {
            return name_raw == exact;
        }
        if let Some(prefix) = &self.match_name_prefix {
            return name_raw.starts_with(prefix.as_str());
        }
        false
    }

    fn cpe_name(&self, upstream_version: &str) -> String {
        format!("cpe:2.3:a:{}:{}:*:*:*:*:*:*:*", self.cpe, upstream_version)
    }
}

#[derive(Deserialize)]
struct SeedFile {
    entries: Vec<SeedEntry>,
}

#[derive(Deserialize)]
struct SeedEntry {
    label: String,
    cpe: String,
    version_rule: String,
    #[serde(default)]
    direct: bool,
    match_source: Option<String>,
    match_package_id: Option<String>,
    match_name_exact: Option<String>,
    match_name_prefix: Option<String>,
    min_cve_year: Option<i64>,
}

/// Bring `vuln_mappings` in line with the seed file. Seed rows track the
/// file across upgrades; a row an admin disabled stays disabled, and a
/// label an admin claimed (origin `admin`) is never overwritten.
pub fn sync_seed(conn: &Connection) -> Result<usize> {
    let seed: SeedFile = serde_json::from_str(SEED_JSON)?;
    let now = fleetinv_common::utc_now();
    for e in &seed.entries {
        conn.execute(
            "INSERT INTO vuln_mappings
               (label, match_source, match_package_id, match_name_exact,
                match_name_prefix, cpe, version_rule, direct, min_cve_year,
                origin, enabled, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'seed',1,?10,?10)
             ON CONFLICT(label) DO UPDATE SET
               match_source = excluded.match_source,
               match_package_id = excluded.match_package_id,
               match_name_exact = excluded.match_name_exact,
               match_name_prefix = excluded.match_name_prefix,
               cpe = excluded.cpe,
               version_rule = excluded.version_rule,
               direct = excluded.direct,
               min_cve_year = excluded.min_cve_year,
               updated_at = excluded.updated_at
             WHERE vuln_mappings.origin = 'seed'",
            params![
                e.label, e.match_source, e.match_package_id, e.match_name_exact,
                e.match_name_prefix, e.cpe, e.version_rule, e.direct as i64,
                e.min_cve_year, now
            ],
        )?;
    }
    Ok(seed.entries.len())
}

pub fn load_mappings(conn: &Connection) -> Result<Vec<Mapping>> {
    let mut stmt = conn.prepare(
        "SELECT id, label, match_source, match_package_id, match_name_exact,
                match_name_prefix, cpe, version_rule, direct, min_cve_year,
                origin, enabled, cpe_validated_at
         FROM vuln_mappings ORDER BY label",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(Mapping {
            id: r.get(0)?,
            label: r.get(1)?,
            match_source: r.get(2)?,
            match_package_id: r.get(3)?,
            match_name_exact: r.get(4)?,
            match_name_prefix: r.get(5)?,
            cpe: r.get(6)?,
            version_rule: r.get(7)?,
            direct: r.get::<_, i64>(8)? != 0,
            min_cve_year: r.get(9)?,
            origin: r.get(10)?,
            enabled: r.get::<_, i64>(11)? != 0,
            cpe_validated_at: r.get(12)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

// ---- versions -----------------------------------------------------------

/// Compare two version strings chunk by chunk: numeric chunks compare
/// numerically, letter chunks lexically, a missing chunk is zero. This
/// orders `10.0p1` < `10.6`, `1.9.16p2` < `1.9.17`, `26.00` < `26.03`
/// and Debian revisions `deb13u2` < `deb13u5`. It is not dpkg's full
/// algorithm (no `~` handling); it only has to order upstream versions
/// against NVD range bounds and distro revisions against each other.
pub fn vcmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn chunks(v: &str) -> Vec<(bool, String)> {
        let mut out: Vec<(bool, String)> = Vec::new();
        let mut boundary = true;
        for c in v.chars() {
            if !c.is_ascii_alphanumeric() {
                boundary = true;
                continue;
            }
            let digit = c.is_ascii_digit();
            match out.last_mut() {
                Some((d, s)) if *d == digit && !boundary => s.push(c),
                _ => out.push((digit, c.to_string())),
            }
            boundary = false;
        }
        out
    }
    let (ca, cb) = (chunks(a), chunks(b));
    for i in 0..ca.len().max(cb.len()) {
        let zero = (true, "0".to_string());
        let x = ca.get(i).unwrap_or(&zero);
        let y = cb.get(i).unwrap_or(&zero);
        let ord = if x.0 && y.0 {
            let (xn, yn) = (x.1.trim_start_matches('0'), y.1.trim_start_matches('0'));
            xn.len().cmp(&yn.len()).then_with(|| xn.cmp(yn))
        } else if x.0 != y.0 {
            // A letter chunk sorts after a numeric one at the same spot
            // (`1.0p1` is past `1.0`), a missing chunk counts as zero.
            if x.0 { Ordering::Less } else { Ordering::Greater }
        } else {
            x.1.cmp(&y.1)
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// The upstream version inside a Debian package version: drop the epoch,
/// the `-revision`, and repack suffixes. `2.12.7+dfsg+really2.9.14-2`
/// is upstream 2.9.14 (the `+really` form names what is really inside),
/// `3.5.7-1+deb13u2` is 3.5.7, `21.0.13+9-1` is 21.0.13.
pub fn debian_upstream(version: &str) -> String {
    let v = version.split_once(':').map_or(version, |(_, rest)| rest);
    let v = v.rsplit_once('-').map_or(v, |(head, _)| head);
    if let Some((_, real)) = v.split_once("+really") {
        return real.to_string();
    }
    let v = v.split('+').next().unwrap_or(v);
    v.trim_end_matches("~exp").to_string()
}

/// Extract the first `x.y[.z]` from a display name. Some Windows
/// packages keep the real version only there (.NET Runtime's registry
/// version field is an unrelated build number).
pub fn version_from_name(name: &str) -> Option<String> {
    let bytes: Vec<char> = name.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut dots = 0;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == '.') {
                if bytes[i] == '.' {
                    dots += 1;
                }
                i += 1;
            }
            let cand: String = bytes[start..i].iter().collect();
            let cand = cand.trim_end_matches('.');
            if dots >= 1 && cand.split('.').all(|p| !p.is_empty()) {
                return Some(cand.to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

/// The version NVD should be asked about for one installed row, or
/// `None` when the row carries no usable version.
fn upstream_version(mapping: &Mapping, name_raw: &str, version: Option<&str>) -> Option<String> {
    let v = match mapping.version_rule.as_str() {
        "name" => version_from_name(name_raw)?,
        "debian" => debian_upstream(version?),
        _ => version?.trim().to_string(),
    };
    let v = v.trim().trim_end_matches(" (ESR)").trim().to_string();
    // A version with whitespace or a colon cannot be a CPE component;
    // asking NVD anyway would 400 on every sync and record a failure
    // that is really bad inventory data.
    let usable = !v.is_empty()
        && v.chars().all(|c| !c.is_whitespace() && c != ':');
    usable.then_some(v)
}

// ---- targets ------------------------------------------------------------

/// One installed product instance to check: a host, the mapping that
/// claimed it, and the versions that matter. Multi-arch duplicates
/// (amd64 + i386 rows for one package) collapse to one target.
#[derive(Debug, Clone)]
pub struct Target {
    pub host_id: i64,
    pub mapping_id: i64,
    pub label: String,
    pub package_id: String,
    pub source: String,
    pub installed_version: String,
    pub upstream_version: String,
    pub cpe_name: String,
    pub direct: bool,
    pub min_cve_year: Option<i64>,
    /// A pending patch exists for this package on this host, and the
    /// version it offers when the patch title names one.
    pub pending_patch: bool,
    pub pending_version: Option<String>,
}

pub fn resolve_targets(conn: &Connection, mappings: &[Mapping]) -> Result<Vec<Target>> {
    let enabled: Vec<&Mapping> = mappings.iter().filter(|m| m.enabled).collect();
    // Pending patches by (host, package): the title is
    // "<package> <version> available" for apt-sourced rows.
    let mut pending: HashMap<(i64, String), Option<String>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT host_id, patch_id, title FROM patches WHERE status = 'pending'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
        })?;
        for row in rows {
            let (host_id, patch_id, title) = row?;
            let offered = title.as_deref().and_then(|t| {
                let rest = t.strip_prefix(&patch_id)?.trim_start();
                rest.split_whitespace().next().map(|v| v.to_string())
            });
            pending.insert((host_id, patch_id), offered);
        }
    }
    let mut stmt = conn.prepare(
        "SELECT h.id, h.hostname, s.name_raw, s.package_id, s.version, s.source
         FROM software s JOIN hosts h ON h.id = s.host_id
         ORDER BY h.hostname, s.package_id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut seen: HashSet<(i64, i64, String, String)> = HashSet::new();
    let mut targets = Vec::new();
    for row in rows {
        let (host_id, _hostname, name_raw, package_id, version, source) = row?;
        for m in &enabled {
            if !m.matches(&source, &package_id, &name_raw) {
                continue;
            }
            let Some(upstream) = upstream_version(m, &name_raw, version.as_deref()) else {
                continue;
            };
            let installed = version.clone().unwrap_or_else(|| upstream.clone());
            let key = (host_id, m.id, upstream.clone(), installed.clone());
            if !seen.insert(key) {
                continue;
            }
            let pending_version = pending.get(&(host_id, package_id.clone())).cloned();
            targets.push(Target {
                host_id,
                mapping_id: m.id,
                label: m.label.clone(),
                package_id: package_id.clone(),
                source: source.clone(),
                installed_version: installed,
                cpe_name: m.cpe_name(&upstream),
                upstream_version: upstream,
                direct: m.direct,
                min_cve_year: m.min_cve_year,
                pending_patch: pending_version.is_some(),
                pending_version: pending_version.flatten(),
            });
        }
    }
    Ok(targets)
}

// ---- NVD evaluation -----------------------------------------------------

/// One graded CVE for one target, with the evidence that graded it.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub cve_id: String,
    pub state: &'static str, // confirmed | possible | unknown
    pub cvss: Option<f64>,
    pub severity: Option<String>,
    pub fixed_version: Option<String>,
    pub criteria: String,
    pub published: Option<String>,
}

fn cvss_of(cve: &serde_json::Value) -> (Option<f64>, Option<String>) {
    let metrics = &cve["metrics"];
    for key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(list) = metrics[key].as_array() {
            let pick = list.iter()
                .find(|m| m["type"] == "Primary")
                .or_else(|| list.first());
            if let Some(m) = pick {
                let score = m["cvssData"]["baseScore"].as_f64();
                let severity = m["cvssData"]["baseSeverity"].as_str()
                    .or_else(|| m["baseSeverity"].as_str())
                    .map(|s| s.to_string());
                if score.is_some() {
                    return (score, severity);
                }
            }
        }
    }
    (None, None)
}

/// Grade every CVE in one NVD response against one target. The response
/// is candidates only: `cpeName` also returns CVEs where the product is
/// a `vulnerable=false` context node, so the configurations are
/// evaluated here, not trusted from the query.
pub fn evaluate(target: &Target, response: &serde_json::Value) -> Vec<Candidate> {
    use std::cmp::Ordering;
    let vendor_product = target.cpe_name.split(':').collect::<Vec<_>>()[3..5].join(":");
    let version = target.upstream_version.as_str();
    let mut out = Vec::new();
    let Some(vulns) = response["vulnerabilities"].as_array() else {
        return out;
    };
    for item in vulns {
        let cve = &item["cve"];
        let Some(cve_id) = cve["id"].as_str() else { continue };
        let published = cve["published"].as_str().map(|s| s.to_string());
        if let (Some(min_year), Some(pub_date)) = (target.min_cve_year, &published) {
            if pub_date.get(..4).and_then(|y| y.parse::<i64>().ok())
                .is_some_and(|y| y < min_year)
            {
                continue;
            }
        }
        let mut bounded: Option<(String, Option<String>)> = None; // criteria, fixed
        let mut unbounded: Option<String> = None;
        let configs = cve["configurations"].as_array().cloned().unwrap_or_default();
        for config in &configs {
            let nodes = config["nodes"].as_array().cloned().unwrap_or_default();
            for node in &nodes {
                let matches = node["cpeMatch"].as_array().cloned().unwrap_or_default();
                for m in &matches {
                    if m["vulnerable"] != true {
                        continue;
                    }
                    let Some(criteria) = m["criteria"].as_str() else { continue };
                    let parts: Vec<&str> = criteria.split(':').collect();
                    if parts.len() < 6 || format!("{}:{}", parts[3], parts[4]) != vendor_product {
                        continue;
                    }
                    let crit_version = parts[5];
                    let start_inc = m["versionStartIncluding"].as_str();
                    let start_exc = m["versionStartExcluding"].as_str();
                    let end_inc = m["versionEndIncluding"].as_str();
                    let end_exc = m["versionEndExcluding"].as_str();
                    let has_range = start_inc.is_some() || start_exc.is_some()
                        || end_inc.is_some() || end_exc.is_some();
                    if crit_version == "*" && !has_range {
                        unbounded = Some(criteria.to_string());
                        continue;
                    }
                    if crit_version != "*" && crit_version != "-" && crit_version != version {
                        continue;
                    }
                    let in_range = start_inc.is_none_or(|v| vcmp(version, v) != Ordering::Less)
                        && start_exc.is_none_or(|v| vcmp(version, v) == Ordering::Greater)
                        && end_inc.is_none_or(|v| vcmp(version, v) != Ordering::Greater)
                        && end_exc.is_none_or(|v| vcmp(version, v) == Ordering::Less);
                    if in_range {
                        // The fixed version is the exclusive end, or the
                        // exact criteria version when there is no range.
                        let fixed = end_exc.map(|v| v.to_string());
                        bounded = Some((criteria.to_string(), fixed));
                    }
                }
            }
        }
        let (cvss, severity) = cvss_of(cve);
        if let Some((criteria, fixed_version)) = bounded {
            out.push(Candidate {
                cve_id: cve_id.to_string(),
                state: if target.direct { "confirmed" } else { "possible" },
                cvss,
                severity,
                fixed_version,
                criteria,
                published,
            });
        } else if let Some(criteria) = unbounded {
            out.push(Candidate {
                cve_id: cve_id.to_string(),
                state: "unknown",
                cvss,
                severity,
                fixed_version: None,
                criteria,
                published,
            });
        }
    }
    out
}

/// Write one sync's findings. `evaluated` holds the (host, mapping,
/// upstream) triples whose NVD answer was actually obtained; a finding
/// resolves only when its triple was evaluated and the CVE no longer
/// grades, so a failed fetch never "fixes" anything. A `possible`
/// finding whose remembered pending distro revision has been reached
/// resolves as a backported fix and does not re-open at that revision.
pub fn apply_findings(
    conn: &Connection,
    targets: &[Target],
    candidates: &HashMap<(i64, i64, String), Vec<Candidate>>,
    evaluated: &HashSet<(i64, i64, String)>,
) -> Result<(usize, usize)> {
    let now = fleetinv_common::utc_now();
    let mut open = 0usize;
    let mut resolved = 0usize;
    // Backport memory: pending revision already offered for a finding.
    let mut offered: HashMap<(i64, i64, String, String), String> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT host_id, mapping_id, cve_id, upstream_version, pending_version_seen
             FROM vuln_findings WHERE pending_version_seen IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, String>(4)?))
        })?;
        for row in rows {
            let (h, m, cve, up, seen) = row?;
            offered.insert((h, m, cve, up), seen);
        }
    }
    let mut still_open: HashSet<(i64, i64, String, String)> = HashSet::new();
    for target in targets {
        let key = (target.host_id, target.mapping_id, target.upstream_version.clone());
        if !evaluated.contains(&key) {
            continue;
        }
        let Some(cands) = candidates.get(&key) else { continue };
        for cand in cands {
            let fkey = (target.host_id, target.mapping_id,
                        cand.cve_id.clone(), target.upstream_version.clone());
            // The pending revision was applied: the installed package is
            // at or past what was offered, same upstream version. That
            // is a backported fix; do not re-open.
            if cand.state == "possible" {
                if let Some(seen) = offered.get(&fkey) {
                    if vcmp(&target.installed_version, seen) != std::cmp::Ordering::Less {
                        continue;
                    }
                }
            }
            still_open.insert(fkey);
            conn.execute(
                "INSERT INTO vuln_findings
                   (host_id, mapping_id, label, package_id, source,
                    installed_version, upstream_version, cve_id, state, cvss,
                    severity, fixed_version, criteria, published,
                    pending_patch, pending_version_seen, first_seen, last_seen)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?17)
                 ON CONFLICT(host_id, mapping_id, cve_id, upstream_version)
                 DO UPDATE SET
                   label = excluded.label,
                   package_id = excluded.package_id,
                   source = excluded.source,
                   installed_version = excluded.installed_version,
                   state = excluded.state,
                   cvss = excluded.cvss,
                   severity = excluded.severity,
                   fixed_version = excluded.fixed_version,
                   criteria = excluded.criteria,
                   published = excluded.published,
                   pending_patch = excluded.pending_patch,
                   pending_version_seen = COALESCE(excluded.pending_version_seen,
                                                   vuln_findings.pending_version_seen),
                   last_seen = excluded.last_seen,
                   resolved_at = NULL,
                   resolved_reason = NULL",
                params![
                    target.host_id, target.mapping_id, target.label,
                    target.package_id, target.source, target.installed_version,
                    target.upstream_version, cand.cve_id, cand.state, cand.cvss,
                    cand.severity, cand.fixed_version, cand.criteria,
                    cand.published, target.pending_patch as i64,
                    target.pending_version, now
                ],
            )?;
            open += 1;
        }
    }
    // Resolve what was evaluated and no longer grades.
    let mut stmt = conn.prepare(
        "SELECT id, host_id, mapping_id, cve_id, upstream_version, state,
                pending_version_seen
         FROM vuln_findings WHERE resolved_at IS NULL",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?, r.get::<_, String>(4)?,
            r.get::<_, String>(5)?, r.get::<_, Option<String>>(6)?))
    })?;
    let live_targets: HashSet<(i64, i64, String)> = targets.iter()
        .map(|t| (t.host_id, t.mapping_id, t.upstream_version.clone()))
        .collect();
    let mut to_resolve: Vec<(i64, String)> = Vec::new();
    for row in rows {
        let (id, host_id, mapping_id, cve_id, upstream, state, seen) = row?;
        if still_open.contains(&(host_id, mapping_id, cve_id, upstream.clone())) {
            continue;
        }
        let triple = (host_id, mapping_id, upstream);
        let reason = if !live_targets.contains(&triple) {
            // The package left the inventory, its version moved, or the
            // mapping was disabled. That is known state, not a failed
            // fetch, so the finding resolves.
            "package no longer installed at this version"
        } else if !evaluated.contains(&triple) {
            continue; // NVD answer not obtained; never resolve on a guess
        } else if state == "possible" && seen.is_some() {
            "pending distro revision applied (backported fix)"
        } else {
            "no longer matches installed version"
        };
        to_resolve.push((id, reason.to_string()));
    }
    drop(stmt);
    for (id, reason) in to_resolve {
        conn.execute(
            "UPDATE vuln_findings SET resolved_at = ?1, resolved_reason = ?2 WHERE id = ?3",
            params![now, reason, id],
        )?;
        resolved += 1;
    }
    Ok((open, resolved))
}

// ---- sync ---------------------------------------------------------------

fn set_state(conn: &Connection, key: &str, value: &str) {
    let _ = conn.execute(
        "INSERT INTO vuln_sync_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    );
}

fn get_state(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM vuln_sync_state WHERE key = ?1",
                   params![key], |r| r.get(0)).optional().ok().flatten()
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("fleetinv-server/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(60))
        .build()?)
}

async fn nvd_get(
    client: &reqwest::Client,
    config: &VulnConfig,
    url: &str,
    query: &[(&str, &str)],
) -> Result<serde_json::Value> {
    let mut req = client.get(url).query(query);
    if let Some(key) = &config.api_key {
        req = req.header("apiKey", key);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("NVD answered {status}");
    }
    Ok(resp.json().await?)
}

/// One sync: resolve targets, fetch the NVD answers that are missing or
/// stale (paced), evaluate, store. A fetch failure leaves that CPE's
/// findings untouched and is recorded in `last_error`; it never fails
/// the server or the ingest path.
pub async fn run_sync(state: AppState) {
    if state.vuln_runtime.running.swap(true, Ordering::SeqCst) {
        return;
    }
    let result = sync_once(&state).await;
    state.vuln_runtime.running.store(false, Ordering::SeqCst);
    match result {
        Ok((targets, fetched, open, resolved)) => {
            println!(
                "fleetinv-server: CVE sync done: {targets} targets, \
                 {fetched} NVD fetches, {open} open findings, {resolved} resolved"
            );
        }
        Err(e) => {
            eprintln!("fleetinv-server: CVE sync failed: {e}");
            if let Ok(conn) = state.db.conn() {
                set_state(&conn, "last_error", &format!("{} {e}", fleetinv_common::utc_now()));
            }
        }
    }
}

async fn sync_once(state: &AppState) -> Result<(usize, usize, usize, usize)> {
    let config = &state.vuln;
    let (targets, stale) = {
        let conn = state.db.conn()?;
        sync_seed(&conn)?;
        let mappings = load_mappings(&conn)?;
        let targets = resolve_targets(&conn, &mappings)?;
        let cutoff = (chrono::Utc::now() - chrono::Duration::hours(config.refresh_hours.max(1)))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut stale: Vec<String> = Vec::new();
        let mut wanted: Vec<String> = targets.iter().map(|t| t.cpe_name.clone()).collect();
        wanted.sort();
        wanted.dedup();
        for cpe in wanted {
            let fetched_at: Option<String> = conn.query_row(
                "SELECT fetched_at FROM vuln_cache WHERE cpe_name = ?1",
                params![cpe], |r| r.get(0)).optional()?;
            if fetched_at.is_none_or(|at| at < cutoff) {
                stale.push(cpe);
            }
        }
        (targets, stale)
    };
    let client = http_client()?;
    let mut fetched = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for (i, cpe) in stale.iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(config.pace()).await;
        }
        match nvd_get(&client, config, NVD_CVES,
                      &[("cpeName", cpe), ("resultsPerPage", "2000")]).await {
            Ok(body) => {
                let conn = state.db.conn()?;
                conn.execute(
                    "INSERT INTO vuln_cache (cpe_name, response_json, fetched_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(cpe_name) DO UPDATE SET
                       response_json = excluded.response_json,
                       fetched_at = excluded.fetched_at",
                    params![cpe, body.to_string(), fleetinv_common::utc_now()],
                )?;
                fetched += 1;
            }
            Err(e) => failures.push(format!("{cpe}: {e}")),
        }
    }
    let (open, resolved) = {
        let conn = state.db.conn()?;
        let mut candidates: HashMap<(i64, i64, String), Vec<Candidate>> = HashMap::new();
        let mut evaluated: HashSet<(i64, i64, String)> = HashSet::new();
        let mut cache: HashMap<String, Option<serde_json::Value>> = HashMap::new();
        for target in &targets {
            let body = cache.entry(target.cpe_name.clone()).or_insert_with(|| {
                conn.query_row(
                    "SELECT response_json FROM vuln_cache WHERE cpe_name = ?1",
                    params![target.cpe_name], |r| r.get::<_, String>(0))
                    .optional().ok().flatten()
                    .and_then(|s| serde_json::from_str(&s).ok())
            });
            if let Some(body) = body {
                let key = (target.host_id, target.mapping_id, target.upstream_version.clone());
                candidates.insert(key.clone(), evaluate(target, body));
                evaluated.insert(key);
            }
        }
        let counts = apply_findings(&conn, &targets, &candidates, &evaluated)?;
        set_state(&conn, "last_sync", &fleetinv_common::utc_now());
        if failures.is_empty() {
            set_state(&conn, "last_error", "");
        } else {
            set_state(&conn, "last_error", &format!(
                "{} {} of {} NVD fetches failed (first: {})",
                fleetinv_common::utc_now(), failures.len(), stale.len(), failures[0]));
        }
        counts
    };
    Ok((targets.len(), fetched, open, resolved))
}

/// Background loop: sync at startup, when ingest marks the fleet dirty,
/// and on the refresh cadence so new CVEs land on unchanged packages.
pub fn start_sync_task(state: AppState) {
    if !state.vuln.enabled {
        println!("fleetinv-server: CVE module off (set FLEETINV_CVE_ENABLED=1 to enable)");
        return;
    }
    println!(
        "fleetinv-server: CVE module on (NVD key {}, refresh {}h)",
        if state.vuln.api_key.is_some() { "set" } else { "not set, keyless pacing" },
        state.vuln.refresh_hours
    );
    state.vuln_runtime.dirty.store(true, Ordering::SeqCst);
    tokio::spawn(async move {
        let mut last_run: Option<std::time::Instant> = None;
        loop {
            let due = state.vuln_runtime.dirty.swap(false, Ordering::SeqCst)
                || last_run.is_none_or(|t| {
                    t.elapsed() >= std::time::Duration::from_secs(
                        (state.vuln.refresh_hours.max(1) as u64) * 3600)
                });
            if due {
                run_sync(state.clone()).await;
                last_run = Some(std::time::Instant::now());
            }
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });
}

// ---- REST ---------------------------------------------------------------
// Admin-session only, like every other read. The future MCP shim gets a
// read-only service token when it exists; no new auth surface before then.

fn disabled(state: &AppState) -> Option<Response> {
    (!state.vuln.enabled)
        .then(|| err(StatusCode::NOT_FOUND, "CVE module is disabled (FLEETINV_CVE_ENABLED)"))
}

fn db_err(e: impl std::fmt::Display) -> Response {
    err(StatusCode::INTERNAL_SERVER_ERROR, &format!("could not read the database: {e}"))
}

pub async fn summary(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    if !state.vuln.enabled {
        return Json(serde_json::json!({ "enabled": false })).into_response();
    }
    let conn = match state.db.conn() { Ok(c) => c, Err(e) => return db_err(e) };
    let mut by_state: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_severity: BTreeMap<String, i64> = BTreeMap::new();
    let rows = (|| -> Result<Vec<(String, Option<String>, i64)>> {
        let mut stmt = conn.prepare(
            "SELECT state, severity, COUNT(*) FROM vuln_findings
             WHERE resolved_at IS NULL GROUP BY state, severity")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?))
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    })();
    match rows {
        Ok(rows) => {
            for (state_name, severity, n) in rows {
                *by_state.entry(state_name.clone()).or_default() += n;
                if state_name != "unknown" {
                    *by_severity.entry(severity.unwrap_or_else(|| "NONE".into())).or_default() += n;
                }
            }
        }
        Err(e) => return db_err(e),
    }
    let scalar = |sql: &str| -> Result<i64> {
        Ok(conn.query_row(sql, [], |r| r.get(0))?)
    };
    let (hosts_affected, mappings_enabled, cached_cpes) = match (|| -> Result<(i64, i64, i64)> {
        Ok((
            scalar("SELECT COUNT(DISTINCT host_id) FROM vuln_findings
                    WHERE resolved_at IS NULL AND state != 'unknown'")?,
            scalar("SELECT COUNT(*) FROM vuln_mappings WHERE enabled = 1")?,
            scalar("SELECT COUNT(*) FROM vuln_cache")?,
        ))
    })() {
        Ok(v) => v,
        Err(e) => return db_err(e),
    };
    Json(serde_json::json!({
        "enabled": true,
        "api_key_set": state.vuln.api_key.is_some(),
        "refresh_hours": state.vuln.refresh_hours,
        "sync_running": state.vuln_runtime.running.load(Ordering::SeqCst),
        "last_sync": get_state(&conn, "last_sync"),
        "last_error": get_state(&conn, "last_error").filter(|s| !s.is_empty()),
        "findings_by_state": by_state,
        "findings_by_severity": by_severity,
        "hosts_affected": hosts_affected,
        "mappings_enabled": mappings_enabled,
        "cached_cpes": cached_cpes,
    })).into_response()
}

/// Findings grouped by product + fixed version: one row per upgrade
/// action, not one per CVE. `unknown` rows are excluded unless asked
/// for with `?state=unknown`; they are never part of the exposure count.
pub async fn groups(
    State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    if let Some(r) = disabled(&state) { return r; }
    let state_filter = q.get("state").cloned();
    if let Some(s) = &state_filter {
        if !["confirmed", "possible", "unknown"].contains(&s.as_str()) {
            return err(StatusCode::BAD_REQUEST, "state must be confirmed, possible or unknown");
        }
    }
    let conn = match state.db.conn() { Ok(c) => c, Err(e) => return db_err(e) };
    let rows = (|| -> Result<Vec<serde_json::Value>> {
        let mut stmt = conn.prepare(
            "SELECT f.label, f.upstream_version, f.fixed_version, f.state,
                    COUNT(DISTINCT f.cve_id) AS cves, MAX(f.cvss) AS max_cvss,
                    GROUP_CONCAT(DISTINCT h.hostname) AS hosts,
                    MAX(f.pending_patch) AS pending,
                    MIN(f.first_seen) AS first_seen
             FROM vuln_findings f JOIN hosts h ON h.id = f.host_id
             WHERE f.resolved_at IS NULL
               AND (?1 IS NOT NULL AND f.state = ?1 OR ?1 IS NULL AND f.state != 'unknown')
             GROUP BY f.label, f.upstream_version, f.fixed_version, f.state
             ORDER BY max_cvss DESC, cves DESC")?;
        let rows = stmt.query_map(params![state_filter], |r| {
            Ok(serde_json::json!({
                "label": r.get::<_, String>(0)?,
                "installed_version": r.get::<_, String>(1)?,
                "fixed_version": r.get::<_, Option<String>>(2)?,
                "state": r.get::<_, String>(3)?,
                "cve_count": r.get::<_, i64>(4)?,
                "max_cvss": r.get::<_, Option<f64>>(5)?,
                "hosts": r.get::<_, Option<String>>(6)?
                    .map(|s| s.split(',').map(|h| h.to_string()).collect::<Vec<_>>())
                    .unwrap_or_default(),
                "pending_patch": r.get::<_, i64>(7)? != 0,
                "first_seen": r.get::<_, String>(8)?,
            }))
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    })();
    match rows {
        Ok(rows) => Json(serde_json::json!({ "groups": rows })).into_response(),
        Err(e) => db_err(e),
    }
}

fn finding_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "hostname": r.get::<_, String>(0)?,
        "label": r.get::<_, String>(1)?,
        "package_id": r.get::<_, String>(2)?,
        "source": r.get::<_, String>(3)?,
        "installed_version": r.get::<_, String>(4)?,
        "upstream_version": r.get::<_, String>(5)?,
        "cve_id": r.get::<_, String>(6)?,
        "state": r.get::<_, String>(7)?,
        "cvss": r.get::<_, Option<f64>>(8)?,
        "severity": r.get::<_, Option<String>>(9)?,
        "fixed_version": r.get::<_, Option<String>>(10)?,
        "criteria": r.get::<_, String>(11)?,
        "published": r.get::<_, Option<String>>(12)?,
        "pending_patch": r.get::<_, i64>(13)? != 0,
        "first_seen": r.get::<_, String>(14)?,
        "last_seen": r.get::<_, String>(15)?,
    }))
}

const FINDING_COLS: &str =
    "h.hostname, f.label, f.package_id, f.source, f.installed_version,
     f.upstream_version, f.cve_id, f.state, f.cvss, f.severity,
     f.fixed_version, f.criteria, f.published, f.pending_patch,
     f.first_seen, f.last_seen";

pub async fn host_vulns(
    State(state): State<AppState>, headers: HeaderMap, Path(hostname): Path<String>,
) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    if let Some(r) = disabled(&state) { return r; }
    let conn = match state.db.conn() { Ok(c) => c, Err(e) => return db_err(e) };
    let exists: Option<i64> = match conn.query_row(
        "SELECT id FROM hosts WHERE hostname = ?1", params![hostname], |r| r.get(0))
        .optional() {
        Ok(v) => v,
        Err(e) => return db_err(e),
    };
    if exists.is_none() {
        return err(StatusCode::NOT_FOUND, "host not found");
    }
    let rows = (|| -> Result<Vec<serde_json::Value>> {
        let mut stmt = conn.prepare(&format!(
            "SELECT {FINDING_COLS} FROM vuln_findings f
             JOIN hosts h ON h.id = f.host_id
             WHERE h.hostname = ?1 AND f.resolved_at IS NULL
             ORDER BY f.state = 'unknown', f.cvss DESC, f.label, f.cve_id"))?;
        let rows = stmt.query_map(params![hostname], finding_json)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    })();
    match rows {
        Ok(rows) => Json(serde_json::json!({
            "hostname": hostname, "findings": rows,
            "last_sync": get_state(&conn, "last_sync"),
        })).into_response(),
        Err(e) => db_err(e),
    }
}

pub async fn cve_hosts(
    State(state): State<AppState>, headers: HeaderMap, Path(cve_id): Path<String>,
) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    if let Some(r) = disabled(&state) { return r; }
    let cve_id = cve_id.to_uppercase();
    let conn = match state.db.conn() { Ok(c) => c, Err(e) => return db_err(e) };
    let rows = (|| -> Result<Vec<serde_json::Value>> {
        let mut stmt = conn.prepare(&format!(
            "SELECT {FINDING_COLS} FROM vuln_findings f
             JOIN hosts h ON h.id = f.host_id
             WHERE f.cve_id = ?1 AND f.resolved_at IS NULL
             ORDER BY h.hostname, f.label"))?;
        let rows = stmt.query_map(params![cve_id], finding_json)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    })();
    match rows {
        Ok(rows) => Json(serde_json::json!({ "cve_id": cve_id, "findings": rows })).into_response(),
        Err(e) => db_err(e),
    }
}

/// How much of the fleet the mappings actually cover, and the biggest
/// unmapped products — the curation queue. Library packages are counted
/// separately: they are most of the rows and rarely the exposure.
pub async fn coverage(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    if let Some(r) = disabled(&state) { return r; }
    let conn = match state.db.conn() { Ok(c) => c, Err(e) => return db_err(e) };
    let mappings = match load_mappings(&conn) { Ok(m) => m, Err(e) => return db_err(e) };
    let targets = match resolve_targets(&conn, &mappings) { Ok(t) => t, Err(e) => return db_err(e) };
    let mapped_labels: HashSet<&str> = targets.iter().map(|t| t.label.as_str()).collect();
    let result = (|| -> Result<serde_json::Value> {
        let total_rows: i64 = conn.query_row("SELECT COUNT(*) FROM software", [], |r| r.get(0))?;
        let mut stmt = conn.prepare(
            "SELECT s.package_id, s.source, COUNT(DISTINCT s.host_id) AS hosts, COUNT(*) AS rows
             FROM software s GROUP BY s.package_id, s.source
             ORDER BY hosts DESC, rows DESC")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
        })?;
        let enabled: Vec<&Mapping> = mappings.iter().filter(|m| m.enabled).collect();
        let claimed: HashSet<(&str, &str)> = targets.iter()
            .map(|t| (t.package_id.as_str(), t.source.as_str())).collect();
        let mut unmapped: Vec<serde_json::Value> = Vec::new();
        let mut unmapped_libs = 0i64;
        for row in rows {
            let (package_id, source, hosts, n) = row?;
            if claimed.contains(&(package_id.as_str(), source.as_str())) {
                continue;
            }
            if package_id.starts_with("lib") {
                unmapped_libs += 1;
                continue;
            }
            if unmapped.len() < 50 {
                unmapped.push(serde_json::json!({
                    "package_id": package_id, "source": source,
                    "hosts": hosts, "rows": n,
                }));
            }
        }
        Ok(serde_json::json!({
            "software_rows": total_rows,
            "mapped_targets": targets.len(),
            "mappings_total": mappings.len(),
            "mappings_enabled": enabled.len(),
            "mappings_matching": mapped_labels.len(),
            "unmapped_library_packages": unmapped_libs,
            "top_unmapped": unmapped,
        }))
    })();
    match result {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_err(e),
    }
}

pub async fn list_mappings(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&state, &headers).await { return r; }
    if let Some(r) = disabled(&state) { return r; }
    let conn = match state.db.conn() { Ok(c) => c, Err(e) => return db_err(e) };
    match load_mappings(&conn) {
        Ok(mappings) => {
            let rows: Vec<serde_json::Value> = mappings.iter().map(|m| serde_json::json!({
                "id": m.id, "label": m.label,
                "match_source": m.match_source,
                "match_package_id": m.match_package_id,
                "match_name_exact": m.match_name_exact,
                "match_name_prefix": m.match_name_prefix,
                "cpe": m.cpe, "version_rule": m.version_rule,
                "direct": m.direct, "min_cve_year": m.min_cve_year,
                "origin": m.origin, "enabled": m.enabled,
                "cpe_validated_at": m.cpe_validated_at,
            })).collect();
            Json(serde_json::json!({ "mappings": rows })).into_response()
        }
        Err(e) => db_err(e),
    }
}

#[derive(Deserialize)]
pub struct MappingReq {
    label: String,
    cpe: String,
    #[serde(default = "default_rule")]
    version_rule: String,
    #[serde(default)]
    direct: bool,
    match_source: Option<String>,
    match_package_id: Option<String>,
    match_name_exact: Option<String>,
    match_name_prefix: Option<String>,
    min_cve_year: Option<i64>,
    /// Skip CPE-dictionary validation (offline install, dictionary
    /// unreachable). The mapping is stored unvalidated and says so.
    #[serde(default)]
    force: bool,
}
fn default_rule() -> String { "raw".to_string() }

/// Add or replace an admin mapping. The CPE name is checked against the
/// NVD CPE dictionary first: a wrong vendor:product returns zero CVEs
/// forever and looks exactly like "clean", so it is rejected here
/// instead of discovered never.
pub async fn upsert_mapping(
    State(state): State<AppState>, headers: HeaderMap, Json(req): Json<MappingReq>,
) -> Response {
    let user = match require_admin(&state, &headers).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Some(r) = disabled(&state) { return r; }
    let label = req.label.trim().to_string();
    let cpe = req.cpe.trim().to_lowercase();
    if label.is_empty() || label.len() > 100 {
        return err(StatusCode::BAD_REQUEST, "label is required (max 100 chars)");
    }
    let cpe_ok = cpe.split_once(':').is_some_and(|(v, p)| {
        !v.is_empty() && !p.is_empty()
            && cpe.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()
                || "._-+:".contains(c))
    });
    if !cpe_ok {
        return err(StatusCode::BAD_REQUEST, "cpe must be vendor:product, lowercase");
    }
    if !["debian", "raw", "name"].contains(&req.version_rule.as_str()) {
        return err(StatusCode::BAD_REQUEST, "version_rule must be debian, raw or name");
    }
    let matchers = [&req.match_package_id, &req.match_name_exact, &req.match_name_prefix]
        .iter().filter(|m| m.is_some()).count();
    if matchers != 1 {
        return err(StatusCode::BAD_REQUEST,
            "exactly one of match_package_id, match_name_exact, match_name_prefix is required");
    }
    let mut validated_at: Option<String> = None;
    if !req.force {
        let client = match http_client() { Ok(c) => c, Err(e) => return db_err(e) };
        let query = format!("cpe:2.3:a:{cpe}:*:*:*:*:*:*:*:*");
        match nvd_get(&client, &state.vuln, NVD_CPES,
                      &[("cpeMatchString", &query), ("resultsPerPage", "1")]).await {
            Ok(body) => {
                let total = body["totalResults"].as_i64().unwrap_or(0);
                if total == 0 {
                    return err(StatusCode::BAD_REQUEST, &format!(
                        "CPE {cpe} is not in the NVD dictionary; it would return zero CVEs forever"));
                }
                validated_at = Some(fleetinv_common::utc_now());
            }
            Err(e) => {
                return err(StatusCode::BAD_GATEWAY, &format!(
                    "could not validate CPE against the NVD dictionary: {e} (retry, or force=true to store unvalidated)"));
            }
        }
    }
    let now = fleetinv_common::utc_now();
    let conn = match state.db.conn() { Ok(c) => c, Err(e) => return db_err(e) };
    let written = conn.execute(
        "INSERT INTO vuln_mappings
           (label, match_source, match_package_id, match_name_exact,
            match_name_prefix, cpe, version_rule, direct, min_cve_year,
            origin, enabled, cpe_validated_at, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'admin',1,?10,?11,?11)
         ON CONFLICT(label) DO UPDATE SET
           match_source = excluded.match_source,
           match_package_id = excluded.match_package_id,
           match_name_exact = excluded.match_name_exact,
           match_name_prefix = excluded.match_name_prefix,
           cpe = excluded.cpe,
           version_rule = excluded.version_rule,
           direct = excluded.direct,
           min_cve_year = excluded.min_cve_year,
           origin = 'admin',
           enabled = 1,
           cpe_validated_at = excluded.cpe_validated_at,
           updated_at = excluded.updated_at",
        params![
            label, req.match_source, req.match_package_id, req.match_name_exact,
            req.match_name_prefix, cpe, req.version_rule, req.direct as i64,
            req.min_cve_year, validated_at, now
        ],
    );
    if let Err(e) = written {
        return db_err(e);
    }
    state.db.audit(&user, "vuln_mapping_upsert",
                   &format!("label={label} cpe={cpe} validated={}", validated_at.is_some()), None);
    state.vuln_runtime.dirty.store(true, Ordering::SeqCst);
    Json(serde_json::json!({
        "status": "ok", "label": label, "cpe": cpe,
        "cpe_validated_at": validated_at,
    })).into_response()
}

pub async fn set_mapping_enabled(
    State(state): State<AppState>, headers: HeaderMap,
    Path(id): Path<i64>, Query(q): Query<HashMap<String, String>>,
) -> Response {
    let user = match require_admin(&state, &headers).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Some(r) = disabled(&state) { return r; }
    let enabled = match q.get("enabled").map(|v| v.as_str()) {
        Some("1") | Some("true") => 1,
        Some("0") | Some("false") => 0,
        _ => return err(StatusCode::BAD_REQUEST, "enabled must be 1 or 0"),
    };
    let conn = match state.db.conn() { Ok(c) => c, Err(e) => return db_err(e) };
    match conn.execute(
        "UPDATE vuln_mappings SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
        params![enabled, fleetinv_common::utc_now(), id],
    ) {
        Ok(0) => err(StatusCode::NOT_FOUND, "mapping not found"),
        Ok(_) => {
            state.db.audit(&user, "vuln_mapping_enabled",
                           &format!("id={id} enabled={enabled}"), None);
            state.vuln_runtime.dirty.store(true, Ordering::SeqCst);
            Json(serde_json::json!({ "status": "ok", "id": id, "enabled": enabled == 1 }))
                .into_response()
        }
        Err(e) => db_err(e),
    }
}

/// Ask for a sync now. It runs in the background; the summary's
/// `sync_running` / `last_sync` say when it landed.
pub async fn trigger_sync(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match require_admin(&state, &headers).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Some(r) = disabled(&state) { return r; }
    state.db.audit(&user, "vuln_sync_triggered", "", None);
    if state.vuln_runtime.running.load(Ordering::SeqCst) {
        return (StatusCode::ACCEPTED,
                Json(serde_json::json!({ "status": "already running" }))).into_response();
    }
    let bg = state.clone();
    tokio::spawn(async move { run_sync(bg).await });
    (StatusCode::ACCEPTED, Json(serde_json::json!({ "status": "started" }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn version_compare_orders_the_spike_cases() {
        assert_eq!(vcmp("10.0p1", "10.6"), Ordering::Less);
        assert_eq!(vcmp("1.9.16p2", "1.9.17"), Ordering::Less);
        assert_eq!(vcmp("26.00", "26.03"), Ordering::Less);
        assert_eq!(vcmp("8.0.13", "8.0.34"), Ordering::Less);
        assert_eq!(vcmp("3.5.7", "3.5.7"), Ordering::Equal);
        assert_eq!(vcmp("2.41", "2.41.0"), Ordering::Equal);
        assert_eq!(vcmp("1.9.16p2-3+deb13u2", "1.9.16p2-3+deb13u5"), Ordering::Less);
        assert_eq!(vcmp("162.0", "115.0"), Ordering::Greater);
    }

    #[test]
    fn debian_upstream_strips_epoch_revision_and_repack() {
        assert_eq!(debian_upstream("3.5.7-1+deb13u2"), "3.5.7");
        assert_eq!(debian_upstream("2.12.7+dfsg+really2.9.14-2"), "2.9.14");
        assert_eq!(debian_upstream("1:2.41-12+deb13u5"), "2.41");
        assert_eq!(debian_upstream("21.0.13+9-1"), "21.0.13");
        assert_eq!(debian_upstream("1.3.1.dfsg-3"), "1.3.1.dfsg");
    }

    #[test]
    fn version_comes_from_the_name_when_the_field_lies() {
        assert_eq!(
            version_from_name("Microsoft .NET Runtime - 8.0.13 (x64)").as_deref(),
            Some("8.0.13"));
        assert_eq!(version_from_name("7-Zip 26.00 (x64)").as_deref(), Some("26.00"));
    }

    fn target(direct: bool) -> Target {
        Target {
            host_id: 1, mapping_id: 1,
            label: "7-Zip".into(), package_id: "7-zip".into(),
            source: "registry-hklm-64".into(),
            installed_version: "26.00".into(), upstream_version: "26.00".into(),
            cpe_name: "cpe:2.3:a:7-zip:7-zip:26.00:*:*:*:*:*:*:*".into(),
            direct, min_cve_year: None, pending_patch: false, pending_version: None,
        }
    }

    fn nvd(cve_id: &str, criteria: &str, range: serde_json::Value) -> serde_json::Value {
        let mut m = serde_json::json!({ "vulnerable": true, "criteria": criteria });
        m.as_object_mut().unwrap().extend(range.as_object().unwrap().clone());
        serde_json::json!({ "vulnerabilities": [{ "cve": {
            "id": cve_id, "published": "2026-01-01T00:00:00.000",
            "metrics": { "cvssMetricV31": [{ "type": "Primary",
                "cvssData": { "baseScore": 8.8, "baseSeverity": "HIGH" } }] },
            "configurations": [{ "nodes": [{ "cpeMatch": [m] }] }],
        }}]})
    }

    #[test]
    fn bounded_range_grades_by_directness() {
        let body = nvd("CVE-2026-1", "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*",
                       serde_json::json!({ "versionEndExcluding": "26.03" }));
        let c = evaluate(&target(true), &body);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].state, "confirmed");
        assert_eq!(c[0].fixed_version.as_deref(), Some("26.03"));
        assert_eq!(evaluate(&target(false), &body)[0].state, "possible");
    }

    #[test]
    fn unbounded_criteria_are_unknown_never_exposure() {
        // The Firefox trap: version * with no range, ancient CVE.
        let body = nvd("CVE-2007-2176", "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*",
                       serde_json::json!({}));
        let c = evaluate(&target(true), &body);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].state, "unknown");
        assert_eq!(c[0].fixed_version, None);
    }

    #[test]
    fn out_of_range_and_context_nodes_do_not_grade() {
        let fixed = nvd("CVE-2026-2", "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*",
                        serde_json::json!({ "versionEndExcluding": "25.00" }));
        assert!(evaluate(&target(true), &fixed).is_empty());
        let mut context = nvd("CVE-2026-3", "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*",
                              serde_json::json!({ "versionEndExcluding": "26.03" }));
        context["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]
            ["cpeMatch"][0]["vulnerable"] = serde_json::json!(false);
        assert!(evaluate(&target(true), &context).is_empty());
    }

    #[test]
    fn seed_loads_and_admin_rows_survive_reseed() {
        let db = crate::db::open(std::path::Path::new(":memory:")).unwrap();
        let conn = db.conn().unwrap();
        assert_eq!(sync_seed(&conn).unwrap(), 59);
        conn.execute(
            "UPDATE vuln_mappings SET enabled = 0 WHERE label = 'OpenSSL'", []).unwrap();
        conn.execute(
            "UPDATE vuln_mappings SET origin = 'admin', cpe = 'openssl:openssl3'
             WHERE label = 'curl'", []).unwrap();
        sync_seed(&conn).unwrap();
        let mappings = load_mappings(&conn).unwrap();
        let openssl = mappings.iter().find(|m| m.label == "OpenSSL").unwrap();
        assert!(!openssl.enabled, "an admin disable must survive a reseed");
        let curl = mappings.iter().find(|m| m.label == "curl").unwrap();
        assert_eq!(curl.cpe, "openssl:openssl3", "an admin row is never overwritten");
    }

    #[test]
    fn backported_fix_resolves_and_stays_resolved() {
        let db = crate::db::open(std::path::Path::new(":memory:")).unwrap();
        let conn = db.conn().unwrap();
        conn.execute_batch(
            "INSERT INTO hosts (id, hostname, first_seen, last_seen)
             VALUES (1, 'debian', 't', 't');").unwrap();
        sync_seed(&conn).unwrap();
        let sudo_id: i64 = conn.query_row(
            "SELECT id FROM vuln_mappings WHERE label = 'sudo'", [], |r| r.get(0)).unwrap();
        let mut t = target(false);
        t.mapping_id = sudo_id;
        t.label = "sudo".into();
        t.package_id = "sudo".into();
        t.source = "dpkg".into();
        t.installed_version = "1.9.16p2-3+deb13u2".into();
        t.upstream_version = "1.9.16p2".into();
        t.cpe_name = "cpe:2.3:a:sudo_project:sudo:1.9.16p2:*:*:*:*:*:*:*".into();
        t.pending_patch = true;
        t.pending_version = Some("1.9.16p2-3+deb13u5".into());
        let cand = Candidate {
            cve_id: "CVE-2025-32462".into(), state: "possible",
            cvss: Some(8.8), severity: Some("HIGH".into()),
            fixed_version: Some("1.9.17".into()),
            criteria: "cpe:2.3:a:sudo_project:sudo:*:*:*:*:*:*:*:*".into(),
            published: Some("2025-06-30".into()),
        };
        let key = (1, sudo_id, "1.9.16p2".to_string());
        let mut candidates = HashMap::new();
        candidates.insert(key.clone(), vec![cand]);
        let evaluated: HashSet<_> = [key].into_iter().collect();
        let (open, _) = apply_findings(&conn, &[t.clone()], &candidates, &evaluated).unwrap();
        assert_eq!(open, 1);
        // The pending revision lands; upstream version unchanged.
        t.installed_version = "1.9.16p2-3+deb13u5".into();
        t.pending_patch = false;
        t.pending_version = None;
        let (open, resolved) =
            apply_findings(&conn, &[t.clone()], &candidates, &evaluated).unwrap();
        assert_eq!((open, resolved), (0, 1), "backport resolves the finding");
        let (open, resolved) =
            apply_findings(&conn, &[t], &candidates, &evaluated).unwrap();
        assert_eq!((open, resolved), (0, 0), "and it does not re-open");
        let reason: String = conn.query_row(
            "SELECT resolved_reason FROM vuln_findings", [], |r| r.get(0)).unwrap();
        assert!(reason.contains("backported"), "{reason}");
    }

    #[test]
    fn failed_fetch_never_resolves_findings() {
        let db = crate::db::open(std::path::Path::new(":memory:")).unwrap();
        let conn = db.conn().unwrap();
        conn.execute_batch(
            "INSERT INTO hosts (id, hostname, first_seen, last_seen)
             VALUES (1, 'god', 't', 't');").unwrap();
        sync_seed(&conn).unwrap();
        let t = target(true);
        let cand = Candidate {
            cve_id: "CVE-2026-1".into(), state: "confirmed",
            cvss: Some(8.8), severity: Some("HIGH".into()),
            fixed_version: Some("26.03".into()),
            criteria: "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*".into(),
            published: None,
        };
        let key = (1, t.mapping_id, "26.00".to_string());
        let mut candidates = HashMap::new();
        candidates.insert(key.clone(), vec![cand]);
        let evaluated: HashSet<_> = [key].into_iter().collect();
        apply_findings(&conn, &[t.clone()], &candidates, &evaluated).unwrap();
        // Next sync: NVD unreachable, nothing evaluated.
        let (open, resolved) =
            apply_findings(&conn, &[t], &HashMap::new(), &HashSet::new()).unwrap();
        assert_eq!((open, resolved), (0, 0));
        let still: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vuln_findings WHERE resolved_at IS NULL",
            [], |r| r.get(0)).unwrap();
        assert_eq!(still, 1);
    }
}
