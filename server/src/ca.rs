//! Private internal CA, server cert and client cert issuance (rcgen 0.13).
//!
//! Cert lifecycle (v1, decided — spec gap #1):
//! - One private CA, generated on first run, stored at
//!   `<data_dir>/ca.pem` + `ca-key.pem` (0600, never in repo or DB).
//!   Back it up separately (see README / deploy/ca-backup.sh).
//!   CA lifetime 10 years, key usage keyCertSign + CRL sign only.
//! - Server cert from the same CA, SANs localhost / fleetinv / 127.0.0.1,
//!   2-year lifetime, rotated by deleting server-cert.pem and restarting.
//! - Client certs: 90 days, CN = enrolled hostname, ClientAuth only,
//!   issued only in exchange for a single-use enrollment token.
//! - Agents pin the CA (not the leaf) — leaf rotation does not break them.
//! - Revocation: issued certs are recorded in SQLite with SHA-256
//!   fingerprint + serial; `POST /api/v1/admin/certs/:fingerprint/revoke`
//!   marks a cert revoked and the report handler rejects it. There is
//!   no CRL file in v1 — the server-side blocklist is the revocation
//!   mechanism, and it is checked on every report.
use anyhow::{Context, Result};
use rcgen::{BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType};
use std::fs;
use std::path::Path;

pub struct Ca {
    pub cert_pem: String,
    pub key_pem: String,
}

fn write_0600(path: &Path, contents: &str) -> Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn dn(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn.push(DnType::OrganizationName, "fleetinv");
    dn
}

pub fn load_or_create_ca(dir: &Path) -> Result<Ca> {
    fs::create_dir_all(dir)?;
    let cert_path = dir.join("ca.pem");
    let key_path = dir.join("ca-key.pem");
    if cert_path.exists() && key_path.exists() {
        return Ok(Ca {
            cert_pem: fs::read_to_string(&cert_path)?,
            key_pem: fs::read_to_string(&key_path)?,
        });
    }
    let mut params = CertificateParams::new(vec![])?;
    params.distinguished_name = dn("fleetinv-ca");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::CrlSign];
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365 * 10);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    write_0600(&cert_path, &cert_pem)?;
    write_0600(&key_path, &key_pem)?;
    println!("fleetinv-server: generated new private CA at {}", cert_path.display());
    println!("fleetinv-server: BACK UP ca-key.pem separately — losing it means re-enrolling every host.");
    Ok(Ca { cert_pem, key_pem })
}

/// Reconstruct the CA certificate + key for signing.
fn issuer(ca: &Ca) -> Result<(Certificate, KeyPair)> {
    let key = KeyPair::from_pem(&ca.key_pem).context("parse CA key")?;
    let params = CertificateParams::from_ca_cert_pem(&ca.cert_pem)
        .context("load CA params")?;
    let cert = params.self_signed(&key).context("reconstruct CA certificate")?;
    Ok((cert, key))
}

/// Server cert, 2 years. Regenerated if missing.
pub fn load_or_create_server_cert(ca: &Ca, dir: &Path) -> Result<(String, String)> {
    let cert_path = dir.join("server-cert.pem");
    let key_path = dir.join("server-key.pem");
    if cert_path.exists() && key_path.exists() {
        return Ok((fs::read_to_string(&cert_path)?, fs::read_to_string(&key_path)?));
    }
    let mut params = CertificateParams::new(vec![
        "localhost".to_string(), "fleetinv".to_string(),
    ])?;
    params.distinguished_name = dn("fleetinv-server");
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".parse().unwrap()),
        SanType::DnsName("fleetinv".parse().unwrap()),
        SanType::IpAddress("127.0.0.1".parse().unwrap()),
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(730);
    let key = KeyPair::generate()?;
    let (ca_cert, ca_key) = issuer(ca)?;
    let cert = params.signed_by(&key, &ca_cert, &ca_key)?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    write_0600(&cert_path, &cert_pem)?;
    write_0600(&key_path, &key_pem)?;
    Ok((cert_pem, key_pem))
}

pub struct IssuedClientCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: String,
    pub serial_hex: String,
    pub expires_at: String,
}

/// Issue a 90-day client cert, CN = hostname.
pub fn issue_client_cert(ca: &Ca, hostname: &str) -> Result<IssuedClientCert> {
    let mut params = CertificateParams::new(vec![])?;
    params.distinguished_name = dn(hostname);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(90);
    let key = KeyPair::generate()?;
    let (ca_cert, ca_key) = issuer(ca)?;
    let cert = params.signed_by(&key, &ca_cert, &ca_key)?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let der = cert.der().to_vec();
    use sha2::Digest;
    let fingerprint_sha256 = hex::encode(sha2::Sha256::digest(&der));
    let serial_hex = {
        use x509_parser::prelude::*;
        let (_, x509) = X509Certificate::from_der(&der).map_err(|e| anyhow::anyhow!("parse issued cert: {e}"))?;
        x509.serial.to_string()
    };
    let expires_at = (chrono::Utc::now() + chrono::Duration::days(90)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    Ok(IssuedClientCert { cert_pem, key_pem, fingerprint_sha256, serial_hex, expires_at })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ca_and_client_cert_roundtrip() {
        let dir = std::env::temp_dir().join(format!("fleetinv-ca-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ca = load_or_create_ca(&dir).unwrap();
        assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
        let (sc, _sk) = load_or_create_server_cert(&ca, &dir).unwrap();
        assert!(sc.contains("BEGIN CERTIFICATE"));
        let client = issue_client_cert(&ca, "web01").unwrap();
        assert!(client.cert_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(client.fingerprint_sha256.len(), 64);
        // Second load reuses the same CA.
        let ca2 = load_or_create_ca(&dir).unwrap();
        assert_eq!(ca.cert_pem, ca2.cert_pem);
        let _ = fs::remove_dir_all(&dir);
    }
}
