//! fleetinv-agent build script: embed the fleet CA certificate.
//!
//! The CA is generated per-server at first run, so there is no generic
//! CA to compile in. A per-fleet build embeds it:
//!
//!   FLEETINV_CA_PEM=/path/to/ca.pem cargo build --release -p fleetinv-agent
//!
//! The embedded PEM is baked into the binary via include_bytes!.
//! With no FLEETINV_CA_PEM set, the binary carries no CA and falls back
//! to reading <data_dir>/ca.pem at runtime (dev/test builds only).
//! The agent never trusts a server whose cert does not chain to the
//! embedded CA (or the fallback ca.pem) — there is no trust-on-first-use.
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dest = out_dir.join("embedded_ca.rs");
    match env::var("FLEETINV_CA_PEM") {
        Ok(path) => {
            println!("cargo:rerun-if-env-changed=FLEETINV_CA_PEM");
            println!("cargo:rerun-if-changed={path}");
            let pem = fs::read(&path)
                .unwrap_or_else(|e| panic!("FLEETINV_CA_PEM={path}: cannot read CA cert: {e}"));
            if !pem.starts_with(b"-----BEGIN CERTIFICATE-----") {
                panic!("FLEETINV_CA_PEM={path}: not a PEM certificate");
            }
            fs::write(out_dir.join("embedded_ca.pem"), &pem)
                .expect("write embedded_ca.pem");
            fs::write(
                &dest,
                "pub const EMBEDDED_CA_PEM: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/embedded_ca.pem\"));\n",
            )
            .expect("write embedded_ca.rs");
        }
        Err(_) => {
            println!("cargo:rerun-if-env-changed=FLEETINV_CA_PEM");
            fs::write(&dest, "pub const EMBEDDED_CA_PEM: &[u8] = &[];\n")
                .expect("write embedded_ca.rs");
        }
    }

    // Default server URL, baked in the same way: a per-fleet build needs
    // nothing external on the host — no URL to type, no config file.
    // FLEETINV_DEFAULT_SERVER_URL=https://fleetinv.example:8443 at build
    // time; --server-url / env / agent.conf still override it.
    println!("cargo:rerun-if-env-changed=FLEETINV_DEFAULT_SERVER_URL");
    let url = env::var("FLEETINV_DEFAULT_SERVER_URL").unwrap_or_default();
    if !url.is_empty() && !url.starts_with("https://") {
        panic!("FLEETINV_DEFAULT_SERVER_URL={url}: must be https:// — plaintext is not allowed");
    }
    fs::write(
        out_dir.join("embedded_url.rs"),
        format!("pub const EMBEDDED_SERVER_URL: &str = {url:?};\n"),
    )
    .expect("write embedded_url.rs");
}
