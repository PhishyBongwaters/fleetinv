//! Offline queue, encrypted at rest.
//!
//! Queue key: a random 256-bit key generated on first run and stored at
//! `<data_dir>/queue.key` with 0600 permissions (Unix) / restricted ACL
//! (Windows, documented in README). The key never leaves the host, is
//! never sent to the server, and is never stored in the inventory.
//! If the key is lost, queued reports are unrecoverable — that is
//! intentional: the queue holds only inventory data, so loss is safe,
//! and a new key is generated on next run.
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::aead::rand_core::RngCore;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub struct Queue {
    dir: PathBuf,
    key: [u8; 32],
}

impl Queue {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("queue");
        fs::create_dir_all(&dir).context("create queue dir")?;
        let key_path = data_dir.join("queue.key");
        let key: [u8; 32] = if key_path.exists() {
            let bytes = fs::read(&key_path).context("read queue key")?;
            bytes.try_into().map_err(|_| anyhow::anyhow!("queue.key is not 32 bytes"))?
        } else {
            let mut k = [0u8; 32];
            OsRng.fill_bytes(&mut k);
            fs::write(&key_path, k).context("write queue key")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
            }
            k
        };
        Ok(Self { dir, key })
    }

    pub fn enqueue(&self, plaintext: &[u8]) -> Result<PathBuf> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key));
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, plaintext)
            .map_err(|e| anyhow::anyhow!("encrypt queued report: {e}"))?;
        let name = format!("{}.json.enc", chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ"));
        let path = self.dir.join(name);
        let mut out = nonce_bytes.to_vec();
        out.extend_from_slice(&ciphertext);
        fs::write(&path, out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(path)
    }

    /// Oldest first. Returns (path, plaintext) for each queued report.
    pub fn list(&self) -> Result<Vec<(PathBuf, Vec<u8>)>> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key));
        let mut entries: Vec<PathBuf> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|e| e == "enc").unwrap_or(false))
            .collect();
        entries.sort();
        let mut out = Vec::new();
        for path in entries {
            let data = fs::read(&path)?;
            if data.len() < 12 { continue; }
            let (nonce_bytes, ct) = data.split_at(12);
            let nonce = Nonce::from_slice(nonce_bytes);
            match cipher.decrypt(nonce, ct) {
                Ok(pt) => out.push((path, pt)),
                Err(_) => {
                    // Corrupt / wrong-key entry: drop it, log, keep going.
                    crate::log::log_warn!(
                        "fleetinv-agent: dropping undecryptable queued report {}", path.display());
                    let _ = fs::remove_file(&path);
                }
            }
        }
        Ok(out)
    }

    pub fn remove(&self, path: &Path) -> Result<()> {
        fs::remove_file(path).context("remove sent queued report")
    }

    pub fn count(&self) -> usize {
        fs::read_dir(&self.dir).map(|d| d.count()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queue_roundtrip() {
        let dir = std::env::temp_dir().join(format!("fleetinv-qtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let q = Queue::open(&dir).unwrap();
        q.enqueue(b"hello inventory").unwrap();
        assert_eq!(q.count(), 1);
        let items = q.list().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].1, b"hello inventory");
        q.remove(&items[0].0).unwrap();
        assert_eq!(q.count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
