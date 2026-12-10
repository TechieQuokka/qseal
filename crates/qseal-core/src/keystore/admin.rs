//! Administrator keystore (`~/.qseal-admin`).
//!
//! ```text
//! ~/.qseal-admin/
//! ├── config.toml
//! ├── root/current/{secret.key, public.key}
//! ├── root/archive/<key-id>/{secret.key, public.key}
//! ├── customers/<name>.cert
//! └── revoked.list
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::encoding::FixedBytes;
use crate::error::{Error, Result};
use crate::identity::{KeyId, SecretKey, from_hex, to_hex};
use crate::keystore::{ensure_dir, read_optional, read_toml, write_atomic, write_toml};
use crate::pki::{Certificate, RevocationReason, RevokedEntry, validate_name};

/// Administrator settings.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AdminConfig {
    /// Organization name.
    pub org_name: String,
    /// Sequence number of the next exported bundle.
    pub sequence: u64,
    /// Hex Key ID of the organization key before the last rotation.
    pub previous_key_id: Option<String>,
}

/// One revocation record as stored in `revoked.list` (TOML).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevokedRecord {
    /// Customer identifier.
    pub name: String,
    /// Hex certificate serial.
    pub serial: String,
    /// Revocation time (Unix seconds).
    pub revoked_at: u64,
    /// Revocation reason.
    pub reason: String,
}

impl RevokedRecord {
    /// Convert to a bundle revocation entry.
    pub fn to_entry(&self) -> Result<RevokedEntry> {
        Ok(RevokedEntry {
            serial: FixedBytes::from_slice(&from_hex(&self.serial)?)?,
            revoked_at: self.revoked_at,
            reason: self.reason.parse()?,
        })
    }

    /// Build a record for `cert`.
    pub fn new(cert: &Certificate, now: u64, reason: RevocationReason) -> Self {
        Self {
            name: cert.subject().to_owned(),
            serial: to_hex(cert.tbs().serial.as_ref()),
            revoked_at: now,
            reason: reason.to_string(),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RevokedFile {
    #[serde(default)]
    revoked: Vec<RevokedRecord>,
}

/// Administrator keystore rooted at a directory.
pub struct AdminKeystore {
    root: PathBuf,
}

impl AdminKeystore {
    /// Open (without creating) a keystore at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// Whether organization keys exist.
    pub fn is_initialized(&self) -> bool {
        self.path("root/current/secret.key").exists()
    }

    /// Fail with a helpful message unless organization keys exist.
    pub fn ensure_initialized(&self) -> Result<()> {
        if self.is_initialized() {
            Ok(())
        } else {
            Err(Error::NotFound(
                "organization is not initialized; run 'qseal-admin init' first".into(),
            ))
        }
    }

    /// Create a fresh organization, wiping any previous state when `force` is set.
    pub fn initialize(&self, org_name: &str, secret: &SecretKey, force: bool) -> Result<()> {
        if self.is_initialized() {
            if !force {
                return Err(Error::AlreadyExists(
                    "organization keys already exist; use --force to overwrite".into(),
                ));
            }
            for dir in ["root", "customers"] {
                let p = self.path(dir);
                if p.exists() {
                    fs::remove_dir_all(&p).map_err(|e| Error::io(&p, e))?;
                }
            }
        }
        ensure_dir(&self.root)?;
        ensure_dir(&self.path("customers"))?;
        self.write_key_dir("root/current", secret)?;
        self.save_revoked(&[])?;
        self.save_config(&AdminConfig {
            org_name: org_name.to_owned(),
            sequence: 1,
            previous_key_id: None,
        })
    }

    fn write_key_dir(&self, rel: &str, secret: &SecretKey) -> Result<()> {
        write_atomic(
            &self.path(&format!("{rel}/secret.key")),
            &secret.to_bytes()?,
            true,
        )?;
        write_atomic(
            &self.path(&format!("{rel}/public.key")),
            &secret.public_key().to_bytes()?,
            false,
        )
    }

    fn read_secret(&self, rel: &str) -> Result<Option<SecretKey>> {
        read_optional(&self.path(&format!("{rel}/secret.key")))?
            .map(|b| SecretKey::from_bytes(&Zeroizing::new(b)))
            .transpose()
    }

    /// Load the current organization secret key.
    pub fn load_current(&self) -> Result<SecretKey> {
        self.ensure_initialized()?;
        self.read_secret("root/current")?
            .ok_or_else(|| Error::NotFound("organization key is missing".into()))
    }

    /// Load an archived organization secret key.
    pub fn load_archived(&self, id: &KeyId) -> Result<Option<SecretKey>> {
        self.read_secret(&format!("root/archive/{}", id.to_hex()))
    }

    /// Key IDs of all archived organization keys.
    pub fn archived_ids(&self) -> Result<Vec<KeyId>> {
        let dir = self.path("root/archive");
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::io(&dir, e)),
        };
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| Error::io(&dir, e))?;
            if let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|n| KeyId::from_hex(n).ok())
            {
                ids.push(id);
            }
        }
        ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        Ok(ids)
    }

    /// Archive the current key and install `next` as the current key.
    /// Returns the archived key ID.
    pub fn rotate(&self, next: &SecretKey) -> Result<KeyId> {
        let current = self.load_current()?;
        let old_id = current.public_key().key_id();
        self.write_key_dir(&format!("root/archive/{}", old_id.to_hex()), &current)?;
        self.write_key_dir("root/current", next)?;
        Ok(old_id)
    }

    /// Load settings.
    pub fn load_config(&self) -> Result<AdminConfig> {
        self.ensure_initialized()?;
        read_toml(&self.path("config.toml"))
    }

    /// Store settings.
    pub fn save_config(&self, config: &AdminConfig) -> Result<()> {
        write_toml(&self.path("config.toml"), config)
    }

    /// Increment the bundle sequence number.
    pub fn bump_sequence(&self) -> Result<u64> {
        let mut cfg = self.load_config()?;
        cfg.sequence += 1;
        self.save_config(&cfg)?;
        Ok(cfg.sequence)
    }

    fn cert_path(&self, name: &str) -> Result<PathBuf> {
        validate_name(name)?;
        Ok(self.path(&format!("customers/{name}.cert")))
    }

    /// Store a customer certificate.
    pub fn save_customer(&self, cert: &Certificate) -> Result<()> {
        write_atomic(
            &self.cert_path(cert.subject())?,
            cert.to_pem()?.as_bytes(),
            false,
        )
    }

    /// Load a customer certificate by name.
    pub fn load_customer(&self, name: &str) -> Result<Option<Certificate>> {
        read_optional(&self.cert_path(name)?)?
            .map(|b| Certificate::from_bytes(&b))
            .transpose()
    }

    /// Load all customer certificates, sorted by name.
    pub fn customers(&self) -> Result<Vec<Certificate>> {
        let dir = self.path("customers");
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::io(&dir, e)),
        };
        let mut certs = Vec::new();
        for entry in entries {
            let path = entry.map_err(|e| Error::io(&dir, e))?.path();
            if path.extension().is_some_and(|e| e == "cert") {
                let bytes = fs::read(&path).map_err(|e| Error::io(&path, e))?;
                certs.push(Certificate::from_bytes(&bytes)?);
            }
        }
        certs.sort_by(|a, b| a.subject().cmp(b.subject()));
        Ok(certs)
    }

    /// Load the revocation records.
    pub fn load_revoked(&self) -> Result<Vec<RevokedRecord>> {
        Ok(read_toml::<RevokedFile>(&self.path("revoked.list"))?.revoked)
    }

    /// Store the revocation records.
    pub fn save_revoked(&self, records: &[RevokedRecord]) -> Result<()> {
        write_toml(
            &self.path("revoked.list"),
            &RevokedFile {
                revoked: records.to_vec(),
            },
        )
    }

    /// Revocation records as bundle entries.
    pub fn revoked_entries(&self) -> Result<Vec<RevokedEntry>> {
        self.load_revoked()?
            .iter()
            .map(RevokedRecord::to_entry)
            .collect()
    }
}
