//! Customer keystore (`~/.qseal`).
//!
//! ```text
//! ~/.qseal/
//! ├── config.toml
//! ├── identity/{secret.key, public.key}
//! ├── cert/self.cert
//! └── trust/{org.pub, archive/<key-id>.pub}
//! ```

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::identity::{KeyId, PublicKey, SecretKey};
use crate::keystore::{
    ensure_dir, read_optional, read_toml, remove_optional, write_atomic, write_toml,
};
use crate::pki::{Bundle, Certificate};

/// Customer settings.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct CustomerConfig {
    /// Customer identifier used in the registration request.
    pub name: Option<String>,
}

/// Customer keystore rooted at a directory.
pub struct CustomerKeystore {
    root: PathBuf,
}

impl CustomerKeystore {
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

    fn missing_identity() -> Error {
        Error::NotFound("no key pair found; run 'qseal keygen' first".into())
    }

    /// Whether a key pair exists.
    pub fn has_identity(&self) -> bool {
        self.path("identity/secret.key").exists()
    }

    /// Store a new key pair. Removes a certificate bound to the old key.
    pub fn save_identity(&self, secret: &SecretKey, force: bool) -> Result<()> {
        if self.has_identity() && !force {
            return Err(Error::AlreadyExists(
                "a key pair already exists; use --force to overwrite".into(),
            ));
        }
        ensure_dir(&self.root)?;
        write_atomic(&self.path("identity/secret.key"), &secret.to_bytes()?, true)?;
        write_atomic(
            &self.path("identity/public.key"),
            &secret.public_key().to_bytes()?,
            false,
        )?;
        remove_optional(&self.path("cert/self.cert"))
    }

    /// Load the secret key.
    pub fn load_secret(&self) -> Result<SecretKey> {
        let bytes = Zeroizing::new(
            read_optional(&self.path("identity/secret.key"))?.ok_or_else(Self::missing_identity)?,
        );
        SecretKey::from_bytes(&bytes)
    }

    /// Load settings.
    pub fn load_config(&self) -> Result<CustomerConfig> {
        read_toml(&self.path("config.toml"))
    }

    /// Store settings.
    pub fn save_config(&self, config: &CustomerConfig) -> Result<()> {
        write_toml(&self.path("config.toml"), config)
    }

    /// Store the customer's own certificate.
    pub fn save_certificate(&self, cert: &Certificate) -> Result<()> {
        write_atomic(
            &self.path("cert/self.cert"),
            cert.to_pem()?.as_bytes(),
            false,
        )
    }

    /// Load the customer's own certificate, if present.
    pub fn load_certificate(&self) -> Result<Option<Certificate>> {
        read_optional(&self.path("cert/self.cert"))?
            .map(|b| Certificate::from_bytes(&b))
            .transpose()
    }

    /// Store a verified organization bundle.
    pub fn save_bundle(&self, bundle: &Bundle) -> Result<()> {
        write_atomic(
            &self.path("trust/org.pub"),
            bundle.to_pem()?.as_bytes(),
            false,
        )
    }

    /// Load and verify the stored organization bundle, if present.
    pub fn load_bundle(&self) -> Result<Option<Bundle>> {
        read_optional(&self.path("trust/org.pub"))?
            .map(|b| Bundle::from_bytes(&b))
            .transpose()
    }

    /// Load the stored bundle or fail with a helpful message.
    pub fn require_bundle(&self) -> Result<Bundle> {
        self.load_bundle()?.ok_or_else(|| {
            Error::NotFound("no organization key; run 'qseal import org.pub' first".into())
        })
    }

    /// Keep a rotated organization public key for verifying older files.
    pub fn archive_org_key(&self, key: &PublicKey) -> Result<()> {
        let path = self.path(&format!("trust/archive/{}.pub", key.key_id().to_hex()));
        write_atomic(&path, &key.to_bytes()?, false)
    }

    /// Load an archived organization public key.
    pub fn load_archived_org_key(&self, id: &KeyId) -> Result<Option<PublicKey>> {
        read_optional(&self.path(&format!("trust/archive/{}.pub", id.to_hex())))?
            .map(|b| PublicKey::from_bytes(&b))
            .transpose()
    }
}
