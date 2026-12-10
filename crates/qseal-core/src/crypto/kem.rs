//! Hybrid key encapsulation: X25519 + ML-KEM-768 (FIPS 203).

use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, FromSeed, KeyExport, MlKem768,
    Seed, TryKeyInit,
};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::kdf::derive_kek;
use crate::error::{Error, Result};

/// X25519 key length.
pub const X25519_LEN: usize = 32;
/// ML-KEM-768 encapsulation key length.
pub const ML_KEM_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length.
pub const ML_KEM_CT_LEN: usize = 1088;
/// ML-KEM-768 seed length (d || z).
pub const ML_KEM_SEED_LEN: usize = 64;

/// Recipient-side secret keys for hybrid decapsulation.
pub struct KemSecretKey {
    x25519: StaticSecret,
    ml_kem: DecapsulationKey<MlKem768>,
}

impl KemSecretKey {
    /// Expand the secret key from its seeds.
    pub fn from_seeds(x25519_seed: &[u8; X25519_LEN], ml_kem_seed: &[u8; ML_KEM_SEED_LEN]) -> Self {
        let seed = Seed::from(*ml_kem_seed);
        let (dk, _ek) = MlKem768::from_seed(&seed);
        Self {
            x25519: StaticSecret::from(*x25519_seed),
            ml_kem: dk,
        }
    }

    /// Encoded X25519 public key.
    pub fn x25519_public(&self) -> [u8; X25519_LEN] {
        X25519Public::from(&self.x25519).to_bytes()
    }

    /// Encoded ML-KEM-768 encapsulation key.
    pub fn ml_kem_public(&self) -> [u8; ML_KEM_EK_LEN] {
        let mut out = [0u8; ML_KEM_EK_LEN];
        out.copy_from_slice(&self.ml_kem.encapsulation_key().to_bytes());
        out
    }

    /// Recover the key-encryption key for one recipient entry.
    pub fn decapsulate(
        &self,
        eph_pk: &[u8; X25519_LEN],
        ml_kem_ct: &[u8; ML_KEM_CT_LEN],
        recipient_id: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let ss_ec = self.x25519.diffie_hellman(&X25519Public::from(*eph_pk));
        if !ss_ec.was_contributory() {
            return Err(Error::InvalidKey("non-contributory X25519 key".into()));
        }
        let ss_pq = self
            .ml_kem
            .decapsulate_slice(ml_kem_ct)
            .map_err(|_| Error::InvalidFormat("ML-KEM ciphertext length".into()))?;
        let ss_pq: Zeroizing<[u8; 32]> = Zeroizing::new(ss_pq.into());
        derive_kek(ss_ec.as_bytes(), &ss_pq, eph_pk, ml_kem_ct, recipient_id)
    }
}

/// Sender-side ephemeral X25519 key, shared by all recipients of one file.
pub struct EphemeralKey {
    secret: StaticSecret,
    public: [u8; X25519_LEN],
}

impl EphemeralKey {
    /// Generate a fresh ephemeral key.
    pub fn generate() -> Self {
        let secret = StaticSecret::from(super::random_array::<X25519_LEN>());
        let public = X25519Public::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// Encoded ephemeral public key.
    pub const fn public(&self) -> &[u8; X25519_LEN] {
        &self.public
    }

    /// Encapsulate to one recipient, returning the ML-KEM ciphertext and the KEK.
    pub fn encapsulate(
        &self,
        recipient_x25519: &[u8; X25519_LEN],
        recipient_ml_kem: &[u8; ML_KEM_EK_LEN],
        recipient_id: &[u8; 16],
    ) -> Result<([u8; ML_KEM_CT_LEN], Zeroizing<[u8; 32]>)> {
        let ss_ec = self
            .secret
            .diffie_hellman(&X25519Public::from(*recipient_x25519));
        if !ss_ec.was_contributory() {
            return Err(Error::InvalidKey("non-contributory X25519 key".into()));
        }

        let ek = EncapsulationKey::<MlKem768>::new_from_slice(recipient_ml_kem)
            .map_err(|_| Error::InvalidKey("ML-KEM-768 encapsulation key".into()))?;
        let (ct, ss_pq) = ek.encapsulate_with_rng(&mut rand::rng());
        let ss_pq: Zeroizing<[u8; 32]> = Zeroizing::new(ss_pq.into());

        let mut ct_bytes = [0u8; ML_KEM_CT_LEN];
        ct_bytes.copy_from_slice(&ct);
        let kek = derive_kek(
            ss_ec.as_bytes(),
            &ss_pq,
            &self.public,
            &ct_bytes,
            recipient_id,
        )?;
        Ok((ct_bytes, kek))
    }
}

/// Check that an encoded ML-KEM-768 encapsulation key is well-formed.
pub fn validate_ml_kem_public(bytes: &[u8; ML_KEM_EK_LEN]) -> Result<()> {
    EncapsulationKey::<MlKem768>::new_from_slice(bytes)
        .map(|_| ())
        .map_err(|_| Error::InvalidKey("ML-KEM-768 encapsulation key".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_array;

    #[test]
    fn hybrid_round_trip() {
        let sk = KemSecretKey::from_seeds(&random_array(), &random_array());
        let id = [1u8; 16];
        let eph = EphemeralKey::generate();
        let (ct, kek_send) = eph
            .encapsulate(&sk.x25519_public(), &sk.ml_kem_public(), &id)
            .unwrap();
        let kek_recv = sk.decapsulate(eph.public(), &ct, &id).unwrap();
        assert_eq!(*kek_send, *kek_recv);
    }

    #[test]
    fn recipient_id_is_bound() {
        let sk = KemSecretKey::from_seeds(&random_array(), &random_array());
        let eph = EphemeralKey::generate();
        let (ct, kek_send) = eph
            .encapsulate(&sk.x25519_public(), &sk.ml_kem_public(), &[1u8; 16])
            .unwrap();
        let kek_recv = sk.decapsulate(eph.public(), &ct, &[2u8; 16]).unwrap();
        assert_ne!(*kek_send, *kek_recv);
    }

    #[test]
    fn seeds_are_deterministic() {
        let (a, b) = (random_array(), random_array());
        let k1 = KemSecretKey::from_seeds(&a, &b);
        let k2 = KemSecretKey::from_seeds(&a, &b);
        assert_eq!(k1.ml_kem_public(), k2.ml_kem_public());
        assert_eq!(k1.x25519_public(), k2.x25519_public());
    }
}
