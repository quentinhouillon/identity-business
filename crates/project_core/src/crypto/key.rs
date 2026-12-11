use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use ml_dsa::{
    Keypair as MlDsaKeypair, MlDsa65, Seed as MlDsaSeed, Signature as MlDsaSignature,
    Signer as MlDsaSigner, SigningKey as MlDsaSigningKey, Verifier as MlDsaVerifier,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::kem::Decapsulate;
use ml_kem::{
    B32, Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem768,
};
use rand::{TryRng, rngs::SysRng};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::crypto_error::CryptoError;

pub const PROTOCOL_NAME: &[u8] = b"LAIR-VAULT";
pub const PROTOCOL_VERSION: u8 = 2;

pub const KEY_SIZE: usize = 32;
pub const SALT_SIZE: usize = 32;
pub const ED25519_SIGNATURE_SIZE: usize = 64;
pub const ML_DSA_SEED_SIZE: usize = 32;
pub const ML_DSA_PUBLIC_SIZE: usize = 1952;
pub const ML_DSA_SIGNATURE_SIZE: usize = 3309;
pub const SIGNATURE_SIZE: usize = ED25519_SIGNATURE_SIZE + ML_DSA_SIGNATURE_SIZE;

// ML-KEM-768 (FIPS 203). The private key is stored as its 64-byte seed (d || z).
pub const MLKEM_SEED_SIZE: usize = 64;
pub const MLKEM_PUBLIC_SIZE: usize = 1184;
pub const MLKEM_CIPHERTEXT_SIZE: usize = 1088;

type MlKemEk = <MlKem768 as KemCore>::EncapsulationKey;
type MlKemDk = <MlKem768 as KemCore>::DecapsulationKey;

const ARGON2_MEMORY_KIB: u32 = 128 * 1024;
const ARGON2_ITERATIONS: u32 = 4;
const ARGON2_LANES: u32 = 2;

// Must match the bounds enforced by the server.
const KDF_MEMORY_KIB_RANGE: std::ops::RangeInclusive<u32> = (64 * 1024)..=(512 * 1024);
const KDF_ITERATIONS_RANGE: std::ops::RangeInclusive<u32> = 2..=10;
const KDF_LANES_RANGE: std::ops::RangeInclusive<u32> = 1..=4;

const ENC_KEY_INFO: &[u8] = b"LAIR-VAULT/enc/v1";
const AUTH_KEY_INFO: &[u8] = b"LAIR-VAULT/auth/v1";
const RECOVERY_ENC_KEY_INFO: &[u8] = b"LAIR-VAULT/recovery-enc/v1";
const RECOVERY_AUTH_KEY_INFO: &[u8] = b"LAIR-VAULT/recovery-auth/v1";

const HYBRID_WRAP_CONTEXT: &[u8] = b"LAIR-VAULT/x25519-mlkem768-vault-key-wrap/v2";
const HYBRID_SUITE_ID: u8 = 0x02;
const BINDING_CONTEXT: &[u8] = b"LAIR-VAULT/identity-binding/v2";
const FINGERPRINT_CONTEXT: &[u8] = b"LAIR-VAULT/fingerprint/v1";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn fill_random(buf: &mut [u8], error: CryptoError) -> Result<(), CryptoError> {
    SysRng.try_fill_bytes(buf).map_err(|_| error)
}

/// Length-prefixed encoding (u32 BE) to avoid ambiguous concatenation.
pub fn encode(parts: &[&[u8]]) -> Result<Vec<u8>, CryptoError> {
    let total: usize = parts.iter().map(|p| p.len() + 4).sum();
    let mut out = Vec::with_capacity(total);

    for part in parts {
        let len = u32::try_from(part.len()).map_err(|_| CryptoError::InvalidKey)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }

    Ok(out)
}

pub fn verify_signature(
    ed25519_public: &[u8; KEY_SIZE],
    ml_dsa_public: &[u8; ML_DSA_PUBLIC_SIZE],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if signature.len() != SIGNATURE_SIZE {
        return Err(CryptoError::InvalidSignature);
    }

    let vk = VerifyingKey::from_bytes(ed25519_public).map_err(|_| CryptoError::InvalidKey)?;
    let ed_signature = Signature::from_slice(&signature[..ED25519_SIGNATURE_SIZE])
        .map_err(|_| CryptoError::InvalidSignature)?;
    vk.verify_strict(message, &ed_signature)
        .map_err(|_| CryptoError::InvalidSignature)
        .and_then(|()| {
            let encoded_vk =
                ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa_public.as_slice())
                    .map_err(|_| CryptoError::InvalidKey)?;
            let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded_vk);
            let ml_signature =
                MlDsaSignature::<MlDsa65>::try_from(&signature[ED25519_SIGNATURE_SIZE..])
                    .map_err(|_| CryptoError::InvalidSignature)?;

            vk.verify(message, &ml_signature)
                .map_err(|_| CryptoError::InvalidSignature)
        })
}

fn to_b32(bytes: &[u8]) -> Result<B32, CryptoError> {
    B32::try_from(bytes).map_err(|_| CryptoError::InvalidKey)
}

// ---------------------------------------------------------------------------
// Password / recovery key derivation
// ---------------------------------------------------------------------------

/// Argon2id parameters received from /prelogin or selected at registration.
#[derive(Clone, Copy, Debug)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: ARGON2_MEMORY_KIB,
            iterations: ARGON2_ITERATIONS,
            lanes: ARGON2_LANES,
        }
    }
}

impl KdfParams {
    /// Server-provided parameters must never be trusted without validation.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if KDF_MEMORY_KIB_RANGE.contains(&self.memory_kib)
            && KDF_ITERATIONS_RANGE.contains(&self.iterations)
            && KDF_LANES_RANGE.contains(&self.lanes)
        {
            Ok(())
        } else {
            Err(CryptoError::KeyDerivationFailed)
        }
    }
}

/// `enc_key` never leaves the client; `auth_key` is sent to the server.
pub struct AccountKeys {
    pub enc_key: Zeroizing<[u8; KEY_SIZE]>,
    pub auth_key: Zeroizing<[u8; KEY_SIZE]>,
}

pub fn generate_salt() -> Result<[u8; SALT_SIZE], CryptoError> {
    let mut salt = [0u8; SALT_SIZE];
    fill_random(&mut salt, CryptoError::KeyGenerationFailed)?;
    Ok(salt)
}

fn derive_master_key(
    master_password: &[u8],
    salt: &[u8],
    kdf: KdfParams,
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    if salt.len() < SALT_SIZE {
        return Err(CryptoError::InvalidSalt);
    }

    kdf.validate()?;

    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.lanes, Some(KEY_SIZE))
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut master_key = Zeroizing::new([0u8; KEY_SIZE]);

    argon2
        .hash_password_into(master_password, salt, &mut *master_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(master_key)
}

fn derive_key_pair(
    prk: &[u8; KEY_SIZE],
    enc_info: &[u8],
    auth_info: &[u8],
) -> Result<AccountKeys, CryptoError> {
    let hkdf = Hkdf::<Sha256>::from_prk(&prk[..]).map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut enc_key = Zeroizing::new([0u8; KEY_SIZE]);
    let mut auth_key = Zeroizing::new([0u8; KEY_SIZE]);

    hkdf.expand(enc_info, &mut *enc_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    hkdf.expand(auth_info, &mut *auth_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(AccountKeys { enc_key, auth_key })
}

pub fn derive_account_keys(
    master_password: &[u8],
    salt: &[u8],
    kdf: KdfParams,
) -> Result<AccountKeys, CryptoError> {
    let master_key = derive_master_key(master_password, salt, kdf)?;
    derive_key_pair(&master_key, ENC_KEY_INFO, AUTH_KEY_INFO)
}

pub fn generate_recovery_key() -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    fill_random(&mut *key, CryptoError::KeyGenerationFailed)?;
    Ok(key)
}

/// No Argon2 needed: the recovery key is already 256 random bits.
pub fn derive_recovery_keys(recovery_key: &[u8; KEY_SIZE]) -> Result<AccountKeys, CryptoError> {
    derive_key_pair(recovery_key, RECOVERY_ENC_KEY_INFO, RECOVERY_AUTH_KEY_INFO)
}

pub fn generate_vault_key() -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    fill_random(&mut *key, CryptoError::KeyGenerationFailed)?;
    Ok(key)
}

// ---------------------------------------------------------------------------
// ML-KEM-768 helpers
// ---------------------------------------------------------------------------

/// Deterministic key generation from the 64-byte seed (d || z), FIPS 203 §7.1.
fn mlkem_keypair_from_seed(
    seed: &[u8; MLKEM_SEED_SIZE],
) -> Result<(MlKemDk, MlKemEk), CryptoError> {
    let d = to_b32(&seed[..32])?;
    let z = to_b32(&seed[32..])?;
    Ok(MlKem768::generate_deterministic(&d, &z))
}

/// Parses a peer encapsulation key and performs the FIPS 203 modulus check
/// (re-encoding must give back the exact same bytes).
fn parse_mlkem_public(bytes: &[u8; MLKEM_PUBLIC_SIZE]) -> Result<MlKemEk, CryptoError> {
    let encoded = Encoded::<MlKemEk>::try_from(&bytes[..]).map_err(|_| CryptoError::InvalidKey)?;
    let ek = MlKemEk::from_bytes(&encoded);

    if ek.as_bytes().as_slice() != &bytes[..] {
        return Err(CryptoError::InvalidKey);
    }

    Ok(ek)
}

// ---------------------------------------------------------------------------
// Identity keys: X25519 + ML-KEM-768 + Ed25519 + ML-DSA-65
// ---------------------------------------------------------------------------

pub struct IdentityKeys {
    x25519_private: Zeroizing<[u8; KEY_SIZE]>,
    mlkem_seed: Zeroizing<[u8; MLKEM_SEED_SIZE]>,
    ed25519_seed: Zeroizing<[u8; KEY_SIZE]>,
    ml_dsa_seed: Zeroizing<[u8; ML_DSA_SEED_SIZE]>,
    ml_dsa_signing_key: MlDsaSigningKey<MlDsa65>,
    pub x25519_public: [u8; KEY_SIZE],
    pub mlkem_public: [u8; MLKEM_PUBLIC_SIZE],
    pub ed25519_public: [u8; KEY_SIZE],
    pub ml_dsa_public: [u8; ML_DSA_PUBLIC_SIZE],
}

impl IdentityKeys {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut x25519_private = Zeroizing::new([0u8; KEY_SIZE]);
        let mut mlkem_seed = Zeroizing::new([0u8; MLKEM_SEED_SIZE]);
        let mut ed25519_seed = Zeroizing::new([0u8; KEY_SIZE]);
        let mut ml_dsa_seed = Zeroizing::new([0u8; ML_DSA_SEED_SIZE]);

        fill_random(&mut *x25519_private, CryptoError::KeyGenerationFailed)?;
        fill_random(&mut *mlkem_seed, CryptoError::KeyGenerationFailed)?;
        fill_random(&mut *ed25519_seed, CryptoError::KeyGenerationFailed)?;
        fill_random(&mut *ml_dsa_seed, CryptoError::KeyGenerationFailed)?;

        Self::from_secrets(x25519_private, mlkem_seed, ed25519_seed, ml_dsa_seed)
    }

    /// Rebuilds an identity from decrypted secrets; public keys are recomputed.
    pub fn from_secrets(
        x25519_private: Zeroizing<[u8; KEY_SIZE]>,
        mlkem_seed: Zeroizing<[u8; MLKEM_SEED_SIZE]>,
        ed25519_seed: Zeroizing<[u8; KEY_SIZE]>,
        ml_dsa_seed: Zeroizing<[u8; ML_DSA_SEED_SIZE]>,
    ) -> Result<Self, CryptoError> {
        let x25519_public = PublicKey::from(&StaticSecret::from(*x25519_private)).to_bytes();

        let (_dk, ek) = mlkem_keypair_from_seed(&mlkem_seed)?;
        let mut mlkem_public = [0u8; MLKEM_PUBLIC_SIZE];
        mlkem_public.copy_from_slice(ek.as_bytes().as_slice());

        let ed25519_public = SigningKey::from_bytes(&ed25519_seed)
            .verifying_key()
            .to_bytes();
        let mldsa_seed_value = to_mldsa_seed(&ml_dsa_seed)?;
        let ml_dsa_signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&mldsa_seed_value);
        let mut ml_dsa_public = [0u8; ML_DSA_PUBLIC_SIZE];
        ml_dsa_public.copy_from_slice(ml_dsa_signing_key.verifying_key().encode().as_slice());

        Ok(Self {
            x25519_private,
            mlkem_seed,
            ed25519_seed,
            ml_dsa_seed,
            ml_dsa_signing_key,
            x25519_public,
            mlkem_public,
            ed25519_public,
            ml_dsa_public,
        })
    }

    pub fn x25519_private(&self) -> &[u8; KEY_SIZE] {
        &self.x25519_private
    }

    /// 64-byte seed to encrypt and store alongside the other secrets.
    pub fn mlkem_seed(&self) -> &[u8; MLKEM_SEED_SIZE] {
        &self.mlkem_seed
    }

    pub fn ed25519_seed(&self) -> &[u8; KEY_SIZE] {
        &self.ed25519_seed
    }

    pub fn ml_dsa_seed(&self) -> &[u8; ML_DSA_SEED_SIZE] {
        &self.ml_dsa_seed
    }

    fn mlkem_decapsulation_key(&self) -> Result<MlKemDk, CryptoError> {
        mlkem_keypair_from_seed(&self.mlkem_seed).map(|(dk, _)| dk)
    }

    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_SIZE] {
        let ed_signature = SigningKey::from_bytes(&self.ed25519_seed)
            .sign(message)
            .to_bytes();
        let ml_signature = self.ml_dsa_signing_key.sign(message).encode();

        let mut signature = [0u8; SIGNATURE_SIZE];
        signature[..ED25519_SIGNATURE_SIZE].copy_from_slice(&ed_signature);
        signature[ED25519_SIGNATURE_SIZE..].copy_from_slice(ml_signature.as_slice());
        signature
    }
}

fn to_mldsa_seed(seed: &[u8; ML_DSA_SEED_SIZE]) -> Result<Zeroizing<MlDsaSeed>, CryptoError> {
    let seed = MlDsaSeed::try_from(seed.as_slice()).map_err(|_| CryptoError::InvalidKey)?;
    Ok(Zeroizing::new(seed))
}

// ---------------------------------------------------------------------------
// Signed binding: user_id <-> public keys
// ---------------------------------------------------------------------------

/// What the server stores and distributes for a user.
#[derive(Clone, Debug)]
pub struct PublicIdentity {
    pub protocol_version: u8,
    pub user_id: Vec<u8>,
    pub x25519_public: [u8; KEY_SIZE],
    pub mlkem_public: [u8; MLKEM_PUBLIC_SIZE],
    pub ed25519_public: [u8; KEY_SIZE],
    pub ml_dsa_public: [u8; ML_DSA_PUBLIC_SIZE],
    pub signature: Vec<u8>,
}

fn binding_message(
    user_id: &[u8],
    x25519_public: &[u8; KEY_SIZE],
    mlkem_public: &[u8; MLKEM_PUBLIC_SIZE],
    ed25519_public: &[u8; KEY_SIZE],
    ml_dsa_public: &[u8; ML_DSA_PUBLIC_SIZE],
) -> Result<Vec<u8>, CryptoError> {
    encode(&[
        BINDING_CONTEXT,
        &[PROTOCOL_VERSION],
        user_id,
        x25519_public,
        mlkem_public,
        ed25519_public,
        ml_dsa_public,
    ])
}

impl PublicIdentity {
    /// `user_id` must be the raw 16 bytes of the UUID, not its text form.
    pub fn sign(identity: &IdentityKeys, user_id: &[u8]) -> Result<Self, CryptoError> {
        let msg = binding_message(
            user_id,
            &identity.x25519_public,
            &identity.mlkem_public,
            &identity.ed25519_public,
            &identity.ml_dsa_public,
        )?;

        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            user_id: user_id.to_vec(),
            x25519_public: identity.x25519_public,
            mlkem_public: identity.mlkem_public,
            ed25519_public: identity.ed25519_public,
            ml_dsa_public: identity.ml_dsa_public,
            signature: identity.sign(&msg).to_vec(),
        })
    }

    fn verify_binding(&self) -> Result<(), CryptoError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(CryptoError::UnsupportedVersion);
        }
        let msg = binding_message(
            &self.user_id,
            &self.x25519_public,
            &self.mlkem_public,
            &self.ed25519_public,
            &self.ml_dsa_public,
        )?;

        verify_signature(
            &self.ed25519_public,
            &self.ml_dsa_public,
            &msg,
            &self.signature,
        )
    }

    /// Fingerprint to compare out of band.
    /// Both signing keys and the key-agreement keys are covered by the binding signature.
    pub fn fingerprint(&self) -> Result<String, CryptoError> {
        let data = encode(&[
            FINGERPRINT_CONTEXT,
            &self.user_id,
            &self.ed25519_public,
            &self.ml_dsa_public,
        ])?;
        let hex: String = Sha256::digest(&data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        Ok(hex
            .as_bytes()
            .chunks(8)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" "))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustStatus {
    /// The combined Ed25519 and ML-DSA fingerprint matches the locally pinned one.
    Pinned,
    /// First contact: the caller should pin the key.
    FirstUse,
}

/// Only obtainable through `verify_peer_identity`.
#[derive(Clone, Debug)]
pub struct VerifiedIdentity {
    user_id: Vec<u8>,
    x25519_public: [u8; KEY_SIZE],
    mlkem_public: [u8; MLKEM_PUBLIC_SIZE],
    ed25519_public: [u8; KEY_SIZE],
    ml_dsa_public: [u8; ML_DSA_PUBLIC_SIZE],
}

impl VerifiedIdentity {
    pub fn user_id(&self) -> &[u8] {
        &self.user_id
    }
    pub fn x25519_public(&self) -> &[u8; KEY_SIZE] {
        &self.x25519_public
    }
    pub fn mlkem_public(&self) -> &[u8; MLKEM_PUBLIC_SIZE] {
        &self.mlkem_public
    }
    pub fn ed25519_public(&self) -> &[u8; KEY_SIZE] {
        &self.ed25519_public
    }
    pub fn ml_dsa_public(&self) -> &[u8; ML_DSA_PUBLIC_SIZE] {
        &self.ml_dsa_public
    }
}

/// Must be called on every public identity received from the server.
pub fn verify_peer_identity(
    received: &PublicIdentity,
    expected_user_id: &[u8],
    pinned_fingerprint: Option<&str>,
) -> Result<(VerifiedIdentity, TrustStatus), CryptoError> {
    if received.user_id != expected_user_id {
        return Err(CryptoError::IdentityMismatch);
    }

    received.verify_binding()?;

    // Reject malformed ML-KEM keys up front (modulus check).
    parse_mlkem_public(&received.mlkem_public)?;

    let status = match pinned_fingerprint {
        Some(pinned) if pinned != received.fingerprint()? => {
            return Err(CryptoError::IdentityKeyChanged);
        }
        Some(_) => TrustStatus::Pinned,
        None => TrustStatus::FirstUse,
    };

    Ok((
        VerifiedIdentity {
            user_id: received.user_id.clone(),
            x25519_public: received.x25519_public,
            mlkem_public: received.mlkem_public,
            ed25519_public: received.ed25519_public,
            ml_dsa_public: received.ml_dsa_public,
        },
        status,
    ))
}

// ---------------------------------------------------------------------------
// X25519 primitives
// ---------------------------------------------------------------------------

pub fn generate_ephemeral_keypair()
-> Result<(Zeroizing<[u8; KEY_SIZE]>, [u8; KEY_SIZE]), CryptoError> {
    let mut private = Zeroizing::new([0u8; KEY_SIZE]);
    fill_random(&mut *private, CryptoError::KeyGenerationFailed)?;

    let public = PublicKey::from(&StaticSecret::from(*private)).to_bytes();

    Ok((private, public))
}

/// Rejects low-order points.
pub fn x25519_shared_secret(
    private_key: &[u8; KEY_SIZE],
    peer_public: &[u8; KEY_SIZE],
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    let secret = StaticSecret::from(*private_key);
    let shared = secret.diffie_hellman(&PublicKey::from(*peer_public));

    if !shared.was_contributory() {
        return Err(CryptoError::KeyDerivationFailed);
    }

    Ok(Zeroizing::new(shared.to_bytes()))
}

// ---------------------------------------------------------------------------
// Hybrid X25519 + ML-KEM-768 key wrap
// ---------------------------------------------------------------------------

/// Everything the recipient needs, besides its own secrets, to rebuild the key.
#[derive(Clone, Debug)]
pub struct HybridCiphertext {
    pub x25519_ephemeral_public: [u8; KEY_SIZE],
    pub mlkem_ciphertext: [u8; MLKEM_CIPHERTEXT_SIZE],
}

/// Combiner: HKDF-SHA256 over ss_mlkem || ss_x25519, with the full transcript in `info`.
/// The output stays secret as long as at least one of the two KEMs holds.
#[allow(clippy::too_many_arguments)]
fn derive_hybrid_aead_key(
    mlkem_shared: &[u8; KEY_SIZE],
    x25519_shared: &[u8; KEY_SIZE],
    ct: &HybridCiphertext,
    recipient_x25519_public: &[u8; KEY_SIZE],
    recipient_mlkem_public: &[u8; MLKEM_PUBLIC_SIZE],
    vault_id: &[u8],
    sender_id: &[u8],
    recipient_id: &[u8],
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    // Fixed-size secrets: plain concatenation is unambiguous.
    let mut ikm = Zeroizing::new([0u8; 2 * KEY_SIZE]);
    ikm[..KEY_SIZE].copy_from_slice(mlkem_shared);
    ikm[KEY_SIZE..].copy_from_slice(x25519_shared);

    let hkdf = Hkdf::<Sha256>::new(Some(PROTOCOL_NAME), &ikm[..]);

    let info = encode(&[
        HYBRID_WRAP_CONTEXT,
        &[PROTOCOL_VERSION, HYBRID_SUITE_ID],
        &ct.x25519_ephemeral_public,
        recipient_x25519_public,
        &ct.mlkem_ciphertext,
        recipient_mlkem_public,
        vault_id,
        sender_id,
        recipient_id,
    ])?;

    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    hkdf.expand(&info, &mut *key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(key)
}

/// Sender side: produces the hybrid ciphertext and the AEAD key used to wrap the vault key.
pub fn hybrid_encapsulate(
    recipient: &VerifiedIdentity,
    vault_id: &[u8],
    sender_id: &[u8],
) -> Result<(HybridCiphertext, Zeroizing<[u8; KEY_SIZE]>), CryptoError> {
    // X25519 part (ephemeral-static).
    let (eph_private, eph_public) = generate_ephemeral_keypair()?;
    let x25519_shared = x25519_shared_secret(&eph_private, &recipient.x25519_public)?;

    // ML-KEM part. The 32-byte message comes from SysRng, so the
    // deterministic API is used only to avoid an RNG trait version mismatch.
    let ek = parse_mlkem_public(&recipient.mlkem_public)?;
    let mut m = Zeroizing::new([0u8; KEY_SIZE]);
    fill_random(&mut *m, CryptoError::KeyGenerationFailed)?;

    let (mlkem_ct, mlkem_ss) = ek
        .encapsulate_deterministic(&to_b32(&m[..])?)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut mlkem_shared = Zeroizing::new([0u8; KEY_SIZE]);
    mlkem_shared.copy_from_slice(mlkem_ss.as_slice());

    let mut mlkem_ciphertext = [0u8; MLKEM_CIPHERTEXT_SIZE];
    mlkem_ciphertext.copy_from_slice(mlkem_ct.as_slice());

    let ct = HybridCiphertext {
        x25519_ephemeral_public: eph_public,
        mlkem_ciphertext,
    };

    let key = derive_hybrid_aead_key(
        &mlkem_shared,
        &x25519_shared,
        &ct,
        &recipient.x25519_public,
        &recipient.mlkem_public,
        vault_id,
        sender_id,
        &recipient.user_id,
    )?;

    Ok((ct, key))
}

/// Recipient side: rebuilds the same AEAD key from its identity secrets.
pub fn hybrid_decapsulate(
    identity: &IdentityKeys,
    ct: &HybridCiphertext,
    vault_id: &[u8],
    sender_id: &[u8],
    recipient_id: &[u8],
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    let x25519_shared =
        x25519_shared_secret(identity.x25519_private(), &ct.x25519_ephemeral_public)?;

    let dk = identity.mlkem_decapsulation_key()?;
    let mlkem_ct = Ciphertext::<MlKem768>::try_from(&ct.mlkem_ciphertext[..])
        .map_err(|_| CryptoError::InvalidKey)?;

    // Implicit rejection: a forged ciphertext yields a random-looking secret,
    // so the failure surfaces later as an AEAD authentication error.
    let mlkem_ss = dk
        .decapsulate(&mlkem_ct)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut mlkem_shared = Zeroizing::new([0u8; KEY_SIZE]);
    mlkem_shared.copy_from_slice(mlkem_ss.as_slice());

    derive_hybrid_aead_key(
        &mlkem_shared,
        &x25519_shared,
        ct,
        &identity.x25519_public,
        &identity.mlkem_public,
        vault_id,
        sender_id,
        recipient_id,
    )
}