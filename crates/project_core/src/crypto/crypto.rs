use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

use crate::crypto::{
    crypto_error::CryptoError,
    key::{
        HybridCiphertext, IdentityKeys, KEY_SIZE, ML_DSA_SEED_SIZE, MLKEM_CIPHERTEXT_SIZE,
        MLKEM_PUBLIC_SIZE, MLKEM_SEED_SIZE, PROTOCOL_NAME, PROTOCOL_VERSION, PublicIdentity,
        SIGNATURE_SIZE, VerifiedIdentity, encode, hybrid_decapsulate, hybrid_encapsulate,
        verify_signature,
    },
};

pub const TYPE_NODE: u8 = 0x02;
pub const TYPE_EDGE: u8 = 0x03;
pub const TYPE_GROUP: u8 = 0x04;
pub const TYPE_HISTORY: u8 = 0x05;
pub const TYPE_SECURITY_EVENT: u8 = 0x06;

// Vault data encryption is purely symmetric and did not change with the
// hybrid KEM: it keeps its own version so existing data stays readable.
const DATA_FORMAT_VERSION: u8 = 1;

const NONCE_SIZE: usize = 24;
const TAG_SIZE: usize = 16;

// version + nonce + tag
const MIN_DATA_SIZE: usize = 1 + NONCE_SIZE + TAG_SIZE;

// Identity plaintext: x25519 private || ML-KEM seed || Ed25519 seed || ML-DSA seed
const IDENTITY_PLAINTEXT_SIZE: usize = KEY_SIZE + MLKEM_SEED_SIZE + KEY_SIZE + ML_DSA_SEED_SIZE;

// version + nonce + identity plaintext + tag
pub const IDENTITY_BLOB_SIZE: usize = 1 + NONCE_SIZE + IDENTITY_PLAINTEXT_SIZE + TAG_SIZE;

// Wrapped vault key layout offsets:
// version || x25519 ephemeral public || ML-KEM ciphertext || nonce || signature || (vault key + tag)
const WRAP_EPH_START: usize = 1;
const WRAP_MLKEM_CT_START: usize = WRAP_EPH_START + KEY_SIZE;
const WRAP_NONCE_START: usize = WRAP_MLKEM_CT_START + MLKEM_CIPHERTEXT_SIZE;
const WRAP_SIG_START: usize = WRAP_NONCE_START + NONCE_SIZE;
const WRAP_CT_START: usize = WRAP_SIG_START + SIGNATURE_SIZE;

pub const WRAPPED_VAULT_KEY_SIZE: usize = WRAP_CT_START + KEY_SIZE + TAG_SIZE;

const IDENTITY_BLOB_CONTEXT: &[u8] = b"LAIR-VAULT/identity-private-blob/v1";
const WRAP_AAD_CONTEXT: &[u8] = b"LAIR-VAULT/wrap-aad/v1";
const WRAP_SIGNATURE_CONTEXT: &[u8] = b"LAIR-VAULT/wrap-signature/v1";

// ---------------------------------------------------------------------------
// AEAD primitives
// ---------------------------------------------------------------------------

fn generate_nonce() -> Result<[u8; NONCE_SIZE], CryptoError> {
    let mut nonce = [0u8; NONCE_SIZE];

    SysRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(nonce)
}

fn to_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CryptoError> {
    <[u8; N]>::try_from(bytes).map_err(|_| CryptoError::DecryptionFailed)
}

fn aead_seal(
    key: &[u8; KEY_SIZE],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; NONCE_SIZE], Vec<u8>), CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;

    let nonce_bytes = generate_nonce()?;
    let nonce = XNonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok((nonce_bytes, ciphertext))
}

fn aead_open(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    let nonce = XNonce::from(*nonce);

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::DecryptionFailed)
}

// ---------------------------------------------------------------------------
// Vault data (nodes, edges, groups, history, security events)
// ---------------------------------------------------------------------------

fn is_valid_message_type(message_type: u8) -> bool {
    matches!(
        message_type,
        TYPE_NODE | TYPE_EDGE | TYPE_GROUP | TYPE_HISTORY | TYPE_SECURITY_EVENT
    )
}

/// Binds the ciphertext to protocol, version, type, Vault and object.
fn build_aad(version: u8, message_type: u8, vault_id: &[u8], object_id: &[u8]) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(PROTOCOL_NAME.len() + 2 + 8 + vault_id.len() + object_id.len());

    aad.extend_from_slice(PROTOCOL_NAME);
    aad.push(version);
    aad.push(message_type);

    aad.extend_from_slice(&(vault_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(vault_id);

    aad.extend_from_slice(&(object_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(object_id);

    aad
}

/// Output: version (1) || nonce (24) || ciphertext + tag.
pub fn encrypt_data(
    key: &[u8; KEY_SIZE],
    message_type: u8,
    vault_id: &[u8],
    object_id: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if !is_valid_message_type(message_type) {
        return Err(CryptoError::UnsupportedMessageType);
    }

    let aad = build_aad(DATA_FORMAT_VERSION, message_type, vault_id, object_id);
    let (nonce, ciphertext) = aead_seal(key, plaintext, &aad)?;

    let mut output = Vec::with_capacity(1 + NONCE_SIZE + ciphertext.len());
    output.push(DATA_FORMAT_VERSION);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

/// The expected type comes from the caller, never from the ciphertext.
pub fn decrypt_data(
    key: &[u8; KEY_SIZE],
    expected_type: u8,
    vault_id: &[u8],
    object_id: &[u8],
    encrypted: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if !is_valid_message_type(expected_type) {
        return Err(CryptoError::UnsupportedMessageType);
    }

    if encrypted.len() < MIN_DATA_SIZE {
        return Err(CryptoError::DecryptionFailed);
    }

    let version = encrypted[0];

    if version != DATA_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }

    let nonce: [u8; NONCE_SIZE] = to_array(&encrypted[1..1 + NONCE_SIZE])?;
    let aad = build_aad(version, expected_type, vault_id, object_id);

    let mut plaintext = aead_open(key, &nonce, &encrypted[1 + NONCE_SIZE..], &aad)?;

    Ok(std::mem::take(&mut *plaintext))
}

// ---------------------------------------------------------------------------
// Identity private keys (encrypted with enc_key or recovery enc_key)
// ---------------------------------------------------------------------------

fn identity_blob_aad(
    user_id: &[u8],
    x25519_public: &[u8; KEY_SIZE],
    mlkem_public: &[u8; MLKEM_PUBLIC_SIZE],
    ed25519_public: &[u8; KEY_SIZE],
    ml_dsa_public: &[u8; crate::crypto::key::ML_DSA_PUBLIC_SIZE],
) -> Result<Vec<u8>, CryptoError> {
    encode(&[
        IDENTITY_BLOB_CONTEXT,
        &[PROTOCOL_VERSION],
        user_id,
        x25519_public,
        mlkem_public,
        ed25519_public,
        ml_dsa_public,
    ])
}

/// Output: version || nonce || ciphertext + tag.
/// Plaintext: x25519 private || ML-KEM seed || Ed25519 seed || ML-DSA seed.
/// The AAD binds the blob to the user and to its public keys.
pub fn encrypt_identity(
    enc_key: &[u8; KEY_SIZE],
    identity: &IdentityKeys,
    user_id: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aad = identity_blob_aad(
        user_id,
        &identity.x25519_public,
        &identity.mlkem_public,
        &identity.ed25519_public,
        &identity.ml_dsa_public,
    )?;

    let mut plaintext = Zeroizing::new([0u8; IDENTITY_PLAINTEXT_SIZE]);
    plaintext[..KEY_SIZE].copy_from_slice(identity.x25519_private());
    plaintext[KEY_SIZE..KEY_SIZE + MLKEM_SEED_SIZE].copy_from_slice(identity.mlkem_seed());
    let ed25519_seed_start = KEY_SIZE + MLKEM_SEED_SIZE;
    plaintext[ed25519_seed_start..ed25519_seed_start + KEY_SIZE]
        .copy_from_slice(identity.ed25519_seed());
    plaintext[ed25519_seed_start + KEY_SIZE..].copy_from_slice(identity.ml_dsa_seed());

    let (nonce, ciphertext) = aead_seal(enc_key, &*plaintext, &aad)?;

    let mut blob = Vec::with_capacity(IDENTITY_BLOB_SIZE);
    blob.push(PROTOCOL_VERSION);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);

    Ok(blob)
}

/// `own_identity` must come from local storage, not from a fresh server reply.
pub fn decrypt_identity(
    enc_key: &[u8; KEY_SIZE],
    own_identity: &PublicIdentity,
    blob: &[u8],
) -> Result<IdentityKeys, CryptoError> {
    let protocol_version = *blob.first().ok_or(CryptoError::DecryptionFailed)?;
    if protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    if blob.len() != IDENTITY_BLOB_SIZE {
        return Err(CryptoError::DecryptionFailed);
    }
    if own_identity.protocol_version != protocol_version {
        return Err(CryptoError::IdentityMismatch);
    }

    let nonce: [u8; NONCE_SIZE] = to_array(&blob[1..1 + NONCE_SIZE])?;

    let aad = identity_blob_aad(
        &own_identity.user_id,
        &own_identity.x25519_public,
        &own_identity.mlkem_public,
        &own_identity.ed25519_public,
        &own_identity.ml_dsa_public,
    )?;

    let plaintext = aead_open(enc_key, &nonce, &blob[1 + NONCE_SIZE..], &aad)?;

    if plaintext.len() != IDENTITY_PLAINTEXT_SIZE {
        return Err(CryptoError::DecryptionFailed);
    }

    let mut x25519_private = Zeroizing::new([0u8; KEY_SIZE]);
    let mut mlkem_seed = Zeroizing::new([0u8; MLKEM_SEED_SIZE]);
    let mut ed25519_seed = Zeroizing::new([0u8; KEY_SIZE]);
    let mut ml_dsa_seed = Zeroizing::new([0u8; ML_DSA_SEED_SIZE]);
    let ed25519_seed_start = KEY_SIZE + MLKEM_SEED_SIZE;
    x25519_private.copy_from_slice(&plaintext[..KEY_SIZE]);
    mlkem_seed.copy_from_slice(&plaintext[KEY_SIZE..KEY_SIZE + MLKEM_SEED_SIZE]);
    ed25519_seed.copy_from_slice(&plaintext[ed25519_seed_start..ed25519_seed_start + KEY_SIZE]);
    ml_dsa_seed.copy_from_slice(&plaintext[ed25519_seed_start + KEY_SIZE..]);

    let identity =
        IdentityKeys::from_secrets(x25519_private, mlkem_seed, ed25519_seed, ml_dsa_seed)?;

    if identity.x25519_public != own_identity.x25519_public
        || identity.mlkem_public != own_identity.mlkem_public
        || identity.ed25519_public != own_identity.ed25519_public
        || own_identity.ml_dsa_public != identity.ml_dsa_public
    {
        return Err(CryptoError::IdentityMismatch);
    }

    Ok(identity)
}

// ---------------------------------------------------------------------------
// Vault key sharing (hybrid X25519 + ML-KEM-768, signed by the sender)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct WrappedVaultKey {
    pub protocol_version: u8,
    pub vault_id: Vec<u8>,
    pub sender_id: Vec<u8>,
    pub recipient_id: Vec<u8>,
    pub kem: HybridCiphertext,
    pub nonce: [u8; NONCE_SIZE],
    pub ciphertext: Vec<u8>,
    pub signature: Vec<u8>,
}

impl WrappedVaultKey {
    /// Layout: version || x25519 ephemeral public || ML-KEM ciphertext
    ///         || nonce || (Ed25519 || ML-DSA signature) || ciphertext.
    /// IDs are stored separately by the server.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(WRAP_SIG_START + self.signature.len() + self.ciphertext.len());
        out.push(self.protocol_version);
        out.extend_from_slice(&self.kem.x25519_ephemeral_public);
        out.extend_from_slice(&self.kem.mlkem_ciphertext);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(
        vault_id: &[u8],
        sender_id: &[u8],
        recipient_id: &[u8],
        bytes: &[u8],
    ) -> Result<Self, CryptoError> {
        let protocol_version = *bytes.first().ok_or(CryptoError::DecryptionFailed)?;
        if protocol_version != PROTOCOL_VERSION {
            return Err(CryptoError::UnsupportedVersion);
        }
        if bytes.len() != WRAPPED_VAULT_KEY_SIZE {
            return Err(CryptoError::DecryptionFailed);
        }

        Ok(Self {
            protocol_version,
            vault_id: vault_id.to_vec(),
            sender_id: sender_id.to_vec(),
            recipient_id: recipient_id.to_vec(),
            kem: HybridCiphertext {
                x25519_ephemeral_public: to_array(&bytes[WRAP_EPH_START..WRAP_MLKEM_CT_START])?,
                mlkem_ciphertext: to_array(&bytes[WRAP_MLKEM_CT_START..WRAP_NONCE_START])?,
            },
            nonce: to_array(&bytes[WRAP_NONCE_START..WRAP_SIG_START])?,
            signature: bytes[WRAP_SIG_START..WRAP_CT_START].to_vec(),
            ciphertext: bytes[WRAP_CT_START..].to_vec(),
        })
    }
}

fn wrap_aad(
    protocol_version: u8,
    vault_id: &[u8],
    sender_id: &[u8],
    recipient_id: &[u8],
    kem: &HybridCiphertext,
    recipient_x25519_public: &[u8; KEY_SIZE],
    recipient_mlkem_public: &[u8; MLKEM_PUBLIC_SIZE],
) -> Result<Vec<u8>, CryptoError> {
    if protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    encode(&[
        WRAP_AAD_CONTEXT,
        &[PROTOCOL_VERSION],
        vault_id,
        sender_id,
        recipient_id,
        &kem.x25519_ephemeral_public,
        &kem.mlkem_ciphertext,
        recipient_x25519_public,
        recipient_mlkem_public,
    ])
}

fn wrap_signed_message(
    protocol_version: u8,
    aad: &[u8],
    nonce: &[u8; NONCE_SIZE],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    encode(&[WRAP_SIGNATURE_CONTEXT, aad, nonce, ciphertext])
}

/// The recipient must already be verified.
pub fn encrypt_vault_key(
    sender: &IdentityKeys,
    sender_id: &[u8],
    recipient: &VerifiedIdentity,
    vault_id: &[u8],
    vault_key: &[u8; KEY_SIZE],
) -> Result<WrappedVaultKey, CryptoError> {
    let (kem, aead_key) = hybrid_encapsulate(recipient, vault_id, sender_id)?;

    let aad = wrap_aad(
        PROTOCOL_VERSION,
        vault_id,
        sender_id,
        recipient.user_id(),
        &kem,
        recipient.x25519_public(),
        recipient.mlkem_public(),
    )?;

    let (nonce, ciphertext) = aead_seal(&aead_key, vault_key, &aad)?;

    // The signature covers the AAD, so it also covers both KEM ciphertexts.
    let msg = wrap_signed_message(PROTOCOL_VERSION, &aad, &nonce, &ciphertext)?;
    let signature = sender.sign(&msg);

    Ok(WrappedVaultKey {
        protocol_version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        sender_id: sender_id.to_vec(),
        recipient_id: recipient.user_id().to_vec(),
        kem,
        nonce,
        ciphertext,
        signature: signature.to_vec(),
    })
}

/// The sender must already be verified.
pub fn decrypt_vault_key(
    recipient: &IdentityKeys,
    recipient_id: &[u8],
    sender: &VerifiedIdentity,
    wrapped: &WrappedVaultKey,
    expected_vault_id: &[u8],
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    if wrapped.vault_id != expected_vault_id
        || wrapped.recipient_id != recipient_id
        || wrapped.sender_id != sender.user_id()
    {
        return Err(CryptoError::IdentityMismatch);
    }

    let aad = wrap_aad(
        wrapped.protocol_version,
        &wrapped.vault_id,
        &wrapped.sender_id,
        &wrapped.recipient_id,
        &wrapped.kem,
        &recipient.x25519_public,
        &recipient.mlkem_public,
    )?;

    // Verify the signature before any decapsulation work.
    let msg = wrap_signed_message(
        wrapped.protocol_version,
        &aad,
        &wrapped.nonce,
        &wrapped.ciphertext,
    )?;
    verify_signature(
        sender.ed25519_public(),
        sender.ml_dsa_public(),
        &msg,
        &wrapped.signature,
    )?;

    let aead_key = hybrid_decapsulate(
        recipient,
        &wrapped.kem,
        &wrapped.vault_id,
        &wrapped.sender_id,
        &wrapped.recipient_id,
    )?;

    let plaintext = aead_open(&aead_key, &wrapped.nonce, &wrapped.ciphertext, &aad)?;

    if plaintext.len() != KEY_SIZE {
        return Err(CryptoError::DecryptionFailed);
    }

    let mut vault_key = Zeroizing::new([0u8; KEY_SIZE]);
    vault_key.copy_from_slice(&plaintext);

    Ok(vault_key)
}