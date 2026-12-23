pub mod dispatch;
mod redaction;

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::Sha256;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    crypto,
    crypto_error::CryptoError,
    key::{
        self, IdentityKeys, KEY_SIZE, KdfParams, ML_DSA_PUBLIC_SIZE, MLKEM_PUBLIC_SIZE,
        PROTOCOL_VERSION, PublicIdentity, TrustStatus, VerifiedIdentity,
    },
};
use redaction::{
    check_object_type, check_plain_type, is_known_secret_field, merge_secrets, redact, secret_at,
    secret_facts, secrets_valid,
};

const DEVICE_PIN_SALT: &[u8] = b"LAIR-VAULT/device-pin";

/// The F5 blob is never sent to the server: a fixed user id is enough for its AAD.
#[cfg(feature = "session-export")]
const SESSION_EXPORT_USER_ID: &str = "00000000-0000-4000-8000-000000000000";

// ---------------------------------------------------------------------------
// Errors & wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum SessionError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("Unknown or wiped key handle")]
    KeyUnknown,
    #[error("{0}")]
    InvalidInput(String),
    #[error("Unsupported message type: {0}")]
    UnsupportedMessageType(u8),
    #[error("Plaintext decryption is forbidden for message type {0}")]
    PlainDecryptionForbidden(u8),
    #[error("Unknown operation: {0}")]
    UnknownOperation(String),
    #[error("Serialization failed: {0}")]
    Serialization(String),
    #[error("Network request failed: {0}")]
    Network(String),
}

impl SessionError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Crypto(err) => err.code(),
            Self::KeyUnknown => "KEY_UNKNOWN",
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::UnsupportedMessageType(_) => "UNSUPPORTED_MESSAGE_TYPE",
            Self::PlainDecryptionForbidden(_) => "SECRET_FIELD_FORBIDDEN",
            Self::UnknownOperation(_) => "UNKNOWN_OPERATION",
            Self::Serialization(_) => "SERIALIZATION_FAILED",
            Self::Network(_) => "NETWORK_ERROR",
        }
    }
}

/// Public identity as exchanged with clients (Base64 keys, text UUID).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicIdentityDto {
    pub protocol_version: Option<u8>,
    pub user_id: String,
    pub x25519_public: String,
    pub mlkem_public: String,
    pub ed25519_public: String,
    pub ml_dsa_public: String,
    pub signature: String,
}

impl PublicIdentityDto {
    /// Decoding only: the signature length and validity are checked by `verify_peer_identity`.
    pub fn to_core(&self) -> Result<PublicIdentity, SessionError> {
        Ok(PublicIdentity {
            protocol_version: self.protocol_version.unwrap_or(PROTOCOL_VERSION),
            user_id: decode_uuid(&self.user_id, "user_id")?.to_vec(),
            x25519_public: decode_array::<KEY_SIZE>(&self.x25519_public)?,
            mlkem_public: decode_array::<MLKEM_PUBLIC_SIZE>(&self.mlkem_public)
                .map_err(|_| CryptoError::InvalidKey)?,
            ed25519_public: decode_array::<KEY_SIZE>(&self.ed25519_public)?,
            ml_dsa_public: decode_array::<ML_DSA_PUBLIC_SIZE>(&self.ml_dsa_public)
                .map_err(|_| CryptoError::InvalidKey)?,
            signature: b64_decode(&self.signature)?,
        })
    }

    pub fn from_core(id: &PublicIdentity) -> Result<Self, SessionError> {
        Ok(Self {
            protocol_version: Some(id.protocol_version),
            user_id: encode_uuid(&id.user_id)?,
            x25519_public: b64_encode(&id.x25519_public),
            mlkem_public: b64_encode(&id.mlkem_public),
            ed25519_public: b64_encode(&id.ed25519_public),
            ml_dsa_public: b64_encode(&id.ml_dsa_public),
            signature: b64_encode(&id.signature),
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CipherItem {
    pub id: String,
    pub ciphertext: String,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn b64_decode(value: &str) -> Result<Vec<u8>, SessionError> {
    STANDARD
        .decode(value)
        .map_err(|_| SessionError::InvalidInput("Invalid Base64 data".into()))
}

fn decode_array<const N: usize>(value: &str) -> Result<[u8; N], SessionError> {
    b64_decode(value)?
        .try_into()
        .map_err(|_| SessionError::InvalidInput(format!("Expected {N} bytes")))
}

fn decode_uuid(value: &str, field: &str) -> Result<[u8; 16], SessionError> {
    Uuid::parse_str(value)
        .map(|u| *u.as_bytes())
        .map_err(|_| SessionError::InvalidInput(format!("Invalid {field} UUID")))
}

fn encode_uuid(bytes: &[u8]) -> Result<String, SessionError> {
    Uuid::from_slice(bytes)
        .map(|u| u.to_string())
        .map_err(|_| SessionError::InvalidInput("Invalid UUID bytes".into()))
}

fn normalize_password(password: &str) -> Zeroizing<String> {
    Zeroizing::new(password.nfkc().collect())
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], SessionError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

/// Hex HMAC-SHA256 of `data` under HKDF(identity, label): one independent key per purpose.
fn trust_tag(identity: &IdentityKeys, label: &str, data: &[&[u8]]) -> Result<String, SessionError> {
    let mut mac_key = Zeroizing::new([0u8; KEY_SIZE]);
    Hkdf::<Sha256>::new(Some(DEVICE_PIN_SALT), &identity.ed25519_public)
        .expand(format!("{label}/v1").as_bytes(), &mut *mac_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(hmac_sha256(&*mac_key, data)?.iter().map(|b| format!("{b:02x}")).collect())
}

/// `peer = None` means "myself": the own identity is signed and verified as a peer.
fn resolve_peer(
    identity: &IdentityKeys,
    self_id: &[u8; 16],
    peer: Option<&PublicIdentityDto>,
    expected_id: Option<&str>,
    pinned_fp: Option<&str>,
) -> Result<VerifiedIdentity, SessionError> {
    let (public, expected, fp) = match peer {
        Some(dto) => (
            dto.to_core()?,
            decode_uuid(expected_id.unwrap_or(&dto.user_id), "peer_id")?,
            pinned_fp.map(String::from),
        ),
        None => {
            let public = PublicIdentity::sign(identity, self_id)?;
            let fp = public.fingerprint()?;
            (public, *self_id, Some(fp))
        }
    };
    Ok(key::verify_peer_identity(&public, &expected, fp.as_deref())?.0)
}

fn open_object(
    vault_key: &[u8; KEY_SIZE],
    message_type: u8,
    vault_id: &[u8; 16],
    object_id: &str,
    ciphertext: &str,
) -> Result<Value, SessionError> {
    let object_id = decode_uuid(object_id, "object_id")?;
    let pt = Zeroizing::new(crypto::decrypt_data(
        vault_key,
        message_type,
        vault_id,
        &object_id,
        &b64_decode(ciphertext)?,
    )?);
    serde_json::from_slice(&pt).map_err(|e| SessionError::Serialization(e.to_string()))
}

// ---------------------------------------------------------------------------
// Session keyring
// ---------------------------------------------------------------------------

enum SecretEntry {
    Identity(Box<IdentityKeys>),
    Symmetric(Zeroizing<[u8; KEY_SIZE]>),
}

/// In-memory keyring shared by Web (WASM), Tauri and Mobile.
/// Secrets never leave Rust; callers only hold opaque UUID handles.
#[derive(Default)]
pub struct Session {
    keyring: HashMap<Uuid, SecretEntry>,
    /// Random per-session key for secret reuse tags (dropped on wipe).
    tag_key: Option<Zeroizing<[u8; KEY_SIZE]>>,
}

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(&mut self, entry: SecretEntry) -> String {
        let id = Uuid::new_v4();
        self.keyring.insert(id, entry);
        id.to_string()
    }

    fn entry(&self, handle: &str) -> Option<&SecretEntry> {
        self.keyring.get(&Uuid::parse_str(handle).ok()?)
    }

    fn identity(&self, handle: &str) -> Result<&IdentityKeys, SessionError> {
        match self.entry(handle) {
            Some(SecretEntry::Identity(id)) => Ok(id),
            _ => Err(SessionError::KeyUnknown),
        }
    }

    fn symmetric(&self, handle: &str) -> Result<&[u8; KEY_SIZE], SessionError> {
        match self.entry(handle) {
            Some(SecretEntry::Symmetric(k)) => Ok(k),
            _ => Err(SessionError::KeyUnknown),
        }
    }

    fn tag_key(&mut self) -> Result<Zeroizing<[u8; KEY_SIZE]>, SessionError> {
        Ok(match &self.tag_key {
            Some(k) => k.clone(),
            None => self.tag_key.insert(key::generate_vault_key()?).clone(),
        })
    }

    // ── Account ─────────────────────────────────────────────────────────────

    /// Everything `/auth/register/` needs. The recovery key leaves once, to be shown to the user.
    pub fn register(&mut self, master_password: &str) -> Result<Value, SessionError> {
        let user_uuid = Uuid::new_v4();
        let uid = *user_uuid.as_bytes();
        let salt = key::generate_salt()?;
        let kdf = KdfParams::default();
        let account =
            key::derive_account_keys(normalize_password(master_password).as_bytes(), &salt, kdf)?;
        let identity = IdentityKeys::generate()?;
        let public = PublicIdentity::sign(&identity, &uid)?;
        let recovery_key = key::generate_recovery_key()?;
        let recovery = key::derive_recovery_keys(&recovery_key)?;
        let encrypted = crypto::encrypt_identity(&account.enc_key, &identity, &uid)?;
        let recovery_encrypted = crypto::encrypt_identity(&recovery.enc_key, &identity, &uid)?;
        let handle = self.insert(SecretEntry::Identity(Box::new(identity)));

        Ok(json!({
            "payload": {
                "id": user_uuid.to_string(),
                "auth_key": b64_encode(&*account.auth_key),
                "recovery_auth_key": b64_encode(&*recovery.auth_key),
                "public_key": b64_encode(&public.x25519_public),
                "mlkem_public_key": b64_encode(&public.mlkem_public),
                "ed25519_public_key": b64_encode(&public.ed25519_public),
                "mldsa_public_key": b64_encode(&public.ml_dsa_public),
                "key_binding_signature": b64_encode(&public.signature),
                "encrypted_private_key": b64_encode(&encrypted),
                "recovery_encrypted_private_key": b64_encode(&recovery_encrypted),
                "salt": b64_encode(&salt),
                "kdf_memory_kib": kdf.memory_kib,
                "kdf_iterations": kdf.iterations,
                "kdf_parallelism": kdf.lanes,
            },
            "recoveryKey": b64_encode(&*recovery_key),
            "privateKey": handle,
        }))
    }

    /// `/prelogin` params + master password → `authKey` for `/login`, `encKey` kept as a handle.
    pub fn derive_login(
        &mut self,
        master_password: &str,
        salt_b64: &str,
        memory_kib: u32,
        iterations: u32,
        lanes: u32,
    ) -> Result<Value, SessionError> {
        let kdf = KdfParams { memory_kib, iterations, lanes };
        let account = key::derive_account_keys(
            normalize_password(master_password).as_bytes(),
            &b64_decode(salt_b64)?,
            kdf,
        )?;
        let enc_key = self.insert(SecretEntry::Symmetric(account.enc_key));
        Ok(json!({ "authKey": b64_encode(&*account.auth_key), "encKey": enc_key }))
    }

    pub fn derive_recovery(&mut self, recovery_key_b64: &str) -> Result<Value, SessionError> {
        let recovery_key = Zeroizing::new(decode_array::<KEY_SIZE>(recovery_key_b64)?);
        let recovery = key::derive_recovery_keys(&recovery_key)?;
        let enc_key = self.insert(SecretEntry::Symmetric(recovery.enc_key));
        Ok(json!({ "authKey": b64_encode(&*recovery.auth_key), "encKey": enc_key }))
    }

    /// Decrypts the private identity; the `encKey` handle is consumed on success.
    pub fn unlock_private_key(
        &mut self,
        enc_handle: &str,
        own_identity: &PublicIdentityDto,
        encrypted_b64: &str,
    ) -> Result<String, SessionError> {
        let identity = crypto::decrypt_identity(
            self.symmetric(enc_handle)?,
            &own_identity.to_core()?,
            &b64_decode(encrypted_b64)?,
        )?;
        self.forget(enc_handle);
        Ok(self.insert(SecretEntry::Identity(Box::new(identity))))
    }

    /// New master password (change or reset): re-encrypts the identity, returns the server payload.
    pub fn rekey_account(
        &self,
        priv_handle: &str,
        user_id: &str,
        new_password: &str,
    ) -> Result<Value, SessionError> {
        let identity = self.identity(priv_handle)?;
        let uid = decode_uuid(user_id, "user_id")?;
        let salt = key::generate_salt()?;
        let kdf = KdfParams::default();
        let account =
            key::derive_account_keys(normalize_password(new_password).as_bytes(), &salt, kdf)?;
        let encrypted = crypto::encrypt_identity(&account.enc_key, identity, &uid)?;

        Ok(json!({
            "new_auth_key": b64_encode(&*account.auth_key),
            "new_salt": b64_encode(&salt),
            "new_encrypted_private_key": b64_encode(&encrypted),
            "kdf_memory_kib": kdf.memory_kib,
            "kdf_iterations": kdf.iterations,
            "kdf_parallelism": kdf.lanes,
        }))
    }

    // ── Vault keys ──────────────────────────────────────────────────────────

    pub fn create_vault_key(&mut self) -> Result<String, SessionError> {
        Ok(self.insert(SecretEntry::Symmetric(key::generate_vault_key()?)))
    }

    /// `recipient = None` wraps the vault key for oneself.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_vault_key(
        &self,
        priv_handle: &str,
        sender_id: &str,
        recipient: Option<&PublicIdentityDto>,
        vault_id: &str,
        vault_key_handle: &str,
        expected_recipient_id: Option<&str>,
        pinned_fp: Option<&str>,
    ) -> Result<String, SessionError> {
        let identity = self.identity(priv_handle)?;
        let sender = decode_uuid(sender_id, "sender_id")?;
        let vid = decode_uuid(vault_id, "vault_id")?;
        let peer = resolve_peer(identity, &sender, recipient, expected_recipient_id, pinned_fp)?;
        let vault_key = self.symmetric(vault_key_handle)?;
        let wrapped = crypto::encrypt_vault_key(identity, &sender, &peer, &vid, vault_key)?;
        Ok(b64_encode(&wrapped.to_bytes()))
    }

    /// `sender = None` unwraps a vault key wrapped by oneself.
    #[allow(clippy::too_many_arguments)]
    pub fn unwrap_vault_key(
        &mut self,
        priv_handle: &str,
        recipient_id: &str,
        sender: Option<&PublicIdentityDto>,
        expected_sender_id: Option<&str>,
        vault_id: &str,
        wrapped_b64: &str,
        pinned_fp: Option<&str>,
    ) -> Result<String, SessionError> {
        let identity = self.identity(priv_handle)?;
        let rec = decode_uuid(recipient_id, "recipient_id")?;
        let vid = decode_uuid(vault_id, "vault_id")?;
        let peer = resolve_peer(identity, &rec, sender, expected_sender_id, pinned_fp)?;
        let wrapped = crypto::WrappedVaultKey::from_bytes(
            &vid,
            peer.user_id(),
            &rec,
            &b64_decode(wrapped_b64)?,
        )?;
        let vault_key = crypto::decrypt_vault_key(identity, &rec, &peer, &wrapped, &vid)?;
        Ok(self.insert(SecretEntry::Symmetric(vault_key)))
    }

    // ── Peers & server trust ────────────────────────────────────────────────

    pub fn verify_peer_identity(
        &self,
        received: &PublicIdentityDto,
        expected_user_id: &str,
        pinned_fp: Option<&str>,
    ) -> Result<Value, SessionError> {
        let expected = decode_uuid(expected_user_id, "user_id")?;
        let (peer, status) = key::verify_peer_identity(&received.to_core()?, &expected, pinned_fp)?;
        Ok(json!({
            "userId": encode_uuid(peer.user_id())?,
            "x25519Public": b64_encode(peer.x25519_public()),
            "mlkemPublic": b64_encode(peer.mlkem_public()),
            "ed25519Public": b64_encode(peer.ed25519_public()),
            "mlDsaPublic": b64_encode(peer.ml_dsa_public()),
            "status": match status {
                TrustStatus::Pinned => "pinned",
                TrustStatus::FirstUse => "first_use",
            },
        }))
    }

    pub fn fingerprint(&self, public_identity: &PublicIdentityDto) -> Result<String, SessionError> {
        Ok(public_identity.to_core()?.fingerprint()?)
    }

    /// Do the server-served public key(s) belong to our identity?
    /// Accepts an X25519 Base64 string or an object with the four hybrid public keys.
    pub fn owns_public_key(&self, priv_handle: &str, expected: &Value) -> Result<bool, SessionError> {
        let id = self.identity(priv_handle)?;
        let keys: [(&str, &[u8]); 4] = [
            ("public_key", &id.x25519_public),
            ("mlkem_public_key", &id.mlkem_public),
            ("ed25519_public_key", &id.ed25519_public),
            ("mldsa_public_key", &id.ml_dsa_public),
        ];
        Ok(match expected {
            Value::String(s) => *s == b64_encode(&id.x25519_public),
            Value::Object(m) => keys
                .iter()
                .all(|(field, key)| m.get(*field).and_then(Value::as_str) == Some(&b64_encode(key))),
            _ => false,
        })
    }

    /// Opaque device-pin tags keyed by the private key: storage slot + one tag per vault id.
    pub fn device_pin(&self, priv_handle: &str, vault_ids: &[String]) -> Result<Value, SessionError> {
        let id = self.identity(priv_handle)?;
        let mut slot = trust_tag(id, "slot", &[])?;
        slot.truncate(32);
        let vaults = vault_ids
            .iter()
            .map(|v| trust_tag(id, "vault", &[v.as_bytes()]))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({ "slot": slot, "vaults": vaults }))
    }

    /// Keyed fingerprint of a vault key, bound to its vault id.
    pub fn vault_key_tag(
        &self,
        priv_handle: &str,
        vault_key_handle: &str,
        vault_id: &str,
    ) -> Result<String, SessionError> {
        let id = self.identity(priv_handle)?;
        let vault_key = self.symmetric(vault_key_handle)?;
        trust_tag(id, "vault-key", &[vault_id.as_bytes(), &[0u8], vault_key])
    }

    // ── Vault objects ───────────────────────────────────────────────────────
    // Secret fields (see `redaction`) never leave Rust unless explicitly revealed.

    pub fn seal(
        &self,
        vk_handle: &str,
        message_type: u8,
        vault_id: &str,
        object_id: &str,
        value: &Value,
    ) -> Result<String, SessionError> {
        check_object_type(message_type)?;
        let vault_key = self.symmetric(vk_handle)?;
        let vid = decode_uuid(vault_id, "vault_id")?;
        let oid = decode_uuid(object_id, "object_id")?;
        let pt = Zeroizing::new(
            serde_json::to_vec(value).map_err(|e| SessionError::Serialization(e.to_string()))?,
        );
        Ok(b64_encode(&crypto::encrypt_data(vault_key, message_type, &vid, &oid, &pt)?))
    }

    /// Batch decrypt of objects WITHOUT secret fields; an unreadable item yields `value: null`.
    pub fn open_many(
        &self,
        vk_handle: &str,
        message_type: u8,
        vault_id: &str,
        items: &[CipherItem],
    ) -> Result<Value, SessionError> {
        check_plain_type(message_type)?;
        let vault_key = self.symmetric(vk_handle)?;
        let vid = decode_uuid(vault_id, "vault_id")?;
        Ok(items
            .iter()
            .map(|it| {
                let value = open_object(vault_key, message_type, &vid, &it.id, &it.ciphertext).ok();
                json!({ "id": it.id, "value": value })
            })
            .collect())
    }

    /// Like `open_many`, but secrets are stripped and replaced by facts (set, reuse tag).
    pub fn open_many_redacted(
        &mut self,
        vk_handle: &str,
        message_type: u8,
        vault_id: &str,
        items: &[CipherItem],
    ) -> Result<Value, SessionError> {
        check_object_type(message_type)?;
        let tag_key = self.tag_key()?;
        let vault_key = self.symmetric(vk_handle)?;
        let vid = decode_uuid(vault_id, "vault_id")?;
        items
            .iter()
            .map(|it| match open_object(vault_key, message_type, &vid, &it.id, &it.ciphertext) {
                Ok(val) if secrets_valid(message_type, &val) => Ok(json!({
                    "id": it.id,
                    "value": redact(message_type, &val),
                    "secrets": secret_facts(message_type, &val, &tag_key)?,
                })),
                _ => Ok(json!({ "id": it.id, "value": null, "secrets": {} })),
            })
            .collect()
    }

    /// One secret field in clear, for an explicit user action ("show" / "copy").
    pub fn reveal_secret(
        &self,
        vk_handle: &str,
        message_type: u8,
        vault_id: &str,
        object_id: &str,
        ciphertext: &str,
        path: &str,
    ) -> Result<String, SessionError> {
        check_object_type(message_type)?;
        if !is_known_secret_field(message_type, path) {
            return Err(SessionError::InvalidInput(format!("Unknown secret field: {path}")));
        }
        let vault_key = self.symmetric(vk_handle)?;
        let vid = decode_uuid(vault_id, "vault_id")?;
        let val = open_object(vault_key, message_type, &vid, object_id, ciphertext)?;
        secret_at(&val, path)
            .filter(|_| secrets_valid(message_type, &val))
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or_else(|| SessionError::InvalidInput("Invalid decrypted object".into()))
    }

    /// Decrypts (`ciphertext = None`: new object), applies `patch`, validates and re-encrypts.
    /// Secrets absent from the patch are kept; unknown fields survive.
    pub fn reseal_patch(
        &mut self,
        vk_handle: &str,
        message_type: u8,
        vault_id: &str,
        object_id: &str,
        ciphertext: Option<&str>,
        patch: &Value,
    ) -> Result<Value, SessionError> {
        check_object_type(message_type)?;
        let tag_key = self.tag_key()?;
        let prev = match ciphertext {
            Some(ct) => {
                let vid = decode_uuid(vault_id, "vault_id")?;
                open_object(self.symmetric(vk_handle)?, message_type, &vid, object_id, ct)?
            }
            None => Value::Object(Map::new()),
        };
        let next = merge_secrets(message_type, &prev, patch)?;
        if !secrets_valid(message_type, &next) {
            return Err(SessionError::InvalidInput("Invalid secret field".into()));
        }
        Ok(json!({
            "ciphertext": self.seal(vk_handle, message_type, vault_id, object_id, &next)?,
            "value": redact(message_type, &next),
            "secrets": secret_facts(message_type, &next, &tag_key)?,
        }))
    }

    // ── Lifecycle ───────────────────────────────────────────────────────────

    pub fn forget(&mut self, handle: &str) {
        if let Ok(id) = Uuid::parse_str(handle) {
            self.keyring.remove(&id);
        }
    }

    /// Lock: drops every key; reuse tags become unlinkable across sessions.
    pub fn wipe(&mut self) {
        self.keyring.clear();
        self.tag_key = None;
    }

    // ── Web-only: encrypted identity blob for F5 persistence ────────────────

    #[cfg(feature = "session-export")]
    pub fn export_identity_for_session(
        &self,
        priv_handle: &str,
        enc_key_b64: &str,
    ) -> Result<Value, SessionError> {
        let id = self.identity(priv_handle)?;
        let enc_key = Zeroizing::new(decode_array::<KEY_SIZE>(enc_key_b64)?);
        let uid = decode_uuid(SESSION_EXPORT_USER_ID, "user_id")?;
        let blob = crypto::encrypt_identity(&enc_key, id, &uid)?;
        let own_identity = PublicIdentityDto::from_core(&PublicIdentity::sign(id, &uid)?)?;
        Ok(json!({ "ownIdentity": own_identity, "blob": b64_encode(&blob) }))
    }

    #[cfg(feature = "session-export")]
    pub fn import_identity_for_session(
        &mut self,
        enc_key_b64: &str,
        own_identity: &PublicIdentityDto,
        blob_b64: &str,
    ) -> Result<String, SessionError> {
        let enc_key = Zeroizing::new(decode_array::<KEY_SIZE>(enc_key_b64)?);
        let identity =
            crypto::decrypt_identity(&enc_key, &own_identity.to_core()?, &b64_decode(blob_b64)?)?;
        Ok(self.insert(SecretEntry::Identity(Box::new(identity))))
    }
}
