use std::collections::VecDeque;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::business::{have_i_been_pwned_service, xposedornot_service};
use crate::session::{CipherItem, PublicIdentityDto, Session, SessionError};

/// Positional JSON arguments of one operation.
struct Args(VecDeque<Value>);

impl Args {
    fn from_value(args: Value) -> Result<Self, SessionError> {
        match args {
            Value::Array(v) => Ok(Self(v.into())),
            Value::Null => Ok(Self(VecDeque::new())),
            _ => Err(SessionError::InvalidInput("args must be a JSON array".into())),
        }
    }

    fn next<T: DeserializeOwned>(&mut self) -> Result<T, SessionError> {
        let v = self
            .0
            .pop_front()
            .ok_or_else(|| SessionError::InvalidInput("Missing argument".into()))?;
        serde_json::from_value(v).map_err(|e| SessionError::InvalidInput(e.to_string()))
    }

    fn opt<T: DeserializeOwned>(&mut self) -> Result<Option<T>, SessionError> {
        match self.0.pop_front() {
            None | Some(Value::Null) => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| SessionError::InvalidInput(e.to_string())),
        }
    }
}

fn to_json(v: impl serde::Serialize) -> Result<Value, SessionError> {
    serde_json::to_value(v).map_err(|e| SessionError::Serialization(e.to_string()))
}

/// Network ops: run without borrowing the `Session` (no lock held across `.await`).
pub fn is_async_op(op: &str) -> bool {
    matches!(op, "checkIdentifiers" | "breached")
}

/// Single `{ op, args }` entry point shared by every client (WASM worker, Tauri, Mobile).
/// Op names and argument order match the web `vaultCrypto` façade.
pub fn dispatch_sync(session: &mut Session, op: &str, args: Value) -> Result<Value, SessionError> {
    let mut a = Args::from_value(args)?;

    match op {
        "register" => session.register(&a.next::<String>()?),
        "deriveLogin" => session.derive_login(
            &a.next::<String>()?,
            &a.next::<String>()?,
            a.next()?,
            a.next()?,
            a.next()?,
        ),
        "deriveRecovery" => session.derive_recovery(&a.next::<String>()?),
        "unlockPrivateKey" => to_json(session.unlock_private_key(
            &a.next::<String>()?,
            &a.next::<PublicIdentityDto>()?,
            &a.next::<String>()?,
        )?),
        "rekeyAccount" => session.rekey_account(
            &a.next::<String>()?,
            &a.next::<String>()?,
            &a.next::<String>()?,
        ),

        "createVaultKey" => to_json(session.create_vault_key()?),
        "wrapVaultKey" => to_json(session.wrap_vault_key(
            &a.next::<String>()?,
            &a.next::<String>()?,
            a.opt::<PublicIdentityDto>()?.as_ref(),
            &a.next::<String>()?,
            &a.next::<String>()?,
            a.opt::<String>()?.as_deref(),
            a.opt::<String>()?.as_deref(),
        )?),
        "unwrapVaultKey" => to_json(session.unwrap_vault_key(
            &a.next::<String>()?,
            &a.next::<String>()?,
            a.opt::<PublicIdentityDto>()?.as_ref(),
            a.opt::<String>()?.as_deref(),
            &a.next::<String>()?,
            &a.next::<String>()?,
            a.opt::<String>()?.as_deref(),
        )?),

        "verifyPeerIdentity" => session.verify_peer_identity(
            &a.next::<PublicIdentityDto>()?,
            &a.next::<String>()?,
            a.opt::<String>()?.as_deref(),
        ),
        "fingerprint" => to_json(session.fingerprint(&a.next::<PublicIdentityDto>()?)?),
        "ownsPublicKey" => to_json(session.owns_public_key(&a.next::<String>()?, &a.next()?)?),
        "devicePin" => session.device_pin(&a.next::<String>()?, &a.next::<Vec<String>>()?),
        "vaultKeyTag" => to_json(session.vault_key_tag(
            &a.next::<String>()?,
            &a.next::<String>()?,
            &a.next::<String>()?,
        )?),

        "seal" => to_json(session.seal(
            &a.next::<String>()?,
            a.next()?,
            &a.next::<String>()?,
            &a.next::<String>()?,
            &a.next()?,
        )?),
        "openMany" => session.open_many(
            &a.next::<String>()?,
            a.next()?,
            &a.next::<String>()?,
            &a.next::<Vec<CipherItem>>()?,
        ),
        "openManyRedacted" => session.open_many_redacted(
            &a.next::<String>()?,
            a.next()?,
            &a.next::<String>()?,
            &a.next::<Vec<CipherItem>>()?,
        ),
        "revealSecret" => to_json(session.reveal_secret(
            &a.next::<String>()?,
            a.next()?,
            &a.next::<String>()?,
            &a.next::<String>()?,
            &a.next::<String>()?,
            &a.next::<String>()?,
        )?),
        "resealPatch" => session.reseal_patch(
            &a.next::<String>()?,
            a.next()?,
            &a.next::<String>()?,
            &a.next::<String>()?,
            a.opt::<String>()?.as_deref(),
            &a.next()?,
        ),

        "forget" => {
            session.forget(&a.next::<String>()?);
            Ok(Value::Null)
        }
        "wipe" => {
            session.wipe();
            Ok(Value::Null)
        }

        #[cfg(feature = "session-export")]
        "exportIdentityForSession" => {
            session.export_identity_for_session(&a.next::<String>()?, &a.next::<String>()?)
        }
        #[cfg(feature = "session-export")]
        "importIdentityForSession" => to_json(session.import_identity_for_session(
            &a.next::<String>()?,
            &a.next::<PublicIdentityDto>()?,
            &a.next::<String>()?,
        )?),

        other => Err(SessionError::UnknownOperation(other.into())),
    }
}

/// Dispatches async network operations without holding a lock on `Session`.
pub async fn dispatch_async(op: &str, args: Value) -> Result<Value, SessionError> {
    let mut a = Args::from_value(args)?;
    match op {
        "checkIdentifiers" => to_json(
            xposedornot_service::check_identifiers(a.next()?)
                .await
                .map_err(|e| SessionError::Network(e.to_string()))?,
        ),
        "breached" => to_json(
            have_i_been_pwned_service::check_passwords(a.next()?)
                .await
                .map_err(|e| SessionError::Network(e.to_string()))?,
        ),
        other => Err(SessionError::UnknownOperation(other.into())),
    }
}
