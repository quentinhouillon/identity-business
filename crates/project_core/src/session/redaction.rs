//! Secret fields of vault objects. They never leave Rust unless the user reveals one:
//! clients get the object without them, plus facts (set or not, a reuse tag).

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::crypto::{
    crypto::{TYPE_EDGE, TYPE_GROUP, TYPE_NODE},
    key::KEY_SIZE,
};
use crate::session::{SessionError, b64_encode, hmac_sha256};

/// Secret fields per message type, with their maximum length (UTF-16 units, as in JS).
const NODE_SECRET_FIELDS: &[(&str, usize)] = &[("password", 4096), ("totp.secret", 256)];

#[derive(Debug, Serialize)]
pub struct SecretFacts {
    pub set: bool,
    pub tag: Option<String>,
}

fn secret_fields(message_type: u8) -> &'static [(&'static str, usize)] {
    match message_type {
        TYPE_NODE => NODE_SECRET_FIELDS,
        _ => &[],
    }
}

/// Only node (0x02), edge (0x03), and group (0x04) objects go through the generic object ops.
pub fn check_object_type(message_type: u8) -> Result<(), SessionError> {
    match message_type {
        TYPE_NODE | TYPE_EDGE | TYPE_GROUP => Ok(()),
        other => Err(SessionError::UnsupportedMessageType(other)),
    }
}

/// Types that may be decrypted in full: those without secret fields.
pub fn check_plain_type(message_type: u8) -> Result<(), SessionError> {
    check_object_type(message_type)?;
    if secret_fields(message_type).is_empty() {
        Ok(())
    } else {
        Err(SessionError::PlainDecryptionForbidden(message_type))
    }
}

pub fn is_known_secret_field(message_type: u8, path: &str) -> bool {
    secret_fields(message_type).iter().any(|(p, _)| *p == path)
}

pub fn secret_at<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, |cur, seg| cur.as_object()?.get(seg))
}

/// Sets (`Some`) or removes (`None`) the field at `path`; non-object parents become objects.
fn set_at(value: &mut Value, path: &str, new_val: Option<Value>) {
    let mut cur = value;
    let mut segs = path.split('.').peekable();
    while let Some(seg) = segs.next() {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        if segs.peek().is_some() {
            cur = &mut cur[seg]; // inserts Null if missing, turned into an object above
        } else if let Value::Object(map) = cur {
            match new_val {
                Some(v) => map.insert(seg.into(), v),
                None => map.remove(seg),
            };
            return;
        }
    }
}

/// Every secret field is a string within its limit (an absent field is invalid).
pub fn secrets_valid(message_type: u8, value: &Value) -> bool {
    value.is_object()
        && secret_fields(message_type).iter().all(|(path, max)| {
            matches!(secret_at(value, path), Some(Value::String(s)) if s.encode_utf16().count() <= *max)
        })
}

/// Copy of `value` without its secret fields.
pub fn redact(message_type: u8, value: &Value) -> Value {
    let mut copy = value.clone();
    for (path, _) in secret_fields(message_type) {
        set_at(&mut copy, path, None);
    }
    copy
}

/// Applies a client patch (the redacted object as edited): unknown fields come along,
/// a secret absent from the patch keeps its previous value (empty for a new object).
pub fn merge_secrets(message_type: u8, prev: &Value, patch: &Value) -> Result<Value, SessionError> {
    let patch_obj = patch
        .as_object()
        .ok_or_else(|| SessionError::InvalidInput("Patch must be a JSON object".into()))?;

    let mut next = prev.as_object().cloned().unwrap_or_default();
    next.extend(patch_obj.clone());
    let mut next = Value::Object(next);

    for (path, _) in secret_fields(message_type) {
        if secret_at(patch, path).is_none() {
            let kept = secret_at(prev, path).cloned().unwrap_or_else(|| Value::String(String::new()));
            set_at(&mut next, path, Some(kept));
        }
    }
    Ok(next)
}

/// Reuse tag = HMAC(session tag key, path \0 secret), truncated to 16 bytes.
pub fn secret_facts(
    message_type: u8,
    value: &Value,
    tag_key: &[u8; KEY_SIZE],
) -> Result<BTreeMap<&'static str, SecretFacts>, SessionError> {
    secret_fields(message_type)
        .iter()
        .map(|(path, _)| {
            let fact = match secret_at(value, path) {
                Some(Value::String(s)) if !s.is_empty() => {
                    let digest = hmac_sha256(tag_key, &[path.as_bytes(), &[0u8], s.as_bytes()])?;
                    SecretFacts { set: true, tag: Some(b64_encode(&digest[..16])) }
                }
                _ => SecretFacts { set: false, tag: None },
            };
            Ok((*path, fact))
        })
        .collect()
}
