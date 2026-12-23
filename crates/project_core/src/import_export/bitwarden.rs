use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::{clean_totp_secret, format_otpauth, now_utc, parse_otpauth};
use crate::models::{Node, Totp, Vault};

const BITWARDEN_LOGIN_TYPE: u8 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub struct BitwardenBundle {
    pub vault: Vault,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Error)]
pub enum BitwardenError {
    #[error("invalid Bitwarden JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),

    #[error("encrypted Bitwarden exports are not supported")]
    EncryptedNotSupported,
}

#[derive(Debug, Serialize, Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<serde_json::Value>,
    #[serde(default)]
    items: Vec<BitwardenItem>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(rename = "type")]
    item_type: u8,
    #[serde(default)]
    name: String,
    #[serde(default)]
    login: Option<BitwardenLogin>,
    #[serde(default)]
    creation_date: Option<DateTime<Utc>>,
    #[serde(default)]
    revision_date: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    uris: Vec<BitwardenUri>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

pub fn export_bitwarden(nodes: &[Node]) -> Result<Vec<u8>, BitwardenError> {
    let export: BitwardenExport = BitwardenExport {
        encrypted: false,
        folders: Vec::new(),
        items: nodes.iter().map(node_to_item).collect(),
    };

    Ok(serde_json::to_vec_pretty(&export)?)
}

pub fn import_bitwarden(data: &[u8]) -> Result<BitwardenBundle, BitwardenError> {
    let export: BitwardenExport = serde_json::from_slice(data)?;
    if export.encrypted {
        return Err(BitwardenError::EncryptedNotSupported);
    }

    let now = now_utc();
    let nodes = export
        .items
        .into_iter()
        .filter_map(|item| item_to_node(item, now))
        .collect();

    let vault = Vault {
        id: Uuid::new_v4(),
        name: "Bitwarden Import".to_string(),
        is_default: false,
        created_at: now,
        updated_at: now,
    };

    Ok(BitwardenBundle { vault, nodes })
}

fn node_to_item(node: &Node) -> BitwardenItem {
    BitwardenItem {
        id: Some(node.id.to_string()),
        item_type: BITWARDEN_LOGIN_TYPE,
        name: node.platform.clone(),
        login: Some(BitwardenLogin {
            uris: Vec::new(),
            username: Some(node.username.clone()),
            password: Some(node.password.clone()),
            totp: node.totp.as_ref().map(|totp| format_otpauth(node, totp)),
        }),
        creation_date: Some(node.created_at),
        revision_date: Some(node.updated_at),
    }
}

fn item_to_node(item: BitwardenItem, now: DateTime<Utc>) -> Option<Node> {
    if item.item_type != BITWARDEN_LOGIN_TYPE {
        return None;
    }
    let login = item.login?;

    let id = item
        .id
        .as_deref()
        .and_then(|raw| Uuid::parse_str(raw).ok())
        .unwrap_or_else(Uuid::new_v4);

    let platform = if !item.name.is_empty() {
        item.name
    } else {
        login
            .uris
            .into_iter()
            .filter_map(|u| u.uri)
            .find(|u| !u.is_empty())
            .unwrap_or_default()
    };

    Some(Node {
        id,
        platform,
        username: login.username.unwrap_or_default(),
        password: login.password.unwrap_or_default(),
        created_at: item.creation_date.unwrap_or(now),
        updated_at: item.revision_date.unwrap_or(now),
        password_expires_at: None,
        totp: login.totp.as_deref().and_then(parse_bitwarden_totp),
    })
}

fn parse_bitwarden_totp(raw: &str) -> Option<Totp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with("otpauth://") {
        return parse_otpauth(trimmed);
    }

    Some(Totp {
        secret: clean_totp_secret(trimmed)?,
        algorithm: "SHA1".to_string(),
        digits: 6,
        period: 30,
    })
}
