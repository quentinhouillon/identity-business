use keepass::{
    Database, DatabaseKey,
    db::{
        DatabaseOpenError, DatabaseSaveError, EntryRef, GroupId, GroupRef, Times, fields,
    },
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::models::{Node, Totp, Vault};

#[derive(Debug, Serialize, Deserialize)]
pub struct KdbxBundle {
    pub vault: Vault,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Error)]
pub enum KdbxError {
    #[error(transparent)]
    Open(#[from] DatabaseOpenError),

    #[error(transparent)]
    Save(#[from] DatabaseSaveError),
}

pub fn export_kdbx(vault: &Vault, nodes: &[Node], password: &str) -> Result<Vec<u8>, KdbxError> {
    let mut db = Database::new_with_root_id(GroupId::from_uuid(vault.id));
    db.meta.database_name = Some(vault.name.clone());
    db.meta.generator = Some("Lair".to_string());

    {
        let mut root = db.root_mut();
        root.name = vault.name.clone();
        root.times.creation = Some(vault.created_at.naive_utc());
        root.times.last_modification = Some(vault.updated_at.naive_utc());
    }

    for node in nodes {
        let id = node.id.into();
        let entry_exists = db.entry(id).is_some();
        let mut root = db.root_mut();
        let mut entry = if entry_exists {
            root.add_entry()
        } else {
            root.add_entry_with_id(id).expect("checked entry id is unused")
        };

        entry.set_unprotected(fields::TITLE, &node.platform);
        entry.set_unprotected(fields::USERNAME, &node.username);
        entry.set_protected(fields::PASSWORD, &node.password);

        if let Some(totp) = &node.totp {
            entry.set_protected(fields::OTP, format_totp(node, totp));
        }

        entry.times.creation = Some(node.created_at.naive_utc());
        entry.times.last_modification = Some(node.updated_at.naive_utc());

        if let Some(expires_at) = node.password_expires_at {
            entry.times.expires = Some(true);
            entry.times.expiry = expires_at.naive_utc();
        }
    }

    let mut output = Vec::new();
    db.save(&mut output, DatabaseKey::new().with_password(password))?;
    Ok(output)
}

pub fn import_kdbx(data: &[u8], password: &str) -> Result<KdbxBundle, KdbxError> {
    let db = Database::parse(data, DatabaseKey::new().with_password(password))?;
    let root = db.root();
    let now = Times::now().and_utc();

    let name = db
        .meta
        .database_name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| (!root.name.is_empty()).then(|| root.name.clone()))
        .unwrap_or_else(|| "Imported Vault".to_string());

    let vault = Vault {
        id: root.id().uuid(),
        name,
        is_default: false,
        created_at: root.times.creation.map(|t| t.and_utc()).unwrap_or(now),
        updated_at: root
            .times
            .last_modification
            .map(|t| t.and_utc())
            .unwrap_or(now),
    };

    let mut nodes = Vec::new();
    collect_group_nodes(root, db.meta.recyclebin_uuid, &mut nodes);

    Ok(KdbxBundle { vault, nodes })
}

fn collect_group_nodes(group: GroupRef<'_>, recycle_bin: Option<Uuid>, out: &mut Vec<Node>) {
    if recycle_bin == Some(group.id().uuid()) {
        return;
    }

    for entry in group.entries() {
        out.push(entry_to_node(&entry));
    }

    for child in group.groups() {
        collect_group_nodes(child, recycle_bin, out);
    }
}

fn entry_to_node(entry: &EntryRef<'_>) -> Node {
    let now = Times::now().and_utc();
    let platform = entry
        .get_title()
        .filter(|s| !s.is_empty())
        .or_else(|| entry.get_url())
        .unwrap_or_default()
        .to_string();

    let password_expires_at = entry
        .times
        .expires
        .filter(|&expires| expires)
        .map(|_| entry.times.expiry.and_utc());

    Node {
        id: entry.id().uuid(),
        platform,
        username: entry.get_username().unwrap_or_default().to_string(),
        password: entry.get_password().unwrap_or_default().to_string(),
        created_at: entry.times.creation.map(|t| t.and_utc()).unwrap_or(now),
        updated_at: entry
            .times
            .last_modification
            .map(|t| t.and_utc())
            .unwrap_or(now),
        password_expires_at,
        totp: entry.get_raw_otp_value().and_then(parse_totp),
    }
}

fn format_totp(node: &Node, totp: &Totp) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&algorithm={}&digits={}&period={}",
        node.platform, node.username, totp.secret, totp.algorithm, totp.digits, totp.period
    )
}

fn parse_totp(uri: &str) -> Option<Totp> {
    if !uri.starts_with("otpauth://") {
        return None;
    }

    let (_, query) = uri.rsplit_once('?')?;
    let mut secret = None;
    let mut algorithm = "SHA1".to_string();
    let mut digits = 6;
    let mut period = 30;

    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        match key {
            "secret" => {
                let cleaned = value
                    .replace("%3D", "")
                    .replace("%3d", "")
                    .replace("%20", "")
                    .replace(['=', '+', ' '], "")
                    .to_ascii_uppercase();
                if !cleaned.is_empty() {
                    secret = Some(cleaned);
                }
            }
            "algorithm" if !value.is_empty() => algorithm = value.to_ascii_uppercase(),
            "digits" => {
                if let Ok(parsed) = value.parse() {
                    digits = parsed;
                }
            }
            "period" => {
                if let Ok(parsed) = value.parse() {
                    period = parsed;
                }
            }
            _ => {}
        }
    }

    Some(Totp {
        secret: secret?,
        algorithm,
        digits,
        period,
    })
}
