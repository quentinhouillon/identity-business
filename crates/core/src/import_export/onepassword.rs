use csv::{ReaderBuilder, StringRecord, Writer};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::{format_otpauth, now_utc, parse_totp_or_secret};
use crate::models::{Node, Vault};

const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

#[derive(Debug, Serialize, Deserialize)]
pub struct OnePasswordBundle {
    pub vault: Vault,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Error)]
pub enum OnePasswordError {
    #[error("invalid 1Password CSV: {0}")]
    Csv(#[from] csv::Error),

    #[error("missing required column headers in 1Password CSV")]
    MissingHeaders,
}

#[derive(Default)]
struct Columns {
    title: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    otp: Option<usize>,
    item_type: Option<usize>,
}

impl Columns {
    fn from_headers(headers: &StringRecord) -> Result<Self, OnePasswordError> {
        let mut cols = Self::default();

        for (index, raw) in headers.iter().enumerate() {
            match raw.trim().to_ascii_lowercase().as_str() {
                "title" => cols.title = Some(index),
                "url" | "website" => cols.url = Some(index),
                "username" => cols.username = Some(index),
                "password" => cols.password = Some(index),
                "otpauth" | "one-time password" | "totp" => cols.otp = Some(index),
                "type" | "category" => cols.item_type = Some(index),
                _ => {}
            }
        }

        if (cols.title.is_none() && cols.url.is_none())
            || (cols.username.is_none() && cols.password.is_none())
        {
            return Err(OnePasswordError::MissingHeaders);
        }

        Ok(cols)
    }
}

pub fn export_onepassword_csv(nodes: &[Node]) -> Result<Vec<u8>, OnePasswordError> {
    let mut writer = Writer::from_writer(Vec::new());
    writer.write_record(["Title", "Url", "Username", "Password", "OTPAuth"])?;

    for node in nodes {
        let otp = node
            .totp
            .as_ref()
            .map(|totp| format_otpauth(node, totp))
            .unwrap_or_default();

        writer.write_record([
            node.platform.as_str(),
            "",
            node.username.as_str(),
            node.password.as_str(),
            otp.as_str(),
        ])?;
    }

    writer
        .into_inner()
        .map_err(|err| OnePasswordError::Csv(csv::Error::from(err.into_error())))
}

pub fn import_onepassword_csv(data: &[u8]) -> Result<OnePasswordBundle, OnePasswordError> {
    let data = data.strip_prefix(UTF8_BOM).unwrap_or(data);
    let mut reader = ReaderBuilder::new().flexible(true).from_reader(data);
    let columns = Columns::from_headers(reader.headers()?)?;
    let now = now_utc();

    let mut nodes = Vec::new();
    for record in reader.records() {
        let record = record?;

        if let Some(kind) = get_field(&record, columns.item_type) {
            if !kind.is_empty()
                && !kind.eq_ignore_ascii_case("login")
                && !kind.eq_ignore_ascii_case("password")
            {
                continue;
            }
        }

        let platform = get_field(&record, columns.title)
            .filter(|s| !s.is_empty())
            .or_else(|| get_field(&record, columns.url))
            .unwrap_or_default()
            .to_string();
        let username = get_field(&record, columns.username)
            .unwrap_or_default()
            .to_string();
        let password = columns
            .password
            .and_then(|i| record.get(i))
            .unwrap_or_default()
            .to_string();

        if platform.is_empty() && username.is_empty() && password.is_empty() {
            continue;
        }

        let totp = get_field(&record, columns.otp).and_then(parse_totp_or_secret);

        nodes.push(Node {
            id: Uuid::new_v4(),
            platform,
            username,
            password,
            created_at: now,
            updated_at: now,
            password_expires_at: None,
            totp,
        });
    }

    let vault = Vault {
        id: Uuid::new_v4(),
        name: "1Password Import".to_string(),
        is_default: false,
        created_at: now,
        updated_at: now,
    };

    Ok(OnePasswordBundle { vault, nodes })
}

fn get_field(record: &StringRecord, index: Option<usize>) -> Option<&str> {
    index.and_then(|i| record.get(i)).map(str::trim)
}
