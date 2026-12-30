pub mod bitwarden;
pub mod json;
pub mod kdbx;
pub mod onepassword;

use chrono::{DateTime, Utc};
use keepass::db::Times;

use crate::models::{Node, Totp};

pub(crate) fn now_utc() -> DateTime<Utc> {
    Times::now().and_utc()
}

pub(crate) fn format_otpauth(node: &Node, totp: &Totp) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&algorithm={}&digits={}&period={}",
        node.platform, node.username, totp.secret, totp.algorithm, totp.digits, totp.period
    )
}

pub(crate) fn clean_totp_secret(raw: &str) -> Option<String> {
    let cleaned = raw
        .replace("%3D", "")
        .replace("%3d", "")
        .replace("%20", "")
        .replace(['=', '+', ' '], "")
        .to_ascii_uppercase();

    (!cleaned.is_empty()).then_some(cleaned)
}

pub(crate) fn parse_otpauth(uri: &str) -> Option<Totp> {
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
            "secret" => secret = clean_totp_secret(value),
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

pub(crate) fn parse_totp_or_secret(raw: &str) -> Option<Totp> {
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
