use base64::{Engine as _, engine::general_purpose::STANDARD};
use core_lair::session::SessionError;
use serde::Serialize;
use thiserror::Error;

/* -------------------------------------------------------------------------- */
/* Errors: serialized to JS as { code, message } (matches core-wasm)          */
/* -------------------------------------------------------------------------- */

#[derive(Debug, Error, Serialize)]
#[error("{code}: {message}")]
pub struct CoreError {
    pub code: String,
    pub message: String,
}

impl CoreError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn generic(error: impl ToString) -> Self {
        Self::new("ERROR", error.to_string())
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new("INVALID_INPUT", message)
    }

    pub fn from_session(error: SessionError) -> Self {
        Self::new(error.code(), error.to_string())
    }
}

/* -------------------------------------------------------------------------- */
/* Decoding / encoding                                                        */
/* -------------------------------------------------------------------------- */

pub fn decode_base64(value: &str) -> Result<Vec<u8>, CoreError> {
    STANDARD
        .decode(value)
        .map_err(|_| CoreError::invalid_input("Invalid Base64 data"))
}

pub fn encode_base64(value: &[u8]) -> String {
    STANDARD.encode(value)
}
