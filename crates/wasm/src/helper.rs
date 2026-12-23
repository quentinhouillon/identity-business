use base64::{Engine as _, engine::general_purpose::STANDARD};
use project_core::session::SessionError;
use serde::Serialize;
use wasm_bindgen::JsValue;

/* -------------------------------------------------------------------------- */
/* Errors: every error thrown to JS is { code, message }                      */
/* -------------------------------------------------------------------------- */

#[derive(Serialize)]
struct JsErrorOut<'a> {
    code: &'a str,
    message: String,
}

fn to_js_error(code: &str, message: String) -> JsValue {
    serde_wasm_bindgen::to_value(&JsErrorOut {
        code,
        message: message.clone(),
    })
    .unwrap_or_else(|_| JsValue::from_str(&message))
}

pub fn js_error(error: impl ToString) -> JsValue {
    to_js_error("ERROR", error.to_string())
}

pub fn input_error(message: &str) -> JsValue {
    to_js_error("INVALID_INPUT", message.to_string())
}

pub fn session_error(error: SessionError) -> JsValue {
    to_js_error(error.code(), error.to_string())
}

/* -------------------------------------------------------------------------- */
/* Decoding / encoding                                                        */
/* -------------------------------------------------------------------------- */

pub fn decode_base64(value: &str) -> Result<Vec<u8>, JsValue> {
    STANDARD
        .decode(value)
        .map_err(|_| input_error("Invalid Base64 data"))
}

pub fn encode_base64(value: &[u8]) -> String {
    STANDARD.encode(value)
}
