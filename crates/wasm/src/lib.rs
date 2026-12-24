pub mod helper;

use std::cell::RefCell;

use helper::{decode_base64, encode_base64, input_error, js_error, session_error};
use project_core::{
    business::graph_services::{
        BlastRadiusNode, VaultHealthNode, blast_radius, vault_health_at_timestamp,
    },
    crypto::totp,
    import_export::{
        bitwarden::{export_bitwarden as core_export_bitwarden, import_bitwarden as core_import_bitwarden},
        json::{export_json as core_export_json, import_json as core_import_json},
        kdbx::{export_kdbx as core_export_kdbx, import_kdbx as core_import_kdbx},
        onepassword::{
            export_onepassword_csv as core_export_onepassword_csv,
            import_onepassword_csv as core_import_onepassword_csv,
        },
    },
    models::{Edge, Group, History, Node, Vault},
    session::{
        Session as CoreSession,
        dispatch::{dispatch_async, dispatch_sync, is_async_op},
    },
};
use uuid::Uuid;
use wasm_bindgen::prelude::*;

/* -------------------------------------------------------------------------- */
/* Session (opaque keyring + dispatcher)                                      */
/* -------------------------------------------------------------------------- */

/// Opaque session holding all secret keys inside WASM memory.
/// JS callers only exchange JSON payloads and opaque UUID key handles.
#[wasm_bindgen(js_name = Session)]
#[derive(Default)]
pub struct WasmSession {
    inner: RefCell<CoreSession>,
}

#[wasm_bindgen(js_class = Session)]
impl WasmSession {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs one `{ op, args }` operation; `args_json` is a JSON array.
    /// Network ops (`checkIdentifiers`, `breached`) never borrow the session across `.await`.
    pub async fn call(&self, op: &str, args_json: &str) -> Result<String, JsValue> {
        let args: serde_json::Value =
            serde_json::from_str(args_json).map_err(|e| input_error(&e.to_string()))?;

        let result = if is_async_op(op) {
            dispatch_async(op, args).await.map_err(session_error)?
        } else {
            let mut session = self.inner.borrow_mut();
            dispatch_sync(&mut session, op, args).map_err(session_error)?
        };

        serde_json::to_string(&result).map_err(js_error)
    }
}

/* -------------------------------------------------------------------------- */
/* Graph algorithms                                                           */
/* -------------------------------------------------------------------------- */

#[wasm_bindgen]
pub fn blast_radius_wasm(
    edges_json: &str,
    nodes_json: &str,
    start_id: &str,
) -> Result<JsValue, JsValue> {
    let edges: Vec<Edge> = serde_json::from_str(edges_json).map_err(js_error)?;
    let nodes: Vec<BlastRadiusNode> = serde_json::from_str(nodes_json).map_err(js_error)?;
    let start_id = Uuid::parse_str(start_id).map_err(js_error)?;

    let report = blast_radius(&edges, &nodes, &start_id);

    serde_wasm_bindgen::to_value(&report).map_err(js_error)
}

#[wasm_bindgen]
pub fn vault_health_wasm(
    edges_json: &str,
    nodes_json: &str,
    now_timestamp: i64,
) -> Result<JsValue, JsValue> {
    let edges: Vec<Edge> = serde_json::from_str(edges_json).map_err(js_error)?;
    let nodes: Vec<VaultHealthNode> = serde_json::from_str(nodes_json).map_err(js_error)?;
    let report = vault_health_at_timestamp(&edges, &nodes, now_timestamp)
        .ok_or_else(|| js_error("Invalid timestamp"))?;

    serde_wasm_bindgen::to_value(&report).map_err(js_error)
}

/* -------------------------------------------------------------------------- */
/* TOTP                                                                       */
/* -------------------------------------------------------------------------- */

#[wasm_bindgen]
pub fn get_totp_code(node: JsValue, timestamp: u64) -> Result<String, JsValue> {
    let node: Node = serde_wasm_bindgen::from_value(node).map_err(js_error)?;
    let totp = node
        .totp
        .as_ref()
        .ok_or_else(|| js_error("TOTP configuration is missing"))?;

    totp::generate_code(totp, timestamp).map_err(js_error)
}

/* -------------------------------------------------------------------------- */
/* Import / export                                                            */
/* -------------------------------------------------------------------------- */

#[wasm_bindgen]
pub fn export_json(
    vault: JsValue,
    nodes: JsValue,
    edges: JsValue,
    history: JsValue,
    groups: Option<JsValue>,
) -> Result<String, JsValue> {
    let vault: Vault = serde_wasm_bindgen::from_value(vault).map_err(js_error)?;
    let nodes: Vec<Node> = serde_wasm_bindgen::from_value(nodes).map_err(js_error)?;
    let edges: Vec<Edge> = serde_wasm_bindgen::from_value(edges).map_err(js_error)?;
    let history: Vec<History> = serde_wasm_bindgen::from_value(history).map_err(js_error)?;
    let groups: Vec<Group> = match groups {
        Some(value) if !value.is_undefined() && !value.is_null() => {
            serde_wasm_bindgen::from_value(value).map_err(js_error)?
        }
        _ => Vec::new(),
    };

    let data = core_export_json(&vault, &nodes, &edges, &history, &groups).map_err(js_error)?;

    Ok(encode_base64(&data))
}

#[wasm_bindgen]
pub fn import_json(data: &str) -> Result<JsValue, JsValue> {
    let data = decode_base64(data)?;

    let bundle = core_import_json(&data).map_err(|error| js_error(format!("{error:?}")))?;

    serde_wasm_bindgen::to_value(&bundle).map_err(js_error)
}

#[wasm_bindgen]
pub fn export_kdbx(vault: JsValue, nodes: JsValue, password: &str) -> Result<String, JsValue> {
    let vault: Vault = serde_wasm_bindgen::from_value(vault).map_err(js_error)?;
    let nodes: Vec<Node> = serde_wasm_bindgen::from_value(nodes).map_err(js_error)?;

    let data = core_export_kdbx(&vault, &nodes, password).map_err(js_error)?;

    Ok(encode_base64(&data))
}

#[wasm_bindgen]
pub fn import_kdbx(data: &str, password: &str) -> Result<JsValue, JsValue> {
    let data = decode_base64(data)?;

    let bundle = core_import_kdbx(&data, password).map_err(js_error)?;

    serde_wasm_bindgen::to_value(&bundle).map_err(js_error)
}

#[wasm_bindgen]
pub fn export_bitwarden(nodes: JsValue) -> Result<String, JsValue> {
    let nodes: Vec<Node> = serde_wasm_bindgen::from_value(nodes).map_err(js_error)?;

    let data = core_export_bitwarden(&nodes).map_err(js_error)?;

    Ok(encode_base64(&data))
}

#[wasm_bindgen]
pub fn import_bitwarden(data: &str) -> Result<JsValue, JsValue> {
    let data = decode_base64(data)?;

    let bundle = core_import_bitwarden(&data).map_err(js_error)?;

    serde_wasm_bindgen::to_value(&bundle).map_err(js_error)
}

#[wasm_bindgen]
pub fn export_onepassword_csv(nodes: JsValue) -> Result<String, JsValue> {
    let nodes: Vec<Node> = serde_wasm_bindgen::from_value(nodes).map_err(js_error)?;

    let data = core_export_onepassword_csv(&nodes).map_err(js_error)?;

    Ok(encode_base64(&data))
}

#[wasm_bindgen]
pub fn import_onepassword_csv(data: &str) -> Result<JsValue, JsValue> {
    let data = decode_base64(data)?;

    let bundle = core_import_onepassword_csv(&data).map_err(js_error)?;

    serde_wasm_bindgen::to_value(&bundle).map_err(js_error)
}
