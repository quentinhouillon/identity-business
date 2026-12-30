use core_lair::{
    business::graph_services::{
        BlastRadiusNode, VaultHealthNode, blast_radius as core_blast_radius,
        vault_health_at_timestamp,
    },
    crypto::totp,
    import_export::{
        bitwarden::{
            export_bitwarden as core_export_bitwarden, import_bitwarden as core_import_bitwarden,
        },
        json::{export_json as core_export_json, import_json as core_import_json},
        kdbx::{export_kdbx as core_export_kdbx, import_kdbx as core_import_kdbx},
        onepassword::{
            export_onepassword_csv as core_export_onepassword_csv,
            import_onepassword_csv as core_import_onepassword_csv,
        },
    },
    models::{Edge, Group, History, Node, Vault},
};
use tauri::State;
use uuid::Uuid;

use crate::{
    SessionState,
    helper::{CoreError, decode_base64, encode_base64},
};

#[tauri::command]
pub async fn session_call(
    state: State<'_, SessionState>,
    op: String,
    args_json: String,
) -> Result<String, CoreError> {
    state.call(op, args_json).await
}

#[tauri::command]
pub fn blast_radius(
    edges_json: String,
    nodes_json: String,
    start_id: String,
) -> Result<String, CoreError> {
    let edges: Vec<Edge> =
        serde_json::from_str(&edges_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let nodes: Vec<BlastRadiusNode> =
        serde_json::from_str(&nodes_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let start_id =
        Uuid::parse_str(&start_id).map_err(|e| CoreError::invalid_input(e.to_string()))?;

    let report = core_blast_radius(&edges, &nodes, &start_id);

    serde_json::to_string(&report).map_err(CoreError::generic)
}

#[tauri::command]
pub fn vault_health(
    edges_json: String,
    nodes_json: String,
    now_timestamp: i64,
) -> Result<String, CoreError> {
    let edges: Vec<Edge> =
        serde_json::from_str(&edges_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let nodes: Vec<VaultHealthNode> =
        serde_json::from_str(&nodes_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let report = vault_health_at_timestamp(&edges, &nodes, now_timestamp)
        .ok_or_else(|| CoreError::invalid_input("Invalid timestamp"))?;

    serde_json::to_string(&report).map_err(CoreError::generic)
}

#[tauri::command]
pub fn get_totp_code(node_json: String, timestamp: u64) -> Result<String, CoreError> {
    let node: Node =
        serde_json::from_str(&node_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let totp = node
        .totp
        .as_ref()
        .ok_or_else(|| CoreError::invalid_input("TOTP configuration is missing"))?;

    totp::generate_code(totp, timestamp).map_err(CoreError::generic)
}

#[tauri::command]
pub fn export_json(
    vault_json: String,
    nodes_json: String,
    edges_json: String,
    history_json: String,
    groups_json: Option<String>,
) -> Result<String, CoreError> {
    let vault: Vault =
        serde_json::from_str(&vault_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let nodes: Vec<Node> =
        serde_json::from_str(&nodes_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let edges: Vec<Edge> =
        serde_json::from_str(&edges_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let history: Vec<History> =
        serde_json::from_str(&history_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let groups: Vec<Group> = match groups_json.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() && raw != "null" => {
            serde_json::from_str(raw).map_err(|e| CoreError::invalid_input(e.to_string()))?
        }
        _ => Vec::new(),
    };

    let data =
        core_export_json(&vault, &nodes, &edges, &history, &groups).map_err(CoreError::generic)?;

    Ok(encode_base64(&data))
}

#[tauri::command]
pub fn import_json(data: String) -> Result<String, CoreError> {
    let data = decode_base64(&data)?;

    let bundle = core_import_json(&data).map_err(|error| CoreError::generic(format!("{error:?}")))?;

    serde_json::to_string(&bundle).map_err(CoreError::generic)
}

#[tauri::command]
pub fn export_kdbx(
    vault_json: String,
    nodes_json: String,
    password: String,
) -> Result<String, CoreError> {
    let vault: Vault =
        serde_json::from_str(&vault_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;
    let nodes: Vec<Node> =
        serde_json::from_str(&nodes_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;

    let data = core_export_kdbx(&vault, &nodes, &password).map_err(CoreError::generic)?;

    Ok(encode_base64(&data))
}

#[tauri::command]
pub fn import_kdbx(data: String, password: String) -> Result<String, CoreError> {
    let data = decode_base64(&data)?;

    let bundle = core_import_kdbx(&data, &password).map_err(CoreError::generic)?;

    serde_json::to_string(&bundle).map_err(CoreError::generic)
}

#[tauri::command]
pub fn export_bitwarden(nodes_json: String) -> Result<String, CoreError> {
    let nodes: Vec<Node> =
        serde_json::from_str(&nodes_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;

    let data = core_export_bitwarden(&nodes).map_err(CoreError::generic)?;

    Ok(encode_base64(&data))
}

#[tauri::command]
pub fn import_bitwarden(data: String) -> Result<String, CoreError> {
    let data = decode_base64(&data)?;

    let bundle = core_import_bitwarden(&data).map_err(CoreError::generic)?;

    serde_json::to_string(&bundle).map_err(CoreError::generic)
}

#[tauri::command]
pub fn export_onepassword_csv(nodes_json: String) -> Result<String, CoreError> {
    let nodes: Vec<Node> =
        serde_json::from_str(&nodes_json).map_err(|e| CoreError::invalid_input(e.to_string()))?;

    let data = core_export_onepassword_csv(&nodes).map_err(CoreError::generic)?;

    Ok(encode_base64(&data))
}

#[tauri::command]
pub fn import_onepassword_csv(data: String) -> Result<String, CoreError> {
    let data = decode_base64(&data)?;

    let bundle = core_import_onepassword_csv(&data).map_err(CoreError::generic)?;

    serde_json::to_string(&bundle).map_err(CoreError::generic)
}
