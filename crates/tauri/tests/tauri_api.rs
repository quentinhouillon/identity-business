use chrono::{TimeZone, Utc};
use core_tauri::{
    COMMANDS, PLUGIN_NAME, SessionState,
    commands::{
        blast_radius, export_bitwarden, export_json, export_kdbx, export_onepassword_csv,
        get_totp_code, import_bitwarden, import_json, import_kdbx, import_onepassword_csv,
        vault_health,
    },
    init,
};
use serde_json::{Value, json};
use tauri::Manager;
use uuid::Uuid;

fn sample_vault_json(vault_id: Uuid) -> String {
    let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    json!({
        "id": vault_id,
        "name": "Personal",
        "is_default": true,
        "created_at": now,
        "updated_at": now,
    })
    .to_string()
}

fn sample_node_json(node_id: Uuid, with_totp: bool) -> String {
    let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    json!({
        "id": node_id,
        "platform": "GitHub",
        "username": "alice@example.com",
        "password": "super-secret-password",
        "created_at": now,
        "updated_at": now,
        "password_expires_at": null,
        "totp": if with_totp {
            json!({
                "secret": "JBSWY3DPEHPK3PXP",
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30
            })
        } else {
            Value::Null
        }
    })
    .to_string()
}

#[tokio::test]
async fn plugin_initializes_and_manages_session_state() {
    assert_eq!(PLUGIN_NAME, "lair");
    assert_eq!(COMMANDS.len(), 12);

    let app = tauri::test::mock_builder()
        .plugin(init())
        .build(tauri::test::mock_context(tauri::test::noop_assets()))
        .expect("mock Tauri app should build with lair plugin");

    let state = app.state::<SessionState>();
    let vk_json = state
        .call("createVaultKey".into(), "[]".into())
        .await
        .expect("managed SessionState should work");
    let vk: String = serde_json::from_str(&vk_json).unwrap();
    assert!(Uuid::parse_str(&vk).is_ok());
}

#[tokio::test]
async fn session_vault_seal_redact_reveal_and_wipe() {
    let session = SessionState::new();
    let vault_id = Uuid::new_v4().to_string();
    let node_id = Uuid::new_v4().to_string();

    let vk_json = session
        .call("createVaultKey".into(), "[]".into())
        .await
        .expect("createVaultKey should succeed");
    let vk: String = serde_json::from_str(&vk_json).unwrap();

    let node_payload = json!({
        "id": node_id,
        "platform": "GitHub",
        "username": "alice",
        "password": "my-secret-password",
        "totp": { "secret": "" }
    });
    let ct_json = session
        .call(
            "seal".into(),
            json!([vk, 0x02, vault_id, node_id, node_payload]).to_string(),
        )
        .await
        .expect("seal should succeed");
    let ciphertext: String = serde_json::from_str(&ct_json).unwrap();

    let redacted_json = session
        .call(
            "openManyRedacted".into(),
            json!([vk, 0x02, vault_id, [{ "id": node_id, "ciphertext": ciphertext }]]).to_string(),
        )
        .await
        .expect("openManyRedacted should succeed");
    let redacted: Value = serde_json::from_str(&redacted_json).unwrap();
    assert_eq!(redacted[0]["value"]["platform"], "GitHub");
    assert!(redacted[0]["value"].get("password").is_none());
    assert_eq!(redacted[0]["secrets"]["password"]["set"], true);

    let revealed_json = session
        .call(
            "revealSecret".into(),
            json!([vk, 0x02, vault_id, node_id, ciphertext, "password"]).to_string(),
        )
        .await
        .expect("revealSecret should succeed");
    let revealed: String = serde_json::from_str(&revealed_json).unwrap();
    assert_eq!(revealed, "my-secret-password");

    session
        .call("wipe".into(), "[]".into())
        .await
        .expect("wipe should succeed");

    let err = session
        .call(
            "revealSecret".into(),
            json!([vk, 0x02, vault_id, node_id, ciphertext, "password"]).to_string(),
        )
        .await
        .expect_err("wiped handle must fail");
    assert_eq!(err.code, "KEY_UNKNOWN");

    let serialized = serde_json::to_value(&err).unwrap();
    assert_eq!(serialized["code"], "KEY_UNKNOWN");
    assert!(serialized["message"].as_str().is_some());
}

#[tokio::test]
async fn session_disables_web_only_session_export_and_validates_json() {
    let session = SessionState::new();

    let err = session
        .call("exportIdentityForSession".into(), "[]".into())
        .await
        .expect_err("session-export must stay disabled on native targets");
    assert_eq!(err.code, "UNKNOWN_OPERATION");

    let err = session
        .call("createVaultKey".into(), "{not valid json".into())
        .await
        .expect_err("malformed JSON must return INVALID_INPUT");
    assert_eq!(err.code, "INVALID_INPUT");
}

#[test]
fn graph_algorithms_round_trip() {
    let n1 = Uuid::new_v4();
    let n2 = Uuid::new_v4();
    let edge_id = Uuid::new_v4();

    let edges_json = json!([
        {
            "id": edge_id,
            "source_id": n1,
            "target_id": n2,
            "node_type": "Email"
        }
    ])
    .to_string();

    let br_nodes_json = json!([
        { "id": n1, "has_totp": false },
        { "id": n2, "has_totp": true }
    ])
    .to_string();

    let br_raw = blast_radius(edges_json.clone(), br_nodes_json, n1.to_string())
        .expect("blast_radius should succeed");
    let br: Value = serde_json::from_str(&br_raw).unwrap();
    assert_eq!(br["start_id"], n1.to_string());
    assert_eq!(br["impacted"].as_array().unwrap().len(), 1);
    assert_eq!(br["impacted"][0]["node_id"], n2.to_string());

    let vh_nodes_json = json!([
        { "id": n1, "has_totp": false, "is_breached": false },
        { "id": n2, "has_totp": true, "is_breached": false }
    ])
    .to_string();

    let vh_raw =
        vault_health(edges_json, vh_nodes_json, 1_767_225_600).expect("vault_health should succeed");
    let vh: Value = serde_json::from_str(&vh_raw).unwrap();
    assert!(vh["score"].as_f64().is_some());
    assert!(vh["grade"].as_str().is_some());
}

#[test]
fn totp_generation_and_missing_config_error() {
    let node_id = Uuid::new_v4();
    let code = get_totp_code(sample_node_json(node_id, true), 59).expect("totp should succeed");
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));

    let err = get_totp_code(sample_node_json(node_id, false), 59)
        .expect_err("node without TOTP must error");
    assert_eq!(err.code, "INVALID_INPUT");
}

#[test]
fn import_export_round_trips() {
    let vault_id = Uuid::new_v4();
    let node_id = Uuid::new_v4();
    let group_id = Uuid::new_v4();

    let vault_json = sample_vault_json(vault_id);
    let nodes_json = format!("[{}]", sample_node_json(node_id, true));
    let groups_json = json!([{ "id": group_id, "name": "Work", "nodes": [node_id] }]).to_string();

    // Lair JSON (with groups)
    let b64 = export_json(
        vault_json.clone(),
        nodes_json.clone(),
        "[]".into(),
        "[]".into(),
        Some(groups_json),
    )
    .expect("export_json should succeed");
    let imported: Value = serde_json::from_str(&import_json(b64).unwrap()).unwrap();
    assert_eq!(imported["vault"]["id"], vault_id.to_string());
    assert_eq!(imported["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(imported["groups"].as_array().unwrap().len(), 1);

    // Lair JSON (without groups)
    let b64_no_groups = export_json(
        vault_json.clone(),
        nodes_json.clone(),
        "[]".into(),
        "[]".into(),
        None,
    )
    .expect("export_json without groups should succeed");
    let imported_no_groups: Value =
        serde_json::from_str(&import_json(b64_no_groups).unwrap()).unwrap();
    assert_eq!(imported_no_groups["groups"].as_array().unwrap().len(), 0);

    // Bitwarden
    let bw_b64 = export_bitwarden(nodes_json.clone()).expect("export_bitwarden should succeed");
    let bw_imported: Value = serde_json::from_str(&import_bitwarden(bw_b64).unwrap()).unwrap();
    assert_eq!(bw_imported["nodes"].as_array().unwrap().len(), 1);

    // 1Password CSV
    let op_b64 =
        export_onepassword_csv(nodes_json.clone()).expect("export_onepassword_csv should succeed");
    let op_imported: Value =
        serde_json::from_str(&import_onepassword_csv(op_b64).unwrap()).unwrap();
    assert_eq!(op_imported["nodes"].as_array().unwrap().len(), 1);

    // KDBX
    let kdbx_b64 =
        export_kdbx(vault_json, nodes_json, "vault-pass".into()).expect("export_kdbx should work");
    let kdbx_imported: Value =
        serde_json::from_str(&import_kdbx(kdbx_b64, "vault-pass".into()).unwrap()).unwrap();
    assert_eq!(kdbx_imported["nodes"].as_array().unwrap().len(), 1);
}
