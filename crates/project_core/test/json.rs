use chrono::{TimeZone, Utc};
use project_core::{
    import_export::json::{export_json, import_json},
    models::{Edge, Group, Identifier, Node, Vault},
};
use uuid::Uuid;

#[test]
fn json_round_trip_with_groups_and_backward_compatibility() {
    let ts = Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap();

    let vault = Vault {
        id: Uuid::new_v4(),
        name: "Personal".to_string(),
        is_default: true,
        created_at: ts,
        updated_at: ts,
    };

    let node1_id = Uuid::new_v4();
    let node2_id = Uuid::new_v4();

    let nodes = vec![
        Node {
            id: node1_id,
            platform: "GitHub".to_string(),
            username: "alice".to_string(),
            password: "secret".to_string(),
            created_at: ts,
            updated_at: ts,
            password_expires_at: None,
            totp: None,
        },
        Node {
            id: node2_id,
            platform: "GitLab".to_string(),
            username: "alice".to_string(),
            password: "secret2".to_string(),
            created_at: ts,
            updated_at: ts,
            password_expires_at: None,
            totp: None,
        },
    ];

    let edges = vec![Edge {
        id: Uuid::new_v4(),
        source_id: node1_id,
        target_id: node2_id,
        node_type: Identifier::Email,
    }];

    let groups = vec![Group {
        id: Uuid::new_v4(),
        name: "Dev".to_string(),
        nodes: vec![node1_id, node2_id],
    }];

    let bytes = export_json(&vault, &nodes, &edges, &[], &groups).unwrap();
    let imported = import_json(&bytes).unwrap();

    assert_eq!(imported.vault.id, vault.id);
    assert_eq!(imported.nodes.len(), 2);
    assert_eq!(imported.edges.len(), 1);
    assert_eq!(imported.groups.len(), 1);
    assert_eq!(imported.groups[0].id, groups[0].id);
    assert_eq!(imported.groups[0].name, "Dev");
    assert_eq!(imported.groups[0].nodes, vec![node1_id, node2_id]);

    // Legacy export without `groups` field still imports cleanly
    let mut legacy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    legacy.as_object_mut().unwrap().remove("groups");
    let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
    let legacy_imported = import_json(&legacy_bytes).unwrap();
    assert!(legacy_imported.groups.is_empty());
}
