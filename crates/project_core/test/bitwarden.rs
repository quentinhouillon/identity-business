use chrono::{TimeZone, Utc};
use project_core::{
    import_export::bitwarden::{BitwardenError, export_bitwarden, import_bitwarden},
    models::{Node, Totp},
};
use uuid::Uuid;

#[test]
fn bitwarden_round_trip() {
    let created_at = Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap();
    let updated_at = Utc.with_ymd_and_hms(2026, 2, 15, 8, 30, 0).unwrap();

    let nodes = vec![
        Node {
            id: Uuid::new_v4(),
            platform: "GitHub".to_string(),
            username: "alice".to_string(),
            password: "s3cr3t-password".to_string(),
            created_at,
            updated_at,
            password_expires_at: None,
            totp: Some(Totp {
                secret: "JBSWY3DPEHPK3PXP".to_string(),
                algorithm: "SHA1".to_string(),
                digits: 6,
                period: 30,
            }),
        },
        Node {
            id: Uuid::new_v4(),
            platform: "GitLab".to_string(),
            username: "bob".to_string(),
            password: "another-password".to_string(),
            created_at,
            updated_at,
            password_expires_at: None,
            totp: None,
        },
    ];

    let bytes = export_bitwarden(&nodes).unwrap();
    let imported = import_bitwarden(&bytes).unwrap();

    assert_eq!(imported.nodes.len(), 2);
    assert_eq!(imported.nodes[0].id, nodes[0].id);
    assert_eq!(imported.nodes[0].platform, "GitHub");
    assert_eq!(imported.nodes[0].username, "alice");
    assert_eq!(imported.nodes[0].password, "s3cr3t-password");
    let totp = imported.nodes[0].totp.as_ref().unwrap();
    assert_eq!(totp.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(totp.algorithm, "SHA1");
    assert_eq!(totp.digits, 6);
    assert_eq!(totp.period, 30);

    assert_eq!(imported.nodes[1].platform, "GitLab");
    assert!(imported.nodes[1].totp.is_none());
}

#[test]
fn bitwarden_import_raw_totp_skips_notes_and_rejects_encrypted() {
    let json = br#"{
        "encrypted": false,
        "folders": [],
        "items": [
            {
                "type": 1,
                "name": "",
                "login": {
                    "uris": [{ "uri": "https://example.com" }],
                    "username": "user@example.com",
                    "password": "pw",
                    "totp": "jbsw y3dp ehpk 3pxp="
                }
            },
            {
                "type": 2,
                "name": "A secure note"
            }
        ]
    }"#;

    let imported = import_bitwarden(json).unwrap();
    assert_eq!(imported.nodes.len(), 1);
    assert_eq!(imported.nodes[0].platform, "https://example.com");
    assert_eq!(
        imported.nodes[0].totp.as_ref().unwrap().secret,
        "JBSWY3DPEHPK3PXP"
    );

    let encrypted = br#"{ "encrypted": true, "items": [] }"#;
    assert!(matches!(
        import_bitwarden(encrypted),
        Err(BitwardenError::EncryptedNotSupported)
    ));
}
