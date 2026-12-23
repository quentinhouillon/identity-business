use chrono::{TimeZone, Utc};
use project_core::{
    import_export::kdbx::{export_kdbx, import_kdbx},
    models::{Node, Totp, Vault},
};
use uuid::Uuid;

#[test]
fn kdbx_round_trip() {
    let created_at = Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap();
    let updated_at = Utc.with_ymd_and_hms(2026, 2, 15, 8, 30, 0).unwrap();
    let expires_at = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();

    let vault = Vault {
        id: Uuid::new_v4(),
        name: "Personal".to_string(),
        is_default: true,
        created_at,
        updated_at,
    };

    let nodes = vec![
        Node {
            id: Uuid::new_v4(),
            platform: "GitHub".to_string(),
            username: "alice".to_string(),
            password: "s3cr3t-password".to_string(),
            created_at,
            updated_at,
            password_expires_at: Some(expires_at),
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

    let bytes = export_kdbx(&vault, &nodes, "master-pass").unwrap();
    let imported = import_kdbx(&bytes, "master-pass").unwrap();

    assert_eq!(imported.vault.id, vault.id);
    assert_eq!(imported.vault.name, vault.name);
    assert_eq!(imported.nodes.len(), 2);

    let first = &imported.nodes[0];
    assert_eq!(first.id, nodes[0].id);
    assert_eq!(first.platform, "GitHub");
    assert_eq!(first.username, "alice");
    assert_eq!(first.password, "s3cr3t-password");
    assert_eq!(first.password_expires_at, Some(expires_at));
    let totp = first.totp.as_ref().unwrap();
    assert_eq!(totp.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(totp.algorithm, "SHA1");
    assert_eq!(totp.digits, 6);
    assert_eq!(totp.period, 30);

    let second = &imported.nodes[1];
    assert_eq!(second.platform, "GitLab");
    assert_eq!(second.password_expires_at, None);
    assert!(second.totp.is_none());

    assert!(import_kdbx(&bytes, "wrong-pass").is_err());
}
