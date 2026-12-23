use chrono::{TimeZone, Utc};
use project_core::{
    import_export::onepassword::{
        OnePasswordError, export_onepassword_csv, import_onepassword_csv,
    },
    models::{Node, Totp},
};
use uuid::Uuid;

#[test]
fn onepassword_csv_round_trip() {
    let ts = Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap();

    let nodes = vec![
        Node {
            id: Uuid::new_v4(),
            platform: "GitHub".to_string(),
            username: "alice".to_string(),
            password: "s3cr3t,\"quoted\"".to_string(),
            created_at: ts,
            updated_at: ts,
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
            created_at: ts,
            updated_at: ts,
            password_expires_at: None,
            totp: None,
        },
    ];

    let bytes = export_onepassword_csv(&nodes).unwrap();
    let imported = import_onepassword_csv(&bytes).unwrap();

    assert_eq!(imported.nodes.len(), 2);
    assert_eq!(imported.nodes[0].platform, "GitHub");
    assert_eq!(imported.nodes[0].username, "alice");
    assert_eq!(imported.nodes[0].password, "s3cr3t,\"quoted\"");
    let totp = imported.nodes[0].totp.as_ref().unwrap();
    assert_eq!(totp.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(totp.algorithm, "SHA1");
    assert_eq!(totp.digits, 6);
    assert_eq!(totp.period, 30);

    assert_eq!(imported.nodes[1].platform, "GitLab");
    assert!(imported.nodes[1].totp.is_none());
}

#[test]
fn onepassword_csv_handles_bom_types_and_missing_headers() {
    let csv = "\u{feff}Title,Website,Username,Password,One-Time Password,Type,Notes\n\
               ,https://example.com,user@example.com,pw,jbsw y3dp ehpk 3pxp=,Login,\"line1\nline2\"\n\
               My Note,,ignored,, ,Secure Note,secret text\n";

    let imported = import_onepassword_csv(csv.as_bytes()).unwrap();
    assert_eq!(imported.nodes.len(), 1);
    assert_eq!(imported.nodes[0].platform, "https://example.com");
    assert_eq!(imported.nodes[0].username, "user@example.com");
    assert_eq!(imported.nodes[0].password, "pw");
    assert_eq!(
        imported.nodes[0].totp.as_ref().unwrap().secret,
        "JBSWY3DPEHPK3PXP"
    );

    let invalid = b"Foo,Bar\n1,2\n";
    assert!(matches!(
        import_onepassword_csv(invalid),
        Err(OnePasswordError::MissingHeaders)
    ));
}
