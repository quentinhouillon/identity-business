use chrono::{DateTime, Duration, Utc};
use project_core::{
    business::graph_services::{
        BlastRadiusNode, HealthGrade, PropagationKind, RiskLevel, VaultHealthNode, blast_radius,
        vault_health,
    },
    models::{Edge, Identifier},
    session::{Session, dispatch::dispatch_sync},
};
use serde_json::{Value, json};
use uuid::Uuid;

fn edge(source_id: Uuid, target_id: Uuid, node_type: Identifier) -> Edge {
    Edge {
        id: Uuid::new_v4(),
        source_id,
        target_id,
        node_type,
    }
}

fn node(
    id: Uuid,
    has_totp: bool,
    password_reuse_tag: Option<&str>,
    totp_reuse_tag: Option<&str>,
) -> BlastRadiusNode {
    BlastRadiusNode {
        id,
        has_totp,
        password_reuse_tag: password_reuse_tag.map(str::to_string),
        totp_reuse_tag: totp_reuse_tag.map(str::to_string),
    }
}

#[test]
fn directed_edges_weighting_and_ordering() {
    let start = Uuid::new_v4();
    let oauth_target = Uuid::new_v4();
    let email_target = Uuid::new_v4();
    let phone_target = Uuid::new_v4();
    let upstream_only = Uuid::new_v4();

    let edges = vec![
        edge(start, phone_target, Identifier::Phone),
        edge(start, oauth_target, Identifier::OAuth),
        edge(start, email_target, Identifier::Email),
        // Incoming edge into `start` must not be traversed backwards.
        edge(upstream_only, start, Identifier::Email),
    ];

    let report = blast_radius(&edges, &[], &start);

    assert_eq!(report.start_id, start);
    assert_eq!(report.summary.total_impacted, 3);
    assert_eq!(report.summary.critical, 3);
    assert_eq!(report.summary.via_recovery, 3);
    assert_eq!(report.summary.via_password_reuse, 0);
    assert_eq!(report.summary.max_depth, 1);

    let ordered_ids: Vec<Uuid> = report.impacted.iter().map(|n| n.node_id).collect();
    assert_eq!(ordered_ids, vec![oauth_target, email_target, phone_target]);
    assert_eq!(report.impacted[0].risk_score, 0.95);
    assert_eq!(report.impacted[1].risk_score, 0.85);
    assert_eq!(report.impacted[2].risk_score, 0.8);
    assert!(report.impacted.iter().all(|n| n.risk_level == RiskLevel::Critical));
    assert!(!ordered_ids.contains(&upstream_only));
}

#[test]
fn totp_mitigates_risk_unless_totp_secret_is_reused() {
    let start = Uuid::new_v4();
    let protected = Uuid::new_v4();
    let bypassed_direct = Uuid::new_v4();
    let middle = Uuid::new_v4();
    let bypassed_via_start = Uuid::new_v4();

    let nodes = vec![
        node(start, true, None, Some("totp-shared")),
        node(protected, true, None, Some("totp-unique")),
        node(bypassed_direct, true, None, Some("totp-shared")),
        node(middle, false, None, None),
        node(bypassed_via_start, true, None, Some("totp-shared")),
    ];

    let edges = vec![
        edge(start, protected, Identifier::Email),
        edge(start, bypassed_direct, Identifier::Email),
        edge(start, middle, Identifier::Email),
        edge(middle, bypassed_via_start, Identifier::Email),
    ];

    let report = blast_radius(&edges, &nodes, &start);

    let find = |id: Uuid| report.impacted.iter().find(|n| n.node_id == id).unwrap();

    let p = find(protected);
    assert_eq!(p.risk_score, 0.34);
    assert_eq!(p.risk_level, RiskLevel::Medium);
    assert!(p.path[0].mitigated_by_totp);
    assert!(!p.path[0].totp_bypassed_by_reuse);

    let bd = find(bypassed_direct);
    assert_eq!(bd.risk_score, 0.85);
    assert_eq!(bd.risk_level, RiskLevel::Critical);
    assert!(!bd.path[0].mitigated_by_totp);
    assert!(bd.path[0].totp_bypassed_by_reuse);

    let bvs = find(bypassed_via_start);
    assert_eq!(bvs.depth, 2);
    assert_eq!(bvs.risk_score, 0.7225);
    assert_eq!(bvs.risk_level, RiskLevel::High);
    assert!(!bvs.path[1].mitigated_by_totp);
    assert!(bvs.path[1].totp_bypassed_by_reuse);
}

#[test]
fn password_reuse_creates_virtual_bridge_into_recovery_graph() {
    let forum = Uuid::new_v4();
    let main_email = Uuid::new_v4();
    let cloud = Uuid::new_v4();
    let bank = Uuid::new_v4();
    let empty_tag_a = Uuid::new_v4();
    let empty_tag_b = Uuid::new_v4();

    let nodes = vec![
        node(forum, false, Some("pw-tag-1"), None),
        node(main_email, false, Some("pw-tag-1"), None),
        node(cloud, false, Some("pw-tag-unique"), None),
        node(bank, true, Some("pw-tag-bank"), Some("totp-bank")),
        // Empty tags must never link accounts together.
        node(empty_tag_a, false, Some(""), None),
        node(empty_tag_b, false, Some(""), None),
    ];

    let email_to_cloud = edge(main_email, cloud, Identifier::Email);
    let email_to_bank = edge(main_email, bank, Identifier::OAuth);
    let edges = vec![email_to_cloud.clone(), email_to_bank.clone()];

    let report = blast_radius(&edges, &nodes, &forum);

    assert_eq!(report.summary.total_impacted, 3);
    assert_eq!(report.summary.via_password_reuse, 3);
    assert_eq!(report.summary.via_recovery, 0);
    assert_eq!(report.summary.max_depth, 2);

    let find = |id: Uuid| report.impacted.iter().find(|n| n.node_id == id).unwrap();

    let email_hit = find(main_email);
    assert_eq!(email_hit.depth, 1);
    assert_eq!(email_hit.risk_score, 0.9);
    assert_eq!(email_hit.path[0].kind, PropagationKind::PasswordReuse);
    assert_eq!(email_hit.path[0].edge_id, None);

    let cloud_hit = find(cloud);
    assert_eq!(cloud_hit.depth, 2);
    assert_eq!(cloud_hit.risk_score, 0.765);
    assert_eq!(cloud_hit.path[0].kind, PropagationKind::PasswordReuse);
    assert_eq!(cloud_hit.path[1].kind, PropagationKind::Email);
    assert_eq!(cloud_hit.path[1].edge_id, Some(email_to_cloud.id));

    let bank_hit = find(bank);
    assert_eq!(bank_hit.depth, 2);
    assert_eq!(bank_hit.risk_score, 0.4703); // 0.90 * (0.95 * 0.55) = 0.47025 -> 0.4703
    assert_eq!(bank_hit.risk_level, RiskLevel::Medium);
    assert!(bank_hit.path[1].mitigated_by_totp);
    assert_eq!(bank_hit.path[1].edge_id, Some(email_to_bank.id));

    // Empty tags must remain isolated.
    let empty_report = blast_radius(&edges, &nodes, &empty_tag_a);
    assert_eq!(empty_report.summary.total_impacted, 0);
}

#[test]
fn selects_highest_risk_path_over_weaker_direct_edge_and_parallel_edges() {
    let start = Uuid::new_v4();
    let pivot = Uuid::new_v4();
    let target = Uuid::new_v4();

    let nodes = vec![
        node(start, false, None, None),
        node(pivot, false, None, None),
        node(target, true, None, Some("totp-target")),
    ];

    let weak_direct = edge(start, target, Identifier::Phone); // 0.80 * 0.40 = 0.32
    let parallel_email = edge(start, pivot, Identifier::Email); // 0.85
    let parallel_oauth = edge(start, pivot, Identifier::OAuth); // 0.95
    let pivot_to_target = edge(pivot, target, Identifier::OAuth); // 0.95 * 0.55 = 0.5225 => total 0.496375

    let edges = vec![weak_direct, parallel_email, parallel_oauth.clone(), pivot_to_target.clone()];

    let report = blast_radius(&edges, &nodes, &start);
    let target_hit = report.impacted.iter().find(|n| n.node_id == target).unwrap();

    assert_eq!(target_hit.depth, 2);
    assert_eq!(target_hit.risk_score, 0.4964);
    assert_eq!(target_hit.path[0].edge_id, Some(parallel_oauth.id));
    assert_eq!(target_hit.path[1].edge_id, Some(pivot_to_target.id));
}

#[test]
fn handles_cycles_self_loops_and_isolated_nodes() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();
    let isolated = Uuid::new_v4();

    let edges = vec![
        edge(a, a, Identifier::OAuth),
        edge(a, b, Identifier::Email),
        edge(b, c, Identifier::Email),
        edge(c, a, Identifier::Email),
    ];

    let report = blast_radius(&edges, &[], &a);
    assert_eq!(report.summary.total_impacted, 2);
    assert!(!report.impacted.iter().any(|n| n.node_id == a));

    let iso_report = blast_radius(&edges, &[], &isolated);
    assert_eq!(iso_report.summary.total_impacted, 0);
    assert_eq!(iso_report.summary.max_depth, 0);
    assert_eq!(iso_report.summary.total_risk_score, 0.0);
}

#[test]
fn integrates_with_session_redaction_tags_without_plaintext_secrets() {
    fn call(s: &mut Session, op: &str, args: Value) -> Value {
        dispatch_sync(s, op, args).unwrap()
    }

    let mut s = Session::new();
    let vk = call(&mut s, "createVaultKey", json!([]));
    let vid = Uuid::new_v4().to_string();
    let n1 = Uuid::new_v4();
    let n2 = Uuid::new_v4();

    let ct1 = call(&mut s, "seal", json!([vk, 0x02, vid, n1.to_string(), {
        "platform": "Forum", "password": "shared-secret-password", "totp": { "secret": "JBSWY3DPEHPK3PXP", "digits": 6 }
    }]));
    let ct2 = call(&mut s, "seal", json!([vk, 0x02, vid, n2.to_string(), {
        "platform": "Mail", "password": "shared-secret-password", "totp": { "secret": "JBSWY3DPEHPK3PXP", "digits": 6 }
    }]));

    let redacted = call(&mut s, "openManyRedacted", json!([vk, 0x02, vid, [
        {"id": n1.to_string(), "ciphertext": ct1},
        {"id": n2.to_string(), "ciphertext": ct2}
    ]]));

    let nodes: Vec<BlastRadiusNode> = redacted
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| BlastRadiusNode {
            id: Uuid::parse_str(entry["id"].as_str().unwrap()).unwrap(),
            has_totp: entry["secrets"]["totp.secret"]["set"].as_bool().unwrap_or(false),
            password_reuse_tag: entry["secrets"]["password"]["tag"].as_str().map(str::to_string),
            totp_reuse_tag: entry["secrets"]["totp.secret"]["tag"].as_str().map(str::to_string),
        })
        .collect();

    let report = blast_radius(&[], &nodes, &n1);
    assert_eq!(report.summary.total_impacted, 1);
    assert_eq!(report.impacted[0].node_id, n2);
    assert_eq!(report.impacted[0].risk_score, 0.9);
    assert_eq!(report.impacted[0].risk_level, RiskLevel::Critical);
    assert!(report.impacted[0].path[0].totp_bypassed_by_reuse);
    assert!(!report.impacted[0].path[0].mitigated_by_totp);
}

fn health_node(
    id: Uuid,
    has_totp: bool,
    pw_tag: Option<&str>,
    totp_tag: Option<&str>,
    expires_at: Option<DateTime<Utc>>,
    is_breached: bool,
) -> VaultHealthNode {
    VaultHealthNode {
        id,
        has_totp,
        password_reuse_tag: pw_tag.map(str::to_string),
        totp_reuse_tag: totp_tag.map(str::to_string),
        password_expires_at: expires_at,
        is_breached,
    }
}

#[test]
fn vault_health_empty_and_perfect_vault() {
    let now = Utc::now();

    let empty = vault_health(&[], &[], now);
    assert_eq!(empty.score, 100);
    assert_eq!(empty.grade, HealthGrade::Excellent);
    assert_eq!(empty.metrics.total_nodes, 0);
    assert_eq!(empty.metrics.highest_risk_node_id, None);

    let future = Some(now + Duration::days(30));
    let nodes = vec![
        health_node(Uuid::new_v4(), true, Some("pw-1"), Some("totp-1"), future, false),
        health_node(Uuid::new_v4(), true, Some("pw-2"), Some("totp-2"), future, false),
        health_node(Uuid::new_v4(), true, Some("pw-3"), Some("totp-3"), future, false),
    ];

    let perfect = vault_health(&[], &nodes, now);
    assert_eq!(perfect.score, 100);
    assert_eq!(perfect.grade, HealthGrade::Excellent);
    assert_eq!(perfect.metrics.totp_protected_nodes, 3);
    assert_eq!(perfect.breakdown.graph_resilience, 100.0);
    assert_eq!(perfect.breakdown.secret_uniqueness, 100.0);
    assert_eq!(perfect.breakdown.totp_coverage, 100.0);
    assert_eq!(perfect.breakdown.password_freshness, 100.0);
    assert_eq!(perfect.breakdown.breach_penalty, 0.0);
}

#[test]
fn vault_health_detects_hub_reuse_totp_sharing_and_expiry() {
    let now = Utc::now();
    let expired = Some(now - Duration::days(1));

    let hub = Uuid::new_v4();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();

    let nodes = vec![
        health_node(hub, false, Some("pw-hub"), None, expired, false),
        health_node(a, true, Some("pw-shared"), Some("totp-shared"), None, false),
        health_node(b, true, Some("pw-shared"), Some("totp-shared"), None, false),
        health_node(c, false, Some("pw-c"), None, None, false),
    ];
    let edges = vec![
        edge(hub, a, Identifier::OAuth),
        edge(hub, b, Identifier::OAuth),
        edge(hub, c, Identifier::OAuth),
    ];

    let report = vault_health(&edges, &nodes, now);

    assert_eq!(report.metrics.total_nodes, 4);
    assert_eq!(report.metrics.reused_password_nodes, 2);
    assert_eq!(report.metrics.reused_totp_nodes, 2);
    assert_eq!(report.metrics.totp_protected_nodes, 0);
    assert_eq!(report.metrics.expired_password_nodes, 1);
    assert_eq!(report.metrics.highest_risk_node_id, Some(hub));
    assert_eq!(report.breakdown.totp_coverage, 0.0);
    assert_eq!(report.breakdown.password_freshness, 75.0);
    assert_eq!(report.breakdown.secret_uniqueness, 25.0);
    assert!(report.score < 50);
}

#[test]
fn vault_health_applies_and_caps_breach_penalty() {
    let now = Utc::now();

    let one_breached = vec![
        health_node(Uuid::new_v4(), true, Some("pw-1"), Some("t-1"), None, true),
        health_node(Uuid::new_v4(), true, Some("pw-2"), Some("t-2"), None, false),
    ];
    let r1 = vault_health(&[], &one_breached, now);
    assert_eq!(r1.breakdown.breach_penalty, 15.0);
    assert_eq!(r1.score, 85);
    assert_eq!(r1.grade, HealthGrade::Good);

    let five_breached: Vec<VaultHealthNode> = (0..5)
        .map(|i| {
            let pw = format!("pw-{i}");
            let totp = format!("t-{i}");
            health_node(Uuid::new_v4(), true, Some(&pw), Some(&totp), None, true)
        })
        .collect();
    let r5 = vault_health(&[], &five_breached, now);
    assert_eq!(r5.breakdown.breach_penalty, 50.0);
    assert_eq!(r5.score, 50);
    assert_eq!(r5.grade, HealthGrade::Poor);
}
