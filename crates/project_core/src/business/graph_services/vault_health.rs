use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::Edge;

use super::blast_radius::{BlastRadiusNode, blast_radius};

const WEIGHT_GRAPH_RESILIENCE: f64 = 0.30;
const WEIGHT_SECRET_UNIQUENESS: f64 = 0.30;
const WEIGHT_TOTP_COVERAGE: f64 = 0.25;
const WEIGHT_PASSWORD_FRESHNESS: f64 = 0.15;

const BREACH_PENALTY_PER_NODE: f64 = 15.0;
const MAX_BREACH_PENALTY: f64 = 50.0;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct VaultHealthNode {
    pub id: Uuid,
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub password_reuse_tag: Option<String>,
    #[serde(default)]
    pub totp_reuse_tag: Option<String>,
    #[serde(default)]
    pub password_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub is_breached: bool,
}

impl VaultHealthNode {
    fn password_tag(&self) -> Option<&str> {
        self.password_reuse_tag.as_deref().filter(|s| !s.is_empty())
    }

    fn totp_tag(&self) -> Option<&str> {
        self.totp_reuse_tag.as_deref().filter(|s| !s.is_empty())
    }

    fn effective_totp(&self) -> bool {
        self.has_totp || self.totp_tag().is_some()
    }

    fn to_blast_radius_node(&self) -> BlastRadiusNode {
        BlastRadiusNode {
            id: self.id,
            has_totp: self.has_totp,
            password_reuse_tag: self.password_reuse_tag.clone(),
            totp_reuse_tag: self.totp_reuse_tag.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum HealthGrade {
    Critical,
    Poor,
    Fair,
    Good,
    Excellent,
}

impl HealthGrade {
    pub fn from_score(score: u8) -> Self {
        match score {
            90..=100 => Self::Excellent,
            75..=89 => Self::Good,
            55..=74 => Self::Fair,
            35..=54 => Self::Poor,
            _ => Self::Critical,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct HealthBreakdown {
    pub graph_resilience: f64,
    pub secret_uniqueness: f64,
    pub totp_coverage: f64,
    pub password_freshness: f64,
    pub breach_penalty: f64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct HealthMetrics {
    pub total_nodes: usize,
    pub totp_protected_nodes: usize,
    pub reused_password_nodes: usize,
    pub reused_totp_nodes: usize,
    pub expired_password_nodes: usize,
    pub breached_nodes: usize,
    pub avg_blast_radius: f64,
    pub max_blast_radius: f64,
    pub highest_risk_node_id: Option<Uuid>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct VaultHealthReport {
    pub score: u8,
    pub grade: HealthGrade,
    pub breakdown: HealthBreakdown,
    pub metrics: HealthMetrics,
}

pub fn vault_health_at_timestamp(
    edges: &[Edge],
    nodes: &[VaultHealthNode],
    now_timestamp: i64,
) -> Option<VaultHealthReport> {
    let now = DateTime::from_timestamp(now_timestamp, 0)?;
    Some(vault_health(edges, nodes, now))
}

pub fn vault_health(
    edges: &[Edge],
    nodes: &[VaultHealthNode],
    now: DateTime<Utc>,
) -> VaultHealthReport {
    if nodes.is_empty() {
        return empty_report();
    }

    let metrics = collect_metrics(edges, nodes, now);
    let breakdown = compute_breakdown(&metrics);
    let score = compute_overall_score(&breakdown);

    VaultHealthReport {
        score,
        grade: HealthGrade::from_score(score),
        breakdown,
        metrics,
    }
}

fn empty_report() -> VaultHealthReport {
    VaultHealthReport {
        score: 100,
        grade: HealthGrade::Excellent,
        breakdown: HealthBreakdown {
            graph_resilience: 100.0,
            secret_uniqueness: 100.0,
            totp_coverage: 100.0,
            password_freshness: 100.0,
            breach_penalty: 0.0,
        },
        metrics: HealthMetrics {
            total_nodes: 0,
            totp_protected_nodes: 0,
            reused_password_nodes: 0,
            reused_totp_nodes: 0,
            expired_password_nodes: 0,
            breached_nodes: 0,
            avg_blast_radius: 0.0,
            max_blast_radius: 0.0,
            highest_risk_node_id: None,
        },
    }
}

struct BlastStats {
    avg: f64,
    max: f64,
    highest_risk_node_id: Option<Uuid>,
}

fn collect_metrics(
    edges: &[Edge],
    nodes: &[VaultHealthNode],
    now: DateTime<Utc>,
) -> HealthMetrics {
    let pw_counts = count_tags(nodes.iter().filter_map(|n| n.password_tag()));
    let totp_counts = count_tags(nodes.iter().filter_map(|n| n.totp_tag()));

    let reused_password_nodes = nodes
        .iter()
        .filter(|n| n.password_tag().is_some_and(|t| pw_counts[t] > 1))
        .count();

    let reused_totp_nodes = nodes
        .iter()
        .filter(|n| n.totp_tag().is_some_and(|t| totp_counts[t] > 1))
        .count();

    let totp_protected_nodes = nodes
        .iter()
        .filter(|n| {
            n.effective_totp() && n.totp_tag().is_none_or(|t| totp_counts[t] == 1)
        })
        .count();

    let expired_password_nodes = nodes
        .iter()
        .filter(|n| n.password_expires_at.is_some_and(|exp| exp <= now))
        .count();

    let breached_nodes = nodes.iter().filter(|n| n.is_breached).count();
    let blast = compute_blast_stats(edges, nodes);

    HealthMetrics {
        total_nodes: nodes.len(),
        totp_protected_nodes,
        reused_password_nodes,
        reused_totp_nodes,
        expired_password_nodes,
        breached_nodes,
        avg_blast_radius: round_two(blast.avg),
        max_blast_radius: round_two(blast.max),
        highest_risk_node_id: blast.highest_risk_node_id,
    }
}

fn count_tags<'a>(tags: impl Iterator<Item = &'a str>) -> HashMap<&'a str, usize> {
    let mut counts = HashMap::new();
    for tag in tags {
        *counts.entry(tag).or_insert(0) += 1;
    }
    counts
}

fn compute_blast_stats(edges: &[Edge], nodes: &[VaultHealthNode]) -> BlastStats {
    if nodes.len() <= 1 {
        return BlastStats {
            avg: 0.0,
            max: 0.0,
            highest_risk_node_id: None,
        };
    }

    let br_nodes: Vec<BlastRadiusNode> = nodes.iter().map(|n| n.to_blast_radius_node()).collect();
    let mut total = 0.0;
    let mut max = 0.0;
    let mut highest_id: Option<Uuid> = None;

    for node in &br_nodes {
        let risk = blast_radius(edges, &br_nodes, &node.id)
            .summary
            .total_risk_score;
        total += risk;

        let is_new_max = risk > max || (risk == max && risk > 0.0 && highest_id.is_some_and(|id| node.id < id));
        if is_new_max {
            max = risk;
            highest_id = Some(node.id);
        }
    }

    BlastStats {
        avg: total / nodes.len() as f64,
        max,
        highest_risk_node_id: highest_id,
    }
}

fn compute_breakdown(metrics: &HealthMetrics) -> HealthBreakdown {
    let n = metrics.total_nodes as f64;

    let graph_resilience = if metrics.total_nodes <= 1 {
        100.0
    } else {
        let max_possible = (metrics.total_nodes - 1) as f64;
        let avg_exposure = (metrics.avg_blast_radius / max_possible).min(1.0);
        let max_exposure = (metrics.max_blast_radius / max_possible).min(1.0);
        100.0 * (1.0 - (0.6 * avg_exposure + 0.4 * max_exposure))
    };

    let pw_reuse_ratio = metrics.reused_password_nodes as f64 / n;
    let totp_reuse_ratio = metrics.reused_totp_nodes as f64 / n;
    let secret_uniqueness = 100.0 * (1.0 - (pw_reuse_ratio + 0.5 * totp_reuse_ratio).min(1.0));

    let totp_coverage = 100.0 * (metrics.totp_protected_nodes as f64 / n);
    let password_freshness = 100.0 * (1.0 - metrics.expired_password_nodes as f64 / n);
    let breach_penalty = (metrics.breached_nodes as f64 * BREACH_PENALTY_PER_NODE).min(MAX_BREACH_PENALTY);

    HealthBreakdown {
        graph_resilience: round_two(graph_resilience.clamp(0.0, 100.0)),
        secret_uniqueness: round_two(secret_uniqueness.clamp(0.0, 100.0)),
        totp_coverage: round_two(totp_coverage.clamp(0.0, 100.0)),
        password_freshness: round_two(password_freshness.clamp(0.0, 100.0)),
        breach_penalty: round_two(breach_penalty),
    }
}

fn compute_overall_score(b: &HealthBreakdown) -> u8 {
    let weighted = b.graph_resilience * WEIGHT_GRAPH_RESILIENCE
        + b.secret_uniqueness * WEIGHT_SECRET_UNIQUENESS
        + b.totp_coverage * WEIGHT_TOTP_COVERAGE
        + b.password_freshness * WEIGHT_PASSWORD_FRESHNESS;

    (weighted - b.breach_penalty).clamp(0.0, 100.0).round() as u8
}

fn round_two(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}
