use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{Edge, Identifier};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct BlastRadiusNode {
    pub id: Uuid,
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub password_reuse_tag: Option<String>,
    #[serde(default)]
    pub totp_reuse_tag: Option<String>,
}

impl BlastRadiusNode {
    fn password_tag(&self) -> Option<&str> {
        self.password_reuse_tag.as_deref().filter(|s| !s.is_empty())
    }

    fn totp_tag(&self) -> Option<&str> {
        self.totp_reuse_tag.as_deref().filter(|s| !s.is_empty())
    }

    fn effective_totp(&self) -> bool {
        self.has_totp || self.totp_tag().is_some()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum PropagationKind {
    #[serde(rename = "oauth")]
    OAuth,
    PasswordReuse,
    Email,
    Phone,
}

impl PropagationKind {
    fn factor(self, mitigated_by_totp: bool) -> f64 {
        let base = match self {
            Self::OAuth => 0.95,
            Self::PasswordReuse => 0.90,
            Self::Email => 0.85,
            Self::Phone => 0.80,
        };
        if !mitigated_by_totp {
            return base;
        }
        base * match self {
            Self::OAuth => 0.55,
            Self::PasswordReuse | Self::Email | Self::Phone => 0.40,
        }
    }
}

impl From<&Identifier> for PropagationKind {
    fn from(value: &Identifier) -> Self {
        match value {
            Identifier::OAuth => Self::OAuth,
            Identifier::Email => Self::Email,
            Identifier::Phone => Self::Phone,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn from_score(score: f64) -> Self {
        match score {
            s if s >= 0.80 => Self::Critical,
            s if s >= 0.50 => Self::High,
            s if s >= 0.25 => Self::Medium,
            _ => Self::Low,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PropagationStep {
    pub from: Uuid,
    pub to: Uuid,
    pub kind: PropagationKind,
    pub edge_id: Option<Uuid>,
    pub mitigated_by_totp: bool,
    pub totp_bypassed_by_reuse: bool,
    pub step_factor: f64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ImpactedNode {
    pub node_id: Uuid,
    pub depth: usize,
    pub risk_score: f64,
    pub risk_level: RiskLevel,
    pub path: Vec<PropagationStep>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct BlastRadiusSummary {
    pub total_impacted: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub max_depth: usize,
    pub total_risk_score: f64,
    pub via_recovery: usize,
    pub via_password_reuse: usize,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct BlastRadiusReport {
    pub start_id: Uuid,
    pub impacted: Vec<ImpactedNode>,
    pub summary: BlastRadiusSummary,
}

pub fn blast_radius(
    edges: &[Edge],
    nodes: &[BlastRadiusNode],
    start_id: &Uuid,
) -> BlastRadiusReport {
    let graph = GraphIndex::new(edges, nodes, *start_id);
    let best = Search::new(*start_id).run(&graph);
    let impacted = build_impacted(&best, *start_id);
    let summary = build_summary(&impacted);

    BlastRadiusReport {
        start_id: *start_id,
        impacted,
        summary,
    }
}

struct GraphIndex<'a> {
    start_totp: Option<&'a str>,
    nodes: HashMap<Uuid, &'a BlastRadiusNode>,
    outgoing: HashMap<Uuid, Vec<&'a Edge>>,
    password_groups: HashMap<&'a str, Vec<Uuid>>,
}

impl<'a> GraphIndex<'a> {
    fn new(edges: &'a [Edge], nodes: &'a [BlastRadiusNode], start_id: Uuid) -> Self {
        let mut node_map = HashMap::with_capacity(nodes.len());
        let mut password_groups: HashMap<&'a str, Vec<Uuid>> = HashMap::new();

        for node in nodes {
            if let Some(tag) = node.password_tag() {
                password_groups.entry(tag).or_default().push(node.id);
            }
            node_map.insert(node.id, node);
        }
        for peers in password_groups.values_mut() {
            peers.sort_unstable();
            peers.dedup();
        }

        let mut outgoing: HashMap<Uuid, Vec<&'a Edge>> = HashMap::new();
        for edge in edges.iter().filter(|e| e.source_id != e.target_id) {
            outgoing.entry(edge.source_id).or_default().push(edge);
        }

        let start_totp = node_map.get(&start_id).and_then(|n| n.totp_tag());
        Self {
            start_totp,
            nodes: node_map,
            outgoing,
            password_groups,
        }
    }

    fn totp_tag(&self, id: Uuid) -> Option<&'a str> {
        self.nodes.get(&id).and_then(|n| n.totp_tag())
    }

    fn password_tag(&self, id: Uuid) -> Option<&'a str> {
        self.nodes.get(&id).and_then(|n| n.password_tag())
    }

    fn has_totp(&self, id: Uuid) -> bool {
        self.nodes.get(&id).is_some_and(|n| n.effective_totp())
    }

    fn build_step(
        &self,
        from: Uuid,
        to: Uuid,
        kind: PropagationKind,
        edge_id: Option<Uuid>,
    ) -> (PropagationStep, f64) {
        let target_totp = self.totp_tag(to);
        let bypassed = target_totp.is_some()
            && (target_totp == self.totp_tag(from) || target_totp == self.start_totp);
        let mitigated = self.has_totp(to) && !bypassed;
        let factor = kind.factor(mitigated);

        let step = PropagationStep {
            from,
            to,
            kind,
            edge_id,
            mitigated_by_totp: mitigated,
            totp_bypassed_by_reuse: bypassed,
            step_factor: round_score(factor),
        };
        (step, factor)
    }
}

#[derive(Clone, Copy)]
struct Score(f64);

impl PartialEq for Score {
    fn eq(&self, other: &Self) -> bool {
        self.0.total_cmp(&other.0).is_eq()
    }
}

impl Eq for Score {}

impl PartialOrd for Score {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Score {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Frontier {
    score: Score,
    depth: Reverse<usize>,
    node_id: Reverse<Uuid>,
}

struct BestPath {
    score: f64,
    depth: usize,
    incoming: Option<PropagationStep>,
}

impl BestPath {
    fn rank(&self) -> (Score, Reverse<usize>, Reverse<Option<(PropagationKind, Uuid, Option<Uuid>)>>) {
        let key = self.incoming.as_ref().map(|s| (s.kind, s.from, s.edge_id));
        (Score(self.score), Reverse(self.depth), Reverse(key))
    }
}

struct Search<'a> {
    best: HashMap<Uuid, BestPath>,
    heap: BinaryHeap<Frontier>,
    settled: HashSet<Uuid>,
    expanded_pw: HashSet<(&'a str, Option<&'a str>)>,
}

impl<'a> Search<'a> {
    fn new(start_id: Uuid) -> Self {
        let mut best = HashMap::new();
        best.insert(
            start_id,
            BestPath {
                score: 1.0,
                depth: 0,
                incoming: None,
            },
        );

        let mut heap = BinaryHeap::new();
        heap.push(Frontier {
            score: Score(1.0),
            depth: Reverse(0),
            node_id: Reverse(start_id),
        });

        Self {
            best,
            heap,
            settled: HashSet::new(),
            expanded_pw: HashSet::new(),
        }
    }

    fn run(mut self, graph: &GraphIndex<'a>) -> HashMap<Uuid, BestPath> {
        while let Some(cur) = self.heap.pop() {
            if !self.settled.insert(cur.node_id.0) {
                continue;
            }
            self.expand_explicit(graph, cur);
            self.expand_password_reuse(graph, cur);
        }
        self.best
    }

    fn expand_explicit(&mut self, graph: &GraphIndex<'a>, cur: Frontier) {
        let Some(edges) = graph.outgoing.get(&cur.node_id.0) else {
            return;
        };
        for edge in edges {
            let kind = PropagationKind::from(&edge.node_type);
            self.try_hop(graph, cur, edge.target_id, kind, Some(edge.id));
        }
    }

    fn expand_password_reuse(&mut self, graph: &GraphIndex<'a>, cur: Frontier) {
        let from = cur.node_id.0;
        let Some(pw_tag) = graph.password_tag(from) else {
            return;
        };
        if !self.expanded_pw.insert((pw_tag, graph.totp_tag(from))) {
            return;
        }
        let Some(peers) = graph.password_groups.get(pw_tag) else {
            return;
        };
        for &to in peers.iter().filter(|&&id| id != from) {
            self.try_hop(graph, cur, to, PropagationKind::PasswordReuse, None);
        }
    }

    fn try_hop(
        &mut self,
        graph: &GraphIndex<'a>,
        cur: Frontier,
        to: Uuid,
        kind: PropagationKind,
        edge_id: Option<Uuid>,
    ) {
        if self.settled.contains(&to) {
            return;
        }

        let (step, factor) = graph.build_step(cur.node_id.0, to, kind, edge_id);
        let candidate = BestPath {
            score: cur.score.0 * factor,
            depth: cur.depth.0 + 1,
            incoming: Some(step),
        };

        let improves = self
            .best
            .get(&to)
            .is_none_or(|existing| candidate.rank() > existing.rank());

        if improves {
            self.heap.push(Frontier {
                score: Score(candidate.score),
                depth: Reverse(candidate.depth),
                node_id: Reverse(to),
            });
            self.best.insert(to, candidate);
        }
    }
}

fn build_impacted(best: &HashMap<Uuid, BestPath>, start_id: Uuid) -> Vec<ImpactedNode> {
    let mut impacted: Vec<ImpactedNode> = best
        .iter()
        .filter(|&(&id, _)| id != start_id)
        .map(|(&node_id, state)| {
            let path = reconstruct_path(best, start_id, node_id);
            let risk_score = round_score(state.score);
            ImpactedNode {
                node_id,
                depth: path.len(),
                risk_score,
                risk_level: RiskLevel::from_score(risk_score),
                path,
            }
        })
        .collect();

    impacted.sort_by_key(|n| (Reverse(Score(n.risk_score)), n.depth, n.node_id));
    impacted
}

fn reconstruct_path(
    best: &HashMap<Uuid, BestPath>,
    start_id: Uuid,
    node_id: Uuid,
) -> Vec<PropagationStep> {
    let mut path = Vec::new();
    let mut cursor = node_id;

    while let Some(step) = best.get(&cursor).and_then(|s| s.incoming.clone()) {
        cursor = step.from;
        path.push(step);
        if cursor == start_id || path.len() > best.len() {
            break;
        }
    }

    path.reverse();
    path
}

fn build_summary(impacted: &[ImpactedNode]) -> BlastRadiusSummary {
    let mut summary = BlastRadiusSummary {
        total_impacted: impacted.len(),
        ..Default::default()
    };

    for item in impacted {
        match item.risk_level {
            RiskLevel::Critical => summary.critical += 1,
            RiskLevel::High => summary.high += 1,
            RiskLevel::Medium => summary.medium += 1,
            RiskLevel::Low => summary.low += 1,
        }
        summary.max_depth = summary.max_depth.max(item.depth);
        summary.total_risk_score += item.risk_score;

        if item.path.iter().any(|s| s.kind == PropagationKind::PasswordReuse) {
            summary.via_password_reuse += 1;
        } else {
            summary.via_recovery += 1;
        }
    }

    summary.total_risk_score = round_score(summary.total_risk_score);
    summary
}

fn round_score(score: f64) -> f64 {
    (score * 10_000.0).round() / 10_000.0
}
