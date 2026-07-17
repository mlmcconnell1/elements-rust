//! Task-focused, evidence-grounded architecture context retrieval.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use arch_core::{ArchitectureGraph, GraphEdge};
use arch_schema::{Element, ElementKind};
use serde::Serialize;

use crate::{
    DatasetContext, ErrorKind, MachineError,
    robot_read::{RobotFilter, filtered_ids},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ContextDirection {
    Dependencies,
    Reverse,
    #[default]
    Both,
}

#[derive(Clone, Debug)]
pub struct ContextOptions {
    pub focus: String,
    pub direction: ContextDirection,
    pub depth: usize,
    pub byte_budget: usize,
    pub continuation_token: Option<String>,
    pub filter: RobotFilter,
}

#[derive(Debug, Serialize)]
pub struct ContextResponse {
    pub focus: String,
    pub matched_nodes: Vec<ContextNode>,
    pub context_nodes: Vec<ContextNode>,
    pub boundaries: Vec<Boundary>,
    pub budget: ContextBudget,
    pub continuation_token: Option<String>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ContextNode {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub layer: String,
    pub tags: Vec<String>,
    pub graph_distance: usize,
    pub score: i64,
    pub inclusion_reasons: Vec<String>,
    pub strongest_dependencies: Vec<ContextDependency>,
    pub strongest_reverse_dependencies: Vec<ContextDependency>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ContextDependency {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub confidence: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Boundary {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ContextBudget {
    pub byte_budget: usize,
    pub total_ranked_nodes: usize,
    pub returned_nodes: usize,
}

/// Build the largest deterministic ranked page fitting the hard serialized byte budget.
///
/// # Errors
/// Returns a typed input or lookup error for an invalid focus, cursor, or insufficient budget.
#[allow(clippy::too_many_lines)] // orchestration keeps ranking and budget pagination atomic
pub fn context(
    ctx: &DatasetContext,
    options: &ContextOptions,
) -> Result<ContextResponse, MachineError> {
    if options.focus.trim().is_empty() {
        return Err(invalid("context focus must not be empty"));
    }
    if options.byte_budget == 0 {
        return Err(invalid("context byte budget must be positive"));
    }
    let offset = decode_cursor(options.continuation_token.as_deref())?;
    let allowed = filtered_ids(ctx, &options.filter);
    let query = options.focus.to_lowercase();
    let mut matched = ctx
        .model
        .elements()
        .filter(|e| allowed.contains(&e.common.id) && semantic_match(ctx, e, &query))
        .collect::<Vec<_>>();
    let has_exact = matched.iter().any(|element| exact_match(element, &query));
    if has_exact {
        matched.retain(|element| exact_match(element, &query));
    } else {
        matched.retain(|element| {
            matches!(
                element.kind,
                ElementKind::File | ElementKind::Package | ElementKind::CrateTarget
            )
        });
    }
    matched.sort_by(|a, b| {
        focus_rank(a, &query)
            .cmp(&focus_rank(b, &query))
            .then(a.common.id.cmp(&b.common.id))
    });
    matched.truncate(5);
    if matched.is_empty() {
        return Err(MachineError::new(
            ErrorKind::NotFound,
            format!("no architecture element matches focus {:?}", options.focus),
            true,
        ));
    }
    let matched_ids = matched
        .iter()
        .map(|e| e.common.id.clone())
        .collect::<BTreeSet<_>>();
    let distances = distances(
        ctx,
        &matched_ids,
        &allowed,
        options.direction,
        options.depth,
    );
    let focus_terms = semantic_terms(ctx, &matched);
    let graph = ArchitectureGraph::from_model(&ctx.model);
    let mut ranked = distances
        .iter()
        .filter_map(|(id, distance)| {
            ctx.model.element(id).map(|e| {
                build_node(
                    ctx,
                    &graph,
                    e,
                    *distance,
                    &matched_ids,
                    &focus_terms,
                    &query,
                )
            })
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.graph_distance.cmp(&b.graph_distance))
            .then(a.id.cmp(&b.id))
    });
    let total = ranked.len();
    if offset > total {
        return Err(invalid(
            "context continuation token is beyond the ranked results",
        ));
    }
    let mut best = None;
    for count in 0..=total - offset {
        let end = offset + count;
        let truncated = end < total;
        let candidate = ContextResponse {
            focus: options.focus.clone(),
            matched_nodes: ranked
                .iter()
                .skip(offset)
                .take(count)
                .filter(|node| matched_ids.contains(&node.id))
                .cloned()
                .collect(),
            context_nodes: ranked
                .iter()
                .skip(offset)
                .take(count)
                .filter(|node| !matched_ids.contains(&node.id))
                .cloned()
                .collect(),
            boundaries: boundaries(ctx, &ranked[offset..end]),
            budget: ContextBudget {
                byte_budget: options.byte_budget,
                total_ranked_nodes: ranked.len(),
                returned_nodes: count,
            },
            continuation_token: truncated.then(|| format!("context-budget-v1:{end}")),
            truncated,
        };
        let size = serde_json::to_vec_pretty(&candidate)
            .map_err(|e| invalid(&format!("serialize context response: {e}")))?
            .len()
            + 1;
        if size > options.byte_budget {
            break;
        }
        if count > 0 || offset == total {
            best = Some(candidate);
        }
    }
    best.ok_or_else(|| {
        invalid(&format!(
            "byte budget {} is too small for context response metadata and matched nodes",
            options.byte_budget
        ))
    })
}

fn exact_match(element: &Element, query: &str) -> bool {
    element.common.id.to_lowercase() == query || path(element).to_lowercase() == query
}

fn focus_rank(element: &Element, query: &str) -> (u8, u8, usize) {
    let path = path(element).to_lowercase();
    let name = element.name.to_lowercase();
    let textual = u8::from(!path.contains(query) && !name.contains(query));
    let kind = match element.kind {
        ElementKind::File => 0,
        ElementKind::Package | ElementKind::CrateTarget => 1,
        _ => 2,
    };
    (textual, kind, path.len())
}

fn semantic_match(ctx: &DatasetContext, e: &Element, query: &str) -> bool {
    if e.common.id.to_lowercase() == query || path(e).to_lowercase() == query {
        return true;
    }
    let projection = ctx.overlay.projection_for(&e.common.id);
    let mut text = vec![
        e.common.id.clone(),
        path(e),
        e.name.clone(),
        e.summary.clone(),
        e.tags.join(" "),
    ];
    if let Some(p) = projection {
        text.extend([
            p.summary.clone(),
            p.ai.architectural_layer.clone(),
            p.tags.join(" "),
            p.responsibilities.join(" "),
        ]);
    }
    query
        .split_whitespace()
        .all(|term| text.iter().any(|value| value.to_lowercase().contains(term)))
}

fn semantic_terms(ctx: &DatasetContext, matched: &[&Element]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for e in matched {
        if let Some(p) = ctx.overlay.projection_for(&e.common.id) {
            if !p.ai.architectural_layer.is_empty() {
                out.insert(format!("layer:{}", p.ai.architectural_layer));
            }
            out.extend(p.tags.iter().cloned());
        }
        out.extend(e.tags.iter().cloned());
    }
    out
}

fn distances(
    ctx: &DatasetContext,
    starts: &BTreeSet<String>,
    allowed: &BTreeSet<String>,
    direction: ContextDirection,
    max: usize,
) -> BTreeMap<String, usize> {
    let graph = ArchitectureGraph::from_model(&ctx.model);
    let mut out = BTreeMap::new();
    let mut q = VecDeque::new();
    for id in starts {
        out.insert(id.clone(), 0);
        q.push_back(id.clone());
    }
    while let Some(id) = q.pop_front() {
        let d = out[&id];
        if d >= max {
            continue;
        }
        let edges: Vec<_> = match direction {
            ContextDirection::Dependencies => graph.dependencies_from(&id),
            ContextDirection::Reverse => graph.dependencies_to(&id),
            ContextDirection::Both => graph
                .dependencies_from(&id)
                .into_iter()
                .chain(graph.dependencies_to(&id))
                .collect(),
        };
        for edge in edges {
            let next = if edge.source() == id {
                edge.target()
            } else {
                edge.source()
            };
            if allowed.contains(next) && !out.contains_key(next) {
                out.insert(next.to_owned(), d + 1);
                q.push_back(next.to_owned());
            }
        }
    }
    out
}

fn build_node(
    ctx: &DatasetContext,
    graph: &ArchitectureGraph,
    e: &Element,
    distance: usize,
    matched: &BTreeSet<String>,
    focus_terms: &BTreeSet<String>,
    query: &str,
) -> ContextNode {
    let projection = ctx.overlay.projection_for(&e.common.id);
    let layer = projection.map_or_else(String::new, |p| p.ai.architectural_layer.clone());
    let mut tags = e.tags.clone();
    if let Some(p) = projection {
        tags.extend(p.tags.iter().cloned());
    }
    tags.sort();
    tags.dedup();
    let mut reasons = Vec::new();
    let mut score = 1000 - i64::try_from(distance).unwrap_or(i64::MAX / 120) * 120;
    if matched.contains(&e.common.id) {
        reasons.push("focus_match".into());
        score += 1000;
    }
    if path(e).to_lowercase().contains(query) || e.name.to_lowercase().contains(query) {
        reasons.push("path_or_name_match".into());
        score += 300;
    }
    let affinity = tags.iter().filter(|t| focus_terms.contains(*t)).count()
        + usize::from(!layer.is_empty() && focus_terms.contains(&format!("layer:{layer}")));
    if affinity > 0 {
        reasons.push("semantic_tag_or_layer_affinity".into());
        score += i64::try_from(affinity).unwrap_or(i64::MAX / 100) * 100;
    }
    let fan_in = graph.dependencies_to(&e.common.id).len();
    let fan_out = graph.dependencies_from(&e.common.id).len();
    if fan_in > 1 && fan_out > 0 {
        reasons.push("bridge_relevance".into());
        score += 80;
    }
    if tags.iter().any(|t| {
        matches!(
            t.as_str(),
            "role:public-entrypoint" | "role:public_entrypoint" | "role:entrypoint"
        )
    }) {
        reasons.push("entrypoint_relevance".into());
        score += 100;
    }
    if distance > 0 {
        reasons.push(format!("graph_distance:{distance}"));
    }
    ContextNode {
        id: e.common.id.clone(),
        kind: e.kind,
        path: path(e),
        display_name: if e.name.is_empty() {
            path(e)
        } else {
            e.name.clone()
        },
        summary: projection.map_or_else(
            || e.summary.clone(),
            |p| {
                if p.summary.is_empty() {
                    e.summary.clone()
                } else {
                    p.summary.clone()
                }
            },
        ),
        layer,
        tags,
        graph_distance: distance,
        score,
        inclusion_reasons: reasons,
        strongest_dependencies: strongest(ctx, graph.dependencies_from(&e.common.id), true),
        strongest_reverse_dependencies: strongest(ctx, graph.dependencies_to(&e.common.id), false),
    }
}

fn strongest(
    ctx: &DatasetContext,
    mut edges: Vec<&GraphEdge>,
    forward: bool,
) -> Vec<ContextDependency> {
    edges.sort_by(|a, b| {
        edge_confidence(b)
            .total_cmp(&edge_confidence(a))
            .then(a.id().cmp(b.id()))
    });
    edges
        .into_iter()
        .take(3)
        .filter_map(|edge| {
            let GraphEdge::Dependency(d) = edge else {
                return None;
            };
            let id = if forward {
                edge.target()
            } else {
                edge.source()
            };
            let e = ctx.model.element(id)?;
            Some(ContextDependency {
                id: id.into(),
                path: path(e),
                kind: serde_json::to_value(d.kind).ok()?.as_str()?.into(),
                confidence: d.common.confidence.unwrap_or(1.0),
            })
        })
        .collect()
}
fn edge_confidence(edge: &GraphEdge) -> f64 {
    match edge {
        GraphEdge::Dependency(d) => d.common.confidence.unwrap_or(1.0),
        GraphEdge::Containment(c) => c.common.confidence.unwrap_or(1.0),
    }
}

fn boundaries(ctx: &DatasetContext, nodes: &[ContextNode]) -> Vec<Boundary> {
    let mut ids = BTreeSet::new();
    let mut out = Vec::new();
    for n in nodes {
        let mut current = n.id.as_str();
        for _ in 0..8 {
            let Some(parent) = ctx
                .model
                .primary_parent(current)
                .and_then(|r| ctx.model.element(&r.parent))
            else {
                break;
            };
            if matches!(parent.kind, ElementKind::Package | ElementKind::CrateTarget)
                && ids.insert(parent.common.id.clone())
            {
                out.push(Boundary {
                    id: parent.common.id.clone(),
                    kind: parent.kind,
                    path: path(parent),
                    reason: "contains_ranked_context".into(),
                });
            }
            current = &parent.common.id;
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}
fn path(e: &Element) -> String {
    e.semantic_locator
        .as_ref()
        .map(|l| {
            if l.repo_relative_path.is_empty() {
                l.package_path.clone()
            } else {
                l.repo_relative_path.clone()
            }
        })
        .unwrap_or_default()
}
fn decode_cursor(token: Option<&str>) -> Result<usize, MachineError> {
    match token {
        None => Ok(0),
        Some(t) => t
            .strip_prefix("context-budget-v1:")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| invalid("invalid context continuation token")),
    }
}
fn invalid(message: &str) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};
    fn fixture() -> (tempfile::TempDir, DatasetContext) {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("graph.jsonl"),concat!(
  "{\"record_type\":\"element\",\"id\":\"pkg\",\"kind\":\"package\",\"name\":\"core\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"crates/core\"}}\n",
  "{\"record_type\":\"element\",\"id\":\"reconcile\",\"kind\":\"file\",\"name\":\"reconciliation.rs\",\"language\":\"rust\",\"summary\":\"Reconciles planned and observed architecture\",\"tags\":[\"capability:reconciliation\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/core/reconciliation.rs\"}}\n",
  "{\"record_type\":\"element\",\"id\":\"scaffold\",\"kind\":\"file\",\"name\":\"scaffold.rs\",\"language\":\"rust\",\"summary\":\"Extract scaffold facts\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/app/scaffold.rs\"}}\n",
  "{\"record_type\":\"element\",\"id\":\"session\",\"kind\":\"file\",\"name\":\"session.rs\",\"language\":\"rust\",\"summary\":\"Serve viewer sessions\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/server/session.rs\"}}\n",
  "{\"record_type\":\"containment\",\"id\":\"c\",\"parent\":\"pkg\",\"child\":\"reconcile\",\"is_primary\":true}\n",
  "{\"record_type\":\"dependency\",\"id\":\"d1\",\"source\":\"reconcile\",\"target\":\"scaffold\",\"kind\":\"call\",\"confidence\":1.0}\n",
  "{\"record_type\":\"dependency\",\"id\":\"d2\",\"source\":\"session\",\"target\":\"reconcile\",\"kind\":\"call\",\"confidence\":0.9}\n")).unwrap();
        let c = DatasetContext::load(Some(Path::new("graph.jsonl")), d.path()).unwrap();
        (d, c)
    }
    #[test]
    fn reconciliation_scaffold_and_session_tasks_are_ranked_deterministically() {
        let (_d, c) = fixture();
        for focus in ["reconciliation", "scaffold", "session"] {
            let r = context(
                &c,
                &ContextOptions {
                    focus: focus.into(),
                    direction: ContextDirection::Both,
                    depth: 2,
                    byte_budget: 20_000,
                    continuation_token: None,
                    filter: RobotFilter::default(),
                },
            )
            .unwrap();
            assert_eq!(r.matched_nodes[0].display_name, format!("{focus}.rs"));
            assert!(r.context_nodes.iter().all(|n| {
                n.inclusion_reasons
                    .iter()
                    .any(|x| x.starts_with("graph_distance:"))
            }));
        }
    }
    #[test]
    fn cursor_pages_without_repeating_context() {
        let (_d, c) = fixture();
        let mut seen = BTreeSet::new();
        let mut token = None;
        loop {
            let r = context(
                &c,
                &ContextOptions {
                    focus: "reconciliation".into(),
                    direction: ContextDirection::Both,
                    depth: 2,
                    byte_budget: 2600,
                    continuation_token: token,
                    filter: RobotFilter::default(),
                },
            )
            .unwrap();
            for n in r.context_nodes {
                assert!(seen.insert(n.id));
            }
            token = r.continuation_token;
            if token.is_none() {
                break;
            }
        }
        assert_eq!(seen.len(), 2);
    }
}
