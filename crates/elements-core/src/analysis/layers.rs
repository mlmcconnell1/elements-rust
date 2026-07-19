//! Deterministic architectural layer, subsystem, and orientation projections.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{Element, ElementKind};
use serde::{Deserialize, Serialize};

use crate::{ArchitectureGraph, Overlay};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerDefinition {
    pub name: String,
    pub order: i32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerPolicy {
    pub layers: Vec<LayerDefinition>,
    pub allow_downward: bool,
}

impl LayerPolicy {
    #[must_use]
    pub fn is_violation(&self, source: &str, target: &str) -> bool {
        if source.is_empty() || target.is_empty() || source == target {
            return false;
        }
        let order = |name: &str| self.layers.iter().find(|v| v.name == name).map(|v| v.order);
        match (order(source), order(target)) {
            (Some(a), Some(b)) if self.allow_downward => a > b,
            (Some(_), Some(_)) => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LayerGroup {
    pub layer: String,
    pub node_ids: Vec<String>,
    pub count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LayersResult {
    pub layers: Vec<LayerGroup>,
    pub unlabeled: Vec<String>,
    pub total_nodes: usize,
    pub architectural_node_total: usize,
    pub architectural_node_covered: usize,
}

/// Groups the supplied (already filtered, if desired) IDs by their effective
/// annotation layer. Keeping filtering outside this function makes the result
/// usable by both robot commands and a session transport.
#[must_use]
pub fn layers(
    graph: &ArchitectureGraph,
    overlay: &Overlay,
    ids: Option<&BTreeSet<String>>,
) -> LayersResult {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unlabeled = Vec::new();
    let mut architectural_total = 0;
    let mut architectural_covered = 0;
    for node in graph
        .nodes()
        .filter(|n| ids.is_none_or(|set| set.contains(&n.common.id)))
    {
        let architectural = matches!(
            node.kind,
            ElementKind::File
                | ElementKind::Package
                | ElementKind::Module
                | ElementKind::CrateTarget
        );
        architectural_total += usize::from(architectural);
        let layer = overlay
            .projection_for(&node.common.id)
            .map_or("", |p| p.ai.architectural_layer.as_str());
        if layer.is_empty() {
            unlabeled.push(node.common.id.clone());
        } else {
            architectural_covered += usize::from(architectural);
            groups
                .entry(layer.to_owned())
                .or_default()
                .push(node.common.id.clone());
        }
    }
    let layers: Vec<LayerGroup> = groups
        .into_iter()
        .map(|(layer, node_ids)| LayerGroup {
            count: node_ids.len(),
            layer,
            node_ids,
        })
        .collect();
    let total_nodes = layers.iter().map(|g: &LayerGroup| g.count).sum::<usize>() + unlabeled.len();
    LayersResult {
        layers,
        unlabeled,
        total_nodes,
        architectural_node_total: architectural_total,
        architectural_node_covered: architectural_covered,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PolicyViolation {
    pub edge_id: String,
    pub source_id: String,
    pub source_layer: String,
    pub target_id: String,
    pub target_layer: String,
}

#[must_use]
pub fn policy_violations(
    graph: &ArchitectureGraph,
    overlay: &Overlay,
    policy: &LayerPolicy,
) -> Vec<PolicyViolation> {
    let effective = |id: &str| {
        overlay
            .projection_for(id)
            .map_or("", |p| p.ai.architectural_layer.as_str())
    };
    let mut result = Vec::new();
    for edge in graph.dependency_edges() {
        let source_layer = effective(edge.source());
        let target_layer = effective(edge.target());
        if policy.is_violation(source_layer, target_layer) {
            result.push(PolicyViolation {
                edge_id: edge.id().into(),
                source_id: edge.source().into(),
                source_layer: source_layer.into(),
                target_id: edge.target().into(),
                target_layer: target_layer.into(),
            });
        }
    }
    result
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Subsystem {
    pub label: String,
    pub node_ids: Vec<String>,
    pub file_count: usize,
    pub loc: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Entrypoint {
    pub id: String,
    pub path: String,
    pub score_millis: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Bridge {
    pub id: String,
    pub path: String,
    pub fan_in: usize,
    pub fan_out: usize,
    pub score: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InspectionStep {
    pub rank: usize,
    pub id: String,
    pub path: String,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RollupResult {
    pub subsystems: Vec<Subsystem>,
    pub entrypoints: Vec<Entrypoint>,
    pub bridges: Vec<Bridge>,
    pub inspection_order: Vec<InspectionStep>,
}

#[must_use]
#[allow(clippy::too_many_lines)] // sequential construction keeps one deterministic projection legible
pub fn architecture_rollup(
    graph: &ArchitectureGraph,
    overlay: &Overlay,
    ids: Option<&BTreeSet<String>>,
    limit: usize,
) -> RollupResult {
    let permitted = |id: &str| ids.is_none_or(|set| set.contains(id));
    let mut buckets: BTreeMap<String, Vec<&Element>> = BTreeMap::new();
    for node in graph.nodes().filter(|n| permitted(&n.common.id)) {
        let label = subsystem_label(path(node));
        if !label.is_empty() {
            buckets.entry(label).or_default().push(node);
        }
    }
    let subsystems = buckets
        .into_iter()
        .map(|(label, nodes)| Subsystem {
            label,
            file_count: nodes.iter().filter(|n| n.kind == ElementKind::File).count(),
            loc: nodes.iter().map(|n| n.loc).sum(),
            node_ids: nodes.into_iter().map(|n| n.common.id.clone()).collect(),
        })
        .collect::<Vec<_>>();
    let mut entrypoints = graph
        .nodes()
        .filter(|n| permitted(&n.common.id))
        .filter_map(|n| {
            let projection = overlay.projection_for(&n.common.id);
            let score = projection.map_or(0.0, |p| p.ai.entry_point_score);
            let role = n.tags.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "role:runtime_binary"
                        | "role:application"
                        | "role:cli"
                        | "role:runtime_entrypoint"
                )
            });
            (role || score >= 0.7).then(|| Entrypoint {
                id: n.common.id.clone(),
                path: path(n).into(),
                score_millis: score_to_millis(score),
            })
        })
        .collect::<Vec<_>>();
    entrypoints.sort_by(|a, b| {
        b.score_millis
            .cmp(&a.score_millis)
            .then(a.path.cmp(&b.path))
            .then(a.id.cmp(&b.id))
    });
    let mut bridges = graph
        .nodes()
        .filter(|n| permitted(&n.common.id))
        .filter_map(|n| {
            let fan_in = graph.dependencies_to(&n.common.id).len();
            let fan_out = graph.dependencies_from(&n.common.id).len();
            (fan_in > 0 && fan_out > 0).then(|| Bridge {
                id: n.common.id.clone(),
                path: path(n).into(),
                fan_in,
                fan_out,
                score: fan_in * fan_out,
            })
        })
        .collect::<Vec<_>>();
    bridges.sort_by(|a, b| b.score.cmp(&a.score).then(a.id.cmp(&b.id)));
    let cap = if limit == 0 { 12 } else { limit };
    bridges.truncate(cap);
    let entry_ids = entrypoints
        .iter()
        .map(|e| e.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut candidates = graph
        .nodes()
        .filter(|n| permitted(&n.common.id))
        .filter_map(|n| {
            let fan_in = graph.dependencies_to(&n.common.id).len();
            let fan_out = graph.dependencies_from(&n.common.id).len();
            let mut reasons = Vec::new();
            let mut score = fan_in * 3 + fan_out + fan_in * fan_out;
            if entry_ids.contains(n.common.id.as_str()) {
                reasons.push("entrypoint".into());
                score += 1000;
            }
            if fan_in > 0 || fan_out > 0 {
                reasons.push(format!("centrality:fan_in={fan_in},fan_out={fan_out}"));
            }
            (!reasons.is_empty()).then_some((score, n))
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|(sa, a), (sb, b)| {
        sb.cmp(sa)
            .then(path(a).cmp(path(b)))
            .then(a.common.id.cmp(&b.common.id))
    });
    let inspection_order = candidates
        .into_iter()
        .take(cap)
        .enumerate()
        .map(|(i, (_, n))| {
            let fan_in = graph.dependencies_to(&n.common.id).len();
            let fan_out = graph.dependencies_from(&n.common.id).len();
            let mut reasons = Vec::new();
            if entry_ids.contains(n.common.id.as_str()) {
                reasons.push("entrypoint".into());
            }
            reasons.push(format!("centrality:fan_in={fan_in},fan_out={fan_out}"));
            InspectionStep {
                rank: i + 1,
                id: n.common.id.clone(),
                path: path(n).into(),
                reasons,
            }
        })
        .collect();
    RollupResult {
        subsystems,
        entrypoints,
        bridges,
        inspection_order,
    }
}

fn path(node: &Element) -> &str {
    node.semantic_locator
        .as_ref()
        .map(|v| v.repo_relative_path.as_str())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            node.semantic_locator
                .as_ref()
                .map(|v| v.package_path.as_str())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or(&node.name)
}
#[allow(clippy::cast_possible_truncation)] // clamped and rounded to the closed range 0..=1000
fn score_to_millis(score: f64) -> i64 {
    // Annotation scores are contractually normalized; clamping also makes this
    // projection safe for malformed programmatically-constructed annotations.
    (score.clamp(0.0, 1.0) * 1000.0).round() as i64
}
fn subsystem_label(value: &str) -> String {
    let parts = value.trim_matches('/').split('/').collect::<Vec<_>>();
    if parts.is_empty() {
        return String::new();
    }
    if matches!(parts[0], "cmd" | "pkg" | "internal" | "crates") && parts.len() > 1 {
        format!("{}/{}", parts[0], parts[1])
    } else {
        parts[0].into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ArchitectureModel, OrphanMode};
    use elements_schema::{Annotation, AnnotationAi, Record};

    fn fixture() -> (ArchitectureModel, ArchitectureGraph, Overlay) {
        let json = [
            r#"{"record_type":"element","id":"a","kind":"file","name":"main.rs","semantic_locator":{"repo_relative_path":"crates/app/main.rs"},"tags":["role:cli"],"loc":10}"#,
            r#"{"record_type":"element","id":"b","kind":"file","name":"service.rs","semantic_locator":{"repo_relative_path":"crates/core/service.rs"},"loc":20}"#,
            r#"{"record_type":"element","id":"c","kind":"file","name":"db.rs","semantic_locator":{"repo_relative_path":"crates/core/db.rs"},"loc":30}"#,
            r#"{"record_type":"dependency","id":"ab","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"bc","source":"b","target":"c","kind":"call"}"#,
        ];
        let model = ArchitectureModel::from_records(
            json.into_iter()
                .map(|s| serde_json::from_str::<Record>(s).unwrap()),
        )
        .unwrap();
        let graph = ArchitectureGraph::from_model(&model);
        let annotations = [
            ("a", "interface", 0.8),
            ("b", "domain", 0.0),
            ("c", "infrastructure", 0.0),
        ]
        .into_iter()
        .map(|(id, layer, score)| Annotation {
            id: id.into(),
            ai: AnnotationAi {
                architectural_layer: layer.into(),
                entry_point_score: score,
                ..Default::default()
            },
            ..Default::default()
        });
        let overlay = Overlay::build(&model, annotations, OrphanMode::Reject).unwrap();
        (model, graph, overlay)
    }

    #[test]
    fn layer_groups_and_policy_results_are_stable() {
        let (_, graph, overlay) = fixture();
        let grouped = layers(&graph, &overlay, None);
        assert_eq!(grouped.total_nodes, 3);
        assert_eq!(
            grouped
                .layers
                .iter()
                .map(|g| g.layer.as_str())
                .collect::<Vec<_>>(),
            ["domain", "infrastructure", "interface"]
        );
        let policy = LayerPolicy {
            layers: vec![
                LayerDefinition {
                    name: "interface".into(),
                    order: 0,
                },
                LayerDefinition {
                    name: "domain".into(),
                    order: 1,
                },
                LayerDefinition {
                    name: "infrastructure".into(),
                    order: 2,
                },
            ],
            allow_downward: true,
        };
        assert!(policy_violations(&graph, &overlay, &policy).is_empty());
        let reverse = LayerPolicy {
            layers: policy.layers,
            allow_downward: false,
        };
        assert_eq!(policy_violations(&graph, &overlay, &reverse).len(), 2);
    }

    #[test]
    fn rollup_orders_entrypoint_then_bridge_and_is_bounded() {
        let (_, graph, overlay) = fixture();
        let result = architecture_rollup(&graph, &overlay, None, 2);
        assert_eq!(
            result
                .subsystems
                .iter()
                .map(|s| s.label.as_str())
                .collect::<Vec<_>>(),
            ["crates/app", "crates/core"]
        );
        assert_eq!(result.entrypoints[0].id, "a");
        assert_eq!(result.bridges[0].id, "b");
        assert_eq!(result.inspection_order[0].id, "a");
        assert!(result.inspection_order.len() <= 2);
    }
}
