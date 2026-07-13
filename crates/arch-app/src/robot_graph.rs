//! Graph-oriented robot projections. These types are also suitable for session responses.

use std::collections::BTreeSet;

use arch_core::{ArchitectureGraph, ArchitectureModel, cycles, degree_metrics};
use arch_schema::{Element, ElementKind, Provenance};
use serde::Serialize;

#[derive(Clone, Debug, Default)]
pub struct GraphFilter {
    pub production_only: bool,
    pub tests_only: bool,
    pub kinds: BTreeSet<ElementKind>,
    pub limit: Option<usize>,
}

impl GraphFilter {
    fn includes(&self, element: &Element) -> bool {
        if !self.kinds.is_empty() && !self.kinds.contains(&element.kind) {
            return false;
        }
        let path = element_path(element);
        let is_test = element.tags.iter().any(|tag| tag == "test")
            || path.contains("/testdata/")
            || path.starts_with("testdata/")
            || path == "tests"
            || path.ends_with("_test.go")
            || path.contains("/tests/");
        (!self.production_only || !is_test) && (!self.tests_only || is_test)
    }
}

#[derive(Debug, Serialize, PartialEq)]
pub struct NodeRef {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    pub kind: ElementKind,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct GraphNode {
    pub id: String,
    pub kind: ElementKind,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub language: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_parent_id: Option<String>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct DependencyRef {
    pub source_id: String,
    pub target_id: String,
    pub kind: String,
    #[serde(serialize_with = "serialize_number")]
    pub confidence: f64,
    pub source: String,
}
#[derive(Debug, Serialize, PartialEq)]
pub struct ContainmentRef {
    pub parent_id: String,
    pub child_id: String,
    pub is_primary: bool,
    #[serde(serialize_with = "serialize_number")]
    pub confidence: f64,
    pub source: String,
}
#[derive(Debug, Serialize, PartialEq)]
pub struct GraphResponse {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<DependencyRef>,
    pub containments: Vec<ContainmentRef>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct GraphPage {
    #[serde(flatten)]
    pub graph: GraphResponse,
    pub total_nodes: usize,
    pub next_page_offset: Option<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct CycleEntry {
    pub node_ids: Vec<String>,
    pub nodes: Vec<NodeRef>,
    pub length: usize,
    pub top_dirs: Vec<String>,
    /// Dependency relations participating in this strongly connected component.
    pub relation_kinds: Vec<String>,
    /// Structural level of the nodes in the component (`file`, `package`, or `mixed`).
    pub granularity: String,
    /// Explicit semantic qualification; an SCC is not itself a policy violation.
    pub interpretation: String,
}
#[derive(Debug, Serialize, PartialEq)]
pub struct CyclesResponse {
    pub cycles: Vec<Vec<String>>,
    pub cycle_entries: Vec<CycleEntry>,
    pub cycle_count: usize,
    pub truncated: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct HotspotEntry {
    pub id: String,
    pub path: String,
    pub kind: ElementKind,
    pub display_name: String,
    pub fan_in: usize,
    pub fan_out: usize,
    pub rolled_up_fan_in: usize,
    pub rolled_up_fan_out: usize,
    pub score: usize,
}
#[derive(Debug, Serialize, PartialEq)]
pub struct HotspotsResponse {
    pub hotspots: Vec<HotspotEntry>,
}

#[must_use]
pub fn graph_response(model: &ArchitectureModel, filter: &GraphFilter) -> GraphResponse {
    let graph = ArchitectureGraph::from_model(model);
    let allowed = graph
        .nodes()
        .filter(|n| filter.includes(n))
        .map(|n| n.common.id.clone())
        .collect::<BTreeSet<_>>();
    graph_for_allowed(model, &graph, &allowed)
}

/// Return a deterministic bounded graph neighborhood for long-lived viewers.
#[must_use]
pub fn graph_page(
    model: &ArchitectureModel,
    filter: &GraphFilter,
    root_id: Option<&str>,
    depth: usize,
    offset: usize,
    page_size: usize,
) -> GraphPage {
    let graph = ArchitectureGraph::from_model(model);
    let filtered = graph
        .nodes()
        .filter(|node| filter.includes(node))
        .map(|node| node.common.id.clone())
        .collect::<BTreeSet<_>>();
    let allowed = root_id.map_or_else(
        || filtered.clone(),
        |root| {
            if !filtered.contains(root) {
                return BTreeSet::new();
            }
            let mut seen = BTreeSet::from([root.to_owned()]);
            let mut frontier = BTreeSet::from([root.to_owned()]);
            for _ in 0..depth {
                let mut next = BTreeSet::new();
                for id in &frontier {
                    for edge in graph
                        .dependencies_from(id)
                        .into_iter()
                        .chain(graph.dependencies_to(id))
                        .chain(graph.containments_from(id))
                        .chain(graph.containments_to(id))
                    {
                        let neighbor = if edge.source() == id {
                            edge.target()
                        } else {
                            edge.source()
                        };
                        if filtered.contains(neighbor) && seen.insert(neighbor.to_owned()) {
                            next.insert(neighbor.to_owned());
                        }
                    }
                }
                frontier = next;
            }
            seen
        },
    );
    let total_nodes = allowed.len();
    let page_ids = allowed
        .iter()
        .skip(offset.min(total_nodes))
        .take(page_size)
        .cloned()
        .collect::<BTreeSet<_>>();
    let end = offset.saturating_add(page_ids.len()).min(total_nodes);
    let truncated = end < total_nodes;
    GraphPage {
        graph: graph_for_allowed(model, &graph, &page_ids),
        total_nodes,
        next_page_offset: truncated.then_some(end),
        truncated,
    }
}

fn graph_for_allowed(
    model: &ArchitectureModel,
    graph: &ArchitectureGraph,
    allowed: &BTreeSet<String>,
) -> GraphResponse {
    let nodes = allowed
        .iter()
        .filter_map(|id| graph.node(id))
        .map(|n| GraphNode {
            id: n.common.id.clone(),
            kind: n.kind,
            path: element_path(n),
            language: n.language.clone(),
            primary_parent_id: model
                .primary_parent(&n.common.id)
                .filter(|c| allowed.contains(&c.parent))
                .map(|c| c.parent.clone()),
        })
        .collect();
    let mut edges = graph
        .dependency_edges()
        .filter(|e| allowed.contains(e.source()) && allowed.contains(e.target()))
        .filter_map(|e| model.dependency(e.id()))
        .map(|e| DependencyRef {
            source_id: e.source.clone(),
            target_id: e.target.clone(),
            kind: dependency_kind(e),
            confidence: e.common.confidence.unwrap_or(1.0),
            source: provenance(e.common.provenance),
        })
        .collect::<Vec<_>>();
    // Go emits dependency groups in visible source-node order. The graph's
    // edge-ID order remains the stable tie-breaker within each source group.
    edges.sort_by(|a, b| a.source_id.cmp(&b.source_id));
    let mut containments = graph
        .containment_edges()
        .filter(|e| allowed.contains(e.source()) && allowed.contains(e.target()))
        .filter_map(|e| model.containment(e.id()))
        .map(|e| ContainmentRef {
            parent_id: e.parent.clone(),
            child_id: e.child.clone(),
            is_primary: e.is_primary,
            confidence: e.common.confidence.unwrap_or(1.0),
            source: provenance(e.common.provenance),
        })
        .collect::<Vec<_>>();
    containments.sort_by(|a, b| {
        a.parent_id
            .cmp(&b.parent_id)
            .then_with(|| a.child_id.cmp(&b.child_id))
    });
    GraphResponse {
        nodes,
        edges,
        containments,
    }
}

#[must_use]
pub fn cycles_response(model: &ArchitectureModel, filter: &GraphFilter) -> CyclesResponse {
    let graph = ArchitectureGraph::from_model(model);
    let keep = graph
        .nodes()
        .filter(|n| filter.includes(n))
        .map(|n| n.common.id.as_str())
        .collect::<Vec<_>>();
    let induced = graph.subgraph(keep);
    let mut values = cycles(&induced);
    let total_cycles = values.len();
    if let Some(limit) = filter.limit {
        values.truncate(limit);
    }
    let entries = values
        .iter()
        .map(|ids| {
            let nodes = ids
                .iter()
                .filter_map(|id| induced.node(id))
                .map(node_ref)
                .collect::<Vec<_>>();
            let top_dirs = nodes
                .iter()
                .filter_map(|n| n.path.split('/').next())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(200)
                .collect();
            let members = ids.iter().map(String::as_str).collect::<BTreeSet<_>>();
            let granularities = nodes
                .iter()
                .map(|node| match node.kind {
                    ElementKind::File => "file",
                    ElementKind::Package => "package",
                    _ => "other",
                })
                .collect::<BTreeSet<_>>();
            let granularity = if granularities.len() == 1 {
                granularities.first().copied().unwrap_or("other")
            } else {
                "mixed"
            }
            .to_owned();
            let relation_kinds = ids
                .iter()
                .flat_map(|id| model.dependencies_from(id))
                .filter(|edge| members.contains(edge.target.as_str()))
                .map(|edge| {
                    if edge.kind == arch_schema::DependencyKind::Import {
                        if granularity == "file" {
                            "direct_import".to_owned()
                        } else {
                            "package_reference".to_owned()
                        }
                    } else {
                        dependency_kind(edge)
                    }
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let interpretation = match granularity.as_str() {
                "file" => "file_dependency_scc;not_a_package_cycle;not_a_policy_violation",
                "package" => "package_dependency_scc;not_a_policy_violation",
                _ => "mixed_dependency_scc;not_a_policy_violation",
            }
            .to_owned();
            CycleEntry {
                node_ids: ids.clone(),
                length: ids.len(),
                nodes,
                top_dirs,
                relation_kinds,
                granularity,
                interpretation,
            }
        })
        .collect();
    CyclesResponse {
        cycle_count: total_cycles,
        truncated: values.len() < total_cycles,
        cycles: values,
        cycle_entries: entries,
    }
}

#[must_use]
pub fn hotspots_response(model: &ArchitectureModel, filter: &GraphFilter) -> HotspotsResponse {
    let graph = ArchitectureGraph::from_model(model);
    let limit = filter.limit.unwrap_or(10);
    let keep = graph
        .nodes()
        .filter(|node| filter.includes(node))
        .map(|node| node.common.id.as_str())
        .collect::<Vec<_>>();
    let induced = graph.subgraph(keep);
    let mut hotspots = induced
        .node_ids()
        .filter_map(|id| {
            let metrics = degree_metrics(&induced, id)?;
            let n = induced.node(id)?;
            let (rolled_in, rolled_out) = if n.kind == ElementKind::File {
                (metrics.fan_in, metrics.fan_out)
            } else {
                rolled_degree(model, &graph, id, n.kind, filter)
            };
            Some(HotspotEntry {
                id: id.to_owned(),
                path: element_path(n),
                kind: n.kind,
                display_name: display_name(n),
                fan_in: metrics.fan_in,
                fan_out: metrics.fan_out,
                rolled_up_fan_in: rolled_in,
                rolled_up_fan_out: rolled_out,
                score: rolled_in + rolled_out,
            })
        })
        .collect::<Vec<_>>();
    hotspots.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    hotspots.truncate(limit);
    HotspotsResponse { hotspots }
}

fn rolled_degree(
    model: &ArchitectureModel,
    graph: &ArchitectureGraph,
    root: &str,
    kind: ElementKind,
    filter: &GraphFilter,
) -> (usize, usize) {
    let mut members = descendants(graph, root);
    members.insert(root.to_owned());
    let mut incoming = BTreeSet::new();
    let mut outgoing = BTreeSet::new();
    for edge in graph.dependency_edges() {
        let source_inside = members.contains(edge.source());
        let target_inside = members.contains(edge.target());
        if source_inside == target_inside {
            continue;
        }
        if source_inside {
            if let Some(target) = ancestor_of_kind(model, graph, edge.target(), kind, filter) {
                outgoing.insert(target);
            }
        } else if let Some(source) = ancestor_of_kind(model, graph, edge.source(), kind, filter) {
            incoming.insert(source);
        }
    }
    (incoming.len(), outgoing.len())
}

fn ancestor_of_kind(
    model: &ArchitectureModel,
    graph: &ArchitectureGraph,
    start: &str,
    kind: ElementKind,
    filter: &GraphFilter,
) -> Option<String> {
    let mut current = start;
    loop {
        let node = graph.node(current)?;
        if node.kind == kind && filter.includes(node) {
            return Some(current.to_owned());
        }
        current = &model.primary_parent(current)?.parent;
    }
}

fn descendants(graph: &ArchitectureGraph, root: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut pending = vec![root.to_owned()];
    while let Some(parent) = pending.pop() {
        for edge in graph.containments_from(&parent) {
            if found.insert(edge.target().to_owned()) {
                pending.push(edge.target().to_owned());
            }
        }
    }
    found
}

fn node_ref(n: &Element) -> NodeRef {
    NodeRef {
        id: n.common.id.clone(),
        path: element_path(n),
        kind: n.kind,
        display_name: display_name(n),
    }
}
fn element_path(n: &Element) -> String {
    n.semantic_locator
        .as_ref()
        .map(|l| {
            if l.repo_relative_path.is_empty() {
                l.package_path.clone()
            } else {
                l.repo_relative_path.clone()
            }
        })
        .filter(|v| !v.is_empty())
        .or_else(|| {
            n.extensions
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default()
}
fn display_name(n: &Element) -> String {
    if n.name.is_empty() {
        element_path(n)
            .rsplit('/')
            .next()
            .unwrap_or(&n.common.id)
            .to_owned()
    } else {
        n.name.clone()
    }
}
fn provenance(value: Option<Provenance>) -> String {
    match value {
        Some(Provenance::Inferred) => "ai",
        _ => "deterministic",
    }
    .into()
}
fn dependency_kind(e: &arch_schema::Dependency) -> String {
    e.extensions
        .get("edge_kind")
        .and_then(|v| v.as_str())
        .map_or_else(
            || {
                let endpoints_are_files =
                    e.source.starts_with("file:") && e.target.starts_with("file:");
                if e.kind == arch_schema::DependencyKind::Import {
                    return if endpoints_are_files {
                        "direct_import"
                    } else {
                        "package_reference"
                    }
                    .to_owned();
                }
                serde_json::to_value(e.kind)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            },
            str::to_owned,
        )
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)] // serde requires a reference; guarded conversion preserves Go's integer JSON contract
fn serialize_number<S>(value: &f64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if value.fract() == 0.0 && *value >= 0.0 && *value <= u64::MAX as f64 {
        serializer.serialize_u64(*value as u64)
    } else {
        serializer.serialize_f64(*value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arch_schema::Record;
    fn model(lines: &[&str]) -> ArchitectureModel {
        ArchitectureModel::from_records(
            lines
                .iter()
                .map(|s| serde_json::from_str::<Record>(s).unwrap()),
        )
        .unwrap()
    }
    #[test]
    fn filters_form_an_induced_graph_and_cycles_have_context() {
        let m = model(&[
            r#"{"record_type":"element","id":"a","kind":"file","name":"a.go","semantic_locator":{"repo_relative_path":"pkg/a.go"}}"#,
            r#"{"record_type":"element","id":"b","kind":"file","name":"b.go","semantic_locator":{"repo_relative_path":"pkg/b.go"}}"#,
            r#"{"record_type":"element","id":"p","kind":"package","name":"pkg","semantic_locator":{"repo_relative_path":"pkg"}}"#,
            r#"{"record_type":"dependency","id":"ab","source":"a","target":"b","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"ba","source":"b","target":"a","kind":"import"}"#,
        ]);
        let filter = GraphFilter {
            kinds: [ElementKind::File].into(),
            ..GraphFilter::default()
        };
        assert_eq!(graph_response(&m, &filter).nodes.len(), 2);
        let c = cycles_response(&m, &filter);
        assert_eq!(c.cycle_count, 1);
        assert_eq!(c.cycle_entries[0].top_dirs, ["pkg"]);
        assert_eq!(c.cycle_entries[0].relation_kinds, ["direct_import"]);
        assert_eq!(c.cycle_entries[0].granularity, "file");
        assert_eq!(
            c.cycle_entries[0].interpretation,
            "file_dependency_scc;not_a_package_cycle;not_a_policy_violation"
        );
        assert_eq!(hotspots_response(&m, &filter).hotspots[0].score, 2);
        let first = graph_page(&m, &filter, Some("a"), 1, 0, 1);
        assert_eq!(first.total_nodes, 2);
        assert_eq!(first.graph.nodes.len(), 1);
        assert!(first.truncated);
        assert_eq!(first.next_page_offset, Some(1));
        let second = graph_page(&m, &filter, Some("a"), 1, 1, 1);
        assert_ne!(first.graph.nodes, second.graph.nodes);
        let root_only = graph_page(&m, &filter, Some("a"), 0, 0, 10);
        assert_eq!(root_only.graph.nodes[0].id, "a");
        assert_eq!(root_only.total_nodes, 1);
    }

    #[test]
    fn rust_module_import_scc_is_qualified_as_file_level() {
        let m = model(&[
            r#"{"record_type":"element","id":"file:src/lib.rs","kind":"file","name":"lib.rs","semantic_locator":{"repo_relative_path":"src/lib.rs"}}"#,
            r#"{"record_type":"element","id":"file:src/model.rs","kind":"file","name":"model.rs","semantic_locator":{"repo_relative_path":"src/model.rs"}}"#,
            r#"{"record_type":"dependency","id":"lib-model","source":"file:src/lib.rs","target":"file:src/model.rs","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"model-lib","source":"file:src/model.rs","target":"file:src/lib.rs","kind":"import"}"#,
        ]);
        let response = cycles_response(&m, &GraphFilter::default());
        let entry = &response.cycle_entries[0];
        assert_eq!(entry.granularity, "file");
        assert_eq!(entry.relation_kinds, ["direct_import"]);
        assert!(entry.interpretation.contains("not_a_package_cycle"));
        assert!(entry.interpretation.contains("not_a_policy_violation"));
    }
}
