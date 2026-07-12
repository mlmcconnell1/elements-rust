//! Graph-oriented robot projections. These types are also suitable for session responses.

use std::collections::BTreeSet;

use arch_core::{ArchitectureGraph, ArchitectureModel, cycles, hotspots_where};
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
        let is_test = path.contains("/testdata/")
            || path.starts_with("testdata/")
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
    pub confidence: f64,
    pub source: String,
}
#[derive(Debug, Serialize, PartialEq)]
pub struct ContainmentRef {
    pub parent_id: String,
    pub child_id: String,
    pub is_primary: bool,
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
pub struct CycleEntry {
    pub node_ids: Vec<String>,
    pub nodes: Vec<NodeRef>,
    pub length: usize,
    pub top_dirs: Vec<String>,
}
#[derive(Debug, Serialize, PartialEq)]
pub struct CyclesResponse {
    pub cycles: Vec<Vec<String>>,
    pub cycle_entries: Vec<CycleEntry>,
    pub cycle_count: usize,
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
    let edges = graph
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
        .collect();
    let containments = graph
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
        .collect();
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
                .collect();
            CycleEntry {
                node_ids: ids.clone(),
                length: ids.len(),
                nodes,
                top_dirs,
            }
        })
        .collect();
    CyclesResponse {
        cycle_count: values.len(),
        cycles: values,
        cycle_entries: entries,
    }
}

#[must_use]
pub fn hotspots_response(model: &ArchitectureModel, filter: &GraphFilter) -> HotspotsResponse {
    let graph = ArchitectureGraph::from_model(model);
    let limit = filter.limit.unwrap_or(10);
    let metrics = hotspots_where(&graph, 0, |id| {
        graph.node(id).is_some_and(|n| filter.includes(n))
    });
    let mut hotspots = metrics
        .iter()
        .filter_map(|h| {
            let n = graph.node(&h.id)?;
            let descendants = descendants(&graph, &h.id);
            let (rolled_in, rolled_out) = metrics
                .iter()
                .filter(|m| m.id == h.id || descendants.contains(&m.id))
                .fold((0, 0), |sum, m| (sum.0 + m.fan_in, sum.1 + m.fan_out));
            Some(HotspotEntry {
                id: h.id.clone(),
                path: element_path(n),
                kind: n.kind,
                display_name: display_name(n),
                fan_in: h.fan_in,
                fan_out: h.fan_out,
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
        assert_eq!(hotspots_response(&m, &filter).hotspots[0].score, 2);
    }
}
