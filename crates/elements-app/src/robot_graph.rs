//! Graph-oriented robot projections. These types are also suitable for session responses.

use std::collections::BTreeSet;

use elements_core::{ArchitectureGraph, ArchitectureModel, cycles, degree_metrics};
use elements_schema::{Element, ElementKind, Provenance, Record};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::structural_cache::{AdjacencyDirection, StructuralCache};

/// Maximum number of indexed frontier rows materialized for one graph query.
///
/// A graph neighborhood is allowed to be high fan-out, but it must not turn a
/// bounded read into an accidental repository-wide allocation. Global graph
/// analyses use their own explicit policy and do not use this cap.
pub const MAX_INDEXED_FRONTIER_ENTRIES: u64 = 100_000;
/// Maximum rows materialized for a global indexed SCC analysis.
///
/// SCC discovery is inherently global. Keeping this separate from the
/// neighborhood bound makes that tradeoff visible and prevents a cycle query
/// from silently becoming an unbounded read.
pub const MAX_INDEXED_GLOBAL_RECORDS: u64 = 2_000_000;

#[derive(Clone, Debug, Default)]
pub struct GraphFilter {
    pub production_only: bool,
    pub tests_only: bool,
    pub kinds: BTreeSet<ElementKind>,
    pub limit: Option<usize>,
    /// When present, restrict to IDs selected by the shared semantic filter.
    pub allowed_ids: Option<BTreeSet<String>>,
    /// Exact neighborhood anchor, emitted before adjacent nodes when present.
    pub anchor_id: Option<String>,
}

impl GraphFilter {
    fn includes(&self, element: &Element) -> bool {
        if self
            .allowed_ids
            .as_ref()
            .is_some_and(|ids| !ids.contains(&element.common.id))
        {
            return false;
        }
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

#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct NodeRef {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    pub kind: ElementKind,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct GraphNode {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_abbreviation: Option<String>,
    pub kind: ElementKind,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub language: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_parent_id: Option<String>,
    /// `node_page` identifies the page's node population; relationship
    /// endpoints may be repeated as `relationship_endpoint` records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_role: Option<&'static str>,
    /// `in_scope` for selected nodes, `boundary` for relationship endpoints retained for context.
    pub scope_role: &'static str,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct DependencyRef {
    pub source_id: String,
    pub target_id: String,
    pub kind: String,
    #[serde(serialize_with = "serialize_number")]
    pub confidence: f64,
    pub source: String,
    /// Python import execution scope when provided by syntax-aware extraction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_scope: Option<String>,
}
#[derive(Clone, Debug, Serialize, PartialEq)]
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
    /// Number of selected nodes; boundary endpoint nodes are excluded.
    pub in_scope_nodes: usize,
    /// Dependency edges with exactly one selected endpoint.
    pub boundary_edges: usize,
    /// Containment relationships with exactly one selected endpoint.
    pub boundary_containments: usize,
    /// Total graph units before an explicit CLI result limit was applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_total_items: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_limit: Option<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub selection_truncated: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct GraphPage {
    #[serde(flatten)]
    pub graph: GraphResponse,
    pub total_nodes: usize,
    /// Number of dependency relationships in the complete selected graph.
    pub total_edges: usize,
    /// Number of containment relationships in the complete selected graph.
    pub total_containments: usize,
    /// Number of selected node records owned by this page.
    pub returned_nodes: usize,
    /// Number of dependency relationships owned by this page.
    pub returned_edges: usize,
    /// Number of containment relationships owned by this page.
    pub returned_containments: usize,
    /// Selected node IDs referenced by this page's relationships but owned by
    /// another node page. These IDs describe page boundaries and do not expand
    /// the query scope.
    pub boundary_node_ids: Vec<String>,
    /// Digest of the complete selected graph. Every continuation page carries
    /// the same value so pages cannot be mixed across snapshots or queries.
    pub result_witness: String,
    pub next_page_offset: Option<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct GraphBudgetMetadata {
    pub byte_budget: usize,
    pub total_nodes: usize,
    pub total_edges: usize,
    pub total_containments: usize,
    pub returned_nodes: usize,
    pub returned_edges: usize,
    pub returned_containments: usize,
    pub omitted_sections: Vec<String>,
    /// Digest of the complete filtered graph shared by every page.
    pub result_witness: String,
    /// Edge and containment endpoints are stable element IDs, including across pages.
    pub endpoint_identity: &'static str,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct BudgetedGraphResponse {
    #[serde(flatten)]
    pub graph: GraphResponse,
    pub budget: GraphBudgetMetadata,
    pub continuation_token: Option<String>,
    pub truncated: bool,
}

/// Return the largest deterministic induced node page whose pretty-printed JSON fits `byte_budget`.
///
/// Tokens deliberately contain only a version and stable node offset. The caller must apply the
/// same dataset and filters when resuming; nodes are ordered by canonical element ID.
///
/// # Errors
///
/// Returns an error when the continuation token is malformed or out of range, serialization
/// fails, or the requested budget cannot fit metadata plus one progress-making node.
pub fn budgeted_graph_response(
    model: &ArchitectureModel,
    filter: &GraphFilter,
    byte_budget: usize,
    continuation_token: Option<&str>,
) -> Result<BudgetedGraphResponse, String> {
    let complete = graph_response(model, filter);
    let witness = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&complete).map_err(|e| e.to_string())?)
    );
    let offset = decode_graph_budget_token(continuation_token, &witness)?;
    let total_nodes = complete.nodes.len();
    let total_edges = complete.edges.len();
    let total_containments = complete.containments.len();
    let total_units = total_nodes + total_edges + total_containments;
    if offset > total_units {
        return Err("graph continuation token is beyond the available structural result".into());
    }
    let mut best = None;
    for count in 0..=total_units.saturating_sub(offset) {
        let page = graph_unit_slice(&complete, offset, count);
        let end = offset + count;
        let truncated = end < total_units;
        let candidate = make_budgeted_graph(
            page,
            byte_budget,
            total_nodes,
            total_edges,
            total_containments,
            &witness,
            truncated.then(|| format!("graph-budget-v2:{}:{end}", &witness[..16])),
        );
        let size = serde_json::to_vec_pretty(&candidate)
            .map_err(|error| format!("serialize graph budget response: {error}"))?
            .len()
            + 1;
        if size > byte_budget {
            break;
        }
        // A resumable page must advance. Accept an empty page only for an empty/exhausted graph.
        if count > 0 || offset == total_units {
            best = Some(candidate);
        }
    }
    best.ok_or_else(|| {
        let minimum = make_budgeted_graph(graph_unit_slice(&complete, offset, 1), byte_budget,
            total_nodes, total_edges, total_containments, &witness,
            (offset + 1 < total_units).then(|| format!("graph-budget-v2:{}:{}", &witness[..16], offset + 1)));
        let bytes = serde_json::to_vec_pretty(&minimum).map_or(0, |value| value.len() + 1);
        format!("byte budget {byte_budget} is too small; minimum indivisible structural unit requires {bytes} bytes")
    })
}

fn graph_unit_slice(complete: &GraphResponse, offset: usize, count: usize) -> GraphResponse {
    let end = offset.saturating_add(count);
    let nodes_end = complete.nodes.len();
    let edges_end = nodes_end + complete.edges.len();
    GraphResponse {
        nodes: complete
            .nodes
            .iter()
            .enumerate()
            .filter(|(i, _)| *i >= offset && *i < end)
            .map(|(_, v)| v.clone())
            .collect(),
        edges: complete
            .edges
            .iter()
            .enumerate()
            .filter(|(i, _)| nodes_end + *i >= offset && nodes_end + *i < end)
            .map(|(_, v)| v.clone())
            .collect(),
        containments: complete
            .containments
            .iter()
            .enumerate()
            .filter(|(i, _)| edges_end + *i >= offset && edges_end + *i < end)
            .map(|(_, v)| v.clone())
            .collect(),
        in_scope_nodes: complete.in_scope_nodes,
        boundary_edges: complete.boundary_edges,
        boundary_containments: complete.boundary_containments,
        selection_total_items: complete.selection_total_items,
        selection_limit: complete.selection_limit,
        selection_truncated: complete.selection_truncated,
    }
}

fn make_budgeted_graph(
    graph: GraphResponse,
    byte_budget: usize,
    total_nodes: usize,
    total_edges: usize,
    total_containments: usize,
    result_witness: &str,
    continuation_token: Option<String>,
) -> BudgetedGraphResponse {
    let returned_nodes = graph.nodes.len();
    let returned_edges = graph.edges.len();
    let returned_containments = graph.containments.len();
    let mut omitted_sections = Vec::new();
    if returned_nodes < total_nodes {
        omitted_sections.push("nodes".into());
    }
    if returned_edges < total_edges {
        omitted_sections.push("edges".into());
    }
    if returned_containments < total_containments {
        omitted_sections.push("containments".into());
    }
    let truncated = continuation_token.is_some();
    BudgetedGraphResponse {
        graph,
        budget: GraphBudgetMetadata {
            byte_budget,
            total_nodes,
            total_edges,
            total_containments,
            returned_nodes,
            returned_edges,
            returned_containments,
            omitted_sections,
            result_witness: format!("sha256:{result_witness}"),
            endpoint_identity: "stable_element_id_across_pages",
        },
        continuation_token,
        truncated,
    }
}

fn decode_graph_budget_token(token: Option<&str>, witness: &str) -> Result<usize, String> {
    let Some(token) = token else { return Ok(0) };
    let mut parts = token
        .strip_prefix("graph-budget-v2:")
        .unwrap_or_default()
        .split(':');
    let token_witness = parts.next();
    let offset = parts.next().and_then(|value| value.parse().ok());
    if token_witness != Some(&witness[..16]) || parts.next().is_some() || offset.is_none() {
        return Err("invalid or stale graph continuation token".into());
    }
    Ok(offset.unwrap_or_default())
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct CycleEntry {
    pub node_ids: Vec<String>,
    pub nodes: Vec<NodeRef>,
    pub length: usize,
    pub top_dirs: Vec<String>,
    /// Dependency relations participating in this strongly connected component.
    pub relation_kinds: Vec<String>,
    /// Whether every participating import executes during module initialization.
    pub cycle_scope: String,
    /// Structural level of the nodes in the component (`file`, `package`, or `mixed`).
    pub granularity: String,
    /// Explicit semantic qualification; an SCC is not itself a policy violation.
    pub interpretation: String,
}
#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct CyclesResponse {
    pub cycles: Vec<Vec<String>>,
    pub cycle_entries: Vec<CycleEntry>,
    pub cycle_count: usize,
    pub truncated: bool,
    /// Incident dependency edges excluded from SCC calculation because one endpoint is out of scope.
    pub boundary_edges: usize,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct HotspotEntry {
    pub id: String,
    pub path: String,
    pub kind: ElementKind,
    pub display_name: String,
    pub fan_in: usize,
    pub fan_out: usize,
    pub incoming_edges: usize,
    pub unique_dependent_nodes: usize,
    pub outgoing_edges: usize,
    pub unique_dependency_nodes: usize,
    pub score_basis: &'static str,
    pub rolled_up_fan_in: usize,
    pub rolled_up_fan_out: usize,
    pub score: usize,
}
#[derive(Debug, Serialize, PartialEq)]
pub struct HotspotsResponse {
    pub hotspots: Vec<HotspotEntry>,
    pub boundary_edges: usize,
}

#[must_use]
pub fn graph_response(model: &ArchitectureModel, filter: &GraphFilter) -> GraphResponse {
    let graph = ArchitectureGraph::from_model(model);
    let allowed = graph
        .nodes()
        .filter(|n| filter.includes(n))
        .map(|n| n.common.id.clone())
        .collect::<BTreeSet<_>>();
    // An anchored query has already selected its explicit neighborhood. Expanding
    // boundary endpoints again would turn one hotspot into a repository-scale graph.
    let mut response = graph_for_allowed(model, &graph, &allowed, filter.anchor_id.is_none());
    if let Some(anchor_id) = &filter.anchor_id {
        response.nodes.sort_by_key(|node| node.id != *anchor_id);
        response
            .edges
            .sort_by_key(|edge| edge.source_id != *anchor_id && edge.target_id != *anchor_id);
        response.containments.sort_by_key(|containment| {
            containment.parent_id != *anchor_id && containment.child_id != *anchor_id
        });
    }
    response
}

/// Serve an anchored graph neighborhood from the selected persistent index.
///
/// Only the selected node IDs and their resolved forward adjacency are decoded
/// into a temporary model. The repository-wide model is not reconstructed, and
/// the frontier is paged directly from `SQLite`. `None` means the caller did not
/// provide an exact anchor/selection suitable for this bounded path.
///
/// # Errors
///
/// Returns an error for malformed indexed records, an inconsistent selected
/// snapshot, or a frontier that exceeds the explicit resource bound.
pub fn indexed_graph_response(
    cache: &StructuralCache,
    filter: &GraphFilter,
) -> Result<Option<GraphResponse>, String> {
    indexed_graph_response_cancellable(cache, filter, || false)
}

/// Cancellable variant of [`indexed_graph_response`] for long-lived session
/// workers. Cancellation is checked between indexed rows/pages, never by
/// interrupting a `SQLite` statement midway through a read transaction.
///
/// # Errors
///
/// Returns an error when cancellation is requested, indexed records are
/// malformed or missing, the frontier exceeds its bound, or the bounded graph
/// model cannot be constructed.
pub fn indexed_graph_response_cancellable(
    cache: &StructuralCache,
    filter: &GraphFilter,
    cancelled: impl FnMut() -> bool,
) -> Result<Option<GraphResponse>, String> {
    indexed_graph_response_cancellable_with_limit(
        cache,
        filter,
        cancelled,
        MAX_INDEXED_FRONTIER_ENTRIES,
    )
}

fn indexed_graph_response_cancellable_with_limit(
    cache: &StructuralCache,
    filter: &GraphFilter,
    mut cancelled: impl FnMut() -> bool,
    frontier_limit: u64,
) -> Result<Option<GraphResponse>, String> {
    let Some(allowed) = filter.allowed_ids.as_ref() else {
        return Ok(None);
    };
    if filter.anchor_id.is_none() {
        return Ok(None);
    }

    let mut records = Vec::with_capacity(allowed.len());
    for id in allowed {
        if cancelled() {
            return Err("indexed graph query cancelled".into());
        }
        let record = cache
            .element_by_id(id)
            .map_err(|error| format!("read indexed graph node {id}: {error}"))?
            .ok_or_else(|| {
                format!("indexed graph node {id} is missing from the selected snapshot")
            })?;
        if !matches!(record, Record::Element(_)) {
            return Err(format!("indexed graph node {id} is not an element record"));
        }
        records.push(record);
    }

    let mut relationship_ids = BTreeSet::new();
    let mut frontier_rows = 0_u64;
    for id in allowed {
        let mut offset = 0_u64;
        loop {
            if cancelled() {
                return Err("indexed graph query cancelled".into());
            }
            let page = cache
                .adjacency_page(id, AdjacencyDirection::Forward, offset, 256)
                .map_err(|error| format!("read indexed graph frontier for {id}: {error}"))?;
            frontier_rows = frontier_rows.saturating_add(page.items.len() as u64);
            if frontier_rows > frontier_limit {
                return Ok(None);
            }
            for row in page.items {
                if cancelled() {
                    return Err("indexed graph query cancelled".into());
                }
                if !allowed.contains(&row.target_id)
                    || !relationship_ids.insert(row.relationship_id.clone())
                {
                    continue;
                }
                let record = cache
                    .relationship_by_id(&row.relationship_id)
                    .map_err(|error| {
                        format!(
                            "read indexed graph relationship {}: {error}",
                            row.relationship_id
                        )
                    })?
                    .ok_or_else(|| {
                        format!(
                            "indexed graph relationship {} is missing from the selected snapshot",
                            row.relationship_id
                        )
                    })?;
                records.push(record);
            }
            let Some(next) = page.next_offset else {
                break;
            };
            offset = next;
        }
    }

    let model = ArchitectureModel::from_records(records)
        .map_err(|error| format!("build bounded indexed graph model: {error}"))?;
    Ok(Some(graph_response(&model, filter)))
}

/// Run the global cycle analysis from indexed records when the snapshot fits
/// the explicit global-analysis bound. Cycles cannot be answered by a local
/// frontier alone, so this path pages the selected snapshot and materializes
/// only the bounded global input required by the SCC algorithm.
///
/// # Errors
///
/// Returns an error when indexed records cannot be read, the global bound is
/// exceeded, or the bounded graph model cannot be constructed.
pub fn indexed_cycles_response(
    cache: &StructuralCache,
    filter: &GraphFilter,
) -> Result<Option<CyclesResponse>, String> {
    if filter.production_only
        || filter.tests_only
        || filter.allowed_ids.is_some()
        || filter.anchor_id.is_some()
        || filter.limit.is_some()
    {
        return Ok(None);
    }
    let projection_kind = if filter.kinds.is_empty() {
        "cycles"
    } else if filter.kinds.len() == 2
        && filter.kinds.contains(&ElementKind::File)
        && filter.kinds.contains(&ElementKind::Package)
    {
        "cycles_cli"
    } else {
        return Ok(None);
    };
    let Some(projection) = cache
        .global_projection(projection_kind)
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    let response: CyclesResponse = serde_json::from_slice(&projection.json)
        .map_err(|error| format!("decode indexed cycles projection: {error}"))?;
    Ok(Some(response))
}

/// Return a deterministic bounded graph neighborhood for long-lived viewers.
///
/// # Panics
///
/// Panics only if the in-memory graph response cannot be serialized while
/// computing its deterministic result witness.
#[must_use]
#[allow(clippy::too_many_lines)] // Selection, witness, paging, and relationship ownership stay together.
pub fn graph_page(
    model: &ArchitectureModel,
    filter: &GraphFilter,
    root_id: Option<&str>,
    depth: usize,
    offset: usize,
    page_size: usize,
) -> GraphPage {
    let graph = ArchitectureGraph::from_model(model);
    let mut filtered = graph
        .nodes()
        .filter(|node| filter.includes(node))
        .map(|node| node.common.id.clone())
        .collect::<BTreeSet<_>>();
    if let Some(root) = root_id
        && graph
            .node(root)
            .is_some_and(|node| node.kind == ElementKind::Codebase)
    {
        // Codebase records remain hidden from ordinary graph listings, but an
        // exact root returned by reconciliation is a valid structural anchor.
        filtered.insert(root.to_owned());
    }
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
    let complete = graph_for_allowed(model, &graph, &allowed, false);
    let result_witness = format!(
        "sha256:{:x}",
        Sha256::digest(
            serde_json::to_vec(&complete).expect("graph result witness is serializable")
        )
    );
    let page_ids = allowed
        .iter()
        .skip(offset.min(total_nodes))
        .take(page_size)
        .cloned()
        .collect::<BTreeSet<_>>();
    let end = offset.saturating_add(page_ids.len()).min(total_nodes);
    let truncated = end < total_nodes;
    let graph_page = graph_for_page(model, &graph, &allowed, &page_ids);
    let returned_nodes = graph_page.nodes.len();
    let returned_edges = graph_page.edges.len();
    let returned_containments = graph_page.containments.len();
    let boundary_node_ids = graph_page
        .edges
        .iter()
        .flat_map(|edge| [edge.source_id.as_str(), edge.target_id.as_str()])
        .chain(
            graph_page
                .containments
                .iter()
                .flat_map(|edge| [edge.parent_id.as_str(), edge.child_id.as_str()]),
        )
        .filter(|id| allowed.contains(*id) && !page_ids.contains(*id))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let total_edges = graph
        .dependency_edges()
        .filter(|edge| allowed.contains(edge.source()) && allowed.contains(edge.target()))
        .count();
    let total_containments = graph
        .containment_edges()
        .filter(|edge| allowed.contains(edge.source()) && allowed.contains(edge.target()))
        .count();
    GraphPage {
        total_edges,
        total_containments,
        graph: graph_page,
        total_nodes,
        returned_nodes,
        returned_edges,
        returned_containments,
        boundary_node_ids,
        result_witness,
        next_page_offset: truncated.then_some(end),
        truncated,
    }
}

/// Project one node page while assigning every selected relationship to one
/// deterministic owner page. Dependency relationships belong to their source
/// node; containment relationships belong to their child node. A relationship
/// whose endpoints are on different node pages is represented
/// by its stable IDs and disclosed in the page boundary metadata. This gives
/// every selected relationship exactly one page owner without changing the
/// query scope.
fn graph_for_page(
    model: &ArchitectureModel,
    graph: &ArchitectureGraph,
    selected: &BTreeSet<String>,
    page_ids: &BTreeSet<String>,
) -> GraphResponse {
    let nodes = page_ids
        .iter()
        .filter_map(|id| graph.node(id))
        .map(|n| GraphNode {
            id: n.common.id.clone(),
            id_abbreviation: None,
            kind: n.kind,
            path: element_path(n),
            language: n.language.clone(),
            primary_parent_id: model
                .primary_parent(&n.common.id)
                .filter(|containment| selected.contains(&containment.parent))
                .map(|containment| containment.parent.clone()),
            page_role: Some("node_page"),
            scope_role: "in_scope",
        })
        .collect::<Vec<_>>();

    let mut edges = graph
        .dependency_edges()
        .filter(|edge| {
            let source_selected = selected.contains(edge.source());
            let target_selected = selected.contains(edge.target());
            let owner = match (source_selected, target_selected) {
                (true, true) => Some(edge.source()),
                _ => None,
            };
            owner.is_some_and(|id| page_ids.contains(id))
        })
        .filter_map(|edge| model.dependency(edge.id()))
        .map(|edge| DependencyRef {
            source_id: edge.source.clone(),
            target_id: edge.target.clone(),
            kind: dependency_kind(model, edge),
            confidence: edge.common.confidence.unwrap_or(1.0),
            source: provenance(edge.common.provenance),
            import_scope: edge
                .extensions
                .get("import_scope")
                .and_then(|value| value.as_str())
                .map(str::to_owned),
        })
        .collect::<Vec<_>>();
    edges.sort_by(|a, b| {
        a.source_id
            .cmp(&b.source_id)
            .then_with(|| a.target_id.cmp(&b.target_id))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    let mut containments = graph
        .containment_edges()
        .filter(|edge| {
            let parent_selected = selected.contains(edge.source());
            let child_selected = selected.contains(edge.target());
            let owner = match (parent_selected, child_selected) {
                (true, true) => Some(edge.target()),
                _ => None,
            };
            owner.is_some_and(|id| page_ids.contains(id))
        })
        .filter_map(|edge| model.containment(edge.id()))
        .map(|edge| ContainmentRef {
            parent_id: edge.parent.clone(),
            child_id: edge.child.clone(),
            is_primary: edge.is_primary,
            confidence: edge.common.confidence.unwrap_or(1.0),
            source: provenance(edge.common.provenance),
        })
        .collect::<Vec<_>>();
    containments.sort_by(|a, b| {
        a.parent_id
            .cmp(&b.parent_id)
            .then_with(|| a.child_id.cmp(&b.child_id))
            .then_with(|| a.is_primary.cmp(&b.is_primary))
    });

    GraphResponse {
        nodes,
        edges,
        containments,
        in_scope_nodes: selected.len(),
        boundary_edges: 0,
        boundary_containments: 0,
        selection_total_items: None,
        selection_limit: None,
        selection_truncated: false,
    }
}

#[allow(clippy::too_many_lines)] // Query-scope boundary assembly remains one ordered projection.
fn graph_for_allowed(
    model: &ArchitectureModel,
    graph: &ArchitectureGraph,
    allowed: &BTreeSet<String>,
    retain_boundary: bool,
) -> GraphResponse {
    let boundary_ids = graph
        .dependency_edges()
        .filter_map(|edge| {
            if !retain_boundary {
                return None;
            }
            match (
                allowed.contains(edge.source()),
                allowed.contains(edge.target()),
            ) {
                (true, false) => Some(edge.target().to_owned()),
                (false, true) => Some(edge.source().to_owned()),
                _ => None,
            }
        })
        .collect::<BTreeSet<_>>();
    let boundary_containment_ids = graph
        .containment_edges()
        .filter_map(|edge| {
            if !retain_boundary {
                return None;
            }
            match (
                allowed.contains(edge.source()),
                allowed.contains(edge.target()),
            ) {
                (true, false) => Some(edge.target().to_owned()),
                (false, true) => Some(edge.source().to_owned()),
                _ => None,
            }
        })
        .collect::<BTreeSet<_>>();
    let visible = allowed
        .union(&boundary_ids)
        .chain(boundary_containment_ids.iter())
        .cloned()
        .collect::<BTreeSet<_>>();
    let nodes = visible
        .iter()
        .filter_map(|id| graph.node(id))
        .map(|n| GraphNode {
            id: n.common.id.clone(),
            id_abbreviation: None,
            kind: n.kind,
            path: element_path(n),
            language: n.language.clone(),
            primary_parent_id: model
                .primary_parent(&n.common.id)
                .filter(|c| visible.contains(&c.parent))
                .map(|c| c.parent.clone()),
            page_role: None,
            scope_role: if allowed.contains(&n.common.id) {
                "in_scope"
            } else {
                "boundary"
            },
        })
        .collect();
    let mut edges = graph
        .dependency_edges()
        .filter(|e| {
            allowed.contains(e.source()) && allowed.contains(e.target())
                || retain_boundary && (allowed.contains(e.source()) || allowed.contains(e.target()))
        })
        .filter_map(|e| model.dependency(e.id()))
        .map(|e| DependencyRef {
            source_id: e.source.clone(),
            target_id: e.target.clone(),
            kind: dependency_kind(model, e),
            confidence: e.common.confidence.unwrap_or(1.0),
            source: provenance(e.common.provenance),
            import_scope: e
                .extensions
                .get("import_scope")
                .and_then(|value| value.as_str())
                .map(str::to_owned),
        })
        .collect::<Vec<_>>();
    // Go emits dependency groups in visible source-node order. The graph's
    // edge-ID order remains the stable tie-breaker within each source group.
    edges.sort_by(|a, b| a.source_id.cmp(&b.source_id));
    let mut containments = graph
        .containment_edges()
        .filter(|e| {
            allowed.contains(e.source()) && allowed.contains(e.target())
                || retain_boundary && (allowed.contains(e.source()) || allowed.contains(e.target()))
        })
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
        in_scope_nodes: allowed.len(),
        boundary_edges: if retain_boundary {
            graph
                .dependency_edges()
                .filter(|edge| allowed.contains(edge.source()) != allowed.contains(edge.target()))
                .count()
        } else {
            0
        },
        boundary_containments: if retain_boundary {
            graph
                .containment_edges()
                .filter(|edge| allowed.contains(edge.source()) != allowed.contains(edge.target()))
                .count()
        } else {
            0
        },
        selection_total_items: None,
        selection_limit: None,
        selection_truncated: false,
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
    let selected = induced.node_ids().collect::<BTreeSet<_>>();
    let boundary_edges = graph
        .dependency_edges()
        .filter(|edge| selected.contains(edge.source()) != selected.contains(edge.target()))
        .count();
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
                .map(|edge| dependency_kind(model, edge))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let cycle_scope = if ids
                .iter()
                .flat_map(|id| model.dependencies_from(id))
                .filter(|edge| members.contains(edge.target.as_str()))
                .all(|edge| {
                    edge.extensions.get("import_scope").and_then(|v| v.as_str()) != Some("local")
                }) {
                "initialization"
            } else {
                "lazy_runtime_dependency"
            }
            .to_owned();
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
                cycle_scope,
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
        boundary_edges,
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
    let selected = keep.iter().copied().collect::<BTreeSet<_>>();
    let boundary_edges = graph
        .dependency_edges()
        .filter(|edge| selected.contains(edge.source()) != selected.contains(edge.target()))
        .count();
    let induced = graph.subgraph(keep);
    let mut hotspots = induced
        .node_ids()
        .filter_map(|id| {
            let metrics = degree_metrics(&graph, id)?;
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
                incoming_edges: metrics.fan_in,
                unique_dependent_nodes: metrics.unique_fan_in,
                outgoing_edges: metrics.fan_out,
                unique_dependency_nodes: metrics.unique_fan_out,
                score_basis: "rolled_up_fan_in + rolled_up_fan_out (edge counts)",
                rolled_up_fan_in: rolled_in,
                rolled_up_fan_out: rolled_out,
                score: rolled_in + rolled_out,
            })
        })
        .collect::<Vec<_>>();
    hotspots.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    hotspots.truncate(limit);
    HotspotsResponse {
        hotspots,
        boundary_edges,
    }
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
pub(crate) fn dependency_kind(
    model: &ArchitectureModel,
    e: &elements_schema::Dependency,
) -> String {
    e.extensions
        .get("edge_kind")
        .and_then(|v| v.as_str())
        .map_or_else(
            || {
                let endpoints_are_files =
                    [e.source.as_str(), e.target.as_str()]
                        .into_iter()
                        .all(|id| {
                            model
                                .element(id)
                                .is_some_and(|element| element.kind == ElementKind::File)
                        });
                if e.kind == elements_schema::DependencyKind::Import {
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
    use elements_schema::Record;

    fn model(lines: &[&str]) -> ArchitectureModel {
        ArchitectureModel::from_records(
            lines
                .iter()
                .map(|s| serde_json::from_str::<Record>(s).unwrap()),
        )
        .unwrap()
    }

    #[test]
    fn indexed_frontier_bound_requests_canonical_fallback() {
        let root = tempfile::tempdir().unwrap();
        let records = [
            r#"{"record_type":"element","id":"a","kind":"file","name":"a"}"#,
            r#"{"record_type":"element","id":"b","kind":"file","name":"b"}"#,
            r#"{"record_type":"dependency","id":"edge-0","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"edge-1","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"edge-2","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"edge-3","source":"a","target":"b","kind":"call"}"#,
        ]
        .into_iter()
        .map(|record| serde_json::from_str(record).unwrap())
        .collect::<Vec<_>>();
        let witness = |value: char| format!("sha256:{}", value.to_string().repeat(64));
        let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
        cache
            .refresh(&crate::structural_cache::SnapshotInput {
                project_id: "project:test".into(),
                source_content_witness: witness('1'),
                registry_content_witness: witness('2'),
                scaffold_content_witness: witness('3'),
                scaffold_file_signature: String::new(),
                observation_content_witness: witness('4'),
                extractor_registry_witness: witness('5'),
                extractor_config_witness: witness('6'),
                scaffold_schema_version: "elements.scaffold/8.0".into(),
                observation_schema_version: "elements.graph/1.0".into(),
                source_inputs: Vec::new(),
                scaffold_records: records,
            })
            .unwrap();
        let filter = GraphFilter {
            allowed_ids: Some(BTreeSet::from(["a".into(), "b".into()])),
            anchor_id: Some("a".into()),
            ..GraphFilter::default()
        };

        assert!(
            indexed_graph_response_cancellable_with_limit(&cache, &filter, || false, 3)
                .unwrap()
                .is_none()
        );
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
        assert_eq!(c.cycle_entries[0].cycle_scope, "initialization");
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
    fn graph_pages_assign_cross_page_dependencies_and_containments_once() {
        let m = model(&[
            r#"{"record_type":"element","id":"a","kind":"file","name":"a"}"#,
            r#"{"record_type":"element","id":"b","kind":"file","name":"b"}"#,
            r#"{"record_type":"element","id":"parent","kind":"package","name":"parent"}"#,
            r#"{"record_type":"element","id":"parent-secondary","kind":"package","name":"parent-secondary"}"#,
            r#"{"record_type":"dependency","id":"a-b","source":"a","target":"b","kind":"import"}"#,
            r#"{"record_type":"containment","id":"parent-a","parent":"parent","child":"a","is_primary":true}"#,
            r#"{"record_type":"containment","id":"parent-secondary-a","parent":"parent-secondary","child":"a","is_primary":false}"#,
        ]);
        let filter = GraphFilter::default();
        let first = graph_page(&m, &filter, None, 0, 0, 1);
        let second = graph_page(&m, &filter, None, 0, 1, 1);

        assert_eq!(first.total_nodes, 4);
        assert_eq!(first.total_edges, 1);
        assert_eq!(first.total_containments, 2);
        assert_eq!(first.returned_nodes, 1);
        assert_eq!(first.returned_edges, 1);
        assert_eq!(first.returned_containments, 2);
        assert_eq!(first.graph.edges[0].source_id, "a");
        assert_eq!(first.graph.containments.len(), 2);
        assert_eq!(first.boundary_node_ids, ["b", "parent", "parent-secondary"]);
        assert!(second.graph.edges.is_empty());
        assert!(second.graph.containments.is_empty());
    }

    #[test]
    fn exact_codebase_root_bypasses_ordinary_graph_visibility() {
        let m = model(&[
            r#"{"record_type":"element","id":"repo","kind":"codebase","name":"repo"}"#,
            r#"{"record_type":"element","id":"pkg","kind":"package","name":"pkg"}"#,
            r#"{"record_type":"containment","id":"repo-pkg","parent":"repo","child":"pkg","is_primary":true}"#,
        ]);
        let filter = GraphFilter {
            kinds: [ElementKind::Package].into(),
            allowed_ids: Some(BTreeSet::from(["pkg".into()])),
            ..GraphFilter::default()
        };

        let listing = graph_page(&m, &filter, None, 1, 0, 20);
        assert_eq!(listing.graph.nodes[0].id, "pkg");
        assert!(listing.graph.nodes.iter().all(|node| node.id != "repo"));

        let rooted = graph_page(&m, &filter, Some("repo"), 1, 0, 20);
        assert_eq!(rooted.total_nodes, 2);
        assert_eq!(
            rooted
                .graph
                .nodes
                .iter()
                .map(|node| node.id.as_str())
                .collect::<Vec<_>>(),
            ["pkg", "repo"]
        );
        assert_eq!(rooted.graph.containments.len(), 1);
    }

    #[test]
    fn mixed_scope_scc_is_reported_as_lazy_runtime_dependency() {
        let m = model(&[
            r#"{"record_type":"element","id":"a","kind":"file","name":"a.py"}"#,
            r#"{"record_type":"element","id":"b","kind":"file","name":"b.py"}"#,
            r#"{"record_type":"dependency","id":"ab","source":"a","target":"b","kind":"runtime_import","import_scope":"module"}"#,
            r#"{"record_type":"dependency","id":"ba","source":"b","target":"a","kind":"runtime_import","import_scope":"local"}"#,
        ]);

        let response = cycles_response(&m, &GraphFilter::default());
        assert_eq!(response.cycle_count, 1);
        assert_eq!(
            response.cycle_entries[0].cycle_scope,
            "lazy_runtime_dependency"
        );
    }

    #[test]
    fn test_scope_retains_production_dependency_boundaries() {
        let m = model(&[
            r#"{"record_type":"element","id":"opaque-test-a","kind":"file","name":"a_test.py","tags":["test"]}"#,
            r#"{"record_type":"element","id":"opaque-test-b","kind":"file","name":"b_test.py","tags":["test"]}"#,
            r#"{"record_type":"element","id":"opaque-prod-a","kind":"file","name":"a.py"}"#,
            r#"{"record_type":"element","id":"opaque-prod-b","kind":"file","name":"b.py"}"#,
            r#"{"record_type":"dependency","id":"ta-pa","source":"opaque-test-a","target":"opaque-prod-a","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"ta-pb","source":"opaque-test-a","target":"opaque-prod-b","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"tb-pa","source":"opaque-test-b","target":"opaque-prod-a","kind":"import"}"#,
        ]);
        let filter = GraphFilter {
            tests_only: true,
            kinds: [ElementKind::File].into(),
            ..GraphFilter::default()
        };

        let response = graph_response(&m, &filter);
        assert_eq!(response.in_scope_nodes, 2);
        assert_eq!(response.nodes.len(), 4);
        assert_eq!(response.edges.len(), 3);
        assert_eq!(response.boundary_edges, 3);
        assert!(
            response
                .nodes
                .iter()
                .filter(|node| node.scope_role == "in_scope")
                .count()
                == 2
        );
        assert!(
            response
                .nodes
                .iter()
                .filter(|node| node.scope_role == "boundary")
                .count()
                == 2
        );
        assert_eq!(cycles_response(&m, &filter).boundary_edges, 3);
        let hotspots = hotspots_response(&m, &filter);
        assert_eq!(hotspots.boundary_edges, 3);
        assert_eq!(hotspots.hotspots[0].fan_out, 2);
    }

    #[test]
    fn directory_graph_preserves_primary_source_containment_neighborhoods() {
        let m = model(&[
            r#"{"record_type":"element","id":"repo","kind":"codebase","name":"repo","semantic_locator":{"kind":"codebase"}}"#,
            r#"{"record_type":"element","id":"dir-org","kind":"directory","name":"org","structural_level":"directory","semantic_locator":{"kind":"directory","repo_relative_path":"org"}}"#,
            r#"{"record_type":"element","id":"dir-app","kind":"directory","name":"app","structural_level":"directory","semantic_locator":{"kind":"directory","repo_relative_path":"org/app"}}"#,
            r#"{"record_type":"element","id":"pkg-app","kind":"package","name":"app","language":"rust","semantic_locator":{"kind":"package","language":"rust","package_path":"org/app","repo_relative_path":"org/app"}}"#,
            r#"{"record_type":"element","id":"dir-src","kind":"directory","name":"src","structural_level":"directory","semantic_locator":{"kind":"directory","repo_relative_path":"org/app/src"}}"#,
            r#"{"record_type":"element","id":"file-lib","kind":"file","name":"lib.rs","language":"rust","semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"org/app/src/lib.rs"}}"#,
            r#"{"record_type":"element","id":"target-app","kind":"crate_target","name":"app","language":"rust","semantic_locator":{"kind":"crate_target","language":"rust","package_path":"org/app","target_kind":"lib","target_name":"app"}}"#,
            r#"{"record_type":"containment","id":"repo-org","parent":"repo","child":"dir-org","containment_type":"physical","is_primary":true}"#,
            r#"{"record_type":"containment","id":"org-app","parent":"dir-org","child":"dir-app","containment_type":"physical","is_primary":true}"#,
            r#"{"record_type":"containment","id":"app-package","parent":"dir-app","child":"pkg-app","containment_type":"package","is_primary":true}"#,
            r#"{"record_type":"containment","id":"package-src","parent":"pkg-app","child":"dir-src","containment_type":"physical","is_primary":true}"#,
            r#"{"record_type":"containment","id":"src-lib","parent":"dir-src","child":"file-lib","containment_type":"file","is_primary":true}"#,
            r#"{"record_type":"containment","id":"package-target","parent":"pkg-app","child":"target-app","containment_type":"crate_target","is_primary":true}"#,
        ]);
        let filter = GraphFilter {
            kinds: [
                ElementKind::Directory,
                ElementKind::Package,
                ElementKind::File,
            ]
            .into(),
            ..GraphFilter::default()
        };
        let complete = graph_response(&m, &filter);
        assert_eq!(
            complete
                .nodes
                .iter()
                .map(|node| node.id.as_str())
                .collect::<Vec<_>>(),
            [
                "dir-app",
                "dir-org",
                "dir-src",
                "file-lib",
                "pkg-app",
                "repo",
                "target-app",
            ]
        );
        let directory = complete
            .nodes
            .iter()
            .find(|node| node.id == "dir-src")
            .unwrap();
        assert_eq!(directory.kind, ElementKind::Directory);
        assert_eq!(directory.path, "org/app/src");
        assert!(directory.language.is_empty());
        assert_eq!(directory.primary_parent_id.as_deref(), Some("pkg-app"));
        assert_eq!(
            complete
                .containments
                .iter()
                .map(|edge| (
                    edge.parent_id.as_str(),
                    edge.child_id.as_str(),
                    edge.is_primary
                ))
                .collect::<Vec<_>>(),
            [
                ("dir-app", "pkg-app", true),
                ("dir-org", "dir-app", true),
                ("dir-src", "file-lib", true),
                ("pkg-app", "dir-src", true),
                ("pkg-app", "target-app", true),
                ("repo", "dir-org", true),
            ]
        );
        assert_eq!(complete.boundary_containments, 2);
        assert!(
            complete
                .nodes
                .iter()
                .filter(|node| node.scope_role == "boundary")
                .all(|node| ["repo", "target-app"].contains(&node.id.as_str()))
        );

        let neighborhood = graph_page(&m, &filter, Some("dir-org"), 4, 0, 20);
        assert_eq!(neighborhood.total_nodes, 5);
        assert!(!neighborhood.truncated);
        assert_eq!(
            neighborhood.graph.containments,
            complete
                .containments
                .iter()
                .filter(|edge| edge.child_id != "target-app" && edge.parent_id != "repo")
                .cloned()
                .collect::<Vec<_>>()
        );
        assert!(
            neighborhood
                .graph
                .nodes
                .iter()
                .all(|node| node.id != "target-app")
        );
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

    #[test]
    fn import_kind_is_derived_from_endpoint_elements_not_id_spelling() {
        let m = model(&[
            r#"{"record_type":"element","id":"el:file-source-abcd","kind":"file","name":"source.py"}"#,
            r#"{"record_type":"element","id":"opaque-target","kind":"file","name":"target.py"}"#,
            r#"{"record_type":"element","id":"opaque-package","kind":"package","name":"pkg"}"#,
            r#"{"record_type":"dependency","id":"files","source":"el:file-source-abcd","target":"opaque-target","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"package","source":"opaque-target","target":"opaque-package","kind":"import"}"#,
        ]);

        let response = graph_response(&m, &GraphFilter::default());
        let kinds = response
            .edges
            .iter()
            .map(|edge| {
                (
                    edge.source_id.as_str(),
                    edge.target_id.as_str(),
                    edge.kind.as_str(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [
                ("el:file-source-abcd", "opaque-target", "direct_import"),
                ("opaque-target", "opaque-package", "package_reference"),
            ]
        );
    }

    #[test]
    fn byte_budget_pages_are_bounded_resumable_and_induced() {
        let m = model(&[
            r#"{"record_type":"element","id":"file:a","kind":"file","name":"a"}"#,
            r#"{"record_type":"element","id":"file:b","kind":"file","name":"b"}"#,
            r#"{"record_type":"element","id":"file:c","kind":"file","name":"c"}"#,
            r#"{"record_type":"dependency","id":"ab","source":"file:a","target":"file:b","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"bc","source":"file:b","target":"file:c","kind":"import"}"#,
        ]);
        let filter = GraphFilter::default();
        let complete = budgeted_graph_response(&m, &filter, 16_000, None).unwrap();
        let one_node_size = serde_json::to_vec_pretty(&make_budgeted_graph(
            graph_for_allowed(
                &m,
                &ArchitectureGraph::from_model(&m),
                &BTreeSet::from(["file:a".into()]),
                false,
            ),
            16_000,
            3,
            2,
            0,
            &"0".repeat(64),
            Some("graph-budget-v2:0000000000000000:1".into()),
        ))
        .unwrap()
        .len()
            + 1;
        let first = budgeted_graph_response(&m, &filter, one_node_size, None).unwrap();
        assert_eq!(first.graph.nodes.len(), 1);
        assert!(first.graph.edges.is_empty());
        assert_eq!(first.budget.total_nodes, 3);
        assert_eq!(first.budget.total_edges, 2);
        assert!(
            first
                .continuation_token
                .as_deref()
                .is_some_and(|token| token.starts_with("graph-budget-v2:"))
        );
        assert!(serde_json::to_vec_pretty(&first).unwrap().len() < one_node_size);
        let second =
            budgeted_graph_response(&m, &filter, 16_000, first.continuation_token.as_deref())
                .unwrap();
        assert!(
            first.graph.nodes.iter().all(|node| second
                .graph
                .nodes
                .iter()
                .all(|next| next.id != node.id))
        );
        assert_eq!(complete.graph.nodes.len(), 3);
    }

    #[test]
    fn dense_graph_pages_never_exceed_the_hard_budget() {
        let mut records = (0..40)
            .map(|index| {
                format!(
                    r#"{{"record_type":"element","id":"file:{index:02}","kind":"file","name":"node-{index:02}"}}"#
                )
            })
            .collect::<Vec<_>>();
        for source in 0..40 {
            for target in source + 1..(source + 6).min(40) {
                records.push(format!(
                    r#"{{"record_type":"dependency","id":"edge-{source:02}-{target:02}","source":"file:{source:02}","target":"file:{target:02}","kind":"import"}}"#
                ));
            }
        }
        let dependency_count = records.len() - 40;
        for child in 1..40 {
            records.push(format!(
                r#"{{"record_type":"containment","id":"contains-{child:02}","parent":"file:00","child":"file:{child:02}","containment_type":"declaration","is_primary":true}}"#
            ));
        }
        let refs = records.iter().map(String::as_str).collect::<Vec<_>>();
        let m = model(&refs);
        let budget = 1_400;
        let mut token = None;
        let mut seen = BTreeSet::new();
        let mut seen_edges = BTreeSet::new();
        let mut seen_containments = BTreeSet::new();
        let all_ids = (0..40)
            .map(|index| format!("file:{index:02}"))
            .collect::<BTreeSet<_>>();
        loop {
            let page =
                budgeted_graph_response(&m, &GraphFilter::default(), budget, token.as_deref())
                    .unwrap();
            assert!(serde_json::to_vec_pretty(&page).unwrap().len() < budget);
            assert!(page.graph.edges.iter().all(|edge| {
                all_ids.contains(&edge.source_id) && all_ids.contains(&edge.target_id)
            }));
            for edge in &page.graph.edges {
                assert!(seen_edges.insert((edge.source_id.clone(), edge.target_id.clone())));
            }
            for containment in &page.graph.containments {
                assert!(
                    seen_containments
                        .insert((containment.parent_id.clone(), containment.child_id.clone()))
                );
            }
            for node in &page.graph.nodes {
                assert!(seen.insert(node.id.clone()), "continuation repeated a node");
            }
            token = page.continuation_token;
            if token.is_none() {
                break;
            }
        }
        assert_eq!(seen.len(), 40);
        assert_eq!(seen_edges.len(), dependency_count);
        assert_eq!(seen_containments.len(), 39);

        let first = budgeted_graph_response(&m, &GraphFilter::default(), 30_000, None).unwrap();
        let changed = model(&[
            r#"{"record_type":"element","id":"different","kind":"file","name":"different"}"#,
        ]);
        assert!(
            budgeted_graph_response(
                &changed,
                &GraphFilter::default(),
                30_000,
                first.continuation_token.as_deref()
            )
            .is_err()
        );
        let error = budgeted_graph_response(&m, &GraphFilter::default(), 1, None).unwrap_err();
        assert!(error.contains("minimum indivisible structural unit requires"));
    }
}
