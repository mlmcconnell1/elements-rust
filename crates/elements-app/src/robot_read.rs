//! Stable summary, node, and search services shared by CLI and session clients.

use crate::{
    DatasetContext, ErrorKind, LazyDatasetContext, MachineError, robot_graph::dependency_kind,
    structural_cache::AdjacencyDirection,
};
use elements_core::{ArchitectureGraph, LookupError, OrphanMode, cycles, degree_metrics};
use elements_schema::{
    Containment, ContainmentType, Dependency, DependencyEvidence, Element, ElementKind, Origin,
    Provenance, Record, RelationshipReference,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

const MAX_LOOKUP_AMBIGUITY_CANDIDATES: usize = 20;
const MAX_INDEXED_NODE_ADJACENCY_ROWS: u64 = 100_000;

#[derive(Serialize)]
struct LookupAmbiguityCandidate {
    id: String,
    kind: String,
    path: String,
    name: String,
}

#[derive(Clone, Debug, Default)]
pub struct RobotFilter {
    pub scope: String,
    pub kinds: Vec<String>,
    pub limit: Option<usize>,
    pub compact: bool,
    pub path_prefix: String,
    pub language: String,
    pub is_test: Option<bool>,
    pub is_generated: Option<bool>,
    pub layer: String,
    pub in_cycle: Option<bool>,
    pub package: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SummaryResponse {
    pub total_nodes: usize,
    pub total_edges: usize,
    /// Edges with exactly one endpoint selected by the scope/filter.
    pub boundary_edges: usize,
    /// Compatibility alias for `weakly_connected_components`.
    pub components: usize,
    /// Weakly connected components in the selected induced dependency graph.
    /// Isolated nodes each count once; edge direction, self-loops, and parallel
    /// edges do not change connectivity. Boundary endpoints are excluded.
    pub weakly_connected_components: usize,
    pub node_kinds: BTreeMap<String, usize>,
    pub languages: BTreeMap<String, usize>,
    pub production_files: usize,
    pub test_files: usize,
    pub generated_files: usize,
    pub top_level_dirs: Vec<String>,
    pub cycle_count: usize,
    pub cycle_highlights: Vec<Value>,
    pub hotspots: Vec<Hotspot>,
    pub packages: Vec<PackageSummary>,
    pub hierarchy: Vec<HierarchyItem>,
    /// Capability state for static Python packaging entry-point analysis.
    pub packaging_entrypoints_status: String,
    pub packaging_entrypoints: Vec<PackagingEntrypoint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub packaging_entrypoint_diagnostics: Vec<String>,
    pub scope: String,
    pub kinds: Vec<String>,
    pub coverage_mode: String,
    pub scaffold_status: String,
    pub follow_ups: Vec<Value>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct Hotspot {
    pub id: String,
    pub path: String,
    pub fan_in: usize,
    pub fan_out: usize,
    /// Incoming dependency relations, including parallel relation kinds.
    pub incoming_edges: usize,
    /// Distinct source nodes with a dependency on this node.
    pub unique_dependent_nodes: usize,
    /// Outgoing dependency relations, including parallel relation kinds.
    pub outgoing_edges: usize,
    /// Distinct target nodes this node depends on.
    pub unique_dependency_nodes: usize,
    /// Formula used by `score`.
    pub score_basis: String,
    pub score: usize,
}
#[derive(Debug, Serialize)]
pub struct Entrypoint {
    pub id: String,
    pub path: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub has_main: bool,
    #[serde(skip_serializing_if = "is_zero_f64")]
    #[serde(serialize_with = "serialize_number")]
    pub entry_point_score: f64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PackagingEntrypoint {
    pub name: String,
    pub group: String,
    pub declared_target: String,
    pub module: String,
    pub symbol: String,
    pub resolution_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct PackageSummary {
    pub id: String,
    pub path: String,
    /// Files owned by this package without crossing into a nested package.
    pub file_count: usize,
    /// Files owned by this package and all structurally nested packages.
    pub recursive_file_count: usize,
    pub production_files: usize,
    pub test_files: usize,
    pub has_tests: bool,
    pub is_test_only: bool,
    /// Default package LOC measure: this package and all structurally nested packages.
    pub loc: usize,
    /// Explicit alias for recursive package LOC.
    pub recursive_loc: usize,
    /// LOC owned by this package without crossing into a nested package.
    pub direct_loc: usize,
    /// Rolled-up incoming dependencies; package summaries use aggregate metrics by default.
    pub fan_in: usize,
    /// Rolled-up outgoing dependencies; package summaries use aggregate metrics by default.
    pub fan_out: usize,
    pub direct_fan_in: usize,
    pub direct_fan_out: usize,
    pub rolled_up_fan_in: usize,
    pub rolled_up_fan_out: usize,
    pub in_cycle: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub layer: String,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct HierarchyItem {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub children: Option<Vec<Value>>,
    pub total_children: usize,
    pub children_truncated: bool,
}

/// One bounded hierarchy row for the long-lived viewer session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ViewerHierarchyItem {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub children: Vec<ViewerHierarchyItem>,
    pub total_children: usize,
    pub children_truncated: bool,
}

/// A deterministic page of hierarchy roots. Model revisions are attached by the
/// session transport so this service remains reusable by every adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ViewerHierarchyPage {
    pub items: Vec<ViewerHierarchyItem>,
    pub next_page_token: Option<String>,
    pub truncated: bool,
}

/// One actual progressive hierarchy page retained for cross-operation doctor
/// conservation checks. This is an in-memory audit projection, not a wire
/// contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewerHierarchyAuditPage {
    pub parent_id: Option<String>,
    pub input_page_token: Option<String>,
    pub page: ViewerHierarchyPage,
}

const DEFAULT_HIERARCHY_PAGE_SIZE: usize = 50;
const MAX_HIERARCHY_PAGE_SIZE: usize = 200;
const MAX_LEGACY_HIERARCHY_CHILDREN: usize = 50;
#[derive(Debug, Serialize)]
pub struct NodeResponse {
    pub id: String,
    /// Stable read-time selector derived from the persistent identity registry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_abbreviation: Option<String>,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub language: String,
    pub module: String,
    pub package: String,
    pub summary: String,
    pub responsibilities: Vec<String>,
    pub tags: Vec<String>,
    pub ai: Value,
    pub annotation_provenance: Value,
    pub facts: Facts,
    pub dependencies: Vec<RelatedDependency>,
    pub reverse_dependencies: Vec<RelatedDependency>,
    pub parents: Vec<RelatedNode>,
    pub children: Vec<RelatedNode>,
    pub primary_parent_id: String,
    pub fan_in: usize,
    pub fan_out: usize,
    /// Incoming dependency relations, including parallel relation kinds.
    pub incoming_edges: usize,
    /// Distinct source nodes with a dependency on this node.
    pub unique_dependent_nodes: usize,
    /// Outgoing dependency relations, including parallel relation kinds.
    pub outgoing_edges: usize,
    /// Distinct target nodes this node depends on.
    pub unique_dependency_nodes: usize,
    pub rolled_up_fan_in: usize,
    pub rolled_up_fan_out: usize,
    pub total_dependencies: usize,
    pub total_reverse_dependencies: usize,
    pub total_parents: usize,
    pub total_children: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source_file: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}
#[derive(Debug, Serialize)]
pub struct Facts {
    pub loc: usize,
    pub is_test: bool,
    pub is_generated: bool,
}
#[derive(Debug, Serialize)]
pub struct RelatedDependency {
    pub target_id: String,
    pub target_kind: String,
    pub target_path: String,
    pub target_display_name: String,
    pub kind: String,
    pub source: String,
    #[serde(serialize_with = "serialize_number")]
    pub confidence: f64,
    /// `in_scope` or `boundary` relative to the node query filter.
    pub target_scope: &'static str,
    /// Answer-bearing relationship discriminators retained by concise groups.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<RelationshipReference>,
    /// Number of records in this group without an answer-bearing discriminator.
    #[serde(skip_serializing_if = "is_zero")]
    pub undiscriminated_count: usize,
    /// Exact canonical dependency records, disclosed only by `--evidence`.
    pub evidence: Vec<DependencyEvidence>,
}
#[derive(Debug, Serialize)]
pub struct RelatedNode {
    pub related_id: String,
    pub kind: String,
    pub path: String,
    pub source: String,
    #[serde(serialize_with = "serialize_number")]
    pub confidence: f64,
    pub is_primary: bool,
}
#[derive(Debug, Serialize)]
pub struct SearchResponse {
    pub query: String,
    pub results: Vec<SearchResult>,
    pub total_matches: usize,
}
#[derive(Debug, Serialize)]
pub struct SearchResult {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_abbreviation: Option<String>,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub summary: String,
    pub match_field: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub primary_parent_id: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FilterFacets {
    pub scopes: Vec<String>,
    pub kinds: Vec<String>,
    pub languages: Vec<String>,
    pub layers: Vec<String>,
    pub has_tests: bool,
    pub has_generated: bool,
    pub has_cycles: bool,
}

#[must_use]
pub fn filter_facets(ctx: &DatasetContext) -> FilterFacets {
    let mut kinds = BTreeSet::new();
    let mut languages = BTreeSet::new();
    let mut layers = BTreeSet::new();
    let mut has_tests = false;
    let mut has_generated = false;
    for element in ctx.model.elements() {
        kinds.insert(kind(element.kind));
        if !element.language.is_empty() {
            languages.insert(element.language.clone());
        }
        has_tests |= is_test(element);
        has_generated |= is_generated(element);
        if let Some(projection) = ctx.overlay.projection_for(&element.common.id)
            && !projection.ai.architectural_layer.is_empty()
        {
            layers.insert(projection.ai.architectural_layer.clone());
        }
    }
    FilterFacets {
        scopes: vec!["all".into(), "production".into(), "tests".into()],
        kinds: kinds.into_iter().collect(),
        languages: languages.into_iter().collect(),
        layers: layers.into_iter().collect(),
        has_tests,
        has_generated,
        has_cycles: !cycles(&ArchitectureGraph::from_model(&ctx.model)).is_empty(),
    }
}

#[allow(clippy::too_many_lines)]
/// # Panics
///
/// Panics if a filtered model element is absent from the graph built from that
/// same model, which would indicate an internal graph-construction invariant
/// violation.
pub fn summary(ctx: &DatasetContext, f: &RobotFilter) -> SummaryResponse {
    let elements = filtered(ctx, f);
    let ids: BTreeSet<_> = elements.iter().map(|e| e.common.id.as_str()).collect();
    let complete_graph = ArchitectureGraph::from_model(&ctx.model);
    let graph = complete_graph.subgraph(ids.iter().copied());
    let boundary_edges = complete_graph
        .dependency_edges()
        .filter(|edge| ids.contains(edge.source()) != ids.contains(edge.target()))
        .count();
    let (mut nk, mut langs) = (BTreeMap::new(), BTreeMap::new());
    let (mut prod, mut tests, mut generated) = (0, 0, 0);
    let mut dirs = BTreeSet::new();
    for e in &elements {
        *nk.entry(kind(e.kind)).or_insert(0) += 1;
        if !e.language.is_empty() {
            *langs.entry(e.language.clone()).or_insert(0) += 1;
        }
        if e.kind == ElementKind::File {
            if is_test(e) {
                tests += 1;
            } else if is_generated(e) {
                generated += 1;
            } else {
                prod += 1;
            }
        }
        if e.kind == ElementKind::File {
            let element_path = path(e);
            if element_path.contains('/')
                && let Some(directory) = element_path
                    .split('/')
                    .next()
                    .filter(|value| !value.is_empty() && *value != ".")
            {
                dirs.insert(directory.to_owned());
            }
        }
    }
    let mut hotspots = elements
        .iter()
        .map(|e| {
            let fi = complete_graph.dependencies_to(&e.common.id).len();
            let fo = complete_graph.dependencies_from(&e.common.id).len();
            let metrics = degree_metrics(&complete_graph, &e.common.id)
                .expect("summary element must exist in the complete graph");
            Hotspot {
                id: e.common.id.clone(),
                path: path(e),
                fan_in: fi,
                fan_out: fo,
                incoming_edges: fi,
                unique_dependent_nodes: metrics.unique_fan_in,
                outgoing_edges: fo,
                unique_dependency_nodes: metrics.unique_fan_out,
                score_basis: "incoming_edges + outgoing_edges".into(),
                score: fi + fo,
            }
        })
        .collect::<Vec<_>>();
    hotspots.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    hotspots.truncate(f.limit.unwrap_or(5));
    let (mut packages, mut hierarchy) = (Vec::new(), Vec::new());
    for p in elements.iter().filter(|e| e.kind == ElementKind::Package) {
        let direct_files = child_files(ctx, p)
            .into_iter()
            .filter(|e| ids.contains(e.common.id.as_str()))
            .collect::<Vec<_>>();
        let files = recursive_child_files(ctx, p)
            .into_iter()
            .filter(|e| ids.contains(e.common.id.as_str()))
            .collect::<Vec<_>>();
        let t = files.iter().filter(|e| is_test(e)).count();
        let pr = files.len() - t;
        let rfi = rolled_package_fan(ctx, &graph, p, &files, true);
        let rfo = rolled_package_fan(ctx, &graph, p, &files, false);
        let a = ctx.overlay.projection_for(&p.common.id);
        let recursive_loc = files.iter().map(|file| file.loc).sum();
        let direct_fan_in = graph.dependencies_to(&p.common.id).len();
        let direct_fan_out = graph.dependencies_from(&p.common.id).len();
        packages.push(PackageSummary {
            id: p.common.id.clone(),
            path: path(p),
            file_count: direct_files.len(),
            recursive_file_count: files.len(),
            production_files: pr,
            test_files: t,
            has_tests: t > 0,
            is_test_only: !files.is_empty() && pr == 0,
            loc: recursive_loc,
            recursive_loc,
            direct_loc: direct_files.iter().map(|file| file.loc).sum(),
            fan_in: rfi,
            fan_out: rfo,
            direct_fan_in,
            direct_fan_out,
            rolled_up_fan_in: rfi,
            rolled_up_fan_out: rfo,
            in_cycle: false,
            summary: a.map_or_else(String::new, |v| v.summary.clone()),
            layer: a.map_or_else(String::new, |v| v.ai.architectural_layer.clone()),
        });
        let mut package_children = nested_package_children(ctx, p)
            .into_iter()
            .filter(|child| ids.contains(child.common.id.as_str()))
            .map(|child| {
                serde_json::json!({
                    "id": child.common.id,
                    "kind": "package",
                    "path": path(child),
                    "display_name": name(child),
                })
            })
            .collect::<Vec<_>>();
        let total_package_children = package_children.len();
        package_children.truncate(f.limit.unwrap_or(if f.compact {
            10
        } else {
            MAX_LEGACY_HIERARCHY_CHILDREN
        }));
        hierarchy.push(HierarchyItem {
            id: p.common.id.clone(),
            kind: "package".into(),
            path: path(p),
            display_name: name(p),
            total_children: total_package_children,
            children_truncated: package_children.len() < total_package_children,
            children: (!package_children.is_empty()).then_some(package_children),
        });
    }
    packages.sort_by(|left, right| {
        left.is_test_only
            .cmp(&right.is_test_only)
            .then_with(|| left.path.cmp(&right.path))
    });
    hierarchy.sort_by(|left, right| left.path.cmp(&right.path));
    hierarchy.truncate(f.limit.unwrap_or(if f.compact { 10 } else { usize::MAX }));
    let cycle_groups = cycles(&graph);
    let mut cycle_highlights = cycle_groups.iter().flatten().cloned().collect::<Vec<_>>();
    cycle_highlights.sort();
    cycle_highlights.dedup();
    cycle_highlights.truncate(if f.compact { 3 } else { 10 });
    let packaging = packaging_entrypoints(ctx);
    let weakly_connected_components = weak_components(&graph);
    SummaryResponse {
        total_nodes: elements.len(),
        total_edges: graph.dependency_edges().count() + boundary_edges,
        boundary_edges,
        components: weakly_connected_components,
        weakly_connected_components,
        node_kinds: nk,
        languages: langs,
        production_files: prod,
        test_files: tests,
        generated_files: generated,
        top_level_dirs: dirs.into_iter().collect(),
        cycle_count: cycle_groups.len(),
        cycle_highlights: cycle_highlights.into_iter().map(Value::String).collect(),
        hotspots,
        packages,
        hierarchy,
        packaging_entrypoints_status: packaging.status.into(),
        packaging_entrypoints: packaging.items,
        packaging_entrypoint_diagnostics: packaging.diagnostics,
        scope: f.scope.clone(),
        kinds: if f.kinds.is_empty() {
            vec!["all".into()]
        } else {
            f.kinds.clone()
        },
        coverage_mode: "effective_architecture".into(),
        scaffold_status: crate::scaffold::artifact_freshness_status(
            ctx.repository_root.as_deref(),
            &ctx.dataset_path,
        )
        .into(),
        follow_ups: vec![],
    }
}

/// Return the cache-safe summary projection without constructing a model.
///
/// The persistent index can answer the authoritative cardinalities directly;
/// richer enrichment-dependent sections deliberately fall back to the
/// canonical implementation.
///
/// # Errors
/// Returns an internal error when the selected index is unavailable or
/// inconsistent.
pub fn indexed_summary(
    ctx: &LazyDatasetContext,
    f: &RobotFilter,
) -> Result<Option<SummaryResponse>, MachineError> {
    let freshness = ctx.exact_structural_freshness();
    indexed_summary_with_freshness(ctx, f, &freshness)
}

/// Read the persisted summary only after the caller has established the exact
/// freshness envelope that will accompany the response.
///
/// # Errors
///
/// Returns a typed machine error when the persisted projection cannot be read.
pub fn indexed_summary_with_freshness(
    ctx: &LazyDatasetContext,
    f: &RobotFilter,
    freshness: &crate::freshness::StructuralFreshness,
) -> Result<Option<SummaryResponse>, MachineError> {
    // Filters and annotation overlays alter the global projection. The
    // persisted default projection is exact only for the unfiltered view;
    // callers retain the canonical fallback for all other semantics.
    if !(f.scope.is_empty() || f.scope == "all")
        || !f.kinds.is_empty()
        || f.limit.is_some()
        || f.compact
        || !f.path_prefix.is_empty()
        || !f.language.is_empty()
        || f.is_test.is_some()
        || f.is_generated.is_some()
        || !f.layer.is_empty()
        || f.in_cycle.is_some()
        || !f.package.is_empty()
        || !f.tags.is_empty()
        || ctx.annotation_path.is_file()
    {
        return Ok(None);
    }
    let Some(cache) = ctx.selected_cache() else {
        return Ok(None);
    };
    // The indexed freshness probe is deliberately conservative: unless the
    // repository has been compared to the recorded source snapshot, the
    // persisted global answer must not replace the canonical freshness state.
    if freshness.state != crate::freshness::StructuralFreshnessState::Current {
        return Ok(None);
    }
    // Packaging entry points require the repository manifest, which is not an
    // authority input available to the cache refresh API. Keep those answers
    // on the canonical path whenever Python extraction is present.
    let has_python = cache
        .source_languages()
        .map_err(|error| MachineError::new(ErrorKind::Internal, error.to_string(), true))?
        .contains("python")
        || ctx
            .repository_root
            .as_ref()
            .is_some_and(|root| root.join("pyproject.toml").is_file());
    if has_python {
        return Ok(None);
    }
    let Some(projection) = cache
        .global_projection("summary")
        .map_err(|error| MachineError::new(ErrorKind::Internal, error.to_string(), true))?
    else {
        return Ok(None);
    };
    let mut response: SummaryResponse =
        serde_json::from_slice(&projection.json).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("decode indexed summary projection: {error}"),
                true,
            )
        })?;
    response.scope.clone_from(&f.scope);
    response.kinds = vec!["all".into()];
    response.scaffold_status = freshness.legacy_status().into();
    Ok(Some(response))
}

struct PackagingEntrypointAnalysis {
    status: &'static str,
    items: Vec<PackagingEntrypoint>,
    diagnostics: Vec<String>,
}

fn packaging_entrypoints(ctx: &DatasetContext) -> PackagingEntrypointAnalysis {
    let python_files = ctx
        .model
        .elements()
        .filter(|element| element.kind == ElementKind::File && element.language == "python")
        .collect::<Vec<_>>();
    if python_files.is_empty() {
        return PackagingEntrypointAnalysis {
            status: "unsupported",
            items: Vec::new(),
            diagnostics: vec!["Python packaging entry-point analysis requires Python files".into()],
        };
    }
    let Some(root) = ctx.repository_root.as_ref() else {
        return PackagingEntrypointAnalysis {
            status: "unsupported",
            items: Vec::new(),
            diagnostics: vec![
                "Python packaging entry-point analysis requires a repository root".into(),
            ],
        };
    };
    let manifest_path = root.join("pyproject.toml");
    let source = match std::fs::read_to_string(&manifest_path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return PackagingEntrypointAnalysis {
                status: "supported_empty",
                items: Vec::new(),
                diagnostics: Vec::new(),
            };
        }
        Err(error) => {
            return PackagingEntrypointAnalysis {
                status: "unresolved",
                items: Vec::new(),
                diagnostics: vec![format!("read pyproject.toml: {error}")],
            };
        }
    };
    let document = match toml::from_str::<toml::Value>(&source) {
        Ok(document) => document,
        Err(error) => {
            return PackagingEntrypointAnalysis {
                status: "unresolved",
                items: Vec::new(),
                diagnostics: vec![format!("parse pyproject.toml: {error}")],
            };
        }
    };
    let declarations = packaging_declarations(&document);
    let mut items = declarations
        .into_iter()
        .map(|(group, name, target)| {
            resolve_packaging_entrypoint(&python_files, group, name, target)
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| {
        left.group
            .cmp(&right.group)
            .then_with(|| left.name.cmp(&right.name))
    });
    let unresolved = items
        .iter()
        .filter(|item| item.resolution_status == "unresolved")
        .count();
    let status = if items.is_empty() {
        "supported_empty"
    } else if unresolved == items.len() {
        "unresolved"
    } else {
        "populated"
    };
    PackagingEntrypointAnalysis {
        status,
        diagnostics: items
            .iter()
            .filter_map(|item| item.diagnostic.clone())
            .collect(),
        items,
    }
}

fn packaging_declarations(document: &toml::Value) -> Vec<(String, String, String)> {
    let Some(project) = document.get("project") else {
        return Vec::new();
    };
    let mut declarations = Vec::new();
    for (key, group) in [
        ("scripts", "console_scripts"),
        ("gui-scripts", "gui_scripts"),
    ] {
        if let Some(table) = project.get(key).and_then(toml::Value::as_table) {
            declarations.extend(table.iter().map(|(name, target)| {
                (
                    group.to_owned(),
                    name.clone(),
                    target.as_str().unwrap_or_default().to_owned(),
                )
            }));
        }
    }
    if let Some(groups) = project.get("entry-points").and_then(toml::Value::as_table) {
        for (group, entries) in groups {
            if let Some(entries) = entries.as_table() {
                declarations.extend(entries.iter().map(|(name, target)| {
                    (
                        group.clone(),
                        name.clone(),
                        target.as_str().unwrap_or_default().to_owned(),
                    )
                }));
            }
        }
    }
    declarations
}

fn resolve_packaging_entrypoint(
    python_files: &[&Element],
    group: String,
    name: String,
    declared_target: String,
) -> PackagingEntrypoint {
    let parsed = declared_target
        .split_once(':')
        .and_then(|(module, symbol)| {
            let module = module.trim();
            let symbol = symbol.trim();
            valid_python_path(module).then_some(())?;
            valid_python_path(symbol).then(|| (module.to_owned(), symbol.to_owned()))
        });
    let Some((module, symbol)) = parsed else {
        return unresolved_entrypoint(group, name, declared_target, "target must be module:symbol");
    };
    let module_path = module.replace('.', "/");
    let element = python_files.iter().copied().find(|element| {
        let candidate = path(element);
        candidate == format!("{module_path}.py")
            || candidate == format!("{module_path}/__init__.py")
            || candidate == format!("src/{module_path}.py")
            || candidate == format!("src/{module_path}/__init__.py")
    });
    let Some(element) = element else {
        return unresolved_entrypoint(
            group,
            name,
            declared_target,
            "module was not found in the scaffold",
        );
    };
    let qualified = format!("{module}.{symbol}");
    if !element
        .top_level_symbols
        .iter()
        .any(|candidate| candidate == &qualified)
    {
        return PackagingEntrypoint {
            name,
            group,
            declared_target,
            module,
            symbol,
            resolution_status: "unresolved".into(),
            target_id: Some(element.common.id.clone()),
            target_path: Some(path(element)),
            diagnostic: Some(format!(
                "symbol {qualified} was not found in the scaffold module"
            )),
        };
    }
    PackagingEntrypoint {
        name,
        group,
        declared_target,
        module,
        symbol,
        resolution_status: "resolved".into(),
        target_id: Some(element.common.id.clone()),
        target_path: Some(path(element)),
        diagnostic: None,
    }
}

fn unresolved_entrypoint(
    group: String,
    name: String,
    declared_target: String,
    diagnostic: &str,
) -> PackagingEntrypoint {
    PackagingEntrypoint {
        name,
        group,
        declared_target,
        module: String::new(),
        symbol: String::new(),
        resolution_status: "unresolved".into(),
        target_id: None,
        target_path: None,
        diagnostic: Some(diagnostic.into()),
    }
}

fn valid_python_path(value: &str) -> bool {
    !value.is_empty()
        && value.split('.').all(|segment| {
            let mut chars = segment.chars();
            chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
                && chars.all(|c| c == '_' || c.is_alphanumeric())
        })
}

/// Resolve a canonical ID or exact repository path.
///
/// # Errors
/// Returns `not_found` for missing/filtered anchors and `conflict` with
/// deterministic structured candidates for ambiguous anchors.
#[allow(clippy::too_many_lines)]
pub fn node(ctx: &DatasetContext, q: &str, f: &RobotFilter) -> Result<NodeResponse, MachineError> {
    let resolved_id = resolve_registered_query(ctx, q)?;
    let e = match resolved_id {
        Some(id) => ctx.model.element(&id).ok_or(LookupError::NotFound {
            lookup: "registered id",
            value: id,
        }),
        None => ctx
            .model
            .element(q)
            .map_or_else(|| resolve_path(ctx, q), Ok),
    }
    .map_err(|error| lookup_error(ctx, &error))?;
    if !included(ctx, e, f) {
        return Err(MachineError::new(
            ErrorKind::NotFound,
            format!("node not found: {q}"),
            true,
        ));
    }
    let visible = filtered_ids(ctx, f);
    let deps = ctx
        .model
        .dependencies_from(&e.common.id)
        .into_iter()
        .collect::<Vec<_>>();
    let rev = ctx
        .model
        .dependencies_to(&e.common.id)
        .into_iter()
        .collect::<Vec<_>>();
    let parents = ctx
        .model
        .presentation_parents(&e.common.id)
        .into_iter()
        .filter(|containment| visible.contains(&containment.parent))
        .collect::<Vec<_>>();
    let children = ctx
        .model
        .children_of_parent(&e.common.id)
        .into_iter()
        .filter(|containment| visible.contains(&containment.child))
        .collect::<Vec<_>>();
    let cap = f.limit.unwrap_or(usize::MAX);
    let related_dependencies = grouped_dependencies(ctx, &deps, &visible, false);
    let related_reverse = grouped_dependencies(ctx, &rev, &visible, true);
    let mut truncated = [
        related_dependencies.len(),
        related_reverse.len(),
        parents.len(),
        children.len(),
    ]
    .into_iter()
    .any(|length| length > cap);
    let a = ctx
        .overlay
        .projection_for(&e.common.id)
        .cloned()
        .unwrap_or_default();
    let merged_tags = merge_tags(&e.tags, &a.tags);
    truncated |= a.responsibilities.len() > cap || merged_tags.len() > cap;
    let primary = ctx
        .model
        .primary_parent(&e.common.id)
        .map_or_else(String::new, |c| c.parent.clone());
    let mut provenance = Map::new();
    if !a.provenance.direct_fields.is_empty() {
        provenance.insert(
            "direct_fields".into(),
            serde_json::json!(a.provenance.direct_fields),
        );
    }
    if !a.provenance.inherited_fields.is_empty() {
        provenance.insert(
            "inherited_fields".into(),
            serde_json::json!(a.provenance.inherited_fields),
        );
        provenance.insert(
            "inheritance_paths".into(),
            serde_json::json!(a.provenance.inheritance_paths),
        );
    }
    let provenance = Value::Object(provenance);
    let node_loc = if e.kind == ElementKind::Package {
        recursive_child_files(ctx, e)
            .into_iter()
            .filter(|file| visible.contains(&file.common.id))
            .map(|file| file.loc)
            .sum()
    } else {
        e.loc
    };
    Ok(NodeResponse {
        id: e.common.id.clone(),
        id_abbreviation: ctx
            .identity_registry
            .as_ref()
            .and_then(|registry| registry.abbreviation_for(&e.common.id)),
        kind: kind(e.kind),
        path: path(e),
        display_name: name(e),
        language: e.language.clone(),
        module: String::new(),
        package: String::new(),
        summary: if a.summary.is_empty() {
            e.summary.clone()
        } else {
            a.summary.clone()
        },
        responsibilities: a.responsibilities.into_iter().take(cap).collect(),
        tags: if merged_tags.is_empty() {
            vec!["scaffold".into()]
        } else {
            merged_tags.into_iter().take(cap).collect()
        },
        ai: serde_json::to_value(a.ai).unwrap_or_default(),
        annotation_provenance: provenance,
        facts: Facts {
            loc: node_loc,
            is_test: is_test(e),
            is_generated: is_generated(e),
        },
        dependencies: related_dependencies.into_iter().take(cap).collect(),
        reverse_dependencies: related_reverse.into_iter().take(cap).collect(),
        parents: parents
            .iter()
            .take(cap)
            .map(|c| related_node(ctx, c, &c.parent))
            .collect(),
        children: children
            .iter()
            .take(cap)
            .map(|c| related_node(ctx, c, &c.child))
            .collect(),
        primary_parent_id: primary,
        fan_in: rev.len(),
        fan_out: deps.len(),
        incoming_edges: rev.len(),
        unique_dependent_nodes: rev
            .iter()
            .map(|edge| &edge.source)
            .collect::<BTreeSet<_>>()
            .len(),
        outgoing_edges: deps.len(),
        unique_dependency_nodes: deps
            .iter()
            .map(|edge| &edge.target)
            .collect::<BTreeSet<_>>()
            .len(),
        rolled_up_fan_in: rev.len(),
        rolled_up_fan_out: deps.len(),
        total_dependencies: deps.len(),
        total_reverse_dependencies: rev.len(),
        total_parents: parents.len(),
        total_children: children.len(),
        source_file: String::new(),
        truncated,
    })
}

/// Serve a node projection from only the selected record and its immediate
/// indexed neighborhood. The canonical model is loaded only when annotations,
/// unsupported filters, ambiguity, or a cache miss require semantic fallback.
///
/// # Errors
/// Returns an internal or lookup error when indexed records are malformed or
/// the selected query is ambiguous.
pub fn indexed_node(
    ctx: &LazyDatasetContext,
    q: &str,
    f: &RobotFilter,
) -> Result<Option<NodeResponse>, MachineError> {
    if f.scope != "all"
        || !f.language.is_empty()
        || f.is_test.is_some()
        || f.is_generated.is_some()
        || !f.layer.is_empty()
        || f.in_cycle.is_some()
        || !f.package.is_empty()
        || !f.tags.is_empty()
        || ctx.annotation_path.is_file()
    {
        return Ok(None);
    }
    let Some(cache) = ctx.selected_cache() else {
        return Ok(None);
    };
    let id = if let Some(registry) = &ctx.identity_registry {
        match registry.resolve_abbreviation(q) {
            Ok(Some(id)) => id,
            Ok(None) => q.to_owned(),
            Err(error) => {
                return Err(
                    MachineError::new(ErrorKind::Conflict, error.to_string(), true)
                        .with_detail("query", q),
                );
            }
        }
    } else {
        q.to_owned()
    };
    let anchor = match cache.element_by_id(&id).map_err(indexed_read_error)? {
        Some(Record::Element(element)) => element,
        Some(_) => return Ok(None),
        None => {
            let matches = cache.elements_by_path(q).map_err(indexed_read_error)?;
            let [Record::Element(element)] = matches.as_slice() else {
                return Ok(None);
            };
            element.clone()
        }
    };
    let Some(records) = indexed_node_records(cache, &anchor)? else {
        return Ok(None);
    };
    let model = elements_core::ArchitectureModel::from_records(records).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("build bounded indexed node model: {error}"),
            false,
        )
    })?;
    let overlay =
        elements_core::Overlay::build(&model, Vec::new(), OrphanMode::Warn).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("build bounded indexed node overlay: {error}"),
                false,
            )
        })?;
    let bounded = DatasetContext {
        artifact_root: ctx.artifact_root.clone(),
        repository_root: ctx.repository_root.clone(),
        dataset_path: ctx.dataset_path.clone(),
        annotation_path: ctx.annotation_path.clone(),
        structural_freshness: ctx.structural_freshness.clone(),
        model,
        overlay,
        identity_registry: ctx.identity_registry.clone(),
    };
    node(&bounded, &anchor.common.id, f).map(Some)
}

fn indexed_node_records(
    cache: &crate::structural_cache::StructuralCache,
    anchor: &Element,
) -> Result<Option<Vec<Record>>, MachineError> {
    let mut records = vec![Record::Element(Box::new(anchor.clone()))];
    let mut ids = BTreeSet::from([anchor.common.id.clone()]);
    let mut relationship_ids = BTreeSet::new();
    let mut adjacency_rows = 0_u64;
    for direction in [AdjacencyDirection::Forward, AdjacencyDirection::Reverse] {
        let mut offset = 0_u64;
        loop {
            let page = cache
                .adjacency_page(&anchor.common.id, direction, offset, 256)
                .map_err(indexed_read_error)?;
            if offset == 0 {
                adjacency_rows = adjacency_rows.saturating_add(page.total_matches);
                if adjacency_rows > MAX_INDEXED_NODE_ADJACENCY_ROWS {
                    return Ok(None);
                }
            }
            let next_offset = page.next_offset;
            for row in page.items {
                if !relationship_ids.insert(row.relationship_id.clone()) {
                    continue;
                }
                ids.insert(row.target_id);
                if let Some(record) = cache
                    .relationship_by_id(&row.relationship_id)
                    .map_err(indexed_read_error)?
                {
                    records.push(record);
                }
            }
            let Some(next) = next_offset else { break };
            offset = next;
        }
    }
    for id in ids {
        if id == anchor.common.id {
            continue;
        }
        if let Some(record) = cache.element_by_id(&id).map_err(indexed_read_error)? {
            records.push(record);
        }
    }
    Ok(Some(records))
}

#[allow(clippy::needless_pass_by_value)]
fn indexed_read_error(error: crate::structural_cache::CacheError) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("query structural index: {error}"),
        true,
    )
}
#[allow(clippy::many_single_char_names, clippy::missing_panics_doc)] // Legacy compact names; callback is statically non-cancelling.
pub fn search(ctx: &DatasetContext, q: &str, f: &RobotFilter) -> SearchResponse {
    search_cancellable(ctx, q, f, || false).expect("non-cancelling search cannot be cancelled")
}

/// Serve a compatible search from the selected persistent index.
///
/// `None` means the request needs enrichment-aware model semantics (or the
/// cache is absent/stale), so the caller should use [`search`]. The persistent
/// query itself returns only a bounded page from `SQLite` and never constructs an
/// `ArchitectureModel`.
///
/// # Errors
///
/// Returns an internal error if an otherwise eligible indexed query contains
/// malformed cached record data or cannot read its selected page.
pub fn indexed_search(
    ctx: &DatasetContext,
    q: &str,
    f: &RobotFilter,
) -> Result<Option<SearchResponse>, MachineError> {
    indexed_search_parts(
        ctx.selected_structural_cache().unwrap_or_default().as_ref(),
        &ctx.annotation_path,
        ctx.identity_registry.as_ref(),
        q,
        f,
    )
}

/// Query one bounded indexed search page without materializing all matches.
/// The selected cache remains an accelerator; callers receive `None` whenever
/// filters or annotation overlays require canonical model semantics.
///
/// # Errors
///
/// Returns an internal error if the selected indexed page cannot be read or
/// decoded.
pub fn indexed_search_page(
    ctx: &DatasetContext,
    q: &str,
    f: &RobotFilter,
    offset: u64,
    limit: usize,
) -> Result<Option<SearchResponse>, MachineError> {
    if !ctx.overlay.annotated_ids().is_empty() {
        return Ok(None);
    }
    indexed_search_parts_page(
        ctx.selected_structural_cache().unwrap_or_default().as_ref(),
        &ctx.annotation_path,
        ctx.identity_registry.as_ref(),
        q,
        f,
        offset,
        limit,
    )
}

/// Cache-first counterpart used before a canonical model exists.
///
/// # Errors
/// Returns an internal error when an indexed page cannot be read or decoded.
pub fn indexed_search_lazy(
    ctx: &LazyDatasetContext,
    q: &str,
    f: &RobotFilter,
) -> Result<Option<SearchResponse>, MachineError> {
    indexed_search_parts(
        ctx.selected_cache(),
        &ctx.annotation_path,
        ctx.identity_registry.as_ref(),
        q,
        f,
    )
}

fn indexed_search_parts(
    cache: Option<&crate::structural_cache::StructuralCache>,
    annotation_path: &std::path::Path,
    identity_registry: Option<&elements_core::registry::Registry>,
    q: &str,
    f: &RobotFilter,
) -> Result<Option<SearchResponse>, MachineError> {
    indexed_search_parts_page(
        cache,
        annotation_path,
        identity_registry,
        q,
        f,
        0,
        f.limit.unwrap_or(256),
    )
}

fn indexed_search_parts_page(
    cache: Option<&crate::structural_cache::StructuralCache>,
    annotation_path: &std::path::Path,
    identity_registry: Option<&elements_core::registry::Registry>,
    q: &str,
    f: &RobotFilter,
    offset: u64,
    limit: usize,
) -> Result<Option<SearchResponse>, MachineError> {
    if !(f.scope.is_empty() || f.scope == "all")
        || !f.language.is_empty()
        || f.is_test.is_some()
        || f.is_generated.is_some()
        || !f.layer.is_empty()
        || f.in_cycle.is_some()
        || !f.package.is_empty()
        || !f.tags.is_empty()
        || annotation_path.is_file()
    {
        return Ok(None);
    }
    let Some(cache) = cache else {
        return Ok(None);
    };
    let limit = limit as u64;
    let page = cache
        .search_elements(
            q,
            (!f.path_prefix.is_empty()).then_some(f.path_prefix.as_str()),
            &f.kinds,
            offset,
            limit,
        )
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("query structural index: {error}"),
                true,
            )
        })?;
    let lower = q.to_lowercase();
    let mut results = Vec::with_capacity(page.items.len());
    for record in page.items {
        let elements_schema::Record::Element(element) = record else {
            return Err(MachineError::new(
                ErrorKind::Internal,
                "structural index element row contained a non-element record",
                false,
            ));
        };
        let p = path(&element);
        let n = name(&element);
        let summary = element.summary.clone();
        let tags = &element.tags;
        let match_field = if p.to_lowercase().contains(&lower) {
            "path"
        } else if n.to_lowercase().contains(&lower) {
            "display_name"
        } else if summary.to_lowercase().contains(&lower) {
            "summary"
        } else if tags.iter().any(|tag| tag.to_lowercase().contains(&lower)) {
            "tags"
        } else {
            continue;
        };
        let primary_parent_id = cache
            .primary_parent_id(&element.common.id)
            .map_err(|error| {
                MachineError::new(
                    ErrorKind::Internal,
                    format!("read indexed parent: {error}"),
                    true,
                )
            })?
            .unwrap_or_default();
        results.push(SearchResult {
            id: element.common.id.clone(),
            id_abbreviation: identity_registry
                .and_then(|registry| registry.abbreviation_for(&element.common.id)),
            kind: kind(element.kind),
            path: p,
            display_name: n,
            summary,
            match_field,
            primary_parent_id,
        });
    }
    Ok(Some(SearchResponse {
        query: q.into(),
        results,
        total_matches: usize::try_from(page.total_matches).map_err(|_| {
            MachineError::new(
                ErrorKind::Internal,
                "indexed search match count exceeds platform limits",
                false,
            )
        })?,
    }))
}

/// Search with a cooperative cancellation checkpoint for session transports.
/// Returns `None` once the callback requests cancellation.
#[allow(clippy::many_single_char_names)] // Preserve the established search projection names.
pub fn search_cancellable(
    ctx: &DatasetContext,
    q: &str,
    f: &RobotFilter,
    mut cancelled: impl FnMut() -> bool,
) -> Option<SearchResponse> {
    let lower = q.to_lowercase();
    let mut was_cancelled = false;
    let mut results = filtered(ctx, f)
        .into_iter()
        .filter_map(|e| {
            if cancelled() {
                was_cancelled = true;
                return None;
            }
            let p = path(e);
            let n = name(e);
            let a = ctx.overlay.projection_for(&e.common.id);
            let s = a.map_or(&e.summary, |v| {
                if v.summary.is_empty() {
                    &e.summary
                } else {
                    &v.summary
                }
            });
            let tags = merge_tags(&e.tags, a.map_or(&[], |value| value.tags.as_slice()));
            let field = if p.to_lowercase().contains(&lower) {
                "path"
            } else if n.to_lowercase().contains(&lower) {
                "display_name"
            } else if s.to_lowercase().contains(&lower) {
                "summary"
            } else if tags.iter().any(|tag| tag.to_lowercase().contains(&lower)) {
                "tags"
            } else {
                return None;
            };
            Some(SearchResult {
                id: e.common.id.clone(),
                id_abbreviation: ctx
                    .identity_registry
                    .as_ref()
                    .and_then(|registry| registry.abbreviation_for(&e.common.id)),
                kind: kind(e.kind),
                path: p,
                display_name: n,
                summary: s.clone(),
                match_field: field,
                primary_parent_id: ctx
                    .model
                    .primary_parent(&e.common.id)
                    .map_or_else(String::new, |c| c.parent.clone()),
            })
        })
        .collect::<Vec<_>>();
    results.sort_by(|a, b| {
        let rank = |kind: &str| i32::from(kind != "file");
        rank(&a.kind)
            .cmp(&rank(&b.kind))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.id.cmp(&b.id))
    });
    let total_matches = results.len();
    results.truncate(f.limit.unwrap_or(usize::MAX));
    if was_cancelled {
        return None;
    }
    Some(SearchResponse {
        query: q.into(),
        results,
        total_matches,
    })
}

fn resolve_registered_query(
    ctx: &DatasetContext,
    query: &str,
) -> Result<Option<String>, MachineError> {
    let Some(registry) = &ctx.identity_registry else {
        return Ok(None);
    };
    registry.resolve_abbreviation(query).map_err(|error| {
        MachineError::new(ErrorKind::Conflict, error.to_string(), true)
            .with_detail("lookup", "element_id_abbreviation")
            .with_detail("value", error.query)
            .with_detail(
                "minimum_prefix_length",
                error
                    .minimum_prefix_length
                    .map_or_else(|| "unknown".into(), |value| value.to_string()),
            )
            .with_detail(
                "minimum_additional_characters",
                error
                    .minimum_additional_characters
                    .map_or_else(|| "unknown".into(), |value| value.to_string()),
            )
            .with_detail("candidate_count", error.candidate_count.to_string())
            .with_detail(
                "candidates",
                serde_json::to_string(&error.candidates).expect("candidate IDs serialize"),
            )
    })
}

fn merge_tags(scaffold: &[String], enrichment: &[String]) -> Vec<String> {
    scaffold
        .iter()
        .chain(enrichment)
        .fold(Vec::new(), |mut tags, tag| {
            if !tags.contains(tag) {
                tags.push(tag.clone());
            }
            tags
        })
}

/// Return one bounded level of the canonical hierarchy for the Go viewer.
/// Directory-aware scaffolds follow their primary source-containment tree;
/// older scaffolds retain package-root and Rust semantic expansion. The token
/// is intentionally opaque to clients and stable only for the model revision
/// enforced by the session server.
///
/// # Errors
/// Returns `invalid_input` for a malformed or out-of-range page token.
pub fn hierarchy(
    ctx: &DatasetContext,
    f: &RobotFilter,
    parent_id: Option<&str>,
    revision: u64,
    page_token: Option<&str>,
    page_size: Option<usize>,
) -> Result<ViewerHierarchyPage, MachineError> {
    let visible_ids = hierarchy_visible_ids(ctx, f);
    hierarchy_with_visible_ids(
        ctx,
        parent_id,
        revision,
        page_token,
        page_size,
        &visible_ids,
    )
}

fn hierarchy_with_visible_ids(
    ctx: &DatasetContext,
    parent_id: Option<&str>,
    revision: u64,
    page_token: Option<&str>,
    page_size: Option<usize>,
    visible_ids: &BTreeSet<String>,
) -> Result<ViewerHierarchyPage, MachineError> {
    let offset = decode_hierarchy_token(page_token, parent_id, revision)?;
    let page_size = page_size
        .unwrap_or(DEFAULT_HIERARCHY_PAGE_SIZE)
        .clamp(1, MAX_HIERARCHY_PAGE_SIZE);
    let mut candidates = if let Some(parent_id) = parent_id {
        if ctx.model.element(parent_id).is_none() {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                "hierarchy parent does not exist",
                true,
            )
            .with_detail("parent_id", parent_id));
        }
        presentation_children(ctx, parent_id)
            .into_iter()
            .filter(|child| visible_ids.contains(&child.common.id))
            .collect::<Vec<_>>()
    } else {
        hierarchy_roots(ctx, visible_ids)
    };
    candidates.sort_by(|left, right| {
        path(left)
            .cmp(&path(right))
            .then(left.common.id.cmp(&right.common.id))
    });
    if offset > candidates.len() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "hierarchy page token is beyond the available roots",
            true,
        )
        .with_detail("page_token", page_token.unwrap_or_default()));
    }
    let end = offset.saturating_add(page_size).min(candidates.len());
    let items = candidates[offset..end]
        .iter()
        .map(|element| viewer_hierarchy_item(ctx, element, visible_ids))
        .collect();
    let truncated = end < candidates.len();
    Ok(ViewerHierarchyPage {
        items,
        next_page_token: truncated.then(|| hierarchy_token(parent_id, revision, end)),
        truncated,
    })
}

/// Traverse the same progressive hierarchy implementation as session clients
/// while computing expensive visibility state only once. Doctor uses this to
/// verify identity and continuation conservation without recursive CLI calls.
///
/// # Errors
/// Returns the same typed hierarchy errors as [`hierarchy`].
pub fn hierarchy_audit_pages(
    ctx: &DatasetContext,
    filter: &RobotFilter,
    revision: u64,
    page_size: usize,
) -> Result<Vec<ViewerHierarchyAuditPage>, MachineError> {
    let visible_ids = hierarchy_visible_ids(ctx, filter);
    let page_size = page_size.clamp(1, MAX_HIERARCHY_PAGE_SIZE);
    let mut pending = vec![None::<String>];
    let mut expanded = BTreeSet::new();
    let mut pages = Vec::new();
    while let Some(parent_id) = pending.pop() {
        if !expanded.insert(parent_id.clone()) {
            continue;
        }
        let mut input_page_token = None;
        loop {
            let page = hierarchy_with_visible_ids(
                ctx,
                parent_id.as_deref(),
                revision,
                input_page_token.as_deref(),
                Some(page_size),
                &visible_ids,
            )?;
            for item in page.items.iter().rev() {
                if item.total_children > 0 {
                    pending.push(Some(item.id.clone()));
                }
            }
            let next = page.next_page_token.clone();
            pages.push(ViewerHierarchyAuditPage {
                parent_id: parent_id.clone(),
                input_page_token: input_page_token.clone(),
                page,
            });
            let Some(token) = next else {
                break;
            };
            input_page_token = Some(token);
        }
    }
    Ok(pages)
}

/// Return the bounded nested-root shape used before progressive hierarchy was
/// negotiated. This keeps older viewer binaries wire-compatible.
///
/// # Errors
/// Returns `invalid_input` for malformed or out-of-range legacy page tokens.
pub fn legacy_hierarchy(
    ctx: &DatasetContext,
    filter: &RobotFilter,
    page_token: Option<&str>,
    page_size: Option<usize>,
) -> Result<ViewerHierarchyPage, MachineError> {
    let offset = decode_legacy_hierarchy_token(page_token)?;
    let page_size = page_size
        .unwrap_or(DEFAULT_HIERARCHY_PAGE_SIZE)
        .clamp(1, MAX_HIERARCHY_PAGE_SIZE);
    let visible_ids = hierarchy_visible_ids(ctx, filter);
    let mut roots = hierarchy_roots(ctx, &visible_ids);
    roots.sort_by(|left, right| {
        path(left)
            .cmp(&path(right))
            .then(left.common.id.cmp(&right.common.id))
    });
    if offset > roots.len() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "hierarchy page token is beyond the available roots",
            true,
        )
        .with_detail("page_token", page_token.unwrap_or_default()));
    }
    let end = offset.saturating_add(page_size).min(roots.len());
    let items = roots[offset..end]
        .iter()
        .map(|root| legacy_hierarchy_item(ctx, root, &visible_ids, 0))
        .collect();
    let truncated = end < roots.len();
    Ok(ViewerHierarchyPage {
        items,
        next_page_token: truncated.then(|| format!("hierarchy-v1:{end}")),
        truncated,
    })
}

fn decode_legacy_hierarchy_token(token: Option<&str>) -> Result<usize, MachineError> {
    let Some(token) = token else {
        return Ok(0);
    };
    token
        .strip_prefix("hierarchy-v1:")
        .and_then(|offset| offset.parse().ok())
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::InvalidInput,
                "invalid hierarchy page token",
                true,
            )
            .with_detail("page_token", token)
        })
}

fn legacy_hierarchy_item(
    ctx: &DatasetContext,
    element: &Element,
    visible_ids: &BTreeSet<String>,
    depth: usize,
) -> ViewerHierarchyItem {
    let mut candidates = presentation_children(ctx, &element.common.id)
        .into_iter()
        .filter(|child| visible_ids.contains(&child.common.id))
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        path(left)
            .cmp(&path(right))
            .then(left.common.id.cmp(&right.common.id))
    });
    let total_children = candidates.len();
    candidates.truncate(MAX_LEGACY_HIERARCHY_CHILDREN);
    let children = if depth < 2 {
        candidates
            .into_iter()
            .map(|child| legacy_hierarchy_item(ctx, child, visible_ids, depth + 1))
            .collect()
    } else {
        Vec::new()
    };
    ViewerHierarchyItem {
        id: element.common.id.clone(),
        kind: kind(element.kind),
        path: path(element),
        display_name: name(element),
        children,
        total_children,
        children_truncated: total_children > MAX_LEGACY_HIERARCHY_CHILDREN,
    }
}

fn hierarchy_token(parent_id: Option<&str>, revision: u64, offset: usize) -> String {
    let parent = parent_id.map_or_else(|| "-".to_owned(), hex_encode);
    format!("hierarchy-v2:{revision}:{parent}:{offset}")
}

fn hex_encode(value: &str) -> String {
    value.as_bytes().iter().fold(
        String::with_capacity(value.len().saturating_mul(2)),
        |mut encoded, byte| {
            write!(encoded, "{byte:02x}").expect("writing to a String cannot fail");
            encoded
        },
    )
}

fn decode_hierarchy_token(
    token: Option<&str>,
    parent_id: Option<&str>,
    revision: u64,
) -> Result<usize, MachineError> {
    let Some(token) = token else {
        return Ok(0);
    };
    let expected_parent = parent_id.map_or_else(|| "-".to_owned(), hex_encode);
    let mut parts = token
        .strip_prefix("hierarchy-v2:")
        .unwrap_or_default()
        .split(':');
    let token_revision = parts.next().and_then(|value| value.parse::<u64>().ok());
    let token_parent = parts.next();
    let offset = parts.next().and_then(|value| value.parse::<usize>().ok());
    if token_revision != Some(revision)
        || token_parent != Some(expected_parent.as_str())
        || parts.next().is_some()
        || offset.is_none()
    {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "invalid, stale, or parent-mismatched hierarchy page token",
            true,
        )
        .with_detail("page_token", token));
    }
    Ok(offset.unwrap_or_default())
}

fn viewer_hierarchy_item(
    ctx: &DatasetContext,
    element: &Element,
    visible_ids: &BTreeSet<String>,
) -> ViewerHierarchyItem {
    let total_children = presentation_children(ctx, &element.common.id)
        .into_iter()
        .filter(|child| visible_ids.contains(&child.common.id))
        .count();
    ViewerHierarchyItem {
        id: element.common.id.clone(),
        kind: kind(element.kind),
        path: path(element),
        display_name: name(element),
        children: Vec::new(),
        total_children,
        children_truncated: total_children > 0,
    }
}

fn hierarchy_visible_ids(ctx: &DatasetContext, filter: &RobotFilter) -> BTreeSet<String> {
    let cycle_ids = cycles(&ArchitectureGraph::from_model(&ctx.model))
        .into_iter()
        .flatten()
        .collect::<BTreeSet<_>>();
    let mut visible = ctx
        .model
        .elements()
        .filter(|element| included_with_cycles(ctx, element, filter, &cycle_ids))
        .map(|element| element.common.id.clone())
        .collect::<BTreeSet<_>>();
    let mut pending = visible.iter().cloned().collect::<Vec<_>>();
    while let Some(child_id) = pending.pop() {
        for containment in ctx.model.containments_of_child(&child_id) {
            if visible.insert(containment.parent.clone()) {
                pending.push(containment.parent.clone());
            }
        }
    }
    visible
}

fn presentation_children<'a>(ctx: &'a DatasetContext, parent_id: &str) -> Vec<&'a Element> {
    let Some(parent) = ctx.model.element(parent_id) else {
        return Vec::new();
    };
    let raw = ctx
        .model
        .children_of_parent(parent_id)
        .into_iter()
        .filter_map(|edge| ctx.model.element(&edge.child).map(|child| (edge, child)))
        .collect::<Vec<_>>();
    if has_directory_elements(ctx)
        && matches!(
            parent.kind,
            ElementKind::Codebase | ElementKind::Directory | ElementKind::Package
        )
    {
        let mut seen = BTreeSet::new();
        return raw
            .into_iter()
            .filter(|(edge, child)| source_hierarchy_child(parent, edge, child))
            .map(|(_, child)| child)
            .filter(|child| seen.insert(child.common.id.clone()))
            .collect();
    }
    let has_targets = raw
        .iter()
        .any(|(_, child)| child.kind == ElementKind::CrateTarget);
    let allowed = |child: &&Element| match parent.kind {
        ElementKind::Package if has_targets => child.kind == ElementKind::CrateTarget,
        ElementKind::Package => child.kind == ElementKind::File,
        ElementKind::CrateTarget => child.kind == ElementKind::Module,
        ElementKind::Module => matches!(child.kind, ElementKind::Module | ElementKind::File),
        ElementKind::File => matches!(
            child.kind,
            ElementKind::Type
                | ElementKind::Interface
                | ElementKind::Class
                | ElementKind::Function
                | ElementKind::Const
                | ElementKind::Var
        ),
        ElementKind::Type | ElementKind::Interface | ElementKind::Class | ElementKind::Function => {
            matches!(child.kind, ElementKind::Method | ElementKind::Field)
        }
        _ => false,
    };
    let mut seen = BTreeSet::new();
    raw.into_iter()
        .map(|(_, child)| child)
        .filter(allowed)
        .filter(|child| seen.insert(child.common.id.clone()))
        .collect()
}

fn has_directory_elements(ctx: &DatasetContext) -> bool {
    ctx.model
        .elements()
        .any(|element| element.kind == ElementKind::Directory)
}

fn hierarchy_roots<'a>(
    ctx: &'a DatasetContext,
    visible_ids: &BTreeSet<String>,
) -> Vec<&'a Element> {
    if !has_directory_elements(ctx) {
        return ctx
            .model
            .elements()
            .filter(|element| element.kind == ElementKind::Package)
            .filter(|element| visible_ids.contains(&element.common.id))
            .collect();
    }
    ctx.model
        .elements()
        .filter(|element| element.kind == ElementKind::Codebase)
        .filter(|element| visible_ids.contains(&element.common.id))
        .filter(|element| ctx.model.primary_parent(&element.common.id).is_none())
        .collect()
}

fn source_hierarchy_child(parent: &Element, edge: &Containment, child: &Element) -> bool {
    if !edge.is_primary {
        return false;
    }
    match parent.kind {
        ElementKind::Codebase | ElementKind::Directory => {
            matches!(
                child.kind,
                ElementKind::Directory | ElementKind::Package | ElementKind::File
            ) && matches!(
                edge.containment_type,
                Some(ContainmentType::Physical | ContainmentType::Package | ContainmentType::File)
            )
        }
        ElementKind::Package => {
            matches!(child.kind, ElementKind::Directory | ElementKind::File)
                && matches!(
                    edge.containment_type,
                    Some(ContainmentType::Physical | ContainmentType::File)
                )
        }
        _ => false,
    }
}

fn filtered<'a>(ctx: &'a DatasetContext, f: &RobotFilter) -> Vec<&'a Element> {
    let cycle_ids = cycles(&ArchitectureGraph::from_model(&ctx.model))
        .into_iter()
        .flatten()
        .collect::<BTreeSet<_>>();
    ctx.model
        .elements()
        .filter(|e| included_with_cycles(ctx, e, f, &cycle_ids))
        .collect()
}
fn included(ctx: &DatasetContext, e: &Element, f: &RobotFilter) -> bool {
    let cycle_ids = cycles(&ArchitectureGraph::from_model(&ctx.model))
        .into_iter()
        .flatten()
        .collect();
    matches_filter_with_cycles(ctx, e, f, &cycle_ids)
}

/// IDs selected by the shared semantic read filter. Graph and orientation
/// projections consume this set so every robot surface applies identical
/// enrichment-aware semantics.
#[must_use]
pub fn filtered_ids(ctx: &DatasetContext, f: &RobotFilter) -> BTreeSet<String> {
    filtered(ctx, f)
        .into_iter()
        .map(|element| element.common.id.clone())
        .collect()
}
fn included_with_cycles(
    ctx: &DatasetContext,
    e: &Element,
    f: &RobotFilter,
    cycle_ids: &BTreeSet<String>,
) -> bool {
    e.kind != ElementKind::Codebase && matches_filter_with_cycles(ctx, e, f, cycle_ids)
}
fn matches_filter_with_cycles(
    ctx: &DatasetContext,
    e: &Element,
    f: &RobotFilter,
    cycle_ids: &BTreeSet<String>,
) -> bool {
    let k = kind(e.kind);
    (f.kinds.is_empty() || f.kinds.iter().any(|v| v == &k))
        && match f.scope.as_str() {
            "production" => !node_is_test_or_generated(ctx, e),
            "tests" => node_is_test_only(ctx, e),
            _ => true,
        }
        && (f.path_prefix.is_empty() || path(e).starts_with(&f.path_prefix))
        && (f.language.is_empty() || e.language == f.language)
        && f.is_test.is_none_or(|value| is_test(e) == value)
        && f.is_generated.is_none_or(|value| is_generated(e) == value)
        && (f.package.is_empty() || belongs_to_package(ctx, e, &f.package))
        && f.in_cycle
            .is_none_or(|value| cycle_ids.contains(&e.common.id) == value)
        && (f.layer.is_empty()
            || ctx
                .overlay
                .projection_for(&e.common.id)
                .is_some_and(|projection| projection.ai.architectural_layer == f.layer))
        && (f.tags.is_empty()
            || f.tags.iter().all(|tag| {
                e.tags.contains(tag)
                    || ctx
                        .overlay
                        .projection_for(&e.common.id)
                        .is_some_and(|projection| projection.tags.contains(tag))
            }))
}
fn belongs_to_package(ctx: &DatasetContext, element: &Element, package: &str) -> bool {
    if element
        .semantic_locator
        .as_ref()
        .is_some_and(|locator| locator.package_path == package)
    {
        return true;
    }
    let mut pending = vec![element.common.id.clone()];
    let mut seen = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        for containment in ctx.model.presentation_parents(&id) {
            if let Some(parent) = ctx.model.element(&containment.parent) {
                if parent.kind == ElementKind::Package && path(parent) == package {
                    return true;
                }
                pending.push(parent.common.id.clone());
            }
        }
    }
    false
}
fn kind(k: ElementKind) -> String {
    serde_json::to_value(k).unwrap().as_str().unwrap().into()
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
fn name(e: &Element) -> String {
    if e.name.is_empty() {
        path(e).rsplit('/').next().unwrap_or_default().into()
    } else {
        e.name.clone()
    }
}
fn bool_ext(e: &Element, k: &str) -> bool {
    e.extensions
        .get(k)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}
fn is_test(e: &Element) -> bool {
    bool_ext(e, "is_test")
        || e.tags.iter().any(|tag| tag == "test")
        || path(e).ends_with("_test.go")
}
fn is_generated(e: &Element) -> bool {
    bool_ext(e, "is_generated")
        || e.origin == Some(Origin::Generated)
        || e.tags.iter().any(|tag| tag == "generated")
}

fn fixture_path(value: &str) -> bool {
    value.split('/').any(|part| part == "testdata")
}
fn node_is_test_or_generated(ctx: &DatasetContext, e: &Element) -> bool {
    if is_test(e) || is_generated(e) || fixture_path(&path(e)) {
        return true;
    }
    if e.kind == ElementKind::Package {
        let files = child_files(ctx, e);
        return !files.is_empty()
            && files
                .iter()
                .all(|child| node_is_test_or_generated(ctx, child));
    }
    if !matches!(e.kind, ElementKind::File | ElementKind::Codebase)
        && let Some(parent) = ctx
            .model
            .primary_parent(&e.common.id)
            .and_then(|relation| ctx.model.element(&relation.parent))
    {
        return node_is_test_or_generated(ctx, parent);
    }
    false
}
fn node_is_test_only(ctx: &DatasetContext, e: &Element) -> bool {
    if e.kind == ElementKind::Package {
        let files = child_files(ctx, e);
        return !files.is_empty() && files.iter().all(|child| node_is_test_only(ctx, child));
    }
    if !matches!(e.kind, ElementKind::File | ElementKind::Codebase)
        && let Some(parent) = ctx
            .model
            .primary_parent(&e.common.id)
            .and_then(|relation| ctx.model.element(&relation.parent))
    {
        return node_is_test_only(ctx, parent);
    }
    is_test(e)
}
fn child_files<'a>(ctx: &'a DatasetContext, e: &Element) -> Vec<&'a Element> {
    if !has_directory_elements(ctx) {
        let mut files = ctx
            .model
            .children_of_parent(&e.common.id)
            .into_iter()
            .filter_map(|relation| ctx.model.element(&relation.child))
            .filter(|child| child.kind == ElementKind::File)
            .collect::<Vec<_>>();
        add_package_path_files(ctx, e, false, &mut files);
        files.sort_by(|left, right| left.common.id.cmp(&right.common.id));
        files.dedup_by(|left, right| left.common.id == right.common.id);
        return files;
    }

    let mut files = Vec::new();
    let mut pending = vec![e];
    let mut visited = BTreeSet::new();
    while let Some(parent) = pending.pop() {
        if !visited.insert(parent.common.id.as_str()) {
            continue;
        }
        for relation in ctx.model.children_of_parent(&parent.common.id) {
            let Some(child) = ctx.model.element(&relation.child) else {
                continue;
            };
            if !source_hierarchy_child(parent, relation, child) {
                continue;
            }
            match child.kind {
                ElementKind::File => files.push(child),
                ElementKind::Directory => pending.push(child),
                _ => {}
            }
        }
    }
    add_package_path_files(ctx, e, false, &mut files);
    files.sort_by(|left, right| left.common.id.cmp(&right.common.id));
    files.dedup_by(|left, right| left.common.id == right.common.id);
    files
}

/// Returns every file below a package in the primary source hierarchy,
/// including files owned by structurally nested packages.
fn recursive_child_files<'a>(ctx: &'a DatasetContext, package: &Element) -> Vec<&'a Element> {
    let mut files = Vec::new();
    let mut pending = vec![package];
    let mut visited = BTreeSet::new();
    while let Some(parent) = pending.pop() {
        if !visited.insert(parent.common.id.as_str()) {
            continue;
        }
        for relation in ctx.model.children_of_parent(&parent.common.id) {
            let Some(child) = ctx.model.element(&relation.child) else {
                continue;
            };
            let is_source_child = if has_directory_elements(ctx) {
                source_hierarchy_child(parent, relation, child)
            } else {
                relation.is_primary
            };
            if !is_source_child {
                continue;
            }
            match child.kind {
                ElementKind::File => files.push(child),
                ElementKind::Directory | ElementKind::Package => pending.push(child),
                _ => {}
            }
        }
    }
    add_package_path_files(ctx, package, true, &mut files);
    files.sort_by(|left, right| left.common.id.cmp(&right.common.id));
    files.dedup_by(|left, right| left.common.id == right.common.id);
    files
}

/// Projects the nearest package descendants through directory containment.
/// This keeps primary ownership unambiguous while making package nesting
/// visible to package-oriented summary clients.
fn nested_package_children<'a>(ctx: &'a DatasetContext, package: &Element) -> Vec<&'a Element> {
    let mut packages = Vec::new();
    let mut pending = ctx
        .model
        .children_of_parent(&package.common.id)
        .into_iter()
        .filter_map(|edge| ctx.model.element(&edge.child).map(|child| (edge, child)))
        .filter(|(edge, child)| source_hierarchy_child(package, edge, child))
        .map(|(_, child)| child)
        .collect::<Vec<_>>();
    let mut visited = BTreeSet::new();
    while let Some(element) = pending.pop() {
        if !visited.insert(element.common.id.as_str()) {
            continue;
        }
        if element.kind == ElementKind::Package {
            packages.push(element);
            continue;
        }
        if element.kind != ElementKind::Directory {
            continue;
        }
        pending.extend(
            ctx.model
                .children_of_parent(&element.common.id)
                .into_iter()
                .filter_map(|edge| ctx.model.element(&edge.child).map(|child| (edge, child)))
                .filter(|(edge, child)| source_hierarchy_child(element, edge, child))
                .map(|(_, child)| child),
        );
    }
    if let Some(parent_path) = element_package_path(package) {
        let prefix = format!("{parent_path}/");
        packages.extend(ctx.model.elements().filter(|candidate| {
            candidate.kind == ElementKind::Package
                && candidate.common.id != package.common.id
                && element_package_path(candidate).is_some_and(|candidate_path| {
                    candidate_path
                        .strip_prefix(&prefix)
                        .is_some_and(|relative| !relative.is_empty() && !relative.contains('/'))
                })
        }));
    }
    packages.sort_by_key(|element| path(element));
    packages.dedup_by(|left, right| left.common.id == right.common.id);
    packages
}

fn add_package_path_files<'a>(
    ctx: &'a DatasetContext,
    package: &Element,
    recursive: bool,
    files: &mut Vec<&'a Element>,
) {
    let Some(package_path) = element_package_path(package) else {
        return;
    };
    let nested_prefix = format!("{package_path}/");
    files.extend(ctx.model.elements().filter(|candidate| {
        candidate.kind == ElementKind::File
            && candidate.semantic_locator.as_ref().is_some_and(|locator| {
                if locator.package_path.is_empty() {
                    let file_directory = locator
                        .repo_relative_path
                        .rsplit_once('/')
                        .map_or("", |(directory, _)| directory);
                    file_directory == package_path
                        || recursive && file_directory.starts_with(&nested_prefix)
                } else {
                    locator.package_path == package_path
                        || recursive && locator.package_path.starts_with(&nested_prefix)
                }
            })
    }));
}

fn element_package_path(element: &Element) -> Option<&str> {
    element
        .semantic_locator
        .as_ref()
        .map(|locator| locator.package_path.as_str())
        .filter(|path| !path.is_empty())
}
fn rolled_package_fan(
    ctx: &DatasetContext,
    graph: &ArchitectureGraph,
    package: &Element,
    files: &[&Element],
    inbound: bool,
) -> usize {
    let own_files = files
        .iter()
        .map(|file| file.common.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut peers = BTreeSet::new();
    for file in files {
        let edges = if inbound {
            graph.dependencies_to(&file.common.id)
        } else {
            graph.dependencies_from(&file.common.id)
        };
        for edge in edges {
            let endpoint = if inbound {
                edge.source()
            } else {
                edge.target()
            };
            if own_files.contains(endpoint) {
                continue;
            }
            let peer = package_ancestor(ctx, endpoint).unwrap_or(endpoint);
            if peer != package.common.id {
                peers.insert(peer.to_owned());
            }
        }
    }
    peers.len()
}
fn package_ancestor<'a>(ctx: &'a DatasetContext, id: &'a str) -> Option<&'a str> {
    let mut current = id;
    let mut visited = BTreeSet::new();
    while visited.insert(current) {
        let element = ctx.model.element(current)?;
        if element.kind == ElementKind::Package {
            return Some(current);
        }
        current = &ctx.model.primary_parent(current)?.parent;
    }
    None
}
#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip predicate requires a reference
fn is_zero_f64(value: &f64) -> bool {
    *value == 0.0
}

fn resolve_path<'a>(ctx: &'a DatasetContext, query: &str) -> Result<&'a Element, LookupError> {
    let query = query.strip_prefix("symbol:").unwrap_or(query);
    if let Some((path, declaration)) = query.rsplit_once('#') {
        let candidates = ctx
            .model
            .elements()
            .filter(|element| {
                element.semantic_locator.as_ref().is_some_and(|locator| {
                    locator.repo_relative_path == path
                        && (locator.qualified_name == declaration
                            || locator.qualified_name.rsplit('.').next() == Some(declaration))
                })
            })
            .collect::<Vec<_>>();
        return match candidates.as_slice() {
            [element] => Ok(element),
            [] => Err(LookupError::NotFound {
                lookup: "declaration locator",
                value: query.into(),
            }),
            candidates => Err(LookupError::Ambiguous {
                lookup: "declaration locator",
                value: query.into(),
                candidates: candidates
                    .iter()
                    .map(|element| element.common.id.clone())
                    .collect(),
            }),
        };
    }
    if let Some(element) = unique_exact_repo_path(ctx, query, &[ElementKind::File])? {
        return Ok(element);
    }
    if let Some(element) = unique_exact_repo_path(ctx, query, &[ElementKind::Directory])? {
        return Ok(element);
    }
    if let Some(element) = unique_exact_repo_path(ctx, query, &[ElementKind::Package])? {
        return Ok(element);
    }
    ctx.model.element_by_path(query)
}

fn unique_exact_repo_path<'a>(
    ctx: &'a DatasetContext,
    query: &str,
    allowed_kinds: &[ElementKind],
) -> Result<Option<&'a Element>, LookupError> {
    let exact = ctx
        .model
        .elements()
        .filter(|element| {
            element
                .semantic_locator
                .as_ref()
                .is_some_and(|locator| locator.repo_relative_path == query)
                && allowed_kinds.contains(&element.kind)
        })
        .collect::<Vec<_>>();
    match exact.as_slice() {
        [element] => Ok(Some(element)),
        [] => Ok(None),
        candidates => Err(LookupError::Ambiguous {
            lookup: "path",
            value: query.into(),
            candidates: candidates
                .iter()
                .map(|element| element.common.id.clone())
                .collect(),
        }),
    }
}
fn source(p: Option<Provenance>) -> String {
    match p {
        Some(Provenance::Inferred) => "ai",
        _ => "deterministic",
    }
    .into()
}
fn related_dependency(
    ctx: &DatasetContext,
    d: &Dependency,
    target: &str,
    target_in_scope: bool,
) -> RelatedDependency {
    let e = ctx.model.element(target);
    RelatedDependency {
        target_id: target.into(),
        target_kind: e.map_or_else(String::new, |e| kind(e.kind)),
        target_path: e.map_or_else(String::new, path),
        target_display_name: e.map_or_else(String::new, name),
        kind: dependency_kind(&ctx.model, d),
        source: source(d.common.provenance),
        confidence: d.common.confidence.unwrap_or(1.0),
        target_scope: if target_in_scope {
            "in_scope"
        } else {
            "boundary"
        },
        references: Vec::new(),
        undiscriminated_count: 0,
        evidence: Vec::new(),
    }
}

fn grouped_dependencies(
    ctx: &DatasetContext,
    dependencies: &[&Dependency],
    visible: &BTreeSet<String>,
    reverse: bool,
) -> Vec<RelatedDependency> {
    let mut groups = BTreeMap::<(String, String), RelatedDependency>::new();
    let mut ordered = dependencies.to_vec();
    ordered.sort_by(|left, right| left.common.id.cmp(&right.common.id));
    for dependency in ordered {
        let endpoint = if reverse {
            dependency.source.as_str()
        } else {
            dependency.target.as_str()
        };
        let kind = dependency_kind(&ctx.model, dependency);
        let entry = groups
            .entry((endpoint.to_owned(), kind))
            .or_insert_with(|| {
                related_dependency(ctx, dependency, endpoint, visible.contains(endpoint))
            });
        let references = dependency_references(dependency);
        entry.references.extend(references.iter().cloned());
        if references.is_empty() {
            entry.undiscriminated_count += 1;
        }
        entry.evidence.push(dependency_evidence(dependency));
    }
    let mut result = groups.into_values().collect::<Vec<_>>();
    for group in &mut result {
        group.references.sort();
        group
            .evidence
            .sort_by(|left, right| left.record_id.cmp(&right.record_id));
    }
    result
}

fn dependency_references(dependency: &Dependency) -> Vec<RelationshipReference> {
    dependency
        .extensions
        .get("relationship_reference")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .or_else(|| {
            dependency
                .extensions
                .get("imported_name")
                .and_then(|value| value.as_str())
                .map(|value| RelationshipReference {
                    tag: "imported_symbol".into(),
                    value: value.into(),
                })
        })
        .into_iter()
        .collect()
}

fn dependency_evidence(dependency: &Dependency) -> DependencyEvidence {
    DependencyEvidence {
        record_id: dependency.common.id.clone(),
        source_id: dependency.source.clone(),
        target_id: dependency.target.clone(),
        kind: dependency.kind,
        provenance: dependency.common.provenance,
        confidence: dependency.common.confidence,
        source: dependency.common.source.clone(),
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if callback requires &T.
const fn is_zero(value: &usize) -> bool {
    *value == 0
}
fn related_node(ctx: &DatasetContext, c: &Containment, id: &str) -> RelatedNode {
    let e = ctx.model.element(id);
    RelatedNode {
        related_id: id.into(),
        kind: e.map_or_else(String::new, presentation_kind),
        path: e.map_or_else(String::new, presentation_path),
        source: source(c.common.provenance),
        confidence: c.common.confidence.unwrap_or(1.0),
        is_primary: c.is_primary,
    }
}
fn presentation_kind(element: &Element) -> String {
    if matches!(
        element.structural_level,
        Some(
            elements_schema::StructuralLevel::Declaration
                | elements_schema::StructuralLevel::Member
        )
    ) {
        "symbol".into()
    } else {
        kind(element.kind)
    }
}
fn presentation_path(element: &Element) -> String {
    let base = path(element);
    if presentation_kind(element) != "symbol" {
        return base;
    }
    element
        .semantic_locator
        .as_ref()
        .map_or(base.clone(), |locator| {
            if locator.qualified_name.is_empty() {
                base
            } else {
                format!(
                    "{base}#{}",
                    locator
                        .qualified_name
                        .rsplit('.')
                        .next()
                        .unwrap_or(&locator.qualified_name)
                )
            }
        })
}
fn lookup_error(ctx: &DatasetContext, e: &LookupError) -> MachineError {
    match e {
        LookupError::NotFound { lookup, value } => {
            MachineError::new(ErrorKind::NotFound, e.to_string(), true)
                .with_detail("lookup", *lookup)
                .with_detail("value", value)
        }
        LookupError::Ambiguous {
            lookup,
            value,
            candidates,
        } => {
            let bounded_ids = candidates
                .iter()
                .take(MAX_LOOKUP_AMBIGUITY_CANDIDATES)
                .cloned()
                .collect::<Vec<_>>();
            let structured = bounded_ids
                .iter()
                .map(|id| {
                    ctx.model.element(id).map_or_else(
                        || LookupAmbiguityCandidate {
                            id: id.clone(),
                            kind: String::new(),
                            path: String::new(),
                            name: String::new(),
                        },
                        |element| LookupAmbiguityCandidate {
                            id: id.clone(),
                            kind: kind(element.kind),
                            path: path(element),
                            name: name(element),
                        },
                    )
                })
                .collect::<Vec<_>>();
            let truncated = candidates.len() > bounded_ids.len();
            let message = if truncated {
                format!(
                    "{lookup} {value:?} is ambiguous; showing {} of {} candidates",
                    bounded_ids.len(),
                    candidates.len()
                )
            } else {
                format!(
                    "{lookup} {value:?} is ambiguous; candidates: {}",
                    bounded_ids.join(", ")
                )
            };
            MachineError::new(ErrorKind::Conflict, message, true)
                .with_detail("lookup", *lookup)
                .with_detail("value", value)
                .with_detail("candidate_count", candidates.len().to_string())
                .with_detail("candidates_truncated", truncated.to_string())
                .with_detail(
                    "candidates",
                    serde_json::to_string(&structured).expect("lookup candidates serialize"),
                )
        }
    }
}
fn weak_components(g: &ArchitectureGraph) -> usize {
    let mut unseen: BTreeSet<String> = g.node_ids().map(str::to_owned).collect();
    let mut n = 0;
    while let Some(id) = unseen.iter().next().cloned() {
        n += 1;
        let mut todo = vec![id];
        while let Some(x) = todo.pop() {
            if !unseen.remove(&x) {
                continue;
            }
            for edge in g
                .dependencies_from(&x)
                .into_iter()
                .chain(g.dependencies_to(&x))
            {
                todo.push(
                    if edge.source() == x {
                        edge.target()
                    } else {
                        edge.source()
                    }
                    .into(),
                );
            }
        }
    }
    n
}

#[allow(clippy::float_cmp, clippy::trivially_copy_pass_by_ref)] // exact protocol numbers; serde callback signature
fn serialize_number<S>(value: &f64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if *value == 1.0 {
        serializer.serialize_u8(1)
    } else if *value == 0.0 {
        serializer.serialize_u8(0)
    } else {
        serializer.serialize_f64(*value)
    }
}

#[cfg(test)]
mod hierarchy_tests {
    use super::*;
    use crate::scaffold::{ScaffoldOptions, default_extractors, generate};
    #[cfg(unix)]
    use crate::structural_cache::{SnapshotInput, SourceInput, StructuralCache};
    use elements_core::registry::{Kind, Locator, Registry};
    use std::{fs, path::Path};

    #[cfg(unix)]
    fn scaffold_signature(path: &Path) -> String {
        use std::os::unix::fs::MetadataExt as _;

        let metadata = fs::metadata(path).expect("scaffold metadata");
        let modified = metadata
            .modified()
            .expect("scaffold modified time")
            .duration_since(std::time::UNIX_EPOCH)
            .expect("scaffold modified time is after epoch");
        format!(
            "metadata-v2:size:{};mtime:{}:{};ctime:{}:{};dev:{};ino:{}",
            metadata.len(),
            modified.as_secs(),
            modified.subsec_nanos(),
            metadata.ctime(),
            metadata.ctime_nsec(),
            metadata.dev(),
            metadata.ino(),
        )
    }

    #[cfg(unix)]
    fn indexed_search_records() -> Vec<serde_json::Value> {
        let mut records = vec![serde_json::json!({
            "record_type": "element",
            "id": "pkg",
            "kind": "package",
            "name": "fixture",
            "language": "rust",
            "semantic_locator": {"kind": "package", "language": "rust", "package_path": "src"}
        })];
        for index in 0..7 {
            records.push(serde_json::json!({
                "record_type": "element",
                "id": format!("file-{index}"),
                "kind": "file",
                "name": format!("file-{index}.rs"),
                "summary": format!("needle {index}"),
                "language": "rust",
                "semantic_locator": {"kind": "file", "language": "rust", "repo_relative_path": format!("src/file-{index}.rs")}
            }));
            records.push(serde_json::json!({
                "record_type": "containment",
                "id": format!("contains-{index}"),
                "parent": "pkg",
                "child": format!("file-{index}"),
                "is_primary": true,
                "containment_type": "file"
            }));
        }
        records
    }

    #[cfg(unix)]
    fn indexed_search_snapshot(scaffold: &Path, records: &[serde_json::Value]) -> SnapshotInput {
        let witness = |fill: char| format!("sha256:{}", fill.to_string().repeat(64));
        let source_inputs = (0..7)
            .map(|index| SourceInput {
                relative_path: format!("src/file-{index}.rs"),
                identity_id: Some(format!("file-{index}")),
                language: "rust".into(),
                content_witness: witness('a'),
                context_witness: witness('b'),
                extractor_version: "fixture/1".into(),
                config_witness: witness('c'),
                package_boundary_witness: witness('d'),
                facts_json: br#"{"facts":[]}"#.to_vec(),
            })
            .collect();
        SnapshotInput {
            project_id: "project:indexed-search-fixture".into(),
            source_content_witness: witness('1'),
            registry_content_witness: witness('2'),
            scaffold_content_witness: witness('3'),
            scaffold_file_signature: scaffold_signature(scaffold),
            observation_content_witness: witness('4'),
            extractor_registry_witness: witness('6'),
            extractor_config_witness: witness('5'),
            scaffold_schema_version: "elements.scaffold/8.0".into(),
            observation_schema_version: elements_schema::V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            source_inputs,
            scaffold_records: records
                .iter()
                .cloned()
                .map(|record| serde_json::from_value(record).expect("fixture record"))
                .collect(),
        }
    }

    #[cfg(unix)]
    fn indexed_search_fixture() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().expect("fixture root");
        let elements_dir = root.path().join(".elements");
        fs::create_dir_all(&elements_dir).expect("elements directory");
        let scaffold = elements_dir.join("elements.scaffold.jsonl");
        let records = indexed_search_records();
        let mut scaffold_text = String::new();
        for record in &records {
            writeln!(
                scaffold_text,
                "{}",
                serde_json::to_string(record).expect("record JSON")
            )
            .expect("scaffold line");
        }
        fs::write(&scaffold, scaffold_text).expect("scaffold file");
        let context = DatasetContext::load(Some(&scaffold), root.path()).expect("load fixture");
        let mut cache = StructuralCache::open(elements_dir.join("elements.structural.sqlite3"))
            .expect("open fixture cache");
        cache
            .refresh(&indexed_search_snapshot(&scaffold, &records))
            .expect("refresh fixture cache");
        drop(cache);
        (root, context)
    }

    fn python_fixture_context(name: &str) -> DatasetContext {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/python-entrypoints")
            .join(name);
        let output = generate(
            &fixture,
            &ScaffoldOptions {
                languages: BTreeSet::from(["python".into()]),
            },
            &default_extractors(),
            &mut Registry::new(),
        )
        .expect("generate Python entry-point fixture");
        let artifact = tempfile::NamedTempFile::new().expect("artifact");
        fs::write(
            artifact.path(),
            output.to_jsonl().expect("serialize scaffold"),
        )
        .expect("write scaffold");
        let mut context =
            DatasetContext::load(Some(artifact.path()), &fixture).expect("load fixture");
        context.repository_root = Some(fixture);
        context
    }

    #[test]
    fn test_scope_summary_and_node_report_production_boundaries() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"test-a\",\"kind\":\"file\",\"name\":\"a_test.py\",\"tags\":[\"test\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"tests/a_test.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"prod-a\",\"kind\":\"file\",\"name\":\"a.py\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"src/a.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"prod-b\",\"kind\":\"file\",\"name\":\"b.py\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"src/b.py\"}}\n",
                "{\"record_type\":\"dependency\",\"id\":\"edge-a\",\"source\":\"test-a\",\"target\":\"prod-a\",\"kind\":\"import\"}\n",
                "{\"record_type\":\"dependency\",\"id\":\"edge-b\",\"source\":\"test-a\",\"target\":\"prod-b\",\"kind\":\"import\"}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let filter = RobotFilter {
            scope: "tests".into(),
            ..RobotFilter::default()
        };

        let overview = summary(&context, &filter);
        assert_eq!(overview.total_nodes, 1);
        assert_eq!(overview.total_edges, 2);
        assert_eq!(overview.boundary_edges, 2);
        assert_eq!(overview.components, 1);
        assert_eq!(overview.weakly_connected_components, 1);
        let detail = node(&context, "test-a", &filter).unwrap();
        assert_eq!(detail.total_dependencies, 2);
        assert!(
            detail
                .dependencies
                .iter()
                .all(|edge| edge.kind == "direct_import")
        );
        assert!(
            detail
                .dependencies
                .iter()
                .all(|edge| edge.target_scope == "boundary")
        );
    }

    #[test]
    fn exact_codebase_node_is_visible_without_entering_filtered_listings() {
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let context = DatasetContext::load(Some(&dataset), Path::new(env!("CARGO_MANIFEST_DIR")))
            .expect("minimal fixture");
        let filter = RobotFilter::default();

        assert!(!filtered_ids(&context, &filter).contains("repo"));
        let root = node(&context, "repo", &filter).expect("exact codebase anchor");
        assert_eq!(root.id, "repo");
        assert_eq!(root.kind, "codebase");
        assert_eq!(root.total_children, 2);
        assert_eq!(summary(&context, &filter).total_nodes, 4);
    }

    #[test]
    fn node_groups_parallel_symbol_imports_and_retains_evidence() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"name\":\"a.rs\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/a.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"b\",\"kind\":\"file\",\"name\":\"b.rs\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/b.rs\"}}\n",
                "{\"record_type\":\"dependency\",\"id\":\"dep:a-b:Foo\",\"source\":\"a\",\"target\":\"b\",\"kind\":\"symbol_import\",\"imported_name\":\"Foo\",\"relationship_reference\":{\"tag\":\"imported_symbol\",\"value\":\"Foo\"},\"provenance\":\"extracted\"}\n",
                "{\"record_type\":\"dependency\",\"id\":\"dep:a-b:Bar\",\"source\":\"a\",\"target\":\"b\",\"kind\":\"symbol_import\",\"imported_name\":\"Bar\",\"relationship_reference\":{\"tag\":\"imported_symbol\",\"value\":\"Bar\"},\"provenance\":\"extracted\"}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();

        let result = node(&context, "a", &RobotFilter::default()).unwrap();
        assert_eq!(result.total_dependencies, 2);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0]
                .references
                .iter()
                .map(|reference| reference.value.as_str())
                .collect::<Vec<_>>(),
            ["Bar", "Foo"]
        );
        assert_eq!(result.dependencies[0].undiscriminated_count, 0);
        assert_eq!(
            result.dependencies[0]
                .evidence
                .iter()
                .map(|evidence| evidence.record_id.as_str())
                .collect::<Vec<_>>(),
            ["dep:a-b:Bar", "dep:a-b:Foo"]
        );

        let bounded = node(
            &context,
            "a",
            &RobotFilter {
                limit: Some(1),
                ..RobotFilter::default()
            },
        )
        .unwrap();
        assert!(!bounded.truncated);

        let concise = serde_json::to_value(&result).unwrap();
        let concise_projection = crate::structural_output::project_structural_result(
            "structural.node",
            &concise,
            &context.structural_freshness,
            &crate::structural_output::StructuralProjectionRequest::default(),
        )
        .unwrap();
        assert!(
            concise_projection.result["dependencies"][0]
                .get("evidence")
                .is_none()
        );
        let evidence_projection = crate::structural_output::project_structural_result(
            "structural.node",
            &concise,
            &context.structural_freshness,
            &crate::structural_output::StructuralProjectionRequest {
                detail: crate::structural_output::StructuralDetail::Evidence,
                ..crate::structural_output::StructuralProjectionRequest::default()
            },
        )
        .unwrap();
        assert_eq!(
            evidence_projection.result["dependencies"][0]["evidence"][0]["record_id"],
            "dep:a-b:Bar"
        );
        let compact = serde_json::to_value(
            node(
                &context,
                "a",
                &RobotFilter {
                    compact: true,
                    ..RobotFilter::default()
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(concise, compact);
    }

    #[test]
    fn node_marks_missing_relationship_discriminators_without_redundant_counts() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"name\":\"a.rs\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"b\",\"kind\":\"file\",\"name\":\"b.rs\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"b.rs\"}}\n",
                "{\"record_type\":\"dependency\",\"id\":\"dep:one\",\"source\":\"a\",\"target\":\"b\",\"kind\":\"import\"}\n",
                "{\"record_type\":\"dependency\",\"id\":\"dep:two\",\"source\":\"a\",\"target\":\"b\",\"kind\":\"import\"}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let result = node(&context, "a", &RobotFilter::default()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].references.is_empty());
        assert_eq!(result.dependencies[0].undiscriminated_count, 2);
        let output = serde_json::to_value(result).unwrap();
        assert!(output["dependencies"][0].get("record_count").is_none());
        assert_eq!(output["dependencies"][0]["undiscriminated_count"], 2);
    }

    #[test]
    fn weak_component_metric_defines_isolates_loops_parallel_edges_and_boundaries() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"test-a\",\"kind\":\"file\",\"name\":\"a_test.py\",\"tags\":[\"test\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"tests/a_test.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"test-b\",\"kind\":\"file\",\"name\":\"b_test.py\",\"tags\":[\"test\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"tests/b_test.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"test-c\",\"kind\":\"file\",\"name\":\"c_test.py\",\"tags\":[\"test\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"tests/c_test.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"test-d\",\"kind\":\"file\",\"name\":\"d_test.py\",\"tags\":[\"test\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"tests/d_test.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"prod\",\"kind\":\"file\",\"name\":\"prod.py\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"src/prod.py\"}}\n",
                "{\"record_type\":\"dependency\",\"id\":\"parallel-a\",\"source\":\"test-a\",\"target\":\"test-b\",\"kind\":\"import\"}\n",
                "{\"record_type\":\"dependency\",\"id\":\"parallel-b\",\"source\":\"test-a\",\"target\":\"test-b\",\"kind\":\"call\"}\n",
                "{\"record_type\":\"dependency\",\"id\":\"self\",\"source\":\"test-c\",\"target\":\"test-c\",\"kind\":\"call\"}\n",
                "{\"record_type\":\"dependency\",\"id\":\"boundary\",\"source\":\"test-d\",\"target\":\"prod\",\"kind\":\"import\"}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let overview = summary(
            &context,
            &RobotFilter {
                scope: "tests".into(),
                ..RobotFilter::default()
            },
        );

        assert_eq!(overview.total_nodes, 4);
        assert_eq!(overview.boundary_edges, 1);
        assert_eq!(overview.weakly_connected_components, 3);
        assert_eq!(overview.components, overview.weakly_connected_components);
        let target = overview
            .hotspots
            .iter()
            .find(|entry| entry.id == "test-b")
            .unwrap();
        assert_eq!(
            (target.incoming_edges, target.unique_dependent_nodes),
            (2, 1)
        );
        assert_eq!(target.score_basis, "incoming_edges + outgoing_edges");
        let source = node(&context, "test-a", &RobotFilter::default()).unwrap();
        assert_eq!(
            (source.outgoing_edges, source.unique_dependency_nodes),
            (2, 1)
        );
    }

    #[test]
    fn python_packaging_entrypoints_cover_src_layout_multiple_and_unresolved_targets() {
        let overview = summary(
            &python_fixture_context("src-layout"),
            &RobotFilter::default(),
        );

        assert_eq!(
            overview.packaging_entrypoints_status, "populated",
            "{:?}",
            overview.packaging_entrypoint_diagnostics
        );
        assert_eq!(overview.packaging_entrypoints.len(), 6);
        assert_eq!(overview.packaging_entrypoints[0].name, "alpha");
        assert_eq!(
            overview.packaging_entrypoints[0].target_path.as_deref(),
            Some("src/sample/cli.py")
        );
        assert_eq!(
            overview.packaging_entrypoints[0].resolution_status,
            "resolved"
        );
        assert_eq!(overview.packaging_entrypoints[1].name, "broken");
        assert_eq!(
            overview.packaging_entrypoints[1].resolution_status,
            "unresolved"
        );
        assert_eq!(overview.packaging_entrypoints[2].name, "hhplab");
        assert_eq!(
            overview.packaging_entrypoints[2].declared_target,
            "hhplab.cli.main:app"
        );
        assert_eq!(
            overview.packaging_entrypoints[2].resolution_status,
            "resolved"
        );
        assert_eq!(overview.packaging_entrypoints[3].name, "missing");
        assert_eq!(
            overview.packaging_entrypoints[3].resolution_status,
            "unresolved"
        );
        assert_eq!(overview.packaging_entrypoints[5].group, "sample.plugins");
        assert_eq!(overview.packaging_entrypoints[5].name, "plugin");
        assert_eq!(overview.packaging_entrypoint_diagnostics.len(), 2);
    }

    #[test]
    fn python_packaging_entrypoints_cover_root_layout() {
        let overview = summary(
            &python_fixture_context("root-layout"),
            &RobotFilter::default(),
        );

        assert_eq!(
            overview.packaging_entrypoints_status, "populated",
            "{:?}",
            overview.packaging_entrypoint_diagnostics
        );
        assert_eq!(overview.packaging_entrypoints.len(), 1);
        let desktop = &overview.packaging_entrypoints[0];
        assert_eq!(desktop.group, "gui_scripts");
        assert_eq!(desktop.name, "desktop");
        assert_eq!(desktop.target_path.as_deref(), Some("root_app.py"));
        assert_eq!(desktop.resolution_status, "resolved");
    }

    #[test]
    fn python_packaging_entrypoint_capability_distinguishes_empty_and_unsupported() {
        let repo = tempfile::tempdir().expect("repo");
        fs::write(repo.path().join("app.py"), "VALUE = 1\n").expect("Python source");
        let output = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["python".into()]),
            },
            &default_extractors(),
            &mut Registry::new(),
        )
        .expect("generate Python scaffold");
        let artifact = tempfile::NamedTempFile::new().expect("artifact");
        fs::write(
            artifact.path(),
            output.to_jsonl().expect("serialize scaffold"),
        )
        .expect("write scaffold");
        let mut context = DatasetContext::load(Some(artifact.path()), repo.path()).expect("load");
        context.repository_root = Some(repo.path().to_owned());
        let supported = summary(&context, &RobotFilter::default());
        assert_eq!(supported.packaging_entrypoints_status, "supported_empty");
        assert!(supported.packaging_entrypoints.is_empty());

        fs::write(repo.path().join("pyproject.toml"), "[project.scripts\n")
            .expect("malformed manifest");
        let malformed = summary(&context, &RobotFilter::default());
        assert_eq!(malformed.packaging_entrypoints_status, "unresolved");
        assert!(malformed.packaging_entrypoints.is_empty());
        assert_eq!(malformed.packaging_entrypoint_diagnostics.len(), 1);

        let unsupported = summary(
            &DatasetContext::load(
                Some(
                    &Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../testdata/ccsm/minimal.jsonl"),
                ),
                Path::new(env!("CARGO_MANIFEST_DIR")),
            )
            .expect("minimal fixture"),
            &RobotFilter::default(),
        );
        assert_eq!(unsupported.packaging_entrypoints_status, "unsupported");
        assert!(unsupported.packaging_entrypoints.is_empty());
    }

    #[test]
    fn semantic_tags_merge_search_filter_and_report_inheritance_provenance() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"pkg\",\"kind\":\"package\",\"name\":\"pkg\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"src\",\"repo_relative_path\":\"src\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file\",\"kind\":\"file\",\"name\":\"lib.rs\",\"language\":\"rust\",\"tags\":[\"generated\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\"}}\n",
                "{\"record_type\":\"containment\",\"id\":\"contains\",\"parent\":\"pkg\",\"child\":\"file\",\"is_primary\":true}\n",
            ),
        )
        .unwrap();
        fs::write(
            root.path().join("elements.annotations.jsonl"),
            "{\"id\":\"file\",\"tags\":[\"capability:reconciliation\",\"role:public_entrypoint\"]}\n",
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let file = node(&context, "file", &RobotFilter::default()).unwrap();
        assert_eq!(
            file.tags,
            [
                "generated",
                "capability:reconciliation",
                "role:public_entrypoint"
            ]
        );
        assert_eq!(file.annotation_provenance["direct_fields"][0], "tags");
        let package = node(&context, "pkg", &RobotFilter::default()).unwrap();
        assert_eq!(
            package.tags,
            ["capability:reconciliation", "role:public_entrypoint"]
        );
        assert_eq!(
            package.annotation_provenance["inherited_fields"]["tags"][0],
            "file"
        );
        assert_eq!(
            search(&context, "reconciliation", &RobotFilter::default()).results[0].match_field,
            "tags"
        );
        assert_eq!(
            filtered_ids(
                &context,
                &RobotFilter {
                    tags: vec!["capability:reconciliation".into()],
                    ..RobotFilter::default()
                }
            ),
            BTreeSet::from(["file".into(), "pkg".into()])
        );
    }

    fn hierarchy_fixture(crate_count: usize) -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        let mut records = String::new();
        for package_index in 0..3 {
            writeln!(
                records,
                r#"{{"record_type":"element","id":"pkg-{package_index}","kind":"package","name":"pkg-{package_index}","language":"rust","semantic_locator":{{"kind":"package","language":"rust","package_path":"crates/pkg-{package_index}"}}}}"#
            )
            .unwrap();
        }
        for crate_index in 0..crate_count {
            writeln!(
                records,
                r#"{{"record_type":"element","id":"target-{crate_index}","kind":"crate_target","name":"target-{crate_index}","language":"rust","semantic_locator":{{"kind":"crate_target","language":"rust","package_path":"crates/pkg-0","target_kind":"lib","target_name":"target-{crate_index}"}}}}"#
            )
            .unwrap();
            writeln!(
                records,
                r#"{{"record_type":"containment","id":"pkg-target-{crate_index}","parent":"pkg-0","child":"target-{crate_index}","containment_type":"crate_target","is_primary":true}}"#
            )
            .unwrap();
        }
        records.push_str(concat!(
            "{\"record_type\":\"element\",\"id\":\"module-root\",\"kind\":\"module\",\"name\":\"crate\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"module\",\"language\":\"rust\",\"package_path\":\"crates/pkg-0\",\"target_kind\":\"lib\",\"target_name\":\"target-0\",\"module_path\":\"crate\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"target-module\",\"parent\":\"target-0\",\"child\":\"module-root\",\"containment_type\":\"module\",\"is_primary\":true}\n",
            "{\"record_type\":\"element\",\"id\":\"file-lib\",\"kind\":\"file\",\"name\":\"lib.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/pkg-0/src/lib.rs\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"package-file\",\"parent\":\"pkg-0\",\"child\":\"file-lib\",\"containment_type\":\"file\",\"is_primary\":true}\n",
            "{\"record_type\":\"containment\",\"id\":\"module-file\",\"parent\":\"module-root\",\"child\":\"file-lib\",\"containment_type\":\"module_file\",\"is_primary\":false}\n",
            "{\"record_type\":\"element\",\"id\":\"function-run\",\"kind\":\"function\",\"name\":\"run\",\"language\":\"rust\",\"structural_level\":\"declaration\",\"semantic_locator\":{\"kind\":\"function\",\"language\":\"rust\",\"repo_relative_path\":\"crates/pkg-0/src/lib.rs\",\"qualified_name\":\"run\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"file-function\",\"parent\":\"file-lib\",\"child\":\"function-run\",\"containment_type\":\"declaration\",\"is_primary\":true}\n",
            "{\"record_type\":\"element\",\"id\":\"field-state\",\"kind\":\"field\",\"name\":\"state\",\"language\":\"rust\",\"structural_level\":\"member\",\"semantic_locator\":{\"kind\":\"field\",\"language\":\"rust\",\"repo_relative_path\":\"crates/pkg-0/src/lib.rs\",\"qualified_name\":\"run.state\",\"receiver_type\":\"run\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"function-field\",\"parent\":\"function-run\",\"child\":\"field-state\",\"containment_type\":\"member\",\"is_primary\":true}\n"
        ));
        records.push_str(concat!(
            "{\"record_type\":\"element\",\"id\":\"file-test\",\"kind\":\"file\",\"name\":\"feature_test.rs\",\"language\":\"rust\",\"tags\":[\"test\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/pkg-1/tests/feature_test.rs\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"pkg1-test\",\"parent\":\"pkg-1\",\"child\":\"file-test\",\"containment_type\":\"file\",\"is_primary\":true}\n",
            "{\"record_type\":\"element\",\"id\":\"file-generated\",\"kind\":\"file\",\"name\":\"generated.rs\",\"language\":\"rust\",\"origin\":\"generated\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/pkg-1/src/generated.rs\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"pkg1-generated\",\"parent\":\"pkg-1\",\"child\":\"file-generated\",\"containment_type\":\"file\",\"is_primary\":true}\n",
            "{\"record_type\":\"element\",\"id\":\"file-go\",\"kind\":\"file\",\"name\":\"helper.go\",\"language\":\"go\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"go\",\"repo_relative_path\":\"crates/pkg-1/helper.go\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"pkg1-go\",\"parent\":\"pkg-1\",\"child\":\"file-go\",\"containment_type\":\"file\",\"is_primary\":true}\n"
        ));
        fs::write(root.path().join("data.jsonl"), records).unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        (root, context)
    }

    fn directory_hierarchy_fixture() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"repo\",\"semantic_locator\":{\"kind\":\"codebase\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"dir-src\",\"kind\":\"directory\",\"name\":\"src\",\"language\":\"\",\"structural_level\":\"directory\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"src\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"dir-app\",\"kind\":\"directory\",\"name\":\"app\",\"language\":\"\",\"structural_level\":\"directory\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"src/app\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"pkg-app\",\"kind\":\"package\",\"name\":\"app\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"src/app\",\"repo_relative_path\":\"src/app\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"dir-app-src\",\"kind\":\"directory\",\"name\":\"src\",\"language\":\"\",\"structural_level\":\"directory\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"src/app/src\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file-manifest\",\"kind\":\"file\",\"name\":\"Cargo.toml\",\"language\":\"toml\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"toml\",\"repo_relative_path\":\"src/app/Cargo.toml\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file-lib\",\"kind\":\"file\",\"name\":\"lib.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/app/src/lib.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"target-app\",\"kind\":\"crate_target\",\"name\":\"app\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"crate_target\",\"language\":\"rust\",\"package_path\":\"src/app\",\"target_kind\":\"lib\",\"target_name\":\"app\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"function-run\",\"kind\":\"function\",\"name\":\"run\",\"language\":\"rust\",\"structural_level\":\"declaration\",\"semantic_locator\":{\"kind\":\"function\",\"language\":\"rust\",\"repo_relative_path\":\"src/app/src/lib.rs\",\"qualified_name\":\"run\"}}\n",
                "{\"record_type\":\"containment\",\"id\":\"repo-src\",\"parent\":\"repo\",\"child\":\"dir-src\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"src-app\",\"parent\":\"dir-src\",\"child\":\"dir-app\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"app-package\",\"parent\":\"dir-app\",\"child\":\"pkg-app\",\"containment_type\":\"package\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"package-src\",\"parent\":\"pkg-app\",\"child\":\"dir-app-src\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"package-manifest\",\"parent\":\"pkg-app\",\"child\":\"file-manifest\",\"containment_type\":\"file\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"src-lib\",\"parent\":\"dir-app-src\",\"child\":\"file-lib\",\"containment_type\":\"file\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"package-target\",\"parent\":\"pkg-app\",\"child\":\"target-app\",\"containment_type\":\"crate_target\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"file-function\",\"parent\":\"file-lib\",\"child\":\"function-run\",\"containment_type\":\"declaration\",\"is_primary\":true}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        (root, context)
    }

    fn assert_canonical_codebase_root(
        context: &DatasetContext,
        filter: &RobotFilter,
        revision: u64,
        expected_child: &str,
    ) {
        let roots = hierarchy(context, filter, None, revision, None, Some(20)).unwrap();
        assert_eq!(roots.items.len(), 1);
        assert_eq!(roots.items[0].id, "repo");
        assert_eq!(roots.items[0].total_children, 1);
        let children = hierarchy(context, filter, Some("repo"), revision, None, Some(20)).unwrap();
        assert_eq!(children.items.len(), 1);
        assert_eq!(children.items[0].id, expected_child);
    }

    #[test]
    fn directory_hierarchy_uses_primary_source_containment_and_search_parents() {
        let (_root, context) = directory_hierarchy_fixture();
        let overview = summary(&context, &RobotFilter::default());
        assert_eq!(overview.node_kinds["directory"], 3);
        assert_eq!(overview.packages.len(), 1);
        assert_eq!(overview.packages[0].id, "pkg-app");
        assert_eq!(overview.packages[0].file_count, 2);
        assert_eq!(overview.packages[0].production_files, 2);
        assert_canonical_codebase_root(&context, &RobotFilter::default(), 13, "dir-src");

        let src = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("dir-src"),
            13,
            None,
            Some(20),
        )
        .unwrap();
        assert_eq!(src.items[0].id, "dir-app");
        assert_eq!(src.items[0].kind, "directory");
        let package_root = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("dir-app"),
            13,
            None,
            Some(20),
        )
        .unwrap();
        assert_eq!(package_root.items[0].id, "pkg-app");
        let package = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("pkg-app"),
            13,
            None,
            Some(20),
        )
        .unwrap();
        assert_eq!(
            package
                .items
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            ["file-manifest", "dir-app-src"]
        );
        assert!(package.items.iter().all(|item| item.id != "target-app"));

        let directory = node(&context, "src", &RobotFilter::default()).unwrap();
        assert_eq!(directory.id, "dir-src");
        assert_eq!(directory.kind, "directory");
        assert!(directory.language.is_empty());
        assert_eq!(directory.primary_parent_id, "repo");
        assert_eq!(directory.total_children, 1);
        let package_path_directory = node(&context, "src/app", &RobotFilter::default()).unwrap();
        assert_eq!(package_path_directory.id, "dir-app");
        assert_eq!(package_path_directory.kind, "directory");
        let source_file = node(&context, "src/app/src/lib.rs", &RobotFilter::default()).unwrap();
        assert_eq!(source_file.id, "file-lib");
        assert_eq!(source_file.kind, "file");
        let bounded = node(
            &context,
            "dir-src",
            &RobotFilter {
                limit: Some(0),
                ..RobotFilter::default()
            },
        )
        .unwrap();
        assert!(bounded.children.is_empty());
        assert_eq!(bounded.total_children, 1);
        assert!(bounded.truncated);

        let result = search(&context, "src/app/src", &RobotFilter::default());
        let nested = result
            .results
            .iter()
            .find(|item| item.id == "dir-app-src")
            .unwrap();
        assert_eq!(nested.kind, "directory");
        assert_eq!(nested.primary_parent_id, "pkg-app");

        let declarations = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("file-lib"),
            13,
            None,
            Some(20),
        )
        .unwrap();
        assert_eq!(declarations.items[0].id, "function-run");
    }

    #[test]
    fn package_summary_rolls_up_scoped_loc_and_projects_nested_packages() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"repo\",\"semantic_locator\":{\"kind\":\"codebase\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"dir-root\",\"kind\":\"directory\",\"name\":\"hhplab\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"hhplab\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"pkg-root\",\"kind\":\"package\",\"name\":\"hhplab\",\"language\":\"python\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"python\",\"package_path\":\"hhplab\",\"repo_relative_path\":\"hhplab\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file-root\",\"kind\":\"file\",\"name\":\"__init__.py\",\"language\":\"python\",\"loc\":5,\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"hhplab/__init__.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"dir-acs\",\"kind\":\"directory\",\"name\":\"acs\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"hhplab/acs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"pkg-acs\",\"kind\":\"package\",\"name\":\"acs\",\"language\":\"python\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"python\",\"package_path\":\"hhplab/acs\",\"repo_relative_path\":\"hhplab/acs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file-acs\",\"kind\":\"file\",\"name\":\"core.py\",\"language\":\"python\",\"loc\":8,\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"hhplab/acs/core.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file-test\",\"kind\":\"file\",\"name\":\"test_core.py\",\"language\":\"python\",\"loc\":3,\"tags\":[\"test\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"hhplab/acs/test_core.py\"}}\n",
                "{\"record_type\":\"containment\",\"id\":\"c1\",\"parent\":\"repo\",\"child\":\"dir-root\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"c2\",\"parent\":\"dir-root\",\"child\":\"pkg-root\",\"containment_type\":\"package\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"c3\",\"parent\":\"pkg-root\",\"child\":\"file-root\",\"containment_type\":\"file\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"c4\",\"parent\":\"pkg-root\",\"child\":\"dir-acs\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"c5\",\"parent\":\"dir-acs\",\"child\":\"pkg-acs\",\"containment_type\":\"package\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"c6\",\"parent\":\"pkg-acs\",\"child\":\"file-acs\",\"containment_type\":\"file\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"c7\",\"parent\":\"pkg-acs\",\"child\":\"file-test\",\"containment_type\":\"file\",\"is_primary\":true}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();

        let overview = summary(&context, &RobotFilter::default());
        let parent = overview
            .packages
            .iter()
            .find(|item| item.id == "pkg-root")
            .unwrap();
        assert_eq!((parent.file_count, parent.direct_loc), (1, 5));
        assert_eq!((parent.recursive_file_count, parent.loc), (3, 16));
        let parent_hierarchy = overview
            .hierarchy
            .iter()
            .find(|item| item.id == "pkg-root")
            .unwrap();
        assert_eq!(parent_hierarchy.total_children, 1);
        assert_eq!(
            parent_hierarchy.children.as_ref().unwrap()[0]["id"],
            "pkg-acs"
        );

        let production = summary(
            &context,
            &RobotFilter {
                is_test: Some(false),
                ..RobotFilter::default()
            },
        );
        let parent = production
            .packages
            .iter()
            .find(|item| item.id == "pkg-root")
            .unwrap();
        assert_eq!((parent.recursive_file_count, parent.loc), (2, 13));
        assert_eq!(
            node(&context, "pkg-root", &RobotFilter::default())
                .unwrap()
                .facts
                .loc,
            16
        );
    }

    #[test]
    fn package_paths_supply_hierarchy_and_recursive_loc_without_package_containments() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"pkg-root\",\"kind\":\"package\",\"name\":\"hhplab\",\"language\":\"python\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"python\",\"package_path\":\"hhplab\",\"repo_relative_path\":\"hhplab\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"pkg-cli\",\"kind\":\"package\",\"name\":\"cli\",\"language\":\"python\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"python\",\"package_path\":\"hhplab/cli\",\"repo_relative_path\":\"hhplab/cli\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"pkg-ingest\",\"kind\":\"package\",\"name\":\"ingest\",\"language\":\"python\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"python\",\"package_path\":\"hhplab/cli/ingest\",\"repo_relative_path\":\"hhplab/cli/ingest\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file-root\",\"kind\":\"file\",\"name\":\"paths.py\",\"language\":\"python\",\"loc\":5,\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"hhplab/paths.py\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file-ingest\",\"kind\":\"file\",\"name\":\"acs.py\",\"language\":\"python\",\"loc\":8,\"semantic_locator\":{\"kind\":\"file\",\"language\":\"python\",\"repo_relative_path\":\"hhplab/cli/ingest/acs.py\"}}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let overview = summary(&context, &RobotFilter::default());
        let root_package = overview
            .packages
            .iter()
            .find(|item| item.id == "pkg-root")
            .unwrap();
        assert_eq!(
            (root_package.file_count, root_package.recursive_file_count),
            (1, 2)
        );
        assert_eq!(
            (root_package.direct_loc, root_package.recursive_loc),
            (5, 13)
        );
        let root_hierarchy = overview
            .hierarchy
            .iter()
            .find(|item| item.id == "pkg-root")
            .unwrap();
        assert_eq!(root_hierarchy.total_children, 1);
        assert_eq!(
            root_hierarchy.children.as_ref().unwrap()[0]["id"],
            "pkg-cli"
        );
        let cli_hierarchy = overview
            .hierarchy
            .iter()
            .find(|item| item.id == "pkg-cli")
            .unwrap();
        assert_eq!(
            cli_hierarchy.children.as_ref().unwrap()[0]["id"],
            "pkg-ingest"
        );
    }

    #[test]
    fn directory_hierarchy_keeps_bounds_and_filtered_source_ancestors() {
        let (_root, context) = directory_hierarchy_fixture();
        let filter = RobotFilter {
            path_prefix: "src/app/src/lib.rs".into(),
            ..RobotFilter::default()
        };
        assert_canonical_codebase_root(&context, &filter, 21, "dir-src");
        let app = hierarchy(&context, &filter, Some("dir-app"), 21, None, Some(1)).unwrap();
        assert_eq!(app.items[0].id, "pkg-app");
        let package = hierarchy(&context, &filter, Some("pkg-app"), 21, None, Some(1)).unwrap();
        assert_eq!(package.items[0].id, "dir-app-src");
        let leaf = hierarchy(&context, &filter, Some("dir-app-src"), 21, None, Some(1)).unwrap();
        assert_eq!(leaf.items[0].id, "file-lib");
    }

    #[test]
    fn large_deep_directory_hierarchy_has_stable_bounded_continuations() {
        let root = tempfile::tempdir().unwrap();
        let mut records = String::from(
            "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"repo\",\"semantic_locator\":{\"kind\":\"codebase\"}}\n",
        );
        for index in 0..205 {
            writeln!(
                records,
                r#"{{"record_type":"element","id":"root-{index:03}","kind":"directory","name":"d{index:03}","structural_level":"directory","semantic_locator":{{"kind":"directory","repo_relative_path":"d{index:03}"}}}}"#
            )
            .unwrap();
            writeln!(
                records,
                r#"{{"record_type":"containment","id":"repo-root-{index:03}","parent":"repo","child":"root-{index:03}","containment_type":"physical","is_primary":true}}"#
            )
            .unwrap();
        }
        records.push_str(
            "{\"record_type\":\"element\",\"id\":\"deep-root\",\"kind\":\"directory\",\"name\":\"deep\",\"structural_level\":\"directory\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"deep\"}}\n",
        );
        records.push_str(
            "{\"record_type\":\"containment\",\"id\":\"repo-deep\",\"parent\":\"repo\",\"child\":\"deep-root\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
        );
        let mut parent = "deep-root".to_owned();
        let mut path = "deep".to_owned();
        for depth in 0..64 {
            write!(path, "/d{depth:02}").unwrap();
            let id = format!("deep-{depth:02}");
            writeln!(
                records,
                r#"{{"record_type":"element","id":"{id}","kind":"directory","name":"d{depth:02}","structural_level":"directory","semantic_locator":{{"kind":"directory","repo_relative_path":"{path}"}}}}"#
            )
            .unwrap();
            writeln!(
                records,
                r#"{{"record_type":"containment","id":"{parent}-{id}","parent":"{parent}","child":"{id}","containment_type":"physical","is_primary":true}}"#
            )
            .unwrap();
            parent = id;
        }
        fs::write(root.path().join("data.jsonl"), records).unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();

        let first = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("repo"),
            34,
            None,
            Some(usize::MAX),
        )
        .unwrap();
        assert_eq!(first.items.len(), MAX_HIERARCHY_PAGE_SIZE);
        assert!(first.truncated);
        assert_eq!(
            first.next_page_token.as_deref(),
            Some("hierarchy-v2:34:7265706f:200")
        );
        let second = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("repo"),
            34,
            first.next_page_token.as_deref(),
            Some(usize::MAX),
        )
        .unwrap();
        assert_eq!(second.items.len(), 6);
        assert!(!second.truncated);
        let retry = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("repo"),
            34,
            first.next_page_token.as_deref(),
            Some(usize::MAX),
        )
        .unwrap();
        assert_eq!(retry, second);
        assert!(
            first
                .items
                .iter()
                .all(|item| second.items.iter().all(|next| next.id != item.id))
        );

        let deepest = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("deep-62"),
            34,
            None,
            Some(1),
        )
        .unwrap();
        assert_eq!(deepest.items[0].id, "deep-63");
        assert_eq!(deepest.items[0].total_children, 0);
    }

    #[test]
    fn viewer_hierarchy_returns_only_direct_children_with_counts() {
        let (_root, context) = hierarchy_fixture(3);
        let page = hierarchy(&context, &RobotFilter::default(), None, 7, None, Some(10)).unwrap();
        let package = &page.items[0];
        assert_eq!(package.kind, "package");
        assert_eq!(package.total_children, 3);
        assert!(package.children.is_empty());
        assert!(package.children_truncated);
        let children = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("pkg-0"),
            7,
            None,
            Some(10),
        )
        .unwrap();
        assert_eq!(children.items.len(), 3);
        assert!(
            children
                .items
                .iter()
                .all(|item| item.kind == "crate_target")
        );
        let target = children
            .items
            .iter()
            .find(|item| item.id == "target-0")
            .unwrap();
        assert_eq!(target.total_children, 1);
        assert!(target.children.is_empty());
        assert!(target.children_truncated);
        let modules = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("target-0"),
            7,
            None,
            None,
        )
        .unwrap();
        assert_eq!(modules.items[0].id, "module-root");
        assert_eq!(modules.items[0].total_children, 1);
        let files = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("module-root"),
            7,
            None,
            None,
        )
        .unwrap();
        assert_eq!(files.items[0].kind, "file");
        let declarations = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("file-lib"),
            7,
            None,
            None,
        )
        .unwrap();
        assert_eq!(declarations.items[0].kind, "function");
        let members = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("function-run"),
            7,
            None,
            None,
        )
        .unwrap();
        assert_eq!(members.items[0].kind, "field");
    }

    #[test]
    fn declaration_locators_resolve_presentation_and_qualified_forms() {
        let (_root, context) = hierarchy_fixture(1);
        assert_eq!(
            resolve_path(&context, "crates/pkg-0/src/lib.rs#state")
                .unwrap()
                .common
                .id,
            "field-state"
        );
        assert_eq!(
            resolve_path(&context, "symbol:crates/pkg-0/src/lib.rs#run.state")
                .unwrap()
                .common
                .id,
            "field-state"
        );
    }

    #[test]
    fn presentation_declaration_locator_reports_ambiguity() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
			root.path().join("data.jsonl"),
			concat!(
				"{\"record_type\":\"element\",\"id\":\"one\",\"kind\":\"method\",\"name\":\"run\",\"language\":\"rust\",\"structural_level\":\"member\",\"semantic_locator\":{\"kind\":\"method\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\",\"qualified_name\":\"First.run\",\"receiver_type\":\"First\"}}\n",
				"{\"record_type\":\"element\",\"id\":\"two\",\"kind\":\"method\",\"name\":\"run\",\"language\":\"rust\",\"structural_level\":\"member\",\"semantic_locator\":{\"kind\":\"method\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\",\"qualified_name\":\"Second.run\",\"receiver_type\":\"Second\"}}\n"
			),
		)
		.unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let error = resolve_path(&context, "src/lib.rs#run").unwrap_err();
        match error {
            LookupError::Ambiguous { candidates, .. } => assert_eq!(candidates, ["one", "two"]),
            missing @ LookupError::NotFound { .. } => {
                panic!("unexpected lookup result: {missing:?}")
            }
        }
        assert_eq!(
            resolve_path(&context, "symbol:src/lib.rs#First.run")
                .unwrap()
                .common
                .id,
            "one"
        );
    }

    #[test]
    fn node_ambiguity_details_are_bounded_and_structured() {
        let root = tempfile::tempdir().unwrap();
        let mut records = String::new();
        for index in 0..25 {
            writeln!(
                records,
                r#"{{"record_type":"element","id":"file-{index:02}","kind":"file","name":"duplicate-{index:02}.rs","language":"rust","semantic_locator":{{"kind":"file","language":"rust","repo_relative_path":"src/duplicate.rs"}}}}"#
            )
            .unwrap();
        }
        fs::write(root.path().join("data.jsonl"), records).unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let error = node(&context, "src/duplicate.rs", &RobotFilter::default()).unwrap_err();

        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(error.details["lookup"], "path");
        assert_eq!(error.details["candidate_count"], "25");
        assert_eq!(error.details["candidates_truncated"], "true");
        assert!(error.message.contains("showing 20 of 25 candidates"));
        assert!(!error.message.contains("file-24"));
        let candidates: Vec<serde_json::Value> =
            serde_json::from_str(&error.details["candidates"]).unwrap();
        assert_eq!(candidates.len(), MAX_LOOKUP_AMBIGUITY_CANDIDATES);
        assert_eq!(candidates[0]["id"], "file-00");
        assert_eq!(candidates[0]["kind"], "file");
        assert_eq!(candidates[0]["path"], "src/duplicate.rs");
    }

    #[test]
    fn viewer_hierarchy_paginates_roots_and_rejects_bad_tokens() {
        let (_root, context) = hierarchy_fixture(1);
        let first = hierarchy(&context, &RobotFilter::default(), None, 3, None, Some(2)).unwrap();
        assert_eq!(first.items.len(), 2);
        assert!(first.truncated);
        assert_eq!(first.next_page_token.as_deref(), Some("hierarchy-v2:3:-:2"));
        let second = hierarchy(
            &context,
            &RobotFilter::default(),
            None,
            3,
            first.next_page_token.as_deref(),
            Some(2),
        )
        .unwrap();
        assert_eq!(second.items.len(), 1);
        assert!(!second.truncated);
        assert!(second.next_page_token.is_none());
        let error = hierarchy(
            &context,
            &RobotFilter::default(),
            None,
            3,
            Some("not-a-token"),
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        let stale = hierarchy(
            &context,
            &RobotFilter::default(),
            None,
            4,
            first.next_page_token.as_deref(),
            None,
        )
        .unwrap_err();
        assert_eq!(stale.kind, ErrorKind::InvalidInput);
        let wrong_parent = hierarchy(
            &context,
            &RobotFilter::default(),
            Some("pkg-0"),
            3,
            first.next_page_token.as_deref(),
            None,
        )
        .unwrap_err();
        assert_eq!(wrong_parent.kind, ErrorKind::InvalidInput);
    }

    fn assert_filtered_pkg1_child(context: &DatasetContext, filter: &RobotFilter, expected: &str) {
        let roots = hierarchy(context, filter, None, 11, None, Some(20)).unwrap();
        assert!(roots.items.iter().any(|item| item.id == "pkg-1"));
        let children = hierarchy(context, filter, Some("pkg-1"), 11, None, Some(20)).unwrap();
        assert_eq!(
            children
                .items
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            vec![expected]
        );
    }

    #[test]
    fn hierarchy_filters_keep_ancestors_without_leaking_leaf_siblings() {
        let (_root, context) = hierarchy_fixture(1);
        assert_filtered_pkg1_child(
            &context,
            &RobotFilter {
                is_test: Some(true),
                ..RobotFilter::default()
            },
            "file-test",
        );
        assert_filtered_pkg1_child(
            &context,
            &RobotFilter {
                is_generated: Some(true),
                ..RobotFilter::default()
            },
            "file-generated",
        );
        assert_filtered_pkg1_child(
            &context,
            &RobotFilter {
                path_prefix: "crates/pkg-1/src/generated.rs".into(),
                ..RobotFilter::default()
            },
            "file-generated",
        );
        assert_filtered_pkg1_child(
            &context,
            &RobotFilter {
                language: "go".into(),
                ..RobotFilter::default()
            },
            "file-go",
        );
    }

    #[test]
    fn search_stops_at_cooperative_cancellation_checkpoint() {
        let (_root, context) = hierarchy_fixture(1);
        let mut checkpoints = 0;
        let result = search_cancellable(&context, "", &RobotFilter::default(), || {
            checkpoints += 1;
            checkpoints >= 2
        });
        assert!(result.is_none());
        assert!(checkpoints >= 2);
    }

    #[cfg(unix)]
    #[test]
    fn indexed_search_pages_match_canonical_results_and_fall_back_for_enrichment() {
        let (_root, context) = indexed_search_fixture();
        assert!(
            context
                .selected_structural_cache()
                .expect("selected cache probe")
                .is_some(),
            "fixture cache did not match scaffold"
        );
        let filter = RobotFilter {
            scope: "all".into(),
            ..RobotFilter::default()
        };
        assert!(context.overlay.annotated_ids().is_empty());
        assert!(!context.annotation_path.is_file());
        let canonical = search(&context, "needle", &filter);
        let omitted_scope = indexed_search_page(&context, "needle", &RobotFilter::default(), 0, 2)
            .expect("omitted-scope indexed page")
            .expect("the session default scope must use the eligible index");
        assert_eq!(omitted_scope.total_matches, canonical.total_matches);
        assert_eq!(
            serde_json::to_value(&omitted_scope.results).unwrap(),
            serde_json::to_value(&canonical.results[..2]).unwrap()
        );
        let mut paged_results = Vec::new();
        let mut offset = 0_u64;
        let mut page_count = 0;
        loop {
            let page = indexed_search_page(&context, "needle", &filter, offset, 2)
                .expect("indexed page")
                .expect("eligible cache route");
            assert_eq!(page.total_matches, canonical.total_matches);
            assert!(page.results.len() <= 2);
            paged_results.extend(
                page.results
                    .into_iter()
                    .map(|result| serde_json::to_value(result).expect("search result JSON")),
            );
            page_count += 1;
            if paged_results.len() >= canonical.total_matches {
                break;
            }
            offset = paged_results.len() as u64;
        }
        assert_eq!(page_count, 4);
        assert_eq!(
            paged_results,
            canonical
                .results
                .iter()
                .map(|result| serde_json::to_value(result).expect("search result JSON"))
                .collect::<Vec<_>>()
        );

        let filtered = RobotFilter {
            scope: "all".into(),
            language: "rust".into(),
            ..RobotFilter::default()
        };
        assert!(
            indexed_search_page(&context, "needle", &filtered, 0, 2)
                .expect("indexed filter probe")
                .is_none()
        );
        fs::write(&context.annotation_path, "{}\n").expect("annotation sidecar");
        assert!(
            indexed_search_page(&context, "needle", &filter, 0, 2)
                .expect("indexed annotation probe")
                .is_none()
        );
    }

    #[test]
    fn registered_abbreviations_select_nodes_but_stale_and_unregistered_ids_do_not() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        let mut registry = Registry::new();
        let current_locator = Locator {
            kind: Some(Kind::File),
            language: "rust".into(),
            repo_relative_path: "src/lib.rs".into(),
            ..Locator::default()
        };
        let current_id = registry
            .resolve(Kind::File, current_locator.clone(), "sha:current")
            .unwrap()
            .0
            .id
            .clone();
        let (moved, _) = registry
            .resolve(
                Kind::File,
                Locator {
                    repo_relative_path: "src/moved.rs".into(),
                    ..current_locator
                },
                "sha:current",
            )
            .unwrap();
        assert_eq!(moved.id, current_id);
        let stale_id = registry
            .resolve(
                Kind::File,
                Locator {
                    kind: Some(Kind::File),
                    language: "rust".into(),
                    repo_relative_path: "src/stale.rs".into(),
                    ..Locator::default()
                },
                "sha:stale",
            )
            .unwrap()
            .0
            .id
            .clone();
        let scaffold = format!(
            "{{\"record_type\":\"element\",\"id\":\"{current_id}\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/moved.rs\"}}}}\n"
        );
        fs::write(
            root.path().join(".elements/elements.scaffold.jsonl"),
            scaffold,
        )
        .unwrap();
        let mut bytes = Vec::new();
        registry.save(&mut bytes).unwrap();
        fs::write(root.path().join(".elements/elements.registry.jsonl"), bytes).unwrap();

        let context = DatasetContext::load(None, root.path()).unwrap();
        let abbreviation = context
            .identity_registry
            .as_ref()
            .unwrap()
            .abbreviation_for(&current_id)
            .unwrap();
        let detail = node(&context, &abbreviation, &RobotFilter::default()).unwrap();
        assert_eq!(detail.id, current_id);
        assert_eq!(detail.id_abbreviation, Some(abbreviation));
        assert!(detail.id.starts_with("el:"));
        assert_eq!(
            node(&context, &stale_id, &RobotFilter::default())
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        assert!(
            context
                .identity_registry
                .as_ref()
                .unwrap()
                .abbreviation_for("el:file-unregistered-000000000000")
                .is_none()
        );
    }
}
