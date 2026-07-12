//! Stable summary, node, and search services shared by CLI and session clients.

use crate::{DatasetContext, ErrorKind, MachineError};
use arch_core::{ArchitectureGraph, LookupError, cycles};
use arch_schema::{Containment, Dependency, Element, ElementKind, Origin, Provenance};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default)]
pub struct RobotFilter {
    pub scope: String,
    pub kinds: Vec<String>,
    pub limit: Option<usize>,
    pub compact: bool,
}

#[derive(Debug, Serialize)]
pub struct SummaryResponse {
    pub total_nodes: usize,
    pub total_edges: usize,
    pub components: usize,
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
    pub entrypoints: Option<Vec<Entrypoint>>,
    pub scope: String,
    pub kinds: Vec<String>,
    pub coverage_mode: &'static str,
    pub scaffold_status: &'static str,
    pub follow_ups: Vec<Value>,
}
#[derive(Debug, Serialize)]
pub struct Hotspot {
    pub id: String,
    pub path: String,
    pub fan_in: usize,
    pub fan_out: usize,
    pub score: usize,
}
#[derive(Debug, Serialize)]
pub struct Entrypoint {
    pub id: String,
    pub path: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub has_main: bool,
    #[serde(skip_serializing_if = "is_zero_f64")]
    pub entry_point_score: f64,
}
#[derive(Debug, Serialize)]
pub struct PackageSummary {
    pub id: String,
    pub path: String,
    pub file_count: usize,
    pub production_files: usize,
    pub test_files: usize,
    pub has_tests: bool,
    pub is_test_only: bool,
    pub loc: usize,
    pub fan_in: usize,
    pub fan_out: usize,
    pub rolled_up_fan_in: usize,
    pub rolled_up_fan_out: usize,
    pub in_cycle: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub layer: String,
}
#[derive(Debug, Serialize)]
pub struct HierarchyItem {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub children: Option<Vec<Value>>,
    pub total_children: usize,
}
#[derive(Debug, Serialize)]
pub struct NodeResponse {
    pub id: String,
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
    pub rolled_up_fan_in: usize,
    pub rolled_up_fan_out: usize,
    pub total_dependencies: usize,
    pub total_reverse_dependencies: usize,
    pub total_parents: usize,
    pub total_children: usize,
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
    pub confidence: f64,
}
#[derive(Debug, Serialize)]
pub struct RelatedNode {
    pub related_id: String,
    pub kind: String,
    pub path: String,
    pub source: String,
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
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub summary: String,
    pub match_field: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub primary_parent_id: String,
}

#[allow(clippy::too_many_lines)]
pub fn summary(ctx: &DatasetContext, f: &RobotFilter) -> SummaryResponse {
    let elements = filtered(ctx, f);
    let ids: BTreeSet<_> = elements.iter().map(|e| e.common.id.as_str()).collect();
    let graph = ArchitectureGraph::from_model(&ctx.model).subgraph(ids.iter().copied());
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
            let fi = graph.dependencies_to(&e.common.id).len();
            let fo = graph.dependencies_from(&e.common.id).len();
            Hotspot {
                id: e.common.id.clone(),
                path: path(e),
                fan_in: fi,
                fan_out: fo,
                score: fi + fo,
            }
        })
        .collect::<Vec<_>>();
    hotspots.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    hotspots.truncate(f.limit.unwrap_or(5));
    let (mut packages, mut hierarchy) = (Vec::new(), Vec::new());
    for p in elements.iter().filter(|e| e.kind == ElementKind::Package) {
        let files = ctx
            .model
            .children_of_parent(&p.common.id)
            .iter()
            .filter_map(|c| ctx.model.element(&c.child))
            .filter(|e| e.kind == ElementKind::File && ids.contains(e.common.id.as_str()))
            .collect::<Vec<_>>();
        let t = files.iter().filter(|e| is_test(e)).count();
        let pr = files.len() - t;
        let rfi = files
            .iter()
            .map(|e| graph.dependencies_to(&e.common.id).len())
            .sum();
        let rfo = files
            .iter()
            .map(|e| graph.dependencies_from(&e.common.id).len())
            .sum();
        let a = ctx.overlay.projection_for(&p.common.id);
        packages.push(PackageSummary {
            id: p.common.id.clone(),
            path: path(p),
            file_count: files.len(),
            production_files: pr,
            test_files: t,
            has_tests: t > 0,
            is_test_only: !files.is_empty() && pr == 0,
            loc: p.loc,
            fan_in: graph.dependencies_to(&p.common.id).len(),
            fan_out: graph.dependencies_from(&p.common.id).len(),
            rolled_up_fan_in: rfi,
            rolled_up_fan_out: rfo,
            in_cycle: false,
            summary: a.map_or_else(String::new, |v| v.summary.clone()),
            layer: a.map_or_else(String::new, |v| v.ai.architectural_layer.clone()),
        });
        hierarchy.push(HierarchyItem {
            id: p.common.id.clone(),
            kind: "package".into(),
            path: path(p),
            display_name: name(p),
            children: None,
            total_children: 0,
        });
    }
    let cycle_groups = cycles(&graph);
    let mut cycle_highlights = cycle_groups.iter().flatten().cloned().collect::<Vec<_>>();
    cycle_highlights.sort();
    cycle_highlights.dedup();
    cycle_highlights.truncate(if f.compact { 3 } else { 10 });
    let mut entrypoints = elements
        .iter()
        .filter_map(|element| {
            let annotation = ctx.overlay.projection_for(&element.common.id);
            let score = annotation.map_or(0.0, |value| value.ai.entry_point_score);
            let has_main = element_has_main(element);
            (has_main || score >= 0.7).then(|| Entrypoint {
                id: element.common.id.clone(),
                path: path(element),
                has_main,
                entry_point_score: score,
            })
        })
        .collect::<Vec<_>>();
    entrypoints.sort_by(|left, right| left.path.cmp(&right.path));
    SummaryResponse {
        total_nodes: elements.len(),
        total_edges: graph.dependency_edges().count(),
        components: weak_components(&graph),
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
        entrypoints: (!entrypoints.is_empty()).then_some(entrypoints),
        scope: f.scope.clone(),
        kinds: if f.kinds.is_empty() {
            vec!["all".into()]
        } else {
            f.kinds.clone()
        },
        coverage_mode: "effective_architecture",
        scaffold_status: "unknown",
        follow_ups: vec![],
    }
}

/// Resolve a canonical ID or exact repository path.
///
/// # Errors
/// Returns `not_found` when the lookup is missing, ambiguous, or filtered out.
pub fn node(ctx: &DatasetContext, q: &str, f: &RobotFilter) -> Result<NodeResponse, MachineError> {
    let e = ctx
        .model
        .element(q)
        .map_or_else(|| resolve_path(ctx, q), Ok)
        .map_err(|error| lookup_error(&error))?;
    if !included(ctx, e, f) {
        return Err(MachineError::new(
            ErrorKind::NotFound,
            format!("node not found: {q}"),
            true,
        ));
    }
    let deps = ctx.model.dependencies_from(&e.common.id);
    let rev = ctx.model.dependencies_to(&e.common.id);
    let parents = ctx.model.presentation_parents(&e.common.id);
    let children = ctx.model.children_of_parent(&e.common.id);
    let a = ctx
        .overlay
        .projection_for(&e.common.id)
        .cloned()
        .unwrap_or_default();
    let primary = ctx
        .model
        .primary_parent(&e.common.id)
        .map_or_else(String::new, |c| c.parent.clone());
    let provenance = if a.provenance.direct_fields.is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::json!({"direct_fields":a.provenance.direct_fields})
    };
    Ok(NodeResponse {
        id: e.common.id.clone(),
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
        responsibilities: a.responsibilities,
        tags: if e.tags.is_empty() {
            vec!["scaffold".into()]
        } else {
            e.tags.clone()
        },
        ai: serde_json::to_value(a.ai).unwrap_or_default(),
        annotation_provenance: provenance,
        facts: Facts {
            loc: e.loc,
            is_test: is_test(e),
            is_generated: is_generated(e),
        },
        dependencies: deps
            .iter()
            .map(|d| related_dependency(ctx, d, &d.target))
            .collect(),
        reverse_dependencies: rev
            .iter()
            .map(|d| related_dependency(ctx, d, &d.source))
            .collect(),
        parents: parents
            .iter()
            .map(|c| related_node(ctx, c, &c.parent))
            .collect(),
        children: children
            .iter()
            .map(|c| related_node(ctx, c, &c.child))
            .collect(),
        primary_parent_id: primary,
        fan_in: rev.len(),
        fan_out: deps.len(),
        rolled_up_fan_in: rev.len(),
        rolled_up_fan_out: deps.len(),
        total_dependencies: deps.len(),
        total_reverse_dependencies: rev.len(),
        total_parents: parents.len(),
        total_children: children.len(),
    })
}
#[allow(clippy::many_single_char_names)]
pub fn search(ctx: &DatasetContext, q: &str, f: &RobotFilter) -> SearchResponse {
    let lower = q.to_lowercase();
    let mut results = filtered(ctx, f)
        .into_iter()
        .filter_map(|e| {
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
            let field = if p.to_lowercase().contains(&lower) {
                "path"
            } else if n.to_lowercase().contains(&lower) {
                "display_name"
            } else if s.to_lowercase().contains(&lower) {
                "summary"
            } else {
                return None;
            };
            Some(SearchResult {
                id: e.common.id.clone(),
                kind: kind(e.kind),
                path: p,
                display_name: n,
                summary: s.clone(),
                match_field: field,
                primary_parent_id: if e.kind == ElementKind::File {
                    ctx.model
                        .primary_parent(&e.common.id)
                        .map_or_else(String::new, |c| c.parent.clone())
                } else {
                    String::new()
                },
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
    SearchResponse {
        query: q.into(),
        results,
        total_matches,
    }
}

fn filtered<'a>(ctx: &'a DatasetContext, f: &RobotFilter) -> Vec<&'a Element> {
    ctx.model
        .elements()
        .filter(|e| included(ctx, e, f))
        .collect()
}
fn included(ctx: &DatasetContext, e: &Element, f: &RobotFilter) -> bool {
    let k = kind(e.kind);
    (f.kinds.is_empty() || f.kinds.iter().any(|v| v == &k))
        && match f.scope.as_str() {
            "production" => !node_is_test_or_generated(ctx, e),
            "tests" => node_is_test_only(ctx, e),
            _ => true,
        }
        && e.kind != ElementKind::Codebase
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
    bool_ext(e, "is_test") || path(e).ends_with("_test.go")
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
    ctx.model
        .children_of_parent(&e.common.id)
        .into_iter()
        .filter_map(|relation| ctx.model.element(&relation.child))
        .filter(|child| child.kind == ElementKind::File)
        .collect()
}
fn element_has_main(e: &Element) -> bool {
    bool_ext(e, "has_main")
        || e.functions.iter().any(|function| function.name == "main")
        || e.top_level_symbols.iter().any(|symbol| symbol == "main")
}
#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip predicate requires a reference
fn is_zero_f64(value: &f64) -> bool {
    *value == 0.0
}

fn resolve_path<'a>(ctx: &'a DatasetContext, query: &str) -> Result<&'a Element, LookupError> {
    let exact_files = ctx
        .model
        .elements()
        .filter(|element| {
            element
                .semantic_locator
                .as_ref()
                .is_some_and(|locator| locator.repo_relative_path == query)
                && element.kind == ElementKind::File
        })
        .collect::<Vec<_>>();
    match exact_files.as_slice() {
        [element] => Ok(element),
        [] => ctx.model.element_by_path(query),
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
fn related_dependency(ctx: &DatasetContext, d: &Dependency, target: &str) -> RelatedDependency {
    let e = ctx.model.element(target);
    RelatedDependency {
        target_id: target.into(),
        target_kind: e.map_or_else(String::new, |e| kind(e.kind)),
        target_path: e.map_or_else(String::new, path),
        target_display_name: e.map_or_else(String::new, name),
        kind: match serde_json::to_value(d.kind).unwrap().as_str().unwrap() {
            "import" => "direct_import",
            v => v,
        }
        .into(),
        source: source(d.common.provenance),
        confidence: d.common.confidence.unwrap_or(1.0),
    }
}
fn related_node(ctx: &DatasetContext, c: &Containment, id: &str) -> RelatedNode {
    let e = ctx.model.element(id);
    RelatedNode {
        related_id: id.into(),
        kind: e.map_or_else(String::new, |e| kind(e.kind)),
        path: e.map_or_else(String::new, path),
        source: source(c.common.provenance),
        confidence: c.common.confidence.unwrap_or(1.0),
        is_primary: c.is_primary,
    }
}
fn lookup_error(e: &LookupError) -> MachineError {
    MachineError::new(ErrorKind::NotFound, e.to_string(), true)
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
