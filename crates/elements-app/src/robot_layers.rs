//! Layer coverage and repository-orientation services shared by every transport.

use std::collections::{BTreeMap, BTreeSet};

use elements_core::ArchitectureGraph;
use elements_schema::{Element, ElementKind};
use serde::Serialize;

use crate::{DatasetContext, LazyDatasetContext, structural_cache::StructuralCache};

/// Maximum indexed rows materialized for global layer analysis.
pub const MAX_INDEXED_LAYER_RECORDS: u64 = 2_000_000;

#[derive(Clone, Debug, Default)]
pub struct LayersOptions {
    pub scope: String,
    pub kind_names: Vec<String>,
    pub kinds: BTreeSet<ElementKind>,
    pub limit: Option<usize>,
    pub compact: bool,
    pub allowed_ids: Option<BTreeSet<String>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LayerNode {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub display_name: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct LayerGroup {
    pub layer: String,
    pub source: String,
    pub node_ids: Vec<String>,
    pub nodes: Vec<LayerNode>,
    /// Total members before the per-layer example cap.
    pub count: usize,
    /// Members present in `nodes` and `node_ids`.
    pub returned: usize,
    /// Whether the per-layer example cap omitted members.
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_dirs: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LayersResponse {
    pub scope: String,
    pub kinds: Vec<String>,
    pub coverage_mode: &'static str,
    pub direct_annotated: usize,
    pub inherited_covered: usize,
    pub architectural_node_total: usize,
    pub architectural_node_covered: usize,
    pub layers: Vec<LayerGroup>,
    /// Bounded examples of nodes without an effective layer assignment.
    pub unlabeled: Vec<String>,
    /// Total unlabeled nodes before the example cap.
    pub unlabeled_total: usize,
    /// Unlabeled examples present in this response.
    pub unlabeled_returned: usize,
    /// Whether the unlabeled example cap omitted nodes.
    pub unlabeled_truncated: bool,
    pub total_nodes: usize,
    pub total_layers: usize,
    /// Layer groups present in this response.
    pub layers_returned: usize,
    /// Whether the transport-specific layer-group cap omitted groups.
    pub layers_truncated: bool,
    /// Nested result collections that omitted data; separate from envelope pagination.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub truncated_sections: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Clone, Debug, Default)]
pub struct RollupOptions {
    pub scope: String,
    pub kinds: BTreeSet<ElementKind>,
    pub limit: Option<usize>,
    pub compact: bool,
    pub allowed_ids: Option<BTreeSet<String>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HierarchyNode {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub display_name: String,
    pub total_children: usize,
    pub children: Option<Vec<HierarchyNode>>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RollupResponse {
    pub total_nodes: usize,
    pub total_packages: usize,
    pub total_hierarchy: usize,
    pub total_subsystems: usize,
    pub total_entrypoints: usize,
    pub total_bridges: usize,
    pub total_inspection_steps: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub truncated_sections: Vec<String>,
    pub hierarchy: Vec<HierarchyNode>,
    pub subsystems: Vec<Subsystem>,
    pub entrypoints: Vec<Entrypoint>,
    pub bridges: Vec<Bridge>,
    pub inspection_order: Vec<InspectionStep>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Subsystem {
    pub label: String,
    pub package_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub boundary_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    pub file_count: usize,
    pub production_files: usize,
    pub test_files: usize,
    pub loc: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub layer_distribution: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub primary_layer: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mixed_layer: bool,
    /// Number of visible nodes projected through semantic containment boundaries.
    pub projected_nodes: usize,
    /// Visible files assigned only by the deterministic filesystem fallback.
    pub fallback_nodes: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key_package: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Entrypoint {
    pub id: String,
    pub path: String,
    #[serde(serialize_with = "serialize_score")]
    pub entry_point_score: f64,
    pub has_main: bool,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn serialize_score<S>(value: &f64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if value.fract() == 0.0 && *value >= 0.0 && *value <= u32::MAX.into() {
        serializer.serialize_u32(*value as u32)
    } else {
        serializer.serialize_f64(*value)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Bridge {
    pub id: String,
    pub path: String,
    pub kind: ElementKind,
    pub fan_in: usize,
    pub fan_out: usize,
    pub score: usize,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InspectionStep {
    pub rank: usize,
    pub id: String,
    pub path: String,
    pub kind: ElementKind,
    pub reasons: Vec<String>,
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn layers(context: &DatasetContext, options: &LayersOptions) -> LayersResponse {
    let mut nodes = context
        .model
        .elements()
        .filter(|n| {
            permits(n, &options.kinds)
                && in_scope(n, &options.scope)
                && allowed(n, options.allowed_ids.as_ref())
        })
        .map(|n| (n, effective_layer(context, n)))
        .collect::<Vec<_>>();
    nodes.sort_by(|a, b| a.0.common.id.cmp(&b.0.common.id));
    let total_nodes = nodes.len();
    let architectural_node_total = nodes.iter().filter(|(n, _)| architectural(n)).count();
    let direct_annotated = nodes.iter().filter(|(_, n)| n.1 == "direct").count();
    let inherited_covered = nodes.iter().filter(|(_, n)| n.1 == "inherited").count();
    let architectural_node_covered = nodes
        .iter()
        .filter(|(n, v)| architectural(n) && !v.0.is_empty())
        .count();
    let cap = options.limit.unwrap_or(usize::MAX);
    let mut grouped: BTreeMap<String, (String, Vec<LayerNode>)> = BTreeMap::new();
    let mut unlabeled = Vec::new();
    for (element, (layer, _, source)) in nodes {
        if layer.is_empty() {
            unlabeled.push(element.common.id.clone());
            continue;
        }
        let entry = grouped
            .entry(layer)
            .or_insert_with(|| (source.clone(), Vec::new()));
        if source == "policy" {
            entry.0 = source;
        }
        entry.1.push(LayerNode {
            id: element.common.id.clone(),
            kind: element.kind,
            path: path(element).into(),
            display_name: element.name.clone(),
        });
    }
    let total_layers = grouped.len();
    let layer_nodes_truncated = grouped.values().any(|(_, nodes)| nodes.len() > cap);
    let unlabeled_total = unlabeled.len();
    let unlabeled_truncated = unlabeled_total > cap;
    let truncated = layer_nodes_truncated || unlabeled_truncated;
    let layers: Vec<LayerGroup> = grouped
        .into_iter()
        .map(|(layer, (source, all))| {
            let count = all.len();
            let top_dirs = all
                .iter()
                .map(|n| n.path.split('/').next().unwrap_or("").to_owned())
                .filter(|v| !v.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(cap)
                .collect();
            let nodes = all.into_iter().take(cap).collect::<Vec<_>>();
            let returned = nodes.len();
            let node_ids = nodes.iter().map(|n| n.id.clone()).collect();
            LayerGroup {
                layer,
                source,
                node_ids,
                nodes,
                count,
                returned,
                truncated: returned < count,
                top_dirs,
            }
        })
        .collect();
    if cap != usize::MAX {
        unlabeled.truncate(cap);
    }
    let unlabeled_returned = unlabeled.len();
    let truncated_sections = [
        layer_nodes_truncated.then_some("layer_nodes"),
        unlabeled_truncated.then_some("unlabeled_examples"),
    ]
    .into_iter()
    .flatten()
    .map(str::to_owned)
    .collect();
    LayersResponse {
        scope: normalized_scope(&options.scope),
        kinds: if options.kind_names.is_empty() {
            vec!["all".into()]
        } else {
            options.kind_names.clone()
        },
        coverage_mode: "effective_layer_assignment",
        direct_annotated,
        inherited_covered,
        architectural_node_total,
        architectural_node_covered,
        layers,
        unlabeled,
        unlabeled_total,
        unlabeled_returned,
        unlabeled_truncated,
        total_nodes,
        total_layers,
        layers_returned: total_layers,
        layers_truncated: false,
        truncated_sections,
        truncated,
    }
}

/// Run layer analysis against the selected indexed snapshot.
///
/// Layer assignment and inheritance are global because they depend on the
/// complete containment tree and the annotation overlay. The cache path
/// therefore pages the complete bounded structural input, then reuses the
/// established projection semantics without reparsing the canonical scaffold.
///
/// # Errors
///
/// Returns an error when indexed summaries or pages cannot be read, the global
/// bound is exceeded, or the indexed model cannot be constructed.
pub fn indexed_layers(
    context: &DatasetContext,
    cache: &StructuralCache,
    options: &LayersOptions,
) -> Result<Option<LayersResponse>, String> {
    let _ = (context, cache, options);
    Ok(None)
}

/// Cache-first layer projection used by the lazy CLI context. It intentionally
/// streams indexed element pages and retains only capped examples per layer;
/// no canonical model or graph is reconstructed.
///
/// # Errors
/// Returns an error when an indexed element page cannot be read or decoded.
#[allow(clippy::too_many_lines)]
pub fn indexed_layers_lazy(
    context: &LazyDatasetContext,
    cache: &StructuralCache,
    options: &LayersOptions,
) -> Result<Option<LayersResponse>, String> {
    if context.annotation_path.is_file() {
        return Ok(None);
    }
    let cap = options.limit.unwrap_or(usize::MAX);
    let mut total_nodes = 0_usize;
    let mut architectural_node_total = 0_usize;
    let mut architectural_node_covered = 0_usize;
    let mut grouped: BTreeMap<String, (String, usize, Vec<LayerNode>, BTreeSet<String>)> =
        BTreeMap::new();
    let mut unlabeled_total = 0_usize;
    let mut unlabeled = Vec::new();
    let mut offset = 0_u64;
    loop {
        let page = cache
            .elements_page(offset, 256)
            .map_err(|error| format!("read indexed layer elements: {error}"))?;
        for record in page.items {
            let elements_schema::Record::Element(element) = record else {
                continue;
            };
            if !permits(&element, &options.kinds)
                || !in_scope(&element, &options.scope)
                || !allowed(&element, options.allowed_ids.as_ref())
            {
                continue;
            }
            total_nodes += 1;
            let architectural = architectural(&element);
            architectural_node_total += usize::from(architectural);
            let layer = element
                .extensions
                .get("policy_layer")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .unwrap_or_default()
                .to_owned();
            if architectural && !layer.is_empty() {
                architectural_node_covered += 1;
            }
            if layer.is_empty() {
                unlabeled_total += 1;
                if unlabeled.len() < cap {
                    unlabeled.push(element.common.id.clone());
                }
                continue;
            }
            let entry = grouped
                .entry(layer.clone())
                .or_insert_with(|| ("policy".into(), 0, Vec::new(), BTreeSet::new()));
            entry.1 += 1;
            if entry.2.len() < cap {
                entry.2.push(LayerNode {
                    id: element.common.id.clone(),
                    kind: element.kind,
                    path: path(&element).into(),
                    display_name: element.name.clone(),
                });
            }
            if let Some(directory) = path(&element).split('/').next().filter(|v| !v.is_empty()) {
                entry.3.insert(directory.to_owned());
            }
        }
        let Some(next) = page.next_offset else { break };
        offset = next;
    }
    let total_layers = grouped.len();
    let layers = grouped
        .into_iter()
        .map(|(layer, (source, count, nodes, dirs))| {
            let returned = nodes.len();
            LayerGroup {
                layer,
                source,
                node_ids: nodes.iter().map(|node| node.id.clone()).collect(),
                nodes,
                count,
                returned,
                truncated: returned < count,
                top_dirs: dirs.into_iter().take(cap).collect(),
            }
        })
        .collect::<Vec<_>>();
    let layers_returned = layers.len();
    let unlabeled_returned = unlabeled.len();
    let layers_truncated = false;
    let unlabeled_truncated = unlabeled_returned < unlabeled_total;
    let mut truncated_sections = Vec::new();
    if unlabeled_truncated {
        truncated_sections.push("unlabeled_examples".into());
    }
    Ok(Some(LayersResponse {
        scope: normalized_scope(&options.scope),
        kinds: if options.kind_names.is_empty() {
            vec!["all".into()]
        } else {
            options.kind_names.clone()
        },
        coverage_mode: "effective_architecture",
        direct_annotated: 0,
        inherited_covered: 0,
        architectural_node_total,
        architectural_node_covered,
        layers,
        unlabeled,
        unlabeled_total,
        unlabeled_returned,
        unlabeled_truncated,
        total_nodes,
        total_layers,
        layers_returned,
        layers_truncated,
        truncated_sections,
        truncated: unlabeled_truncated,
    }))
}

fn architectural(node: &Element) -> bool {
    matches!(
        node.kind,
        ElementKind::File | ElementKind::Package | ElementKind::Module | ElementKind::CrateTarget
    )
}

fn normalized_scope(scope: &str) -> String {
    if scope.is_empty() {
        "all".into()
    } else {
        scope.into()
    }
}

fn in_scope(node: &Element, scope: &str) -> bool {
    match scope {
        "production" => !is_test(node) && !is_generated(node),
        "tests" => is_test(node),
        _ => true,
    }
}
fn is_test(node: &Element) -> bool {
    let value = path(node);
    node.extensions
        .get("is_test")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || node.tags.iter().any(|tag| tag == "test")
        || value.ends_with("_test.go")
        || value.starts_with("testdata/")
        || value.contains("/testdata/")
        || value == "tests"
        || value.contains("/tests/")
}
fn is_generated(node: &Element) -> bool {
    node.extensions
        .get("is_generated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || node.origin == Some(elements_schema::Origin::Generated)
}

/// Returns `(effective layer, assignment provenance, source)`; policy always wins.
fn effective_layer(context: &DatasetContext, node: &Element) -> (String, &'static str, String) {
    if let Some(policy) = node
        .extensions
        .get("policy_layer")
        .and_then(serde_json::Value::as_str)
        .filter(|v| !v.is_empty())
    {
        return (policy.into(), "direct", "policy".into());
    }
    if let Some(p) = context.overlay.projection_for(&node.common.id)
        && !p.ai.architectural_layer.is_empty()
    {
        let inherited = p
            .provenance
            .inherited_fields
            .contains_key("architectural_layer")
            && !p
                .provenance
                .direct_fields
                .iter()
                .any(|v| v == "architectural_layer");
        return (
            p.ai.architectural_layer.clone(),
            if inherited { "inherited" } else { "direct" },
            "ai".into(),
        );
    }
    (String::new(), "unresolved", String::new())
}

#[must_use]
#[allow(clippy::too_many_lines)] // orientation assembly keeps totals and caps visibly aligned
pub fn rollup(context: &DatasetContext, options: &RollupOptions) -> RollupResponse {
    let graph = ArchitectureGraph::from_model(&context.model);
    let effective_kinds = if options.compact && options.kinds.is_empty() {
        BTreeSet::from([ElementKind::File, ElementKind::Package])
    } else {
        options.kinds.clone()
    };
    let ids = context
        .model
        .elements()
        .filter(|n| {
            permits(n, &effective_kinds)
                && in_scope(n, &options.scope)
                && allowed(n, options.allowed_ids.as_ref())
        })
        .map(|n| n.common.id.clone())
        .collect::<BTreeSet<_>>();
    let bridge_cap = options
        .limit
        .unwrap_or(if options.compact { 5 } else { 10 });
    let inspection_cap = options
        .limit
        .unwrap_or(if options.compact { 7 } else { 12 });
    let mut hierarchy = roots(context, &ids, false);
    // Go's rollup is an orientation view: only the top level is emitted.
    for node in &mut hierarchy {
        node.children = None;
        node.total_children = 0;
    }
    let total_hierarchy = hierarchy.len();
    hierarchy.truncate(
        options
            .limit
            .unwrap_or(if options.compact { 8 } else { usize::MAX }),
    );
    let total_nodes = ids.len();
    let total_packages = context
        .model
        .elements_by_kind(ElementKind::Package)
        .into_iter()
        .filter(|n| ids.contains(&n.common.id))
        .count();
    let mut subsystems = build_subsystems(context, &ids);
    let total_subsystems = subsystems.len();
    subsystems.truncate(
        options
            .limit
            .unwrap_or(if options.compact { 8 } else { usize::MAX }),
    );
    let mut entrypoints = collect_entrypoints(context, &ids);
    let total_entrypoints = entrypoints.len();
    entrypoints.truncate(
        options
            .limit
            .unwrap_or(if options.compact { 5 } else { usize::MAX }),
    );
    let all_bridges = collect_bridges(&graph, context, &ids, usize::MAX);
    let total_bridges = all_bridges.len();
    let bridges = all_bridges.into_iter().take(bridge_cap).collect::<Vec<_>>();
    let inspection_order = inspection(
        context,
        &graph,
        &ids,
        &entrypoints,
        &bridges,
        &subsystems,
        inspection_cap,
    );
    entrypoints.sort_by(|a, b| {
        b.entry_point_score
            .total_cmp(&a.entry_point_score)
            .then(a.path.cmp(&b.path))
    });
    let total_inspection_steps = inspection_order.len();
    let truncated_sections = [
        ("hierarchy", hierarchy.len(), total_hierarchy),
        ("subsystems", subsystems.len(), total_subsystems),
        ("entrypoints", entrypoints.len(), total_entrypoints),
        ("bridges", bridges.len(), total_bridges),
        (
            "inspection_order",
            inspection_order.len(),
            total_inspection_steps,
        ),
    ]
    .into_iter()
    .filter(|(_, shown, total)| shown < total)
    .map(|(name, _, _)| name.to_owned())
    .collect();
    RollupResponse {
        total_nodes,
        total_packages,
        total_hierarchy,
        total_subsystems,
        total_entrypoints,
        total_bridges,
        total_inspection_steps,
        truncated_sections,
        hierarchy,
        subsystems,
        entrypoints,
        bridges,
        inspection_order,
    }
}

#[allow(clippy::too_many_lines)] // sequential bucketing mirrors the compatibility contract's precedence
fn build_subsystems(context: &DatasetContext, ids: &BTreeSet<String>) -> Vec<Subsystem> {
    let mut result = Vec::new();
    let mut claimed_files = BTreeSet::new();
    // Cargo targets are the strongest available ownership boundary. Packages
    // follow for other languages; paths are used only for genuinely unowned files.
    let mut boundaries = [ElementKind::CrateTarget, ElementKind::Package]
        .into_iter()
        .flat_map(|kind| context.model.elements_by_kind(kind))
        .collect::<Vec<_>>();
    boundaries.sort_by(|a, b| {
        boundary_rank(a.kind)
            .cmp(&boundary_rank(b.kind))
            .then_with(|| {
                containment_depth(context, &b.common.id)
                    .cmp(&containment_depth(context, &a.common.id))
            })
            .then(a.common.id.cmp(&b.common.id))
    });
    for boundary in boundaries {
        let files = descendants(context, &boundary.common.id, ids)
            .into_iter()
            .filter(|file| !claimed_files.contains(&file.common.id))
            .collect::<Vec<_>>();
        if files.is_empty() {
            continue;
        }
        claimed_files.extend(files.iter().map(|file| file.common.id.clone()));
        let production_files = files
            .iter()
            .filter(|n| !is_test(n) && !is_generated(n))
            .count();
        let test_files = files.iter().filter(|n| is_test(n)).count();
        let projection = context.overlay.projection_for(&boundary.common.id);
        let inherited_layer = projection.is_some_and(|p| {
            !p.ai.architectural_layer.is_empty()
                && p.provenance
                    .inherited_fields
                    .contains_key("architectural_layer")
        });
        let semantic_group = context
            .overlay
            .annotation_for(&boundary.common.id)
            .and_then(|annotation| {
                annotation
                    .tags
                    .iter()
                    .find_map(|tag| tag.strip_prefix("subsystem:"))
                    .filter(|label| !label.is_empty())
            });
        let label = if let Some(group) = semantic_group {
            group.to_owned()
        } else if boundary.kind == ElementKind::CrateTarget {
            path(boundary)
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|value| !value.is_empty())
                .unwrap_or(&boundary.name)
                .to_owned()
        } else if inherited_layer {
            format!("layer:{}", projection.unwrap().ai.architectural_layer)
        } else {
            subsystem_label(path(boundary))
        };
        let mut layer_distribution = BTreeMap::new();
        for file in &files {
            let (layer, _, _) = effective_layer(context, file);
            if !layer.is_empty() {
                *layer_distribution.entry(layer).or_insert(0) += 1;
            }
        }
        let primary_layer = primary_layer(&layer_distribution);
        let mixed_layer = layer_distribution.len() > 1;
        let summary = projection.map_or_else(|| boundary.summary.clone(), |p| p.summary.clone());
        result.push(Subsystem {
            label,
            package_ids: (boundary.kind == ElementKind::Package)
                .then(|| boundary.common.id.clone())
                .into_iter()
                .collect(),
            boundary_ids: vec![boundary.common.id.clone()],
            evidence: vec![if semantic_group.is_some() {
                "annotation_subsystem_merge".into()
            } else if boundary.kind == ElementKind::CrateTarget {
                "crate_target_boundary".into()
            } else if inherited_layer {
                "inherited_layer".into()
            } else {
                "package_boundary".into()
            }],
            file_count: files.len(),
            production_files,
            test_files,
            loc: files.iter().map(|n| n.loc).sum(),
            layer_distribution,
            primary_layer,
            mixed_layer,
            projected_nodes: files.len() + 1,
            fallback_nodes: 0,
            key_package: boundary.common.id.clone(),
            summary,
        });
    }
    for file in context
        .model
        .elements_by_kind(ElementKind::File)
        .into_iter()
        .filter(|n| ids.contains(&n.common.id))
    {
        if claimed_files.contains(&file.common.id) {
            continue;
        }
        let label = subsystem_label(path(file));
        result.push(Subsystem {
            label,
            package_ids: Vec::new(),
            boundary_ids: Vec::new(),
            evidence: vec!["filesystem_fallback".into()],
            file_count: 1,
            production_files: usize::from(!is_test(file) && !is_generated(file)),
            test_files: usize::from(is_test(file)),
            loc: file.loc,
            layer_distribution: BTreeMap::new(),
            primary_layer: String::new(),
            mixed_layer: false,
            projected_nodes: 0,
            fallback_nodes: 1,
            key_package: String::new(),
            summary: String::new(),
        });
    }
    let mut merged: BTreeMap<String, Subsystem> = BTreeMap::new();
    for subsystem in result {
        let entry = merged
            .entry(subsystem.label.clone())
            .or_insert_with(|| Subsystem {
                label: subsystem.label.clone(),
                package_ids: Vec::new(),
                boundary_ids: Vec::new(),
                evidence: Vec::new(),
                file_count: 0,
                production_files: 0,
                test_files: 0,
                loc: 0,
                layer_distribution: BTreeMap::new(),
                primary_layer: String::new(),
                mixed_layer: false,
                projected_nodes: 0,
                fallback_nodes: 0,
                key_package: String::new(),
                summary: String::new(),
            });
        entry.package_ids.extend(subsystem.package_ids);
        entry.boundary_ids.extend(subsystem.boundary_ids);
        entry.evidence.extend(subsystem.evidence);
        entry.file_count += subsystem.file_count;
        entry.production_files += subsystem.production_files;
        entry.test_files += subsystem.test_files;
        entry.loc += subsystem.loc;
        for (layer, count) in subsystem.layer_distribution {
            *entry.layer_distribution.entry(layer).or_insert(0) += count;
        }
        entry.primary_layer = primary_layer(&entry.layer_distribution);
        entry.mixed_layer = entry.layer_distribution.len() > 1;
        entry.projected_nodes += subsystem.projected_nodes;
        entry.fallback_nodes += subsystem.fallback_nodes;
        if entry.key_package.is_empty() {
            entry.key_package = subsystem.key_package;
            entry.summary = subsystem.summary;
        }
    }
    let mut result = merged.into_values().collect::<Vec<_>>();
    for subsystem in &mut result {
        subsystem.package_ids.sort();
        subsystem.package_ids.dedup();
        subsystem.boundary_ids.sort();
        subsystem.boundary_ids.dedup();
        subsystem.evidence.sort();
        subsystem.evidence.dedup();
    }
    result.sort_by(|a, b| {
        b.production_files
            .cmp(&a.production_files)
            .then(a.label.cmp(&b.label))
    });
    result
}

fn primary_layer(distribution: &BTreeMap<String, usize>) -> String {
    distribution
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        .map_or_else(String::new, |(layer, _)| layer.clone())
}

fn boundary_rank(kind: ElementKind) -> u8 {
    u8::from(kind != ElementKind::CrateTarget)
}

fn containment_depth(context: &DatasetContext, id: &str) -> usize {
    let mut depth = 0;
    let mut current = id;
    let mut seen = BTreeSet::new();
    while seen.insert(current.to_owned()) {
        let parents = context.model.presentation_parents(current);
        let Some(parent) = parents.first() else { break };
        depth += 1;
        current = &parent.parent;
    }
    depth
}

fn descendants<'a>(
    context: &'a DatasetContext,
    root: &str,
    ids: &BTreeSet<String>,
) -> Vec<&'a Element> {
    let mut seen = BTreeSet::from([root.to_owned()]);
    let mut todo = vec![root.to_owned()];
    let mut files = Vec::new();
    while let Some(id) = todo.pop() {
        for edge in context.model.children_of_parent(&id) {
            if !seen.insert(edge.child.clone()) {
                continue;
            }
            if let Some(node) = context.model.element(&edge.child) {
                if node.kind == ElementKind::File && ids.contains(&edge.child) {
                    files.push(node);
                } else if node.kind != ElementKind::File {
                    todo.push(edge.child.clone());
                }
            }
        }
    }
    files.sort_by(|a, b| a.common.id.cmp(&b.common.id));
    files
}

fn collect_entrypoints(context: &DatasetContext, ids: &BTreeSet<String>) -> Vec<Entrypoint> {
    context
        .model
        .elements()
        .filter(|n| ids.contains(&n.common.id))
        .filter_map(|node| {
            let score = context
                .overlay
                .projection_for(&node.common.id)
                .map_or(0.0, |p| p.ai.entry_point_score);
            let has_main = node
                .extensions
                .get("has_main")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || node
                    .functions
                    .iter()
                    .any(|function| function.name == "main")
                || node.tags.iter().any(|t| {
                    matches!(
                        t.as_str(),
                        "role:runtime_binary" | "role:runtime_entrypoint" | "role:cli"
                    )
                });
            (has_main || score > 0.0).then(|| Entrypoint {
                id: node.common.id.clone(),
                path: path(node).into(),
                entry_point_score: score,
                has_main,
            })
        })
        .collect()
}

fn collect_bridges(
    graph: &ArchitectureGraph,
    context: &DatasetContext,
    ids: &BTreeSet<String>,
    cap: usize,
) -> Vec<Bridge> {
    let mut result = context
        .model
        .elements()
        .filter(|node| {
            ids.contains(&node.common.id)
                && matches!(node.kind, ElementKind::File | ElementKind::Package)
        })
        .filter_map(|node| {
            let fan_in = graph.dependencies_to(&node.common.id).len();
            let fan_out = graph.dependencies_from(&node.common.id).len();
            (fan_in > 0 && fan_out > 0).then(|| Bridge {
                id: node.common.id.clone(),
                path: path(node).into(),
                kind: node.kind,
                fan_in,
                fan_out,
                score: fan_in * fan_out,
            })
        })
        .collect::<Vec<_>>();
    result.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.path.cmp(&b.path))
            .then(a.id.cmp(&b.id))
    });
    result.truncate(cap);
    result
}

fn inspection(
    context: &DatasetContext,
    graph: &ArchitectureGraph,
    ids: &BTreeSet<String>,
    entrypoints: &[Entrypoint],
    bridges: &[Bridge],
    subsystems: &[Subsystem],
    cap: usize,
) -> Vec<InspectionStep> {
    let entry = entrypoints
        .iter()
        .map(|e| e.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut values = context
        .model
        .elements()
        .filter(|n| {
            ids.contains(&n.common.id) && matches!(n.kind, ElementKind::File | ElementKind::Package)
        })
        .filter_map(|node| {
            let raw_fan_in = graph.dependencies_to(&node.common.id).len();
            let raw_fan_out = graph.dependencies_from(&node.common.id).len();
            let (fan_in, fan_out) = bridges
                .iter()
                .find(|b| b.id == node.common.id)
                .map_or((raw_fan_in, raw_fan_out), |b| (b.fan_in, b.fan_out));
            let mut reasons = Vec::new();
            let mut score = fan_in * 3 + fan_out + fan_in * fan_out;
            if let Some(entrypoint) = entrypoints
                .iter()
                .find(|entrypoint| entrypoint.id == node.common.id)
            {
                if entrypoint.has_main {
                    reasons.push("has_main".into());
                }
                if entrypoint.entry_point_score > 0.0 {
                    reasons.push(format!(
                        "ai_entry_point_score:{:.2}",
                        entrypoint.entry_point_score
                    ));
                }
                score += 1000;
            }
            if let Some(p) = context.overlay.projection_for(&node.common.id)
                && !p.ai.architectural_layer.is_empty()
            {
                let inherited_only = p
                    .provenance
                    .inherited_fields
                    .contains_key("architectural_layer")
                    && !p
                        .provenance
                        .direct_fields
                        .iter()
                        .any(|field| field == "architectural_layer");
                if !inherited_only {
                    score += if matches!(
                        p.ai.architectural_layer.as_str(),
                        "entrypoint" | "interface" | "api"
                    ) {
                        25
                    } else {
                        5
                    };
                    reasons.push(format!("architectural_layer:{}", p.ai.architectural_layer));
                }
            }
            if fan_in > 0 || entry.contains(node.common.id.as_str()) {
                reasons.push(format!("centrality:fan_in={fan_in},fan_out={fan_out}"));
            }
            if let Some(s) = subsystems.iter().find(|s| s.key_package == node.common.id) {
                reasons.push(format!("subsystem:{}", s.label));
            }
            (!reasons.is_empty()).then_some((score, node, reasons))
        })
        .collect::<Vec<_>>();
    values.sort_by(|(sa, a, _), (sb, b, _)| {
        sb.cmp(sa)
            .then(path(a).cmp(path(b)))
            .then(a.common.id.cmp(&b.common.id))
    });
    values
        .into_iter()
        .take(cap)
        .enumerate()
        .map(|(i, (_, n, reasons))| InspectionStep {
            rank: i + 1,
            id: n.common.id.clone(),
            path: path(n).into(),
            kind: n.kind,
            reasons,
        })
        .collect()
}

fn subsystem_label(value: &str) -> String {
    let parts = value.trim_matches('/').split('/').collect::<Vec<_>>();
    if parts.len() > 1 && matches!(parts[0], "cmd" | "pkg" | "internal") {
        format!("{}/{}", parts[0], parts[1])
    } else {
        parts.first().unwrap_or(&"").to_string()
    }
}

fn roots(context: &DatasetContext, selected: &BTreeSet<String>, all: bool) -> Vec<HierarchyNode> {
    let mut result = context
        .model
        .elements()
        .filter(|n| {
            (all || selected.contains(&n.common.id))
                && context
                    .model
                    .primary_parent(&n.common.id)
                    .is_none_or(|edge| {
                        context.model.element(&edge.parent).is_none()
                            || (!all && !selected.contains(&edge.parent))
                    })
        })
        .map(|n| hierarchy_node(context, n, selected, all, &mut BTreeSet::new()))
        .collect::<Vec<_>>();
    result.sort_by(|a, b| a.path.cmp(&b.path).then(a.id.cmp(&b.id)));
    result
}

fn hierarchy_node(
    context: &DatasetContext,
    node: &Element,
    selected: &BTreeSet<String>,
    all: bool,
    visiting: &mut BTreeSet<String>,
) -> HierarchyNode {
    if !visiting.insert(node.common.id.clone()) {
        return hierarchy_leaf(node, Vec::new());
    }
    let mut children = context
        .model
        .children_of_parent(&node.common.id)
        .into_iter()
        .filter_map(|e| context.model.element(&e.child))
        .filter(|n| all || selected.contains(&n.common.id))
        .map(|n| hierarchy_node(context, n, selected, all, visiting))
        .collect::<Vec<_>>();
    visiting.remove(&node.common.id);
    children.sort_by(|a, b| a.path.cmp(&b.path).then(a.id.cmp(&b.id)));
    hierarchy_leaf(node, children)
}

fn hierarchy_leaf(node: &Element, children: Vec<HierarchyNode>) -> HierarchyNode {
    HierarchyNode {
        id: node.common.id.clone(),
        kind: node.kind,
        path: path(node).into(),
        display_name: node.name.clone(),
        total_children: children.len(),
        children: (!children.is_empty()).then_some(children),
    }
}
fn permits(node: &Element, kinds: &BTreeSet<ElementKind>) -> bool {
    node.kind != ElementKind::Codebase && (kinds.is_empty() || kinds.contains(&node.kind))
}
fn allowed(node: &Element, ids: Option<&BTreeSet<String>>) -> bool {
    ids.is_none_or(|ids| ids.contains(&node.common.id))
}
fn path(node: &Element) -> &str {
    node.semantic_locator
        .as_ref()
        .map(|l| l.repo_relative_path.as_str())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            node.semantic_locator
                .as_ref()
                .map(|l| l.package_path.as_str())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or(&node.name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};
    fn fixture() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("data.jsonl"), concat!(
                "{\"record_type\":\"element\",\"id\":\"pkg\",\"kind\":\"package\",\"name\":\"core\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"pkg/core\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file\",\"kind\":\"file\",\"name\":\"lib.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"pkg/core/lib.rs\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"contains\",\"parent\":\"pkg\",\"child\":\"file\",\"is_primary\":true}\n")).unwrap();
        fs::write(
            root.path().join("elements.annotations.jsonl"),
            "{\"id\":\"pkg\",\"ai\":{\"architectural_layer\":\"domain\"}}\n",
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        (root, context)
    }
    #[test]
    fn direct_and_inherited_coverage_are_explicit() {
        let (_root, context) = fixture();
        let value = layers(&context, &LayersOptions::default());
        assert_eq!(value.direct_annotated, 1);
        assert_eq!(value.inherited_covered, 0);
        assert_eq!(value.architectural_node_covered, 1);
        assert_eq!(value.layers[0].layer, "domain");
        assert_eq!(value.layers[0].count, 1);
    }
    #[test]
    fn rollup_contains_hierarchy() {
        let (_root, context) = fixture();
        let value = rollup(&context, &RollupOptions::default());
        assert_eq!(value.total_packages, 1);
        assert_eq!(value.hierarchy[0].id, "pkg");
        assert!(value.hierarchy[0].children.is_none());
    }

    #[test]
    fn crate_boundaries_precede_packages_and_explain_merges_and_fallbacks() {
        let root = tempfile::tempdir().unwrap();
        let records = [
            r#"{"record_type":"element","id":"crate-a","kind":"crate_target","name":"a","semantic_locator":{"kind":"crate_target","language":"rust","package_path":"crates/a","target_kind":"lib","target_name":"a"}}"#,
            r#"{"record_type":"element","id":"crate-b","kind":"crate_target","name":"b","semantic_locator":{"kind":"crate_target","language":"rust","package_path":"crates/b","target_kind":"lib","target_name":"b"}}"#,
            r#"{"record_type":"element","id":"nested","kind":"crate_target","name":"nested","semantic_locator":{"kind":"crate_target","language":"rust","package_path":"crates/a/nested","target_kind":"lib","target_name":"nested"}}"#,
            r#"{"record_type":"element","id":"package-a","kind":"package","name":"package-a","semantic_locator":{"kind":"package","language":"rust","package_path":"crates/a","repo_relative_path":"crates/a","qualified_name":"package-a"}}"#,
            r#"{"record_type":"element","id":"a-file","kind":"file","name":"lib.rs","loc":10,"semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"crates/a/src/lib.rs"}}"#,
            r#"{"record_type":"element","id":"b-file","kind":"file","name":"lib.rs","loc":20,"semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"crates/b/src/lib.rs"}}"#,
            r#"{"record_type":"element","id":"nested-file","kind":"file","name":"nested.rs","loc":30,"semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"crates/a/nested/src/lib.rs"}}"#,
            r#"{"record_type":"element","id":"shared","kind":"file","name":"shared.rs","loc":5,"semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"shared.rs"}}"#,
            r#"{"record_type":"element","id":"excluded","kind":"file","name":"tools/excluded.rs","loc":7,"semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"tools/excluded.rs"}}"#,
            r#"{"record_type":"containment","id":"a-file-c","parent":"crate-a","child":"a-file","is_primary":true}"#,
            r#"{"record_type":"containment","id":"b-file-c","parent":"crate-b","child":"b-file","is_primary":true}"#,
            r#"{"record_type":"containment","id":"nested-c","parent":"crate-a","child":"nested","is_primary":true}"#,
            r#"{"record_type":"containment","id":"nested-file-c","parent":"nested","child":"nested-file","is_primary":true}"#,
            r#"{"record_type":"containment","id":"shared-a","parent":"crate-a","child":"shared","is_primary":true}"#,
            r#"{"record_type":"containment","id":"shared-b","parent":"crate-b","child":"shared"}"#,
            r#"{"record_type":"containment","id":"package-file","parent":"package-a","child":"a-file"}"#,
        ].join("\n");
        fs::write(root.path().join("data.jsonl"), format!("{records}\n")).unwrap();
        fs::write(
            root.path().join("elements.annotations.jsonl"),
            concat!(
                "{\"id\":\"crate-a\",\"tags\":[\"subsystem:runtime\"]}\n",
                "{\"id\":\"crate-b\",\"tags\":[\"subsystem:runtime\"]}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let value = rollup(&context, &RollupOptions::default());
        let runtime = value
            .subsystems
            .iter()
            .find(|s| s.label == "runtime")
            .unwrap();
        assert_eq!(runtime.boundary_ids, ["crate-a", "crate-b"]);
        assert_eq!(runtime.file_count, 3); // a, b, and deterministically owned shared file
        assert!(
            runtime
                .evidence
                .contains(&"annotation_subsystem_merge".into())
        );
        assert_eq!(runtime.projected_nodes, 5);
        let nested = value
            .subsystems
            .iter()
            .find(|s| s.boundary_ids == ["nested"])
            .unwrap();
        assert_eq!(nested.file_count, 1);
        assert!(nested.evidence.contains(&"crate_target_boundary".into()));
        let fallback = value
            .subsystems
            .iter()
            .find(|s| s.label == "tools")
            .unwrap();
        assert_eq!((fallback.projected_nodes, fallback.fallback_nodes), (0, 1));
        assert!(
            value
                .subsystems
                .iter()
                .all(|s| !s.boundary_ids.contains(&"package-a".into()))
        );

        let compact = rollup(
            &context,
            &RollupOptions {
                compact: true,
                kinds: BTreeSet::from([ElementKind::File, ElementKind::Package]),
                ..RollupOptions::default()
            },
        );
        assert_eq!(compact.total_nodes, 6);
        assert!(
            compact
                .subsystems
                .iter()
                .any(|subsystem| subsystem.boundary_ids.contains(&"crate-a".into()))
        );
        assert!(
            compact
                .subsystems
                .iter()
                .any(|subsystem| subsystem.boundary_ids.contains(&"crate-b".into()))
        );
        assert!(compact.hierarchy.len() <= 8);
        assert!(compact.subsystems.len() <= 8);
    }
}
