//! Layer coverage and repository-orientation services shared by every transport.

use std::collections::{BTreeMap, BTreeSet};

use arch_core::{ArchitectureGraph, architecture_rollup};
use arch_schema::{Element, ElementKind};
use serde::Serialize;

use crate::DatasetContext;

#[derive(Clone, Debug, Default)]
pub struct LayersOptions {
    pub kinds: BTreeSet<ElementKind>,
    pub limit: Option<usize>,
    pub compact: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LayerNode {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub layer: String,
    pub assignment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct LayerCoverage {
    pub eligible: usize,
    pub covered: usize,
    pub direct: usize,
    pub inherited: usize,
    pub unresolved: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LayersResponse {
    pub coverage: LayerCoverage,
    pub layers: BTreeMap<String, Vec<LayerNode>>,
    pub unlabeled: Vec<LayerNode>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Default)]
pub struct RollupOptions {
    pub kinds: BTreeSet<ElementKind>,
    pub limit: Option<usize>,
    pub compact: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HierarchyNode {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub display_name: String,
    pub total_children: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub children: Option<Vec<HierarchyNode>>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RollupResponse {
    pub total_nodes: usize,
    pub total_packages: usize,
    pub hierarchy: Vec<HierarchyNode>,
    pub subsystems: Vec<arch_core::Subsystem>,
    pub entrypoints: Vec<arch_core::Entrypoint>,
    pub bridges: Vec<arch_core::Bridge>,
    pub inspection_order: Vec<arch_core::InspectionStep>,
    pub truncated: bool,
}

#[must_use]
pub fn layers(context: &DatasetContext, options: &LayersOptions) -> LayersResponse {
    let mut nodes = context
        .model
        .elements()
        .filter(|n| permits(n, &options.kinds))
        .map(|n| effective_layer(context, n))
        .collect::<Vec<_>>();
    nodes.sort_by(|a, b| a.path.cmp(&b.path).then(a.id.cmp(&b.id)));
    let eligible = nodes.len();
    let direct = nodes.iter().filter(|n| n.assignment == "direct").count();
    let inherited = nodes.iter().filter(|n| n.assignment == "inherited").count();
    let unresolved = eligible - direct - inherited;
    let cap = options.limit.unwrap_or(usize::MAX);
    let truncated = nodes.len() > cap;
    nodes.truncate(cap);
    let mut layers: BTreeMap<String, Vec<LayerNode>> = BTreeMap::new();
    let mut unlabeled = Vec::new();
    for mut node in nodes {
        if options.compact {
            node.inherited_from = None;
        }
        if node.layer.is_empty() {
            unlabeled.push(node);
        } else {
            layers.entry(node.layer.clone()).or_default().push(node);
        }
    }
    LayersResponse {
        coverage: LayerCoverage {
            eligible,
            covered: direct + inherited,
            direct,
            inherited,
            unresolved,
        },
        layers,
        unlabeled,
        truncated,
    }
}

#[must_use]
pub fn rollup(context: &DatasetContext, options: &RollupOptions) -> RollupResponse {
    let graph = ArchitectureGraph::from_model(&context.model);
    let ids = context
        .model
        .elements()
        .filter(|n| permits(n, &options.kinds))
        .map(|n| n.common.id.clone())
        .collect::<BTreeSet<_>>();
    let selected = (!options.kinds.is_empty()).then_some(&ids);
    let cap = options
        .limit
        .unwrap_or(if options.compact { 5 } else { 12 });
    let mut result = architecture_rollup(&graph, &context.overlay, selected, cap);
    let subsystem_truncated = result.subsystems.len() > cap;
    result.subsystems.truncate(cap);
    result.entrypoints.truncate(cap);
    let mut hierarchy = roots(context, &ids, options.kinds.is_empty());
    let truncated = subsystem_truncated || hierarchy.len() > cap;
    hierarchy.truncate(cap);
    let total_nodes = if options.kinds.is_empty() {
        context.model.elements().len()
    } else {
        ids.len()
    };
    let total_packages = context
        .model
        .elements_by_kind(ElementKind::Package)
        .into_iter()
        .filter(|n| options.kinds.is_empty() || ids.contains(&n.common.id))
        .count();
    RollupResponse {
        total_nodes,
        total_packages,
        hierarchy,
        subsystems: result.subsystems,
        entrypoints: result.entrypoints,
        bridges: result.bridges,
        inspection_order: result.inspection_order,
        truncated,
    }
}

fn effective_layer(context: &DatasetContext, node: &Element) -> LayerNode {
    if let Some(p) = context.overlay.projection_for(&node.common.id)
        && !p.ai.architectural_layer.is_empty()
    {
        return layer_node(node, &p.ai.architectural_layer, "direct", None);
    }
    // Primary containment precedes all other parents; this is the stable inheritance policy.
    for relation in context.model.presentation_parents(&node.common.id) {
        if let Some(p) = context.overlay.projection_for(&relation.parent)
            && !p.ai.architectural_layer.is_empty()
        {
            return layer_node(
                node,
                &p.ai.architectural_layer,
                "inherited",
                Some(relation.parent.clone()),
            );
        }
    }
    layer_node(node, "", "unresolved", None)
}

fn layer_node(
    node: &Element,
    layer: &str,
    assignment: &str,
    inherited_from: Option<String>,
) -> LayerNode {
    LayerNode {
        id: node.common.id.clone(),
        kind: node.kind,
        path: path(node).into(),
        layer: layer.into(),
        assignment: assignment.into(),
        inherited_from,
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
    kinds.is_empty() || kinds.contains(&node.kind)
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
            root.path().join("arch.annotations.jsonl"),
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
        assert_eq!(
            value.coverage,
            LayerCoverage {
                eligible: 2,
                covered: 2,
                direct: 1,
                inherited: 1,
                unresolved: 0
            }
        );
        assert_eq!(
            value.layers["domain"][1].inherited_from.as_deref(),
            Some("pkg")
        );
    }
    #[test]
    fn rollup_contains_hierarchy() {
        let (_root, context) = fixture();
        let value = rollup(&context, &RollupOptions::default());
        assert_eq!(value.total_packages, 1);
        assert_eq!(value.hierarchy[0].children.as_ref().unwrap()[0].id, "file");
    }
}
