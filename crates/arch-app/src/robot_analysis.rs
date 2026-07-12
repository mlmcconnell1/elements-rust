//! Transport-independent path, ordering, and policy query responses.

use arch_core::{
    ArchitectureGraph,
    analysis::{PathError, shortest_path, topological_sort},
};
use serde::Serialize;

use crate::DatasetContext;

#[derive(Debug, Serialize)]
pub struct ShortestPathResponse {
    pub from: String,
    pub to: String,
    pub path: Vec<String>,
    pub length: usize,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[must_use]
pub fn shortest_path_response(
    context: &DatasetContext,
    from: &str,
    to: &str,
) -> ShortestPathResponse {
    let resolve = |query: &str| {
        context
            .model
            .element(query)
            .map(|n| n.common.id.clone())
            .or_else(|| {
                context
                    .model
                    .element_by_path(query)
                    .ok()
                    .map(|n| n.common.id.clone())
            })
    };
    let from_id = resolve(from).unwrap_or_else(|| from.to_owned());
    let to_id = resolve(to).unwrap_or_else(|| to.to_owned());
    let graph = ArchitectureGraph::from_model(&context.model);
    match shortest_path(&graph, &from_id, &to_id) {
        Ok(path) => ShortestPathResponse {
            from: from.into(),
            to: to.into(),
            length: path.len().saturating_sub(1),
            path,
            reachable: true,
            error: None,
        },
        Err(
            error @ (PathError::MissingSource(_)
            | PathError::MissingTarget(_)
            | PathError::Unreachable { .. }),
        ) => ShortestPathResponse {
            from: from.into(),
            to: to.into(),
            path: vec![],
            length: 0,
            reachable: false,
            error: Some(error.to_string()),
        },
    }
}

#[derive(Debug, Serialize)]
pub struct TopologicalSortResponse {
    pub order: Vec<String>,
    pub has_cycle: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[must_use]
pub fn topological_sort_response(context: &DatasetContext) -> TopologicalSortResponse {
    match topological_sort(&ArchitectureGraph::from_model(&context.model)) {
        Ok(order) => TopologicalSortResponse {
            order,
            has_cycle: false,
            error: None,
        },
        Err(error) => TopologicalSortResponse {
            order: vec![],
            has_cycle: true,
            error: Some(error.to_string()),
        },
    }
}

#[derive(Debug, Serialize)]
pub struct ViolationsResponse {
    pub violations: Vec<serde_json::Value>,
    pub total_checked: usize,
    pub total_violated: usize,
    pub unlabeled: Vec<String>,
    pub policy_loaded: bool,
    pub status: &'static str,
    pub message: &'static str,
    pub next_steps: Vec<&'static str>,
}

#[must_use]
pub fn violations_response() -> ViolationsResponse {
    ViolationsResponse {
        violations: vec![],
        total_checked: 0,
        total_violated: 0,
        unlabeled: vec![],
        policy_loaded: false,
        status: "no_policy_loaded",
        message: "No layer policy is loaded; no edges were checked. An empty violation set here does not mean the architecture is layer-clean.",
        next_steps: vec![
            "Create a layer policy at .arch/layers.yaml with named layers and an order.",
            "Re-run `arch-rust --robot-violations` once the policy file is in place.",
        ],
    }
}
