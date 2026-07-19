//! Deterministic graph projection of an [`ArchitectureModel`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use elements_schema::{Containment, Dependency, Element, Record};

use crate::ArchitectureModel;

/// Distinguishes semantic dependencies from structural containment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelationKind {
    Dependency,
    Containment,
}

/// A graph relation. `id` is the canonical CCSM record ID.
#[derive(Clone, Debug, PartialEq)]
pub enum GraphEdge {
    Dependency(Dependency),
    Containment(Containment),
}

impl GraphEdge {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Dependency(edge) => &edge.common.id,
            Self::Containment(edge) => &edge.common.id,
        }
    }

    #[must_use]
    pub const fn relation_kind(&self) -> RelationKind {
        match self {
            Self::Dependency(_) => RelationKind::Dependency,
            Self::Containment(_) => RelationKind::Containment,
        }
    }

    #[must_use]
    pub fn source(&self) -> &str {
        match self {
            Self::Dependency(edge) => &edge.source,
            Self::Containment(edge) => &edge.parent,
        }
    }

    #[must_use]
    pub fn target(&self) -> &str {
        match self {
            Self::Dependency(edge) => &edge.target,
            Self::Containment(edge) => &edge.child,
        }
    }
}

/// Canonical directed graph with stable iteration and traversal order.
///
/// Dependency adjacency deliberately excludes containment, so structural
/// hierarchy cannot distort dependency analysis. Containment has parallel
/// indexes and is included only by APIs which explicitly request it.
#[derive(Clone, Debug, Default)]
pub struct ArchitectureGraph {
    nodes: BTreeMap<String, Element>,
    dependencies: BTreeMap<String, GraphEdge>,
    containments: BTreeMap<String, GraphEdge>,
    forward: BTreeMap<String, Vec<String>>,
    reverse: BTreeMap<String, Vec<String>>,
    children: BTreeMap<String, Vec<String>>,
    parents: BTreeMap<String, Vec<String>>,
}

impl ArchitectureGraph {
    /// Projects elements and relations whose two endpoints exist in `model`.
    /// Dangling relations remain available in the model but are not graph edges.
    #[must_use]
    pub fn from_model(model: &ArchitectureModel) -> Self {
        let nodes = model
            .elements()
            .map(|element| (element.common.id.clone(), element.clone()))
            .collect::<BTreeMap<_, _>>();
        let mut graph = Self {
            nodes,
            ..Self::default()
        };

        for record in model.records() {
            match record {
                Record::Dependency(edge)
                    if graph.nodes.contains_key(&edge.source)
                        && graph.nodes.contains_key(&edge.target) =>
                {
                    graph
                        .forward
                        .entry(edge.source.clone())
                        .or_default()
                        .push(edge.common.id.clone());
                    graph
                        .reverse
                        .entry(edge.target.clone())
                        .or_default()
                        .push(edge.common.id.clone());
                    graph
                        .dependencies
                        .insert(edge.common.id.clone(), GraphEdge::Dependency(edge.clone()));
                }
                Record::Containment(edge)
                    if graph.nodes.contains_key(&edge.parent)
                        && graph.nodes.contains_key(&edge.child) =>
                {
                    graph
                        .children
                        .entry(edge.parent.clone())
                        .or_default()
                        .push(edge.common.id.clone());
                    graph
                        .parents
                        .entry(edge.child.clone())
                        .or_default()
                        .push(edge.common.id.clone());
                    graph
                        .containments
                        .insert(edge.common.id.clone(), GraphEdge::Containment(edge.clone()));
                }
                _ => {}
            }
        }
        graph
    }

    #[must_use]
    pub fn node(&self, id: &str) -> Option<&Element> {
        self.nodes.get(id)
    }
    pub fn nodes(&self) -> impl ExactSizeIterator<Item = &Element> {
        self.nodes.values()
    }
    pub fn node_ids(&self) -> impl ExactSizeIterator<Item = &str> {
        self.nodes.keys().map(String::as_str)
    }
    pub fn dependency_edges(&self) -> impl ExactSizeIterator<Item = &GraphEdge> {
        self.dependencies.values()
    }
    pub fn containment_edges(&self) -> impl ExactSizeIterator<Item = &GraphEdge> {
        self.containments.values()
    }

    #[must_use]
    pub fn dependencies_from(&self, id: &str) -> Vec<&GraphEdge> {
        Self::edge_refs(&self.forward, id, &self.dependencies)
    }
    #[must_use]
    pub fn dependencies_to(&self, id: &str) -> Vec<&GraphEdge> {
        Self::edge_refs(&self.reverse, id, &self.dependencies)
    }
    #[must_use]
    pub fn containments_from(&self, id: &str) -> Vec<&GraphEdge> {
        Self::edge_refs(&self.children, id, &self.containments)
    }
    #[must_use]
    pub fn containments_to(&self, id: &str) -> Vec<&GraphEdge> {
        Self::edge_refs(&self.parents, id, &self.containments)
    }

    fn edge_refs<'a>(
        index: &'a BTreeMap<String, Vec<String>>,
        id: &str,
        edges: &'a BTreeMap<String, GraphEdge>,
    ) -> Vec<&'a GraphEdge> {
        index
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|edge_id| edges.get(edge_id))
            .collect()
    }

    /// Returns an induced subgraph. Parallel edges and containment semantics are preserved.
    #[must_use]
    pub fn subgraph<'a>(&self, keep: impl IntoIterator<Item = &'a str>) -> Self {
        let keep = keep.into_iter().collect::<BTreeSet<_>>();
        let mut result = Self {
            nodes: self
                .nodes
                .iter()
                .filter(|(id, _)| keep.contains(id.as_str()))
                .map(|(id, node)| (id.clone(), node.clone()))
                .collect(),
            ..Self::default()
        };
        for edge in self.dependencies.values().chain(self.containments.values()) {
            if result.nodes.contains_key(edge.source()) && result.nodes.contains_key(edge.target())
            {
                match edge {
                    GraphEdge::Dependency(value) => {
                        result
                            .forward
                            .entry(value.source.clone())
                            .or_default()
                            .push(value.common.id.clone());
                        result
                            .reverse
                            .entry(value.target.clone())
                            .or_default()
                            .push(value.common.id.clone());
                        result
                            .dependencies
                            .insert(value.common.id.clone(), edge.clone());
                    }
                    GraphEdge::Containment(value) => {
                        result
                            .children
                            .entry(value.parent.clone())
                            .or_default()
                            .push(value.common.id.clone());
                        result
                            .parents
                            .entry(value.child.clone())
                            .or_default()
                            .push(value.common.id.clone());
                        result
                            .containments
                            .insert(value.common.id.clone(), edge.clone());
                    }
                }
            }
        }
        result
    }

    /// Breadth-first dependency traversal with deterministic neighbor ordering.
    /// The start node is included when it exists.
    #[must_use]
    pub fn reachable_from(&self, start: &str) -> Vec<String> {
        if !self.nodes.contains_key(start) {
            return Vec::new();
        }
        let mut seen = BTreeSet::from([start]);
        let mut queue = VecDeque::from([start]);
        let mut result = Vec::new();
        while let Some(id) = queue.pop_front() {
            result.push(id.to_owned());
            let neighbors = self
                .dependencies_from(id)
                .into_iter()
                .map(GraphEdge::target)
                .collect::<BTreeSet<_>>();
            for neighbor in neighbors {
                if seen.insert(neighbor) {
                    queue.push_back(neighbor);
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(json: &str) -> Record {
        serde_json::from_str(json).unwrap()
    }
    fn graph(records: &[&str]) -> ArchitectureGraph {
        ArchitectureGraph::from_model(
            &ArchitectureModel::from_records(records.iter().map(|json| record(json))).unwrap(),
        )
    }

    #[test]
    fn orders_nodes_and_parallel_edges_by_canonical_id() {
        let graph = graph(&[
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"z","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"element","id":"isolated","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"a-edge","source":"a","target":"b","kind":"import"}"#,
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
        ]);
        assert_eq!(graph.node_ids().collect::<Vec<_>>(), ["a", "b", "isolated"]);
        assert_eq!(
            graph
                .dependencies_from("a")
                .iter()
                .map(|e| e.id())
                .collect::<Vec<_>>(),
            ["a-edge", "z"]
        );
        assert_eq!(
            graph
                .dependencies_to("b")
                .iter()
                .map(|e| e.id())
                .collect::<Vec<_>>(),
            ["a-edge", "z"]
        );
        assert!(graph.dependencies_from("isolated").is_empty());
    }

    #[test]
    fn containment_is_indexed_separately_from_dependencies() {
        let graph = graph(&[
            r#"{"record_type":"element","id":"parent","kind":"package"}"#,
            r#"{"record_type":"element","id":"child","kind":"file"}"#,
            r#"{"record_type":"containment","id":"contains","parent":"parent","child":"child","is_primary":true}"#,
        ]);
        assert!(graph.dependencies_from("parent").is_empty());
        assert_eq!(graph.containments_from("parent")[0].target(), "child");
        assert_eq!(graph.containments_to("child")[0].source(), "parent");
    }

    #[test]
    fn induced_subgraph_filters_relations_and_preserves_semantics() {
        let graph = graph(&[
            r#"{"record_type":"element","id":"a","kind":"package"}"#,
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"element","id":"c","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"ab","source":"a","target":"b","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"bc","source":"b","target":"c","kind":"call"}"#,
            r#"{"record_type":"containment","id":"ac","parent":"a","child":"c"}"#,
        ]);
        let sub = graph.subgraph(["a", "b"]);
        assert_eq!(sub.node_ids().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(
            sub.dependency_edges()
                .map(GraphEdge::id)
                .collect::<Vec<_>>(),
            ["ab"]
        );
        assert_eq!(sub.containment_edges().count(), 0);
    }

    #[test]
    fn traversal_is_stable_deduplicated_and_ignores_dangling_edges() {
        let graph = graph(&[
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"element","id":"c","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"ac","source":"a","target":"c","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"ab2","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"ab1","source":"a","target":"b","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"missing","source":"a","target":"x","kind":"import"}"#,
        ]);
        assert_eq!(graph.reachable_from("a"), ["a", "b", "c"]);
        assert!(graph.reachable_from("x").is_empty());
        assert_eq!(graph.dependency_edges().count(), 3);
    }
}
