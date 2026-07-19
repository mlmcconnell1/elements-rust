//! Deterministic paths, reachability, and reverse-dependency impact.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::{ArchitectureGraph, ArchitectureModel, GraphEdge};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PathError {
    MissingSource(String),
    MissingTarget(String),
    Unreachable { from: String, to: String },
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingSource(id) => write!(f, "source node {id:?} not found"),
            Self::MissingTarget(id) => write!(f, "target node {id:?} not found"),
            Self::Unreachable { from, to } => write!(f, "no path from {from:?} to {to:?}"),
        }
    }
}

impl std::error::Error for PathError {}

/// Returns the deterministic breadth-first shortest dependency path.
///
/// # Errors
///
/// Returns a typed error when either endpoint is missing or no path exists.
pub fn shortest_path(
    graph: &ArchitectureGraph,
    from: &str,
    to: &str,
) -> Result<Vec<String>, PathError> {
    if graph.node(from).is_none() {
        return Err(PathError::MissingSource(from.into()));
    }
    if graph.node(to).is_none() {
        return Err(PathError::MissingTarget(to.into()));
    }
    if from == to {
        return Ok(vec![from.into()]);
    }
    let mut queue = VecDeque::from([from.to_owned()]);
    let mut predecessor = BTreeMap::<String, String>::new();
    let mut seen = BTreeSet::from([from.to_owned()]);
    while let Some(current) = queue.pop_front() {
        for neighbor in graph
            .dependencies_from(&current)
            .into_iter()
            .map(GraphEdge::target)
            .collect::<BTreeSet<_>>()
        {
            if !seen.insert(neighbor.to_owned()) {
                continue;
            }
            predecessor.insert(neighbor.to_owned(), current.clone());
            if neighbor == to {
                let mut cursor = to.to_owned();
                let mut path = vec![cursor.clone()];
                while let Some(previous) = predecessor.get(&cursor) {
                    path.push(previous.clone());
                    cursor.clone_from(previous);
                }
                path.reverse();
                return Ok(path);
            }
            queue.push_back(neighbor.to_owned());
        }
    }
    Err(PathError::Unreachable {
        from: from.into(),
        to: to.into(),
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImpactedNode {
    pub id: String,
    pub distance: usize,
    pub changed: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImpactResult {
    pub changed_ids: Vec<String>,
    pub impacted: Vec<ImpactedNode>,
    pub unresolved_paths: Vec<String>,
    pub max_depth: usize,
}

#[must_use]
pub fn impact_from_paths(
    model: &ArchitectureModel,
    graph: &ArchitectureGraph,
    changed_paths: impl IntoIterator<Item = impl AsRef<str>>,
    max_depth: usize,
) -> ImpactResult {
    let mut changed = BTreeSet::new();
    let mut unresolved = BTreeSet::new();
    for path in changed_paths {
        let path = path.as_ref();
        match model.element_by_path(path) {
            Ok(element) => {
                changed.insert(element.common.id.clone());
            }
            Err(_) => {
                unresolved.insert(path.to_owned());
            }
        }
    }
    let distances = reverse_distances(graph, changed.iter().map(String::as_str), max_depth);
    let mut impacted = distances
        .into_iter()
        .map(|(id, distance)| ImpactedNode {
            changed: changed.contains(&id),
            id,
            distance,
        })
        .collect::<Vec<_>>();
    impacted.sort_by(|a, b| a.distance.cmp(&b.distance).then_with(|| a.id.cmp(&b.id)));
    ImpactResult {
        changed_ids: changed.into_iter().collect(),
        impacted,
        unresolved_paths: unresolved.into_iter().collect(),
        max_depth,
    }
}

#[must_use]
pub fn reverse_distances<'a>(
    graph: &ArchitectureGraph,
    roots: impl IntoIterator<Item = &'a str>,
    max_depth: usize,
) -> BTreeMap<String, usize> {
    let mut distances = BTreeMap::new();
    let mut queue = VecDeque::new();
    for root in roots.into_iter().collect::<BTreeSet<_>>() {
        if graph.node(root).is_some() {
            distances.insert(root.to_owned(), 0);
            queue.push_back(root.to_owned());
        }
    }
    while let Some(current) = queue.pop_front() {
        let distance = distances[&current];
        if distance >= max_depth {
            continue;
        }
        for dependent in graph
            .dependencies_to(&current)
            .into_iter()
            .map(GraphEdge::source)
            .collect::<BTreeSet<_>>()
        {
            if distances.contains_key(dependent) {
                continue;
            }
            distances.insert(dependent.to_owned(), distance + 1);
            queue.push_back(dependent.to_owned());
        }
    }
    distances
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::Record;

    fn model_and_graph() -> (ArchitectureModel, ArchitectureGraph) {
        let json = [
            r#"{"record_type":"element","id":"a","kind":"file","semantic_locator":{"kind":"file","repo_relative_path":"a.go"}}"#,
            r#"{"record_type":"element","id":"b","kind":"file","semantic_locator":{"kind":"file","repo_relative_path":"b.go"}}"#,
            r#"{"record_type":"element","id":"c","kind":"file","semantic_locator":{"kind":"file","repo_relative_path":"c.go"}}"#,
            r#"{"record_type":"element","id":"d","kind":"file","semantic_locator":{"kind":"file","repo_relative_path":"d.go"}}"#,
            r#"{"record_type":"dependency","id":"ab","source":"a","target":"b","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"ac","source":"a","target":"c","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"bd","source":"b","target":"d","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"cd","source":"c","target":"d","kind":"call"}"#,
        ];
        let model = ArchitectureModel::from_records(
            json.into_iter()
                .map(|line| serde_json::from_str::<Record>(line).unwrap()),
        )
        .unwrap();
        let graph = ArchitectureGraph::from_model(&model);
        (model, graph)
    }

    #[test]
    fn shortest_path_is_stable_and_typed() {
        let (_, graph) = model_and_graph();
        assert_eq!(shortest_path(&graph, "a", "d").unwrap(), ["a", "b", "d"]);
        assert_eq!(shortest_path(&graph, "a", "a").unwrap(), ["a"]);
        assert!(matches!(
            shortest_path(&graph, "missing", "a"),
            Err(PathError::MissingSource(_))
        ));
        assert!(matches!(
            shortest_path(&graph, "d", "a"),
            Err(PathError::Unreachable { .. })
        ));
    }

    #[test]
    fn impact_maps_paths_and_bounds_reverse_closure() {
        let (model, graph) = model_and_graph();
        let impact = impact_from_paths(&model, &graph, ["d.go", "unknown.go", "d.go"], 1);
        assert_eq!(impact.changed_ids, ["d"]);
        assert_eq!(impact.unresolved_paths, ["unknown.go"]);
        assert_eq!(
            impact
                .impacted
                .iter()
                .map(|node| (node.id.as_str(), node.distance, node.changed))
                .collect::<Vec<_>>(),
            [("d", 0, true), ("b", 1, false), ("c", 1, false)]
        );
    }

    #[test]
    fn reverse_distances_choose_minimum_across_roots() {
        let (_, graph) = model_and_graph();
        assert_eq!(
            reverse_distances(&graph, ["b", "d"], 3),
            BTreeMap::from([
                ("a".into(), 1),
                ("b".into(), 0),
                ("c".into(), 1),
                ("d".into(), 0),
            ])
        );
    }
}
