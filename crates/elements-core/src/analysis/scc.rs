//! Strongly connected components, cycle detection, and topological ordering.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    error::Error,
    fmt,
};

use crate::ArchitectureGraph;

/// A graph cannot be topologically ordered because it contains dependency cycles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologicalSortError {
    /// Deterministically ordered cyclic strongly connected components.
    pub cycles: Vec<Vec<String>>,
}

impl fmt::Display for TopologicalSortError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("graph contains cycles: topological sort is not possible")
    }
}

impl Error for TopologicalSortError {}

/// Returns dependency-graph SCCs using Tarjan's algorithm.
///
/// Nodes and neighbors are visited by canonical ID. Component members retain
/// Tarjan pop order, matching the Go analysis implementation's observable
/// ordering while remaining independent of record and edge insertion order.
#[must_use]
pub fn strongly_connected_components(graph: &ArchitectureGraph) -> Vec<Vec<String>> {
    struct Tarjan<'a> {
        graph: &'a ArchitectureGraph,
        next_index: usize,
        stack: Vec<String>,
        on_stack: BTreeSet<String>,
        indices: BTreeMap<String, usize>,
        lowlinks: BTreeMap<String, usize>,
        components: Vec<Vec<String>>,
    }

    impl Tarjan<'_> {
        fn connect(&mut self, node: &str) {
            struct Frame {
                node: String,
                neighbors: Vec<String>,
                next_neighbor: usize,
            }

            self.discover(node);
            let mut frames = vec![Frame {
                node: node.to_owned(),
                neighbors: dependency_targets(self.graph, node),
                next_neighbor: 0,
            }];
            while let Some(frame) = frames.last_mut() {
                if let Some(neighbor) = frame.neighbors.get(frame.next_neighbor).cloned() {
                    frame.next_neighbor += 1;
                    if !self.indices.contains_key(&neighbor) {
                        self.discover(&neighbor);
                        frames.push(Frame {
                            node: neighbor.clone(),
                            neighbors: dependency_targets(self.graph, &neighbor),
                            next_neighbor: 0,
                        });
                    } else if self.on_stack.contains(&neighbor) {
                        let neighbor_index = self.indices[&neighbor];
                        self.lower(&frame.node, neighbor_index);
                    }
                    continue;
                }

                let completed = frames.pop().expect("active DFS frame").node;
                if self.lowlinks[&completed] == self.indices[&completed] {
                    let mut component = Vec::new();
                    loop {
                        let member = self.stack.pop().expect("SCC root remains on Tarjan stack");
                        self.on_stack.remove(&member);
                        let is_root = member == completed;
                        component.push(member);
                        if is_root {
                            break;
                        }
                    }
                    self.components.push(component);
                }
                if let Some(parent) = frames.last() {
                    self.lower(&parent.node, self.lowlinks[&completed]);
                }
            }
        }

        fn discover(&mut self, node: &str) {
            let index = self.next_index;
            self.next_index += 1;
            self.indices.insert(node.to_owned(), index);
            self.lowlinks.insert(node.to_owned(), index);
            self.stack.push(node.to_owned());
            self.on_stack.insert(node.to_owned());
        }

        fn lower(&mut self, node: &str, candidate: usize) {
            self.lowlinks
                .entry(node.to_owned())
                .and_modify(|value| *value = (*value).min(candidate));
        }
    }

    let mut state = Tarjan {
        graph,
        next_index: 0,
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        indices: BTreeMap::new(),
        lowlinks: BTreeMap::new(),
        components: Vec::new(),
    };
    for node in graph.node_ids() {
        if !state.indices.contains_key(node) {
            state.connect(node);
        }
    }
    state.components
}

/// Returns SCCs that are cycles: multi-node components and self-loops.
#[must_use]
pub fn cycles(graph: &ArchitectureGraph) -> Vec<Vec<String>> {
    strongly_connected_components(graph)
        .into_iter()
        .filter(|component| {
            component.len() > 1
                || dependency_targets(graph, &component[0])
                    .binary_search(&component[0])
                    .is_ok()
        })
        .collect()
}

/// Returns a deterministic dependency topological order.
///
/// Parallel dependencies are counted independently, as in the Go engine. An
/// isolated node is included. On a cyclic graph the error carries the exact
/// cyclic components so callers need not parse its human-readable message.
///
/// # Errors
///
/// Returns [`TopologicalSortError`] with the deterministic cycle components
/// when the dependency graph is cyclic.
pub fn topological_sort(graph: &ArchitectureGraph) -> Result<Vec<String>, TopologicalSortError> {
    let mut in_degree = graph
        .node_ids()
        .map(|id| (id.to_owned(), 0_usize))
        .collect::<BTreeMap<_, _>>();
    for edge in graph.dependency_edges() {
        if let Some(degree) = in_degree.get_mut(edge.target()) {
            *degree += 1;
        }
    }

    let mut queue = in_degree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(id, _)| id.clone())
        .collect::<VecDeque<_>>();
    let mut order = Vec::with_capacity(in_degree.len());
    while let Some(node) = queue.pop_front() {
        order.push(node.clone());
        // Do not deduplicate: every parallel edge contributed to in-degree.
        let mut targets = graph
            .dependencies_from(&node)
            .into_iter()
            .map(|edge| edge.target().to_owned())
            .collect::<Vec<_>>();
        targets.sort();
        for target in targets {
            let Some(degree) = in_degree.get_mut(&target) else {
                continue;
            };
            *degree -= 1;
            if *degree == 0 {
                queue.push_back(target);
            }
        }
    }

    if order.len() == in_degree.len() {
        Ok(order)
    } else {
        Err(TopologicalSortError {
            cycles: cycles(graph),
        })
    }
}

fn dependency_targets(graph: &ArchitectureGraph, node: &str) -> Vec<String> {
    let mut targets = graph
        .dependencies_from(node)
        .into_iter()
        .map(|edge| edge.target().to_owned())
        .collect::<Vec<_>>();
    targets.sort();
    targets.dedup();
    targets
}

#[cfg(test)]
mod tests {
    use elements_schema::Record;

    use super::*;
    use crate::ArchitectureModel;

    fn graph(records: &[&str]) -> ArchitectureGraph {
        ArchitectureGraph::from_model(
            &ArchitectureModel::from_records(
                records
                    .iter()
                    .map(|json| serde_json::from_str::<Record>(json).unwrap()),
            )
            .unwrap(),
        )
    }

    #[test]
    fn sccs_are_deterministic_and_include_isolated_nodes() {
        let graph = graph(&[
            r#"{"record_type":"element","id":"z","kind":"file"}"#,
            r#"{"record_type":"element","id":"c","kind":"file"}"#,
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"ca","source":"c","target":"a","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"ab","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"bc","source":"b","target":"c","kind":"call"}"#,
        ]);

        assert_eq!(
            strongly_connected_components(&graph),
            [vec!["c", "b", "a"], vec!["z"]]
        );
        assert_eq!(cycles(&graph), [vec!["c", "b", "a"]]);
    }

    #[test]
    fn self_loop_is_a_cycle_but_plain_singleton_is_not() {
        let graph = graph(&[
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"aa","source":"a","target":"a","kind":"call"}"#,
        ]);

        assert_eq!(cycles(&graph), [vec!["a"]]);
    }

    #[test]
    fn topological_sort_handles_parallel_edges_and_isolated_nodes() {
        let graph = graph(&[
            r#"{"record_type":"element","id":"d","kind":"file"}"#,
            r#"{"record_type":"element","id":"c","kind":"file"}"#,
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"ab2","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"ac","source":"a","target":"c","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"ab1","source":"a","target":"b","kind":"import"}"#,
            r#"{"record_type":"dependency","id":"bc","source":"b","target":"c","kind":"call"}"#,
        ]);

        assert_eq!(topological_sort(&graph).unwrap(), ["a", "d", "b", "c"]);
    }

    #[test]
    fn cyclic_sort_error_exposes_cycle_components() {
        let graph = graph(&[
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"ab","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"ba","source":"b","target":"a","kind":"call"}"#,
        ]);

        let error = topological_sort(&graph).unwrap_err();
        assert_eq!(error.cycles, [vec!["b", "a"]]);
        assert_eq!(
            error.to_string(),
            "graph contains cycles: topological sort is not possible"
        );
    }
}
