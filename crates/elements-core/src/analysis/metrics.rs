//! Deterministic degree metrics and connectivity rankings.
use crate::ArchitectureGraph;
use elements_schema::ElementKind;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DegreeMetrics {
    pub id: String,
    pub fan_in: usize,
    pub fan_out: usize,
    pub unique_fan_in: usize,
    pub unique_fan_out: usize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hotspot {
    pub id: String,
    pub fan_in: usize,
    pub fan_out: usize,
    pub score: usize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectivityBridge {
    pub id: String,
    pub fan_in: usize,
    pub fan_out: usize,
    pub score: usize,
}

/// Edge degrees match Go semantics; unique fields deduplicate parallel relations.
#[must_use]
pub fn degree_metrics(graph: &ArchitectureGraph, id: &str) -> Option<DegreeMetrics> {
    degree_within(graph, id, None)
}
fn degree_within(
    graph: &ArchitectureGraph,
    id: &str,
    allowed: Option<&BTreeSet<String>>,
) -> Option<DegreeMetrics> {
    graph.node(id)?;
    let incoming = graph
        .dependencies_to(id)
        .into_iter()
        .filter(|e| allowed.is_none_or(|ids| ids.contains(e.source())))
        .collect::<Vec<_>>();
    let outgoing = graph
        .dependencies_from(id)
        .into_iter()
        .filter(|e| allowed.is_none_or(|ids| ids.contains(e.target())))
        .collect::<Vec<_>>();
    Some(DegreeMetrics {
        id: id.into(),
        fan_in: incoming.len(),
        fan_out: outgoing.len(),
        unique_fan_in: incoming
            .iter()
            .map(|e| e.source())
            .collect::<BTreeSet<_>>()
            .len(),
        unique_fan_out: outgoing
            .iter()
            .map(|e| e.target())
            .collect::<BTreeSet<_>>()
            .len(),
    })
}

#[must_use]
pub fn hotspots(graph: &ArchitectureGraph, limit: usize) -> Vec<Hotspot> {
    hotspots_where(graph, limit, |_| true)
}
/// Ranks an induced caller-selected subgraph, ready for CLI scope/kind filters.
#[must_use]
pub fn hotspots_where(
    graph: &ArchitectureGraph,
    limit: usize,
    include: impl Fn(&str) -> bool,
) -> Vec<Hotspot> {
    let allowed = graph
        .node_ids()
        .filter(|id| include(id))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let mut out = allowed
        .iter()
        .filter_map(|id| degree_within(graph, id, Some(&allowed)))
        .map(|d| Hotspot {
            id: d.id,
            fan_in: d.fan_in,
            fan_out: d.fan_out,
            score: d.fan_in + d.fan_out,
        })
        .collect::<Vec<_>>();
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    if limit > 0 {
        out.truncate(limit);
    }
    out
}

#[must_use]
pub fn bridges(graph: &ArchitectureGraph, limit: usize) -> Vec<ConnectivityBridge> {
    bridges_where(graph, limit, |_| true)
}
/// Ranks file/package bridges in an induced caller-selected subgraph.
#[must_use]
pub fn bridges_where(
    graph: &ArchitectureGraph,
    limit: usize,
    include: impl Fn(&str) -> bool,
) -> Vec<ConnectivityBridge> {
    let allowed = graph
        .node_ids()
        .filter(|id| include(id))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let mut out = allowed
        .iter()
        .filter(|id| {
            graph
                .node(id)
                .is_some_and(|n| matches!(n.kind, ElementKind::File | ElementKind::Package))
        })
        .filter_map(|id| degree_within(graph, id, Some(&allowed)))
        .filter(|d| d.fan_in > 0 && d.fan_out > 0)
        .map(|d| ConnectivityBridge {
            id: d.id,
            fan_in: d.fan_in,
            fan_out: d.fan_out,
            score: d.fan_in * d.fan_out,
        })
        .collect::<Vec<_>>();
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    if limit > 0 {
        out.truncate(limit);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ArchitectureModel;
    use elements_schema::Record;
    fn graph(records: &[&str]) -> ArchitectureGraph {
        let records = records
            .iter()
            .map(|s| serde_json::from_str::<Record>(s).unwrap());
        ArchitectureGraph::from_model(&ArchitectureModel::from_records(records).unwrap())
    }
    #[test]
    fn isolated_and_tie_ordering() {
        let g = graph(&[
            r#"{"record_type":"element","id":"z","kind":"file"}"#,
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
        ]);
        assert_eq!(
            hotspots(&g, 0)
                .iter()
                .map(|x| x.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "z"]
        );
        assert!(bridges(&g, 0).is_empty());
    }
    #[test]
    fn parallel_edges_have_edge_and_unique_degrees() {
        let g = graph(&[
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"e1","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"e2","source":"a","target":"b","kind":"import"}"#,
        ]);
        assert_eq!(
            degree_metrics(&g, "a"),
            Some(DegreeMetrics {
                id: "a".into(),
                fan_in: 0,
                fan_out: 2,
                unique_fan_in: 0,
                unique_fan_out: 1
            })
        );
        assert_eq!(hotspots(&g, 1)[0].id, "a");
    }
    #[test]
    fn cyclic_bridges_are_stable_and_limited() {
        let g = graph(&[
            r#"{"record_type":"element","id":"c","kind":"file"}"#,
            r#"{"record_type":"element","id":"b","kind":"file"}"#,
            r#"{"record_type":"element","id":"a","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"ab","source":"a","target":"b","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"bc","source":"b","target":"c","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"ca","source":"c","target":"a","kind":"call"}"#,
        ]);
        assert_eq!(
            bridges(&g, 2)
                .iter()
                .map(|x| x.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(bridges(&g, 0).iter().all(|x| x.score == 1));
    }
    #[test]
    fn filter_recomputes_visible_subgraph_metrics() {
        let g = graph(&[
            r#"{"record_type":"element","id":"hub","kind":"file"}"#,
            r#"{"record_type":"element","id":"peer","kind":"file"}"#,
            r#"{"record_type":"element","id":"leaf","kind":"file"}"#,
            r#"{"record_type":"element","id":"test","kind":"file"}"#,
            r#"{"record_type":"dependency","id":"th","source":"test","target":"hub","kind":"call"}"#,
            r#"{"record_type":"dependency","id":"pl","source":"peer","target":"leaf","kind":"call"}"#,
        ]);
        let h = hotspots_where(&g, 0, |id| id != "test");
        assert_eq!((&h[0].id, &h[1].id), (&"leaf".into(), &"peer".into()));
        assert_eq!(h.iter().find(|x| x.id == "hub").unwrap().score, 0);
    }
}
