//! Reproducible large-graph scale harness.
//!
//! Run with `cargo run --release -p elements-core --example graph_scale -- 10000 4`.

use std::{
    collections::BTreeSet,
    env,
    hint::black_box,
    time::{Duration, Instant},
};

use elements_core::{
    ArchitectureGraph, ArchitectureModel, OrphanMode, Overlay, architecture_rollup, degree_metrics,
    layers, reverse_distances, shortest_path, strongly_connected_components,
};
use elements_schema::Record;
use serde_json::json;

const DEFAULT_NODES: usize = 10_000;
const DEFAULT_FAN_OUT: usize = 4;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let nodes = argument(1, DEFAULT_NODES)?;
    let fan_out = argument(2, DEFAULT_FAN_OUT)?;
    if nodes < 2 || fan_out == 0 || fan_out >= nodes {
        return Err("nodes must be >= 2 and fan_out must be in 1..nodes".into());
    }

    let (records, generation) = timed(|| synthetic_records(nodes, fan_out));
    let record_count = records.len();
    let (model, model_time) = timed(|| ArchitectureModel::from_records(records).unwrap());
    let (graph, graph_time) = timed(|| ArchitectureGraph::from_model(&model));
    let edge_count = graph.dependency_edges().len();

    let (sccs, scc_time) = timed(|| strongly_connected_components(&graph));
    let target = node_id(nodes - 1);
    let (path, path_time) = timed(|| shortest_path(&graph, &node_id(0), &target).unwrap());
    let (reverse, reverse_time) = timed(|| reverse_distances(&graph, [target.as_str()], nodes));
    let (metrics, metrics_time) = timed(|| {
        graph
            .node_ids()
            .map(|id| degree_metrics(&graph, id).unwrap())
            .collect::<Vec<_>>()
    });
    let overlay = Overlay::build(&model, [], OrphanMode::Warn)?;
    let (layer_result, layers_time) = timed(|| layers(&graph, &overlay, None));
    let (rollup, rollup_time) = timed(|| architecture_rollup(&graph, &overlay, None, 12));

    let mut checksum = Checksum::default();
    checksum.usize(nodes);
    checksum.usize(edge_count);
    for component in &sccs {
        checksum.usize(component.len());
        for id in component {
            checksum.text(id);
        }
    }
    for id in &path {
        checksum.text(id);
    }
    for (id, distance) in &reverse {
        checksum.text(id);
        checksum.usize(*distance);
    }
    for metric in &metrics {
        checksum.text(&metric.id);
        checksum.usize(metric.fan_in);
        checksum.usize(metric.fan_out);
    }
    for id in &layer_result.unlabeled {
        checksum.text(id);
    }
    for subsystem in &rollup.subsystems {
        checksum.text(&subsystem.label);
        checksum.usize(subsystem.node_ids.len());
    }

    // This is deliberately a transparent lower-bound proxy, not a heap measurement.
    // It makes structural growth visible without allocator-specific dependencies.
    let id_width = node_id(nodes - 1).len();
    let endpoint_id_bytes = nodes * id_width + edge_count * (2 * id_width + 16);
    println!(
        "graph_scale nodes={nodes} fan_out={fan_out} records={record_count} edges={edge_count}"
    );
    println!(
        "memory_proxy endpoint_id_bytes={endpoint_id_bytes} (excludes maps, vectors, and object overhead)"
    );
    print_time("generate", generation);
    print_time("model", model_time);
    print_time("graph", graph_time);
    print_time("scc", scc_time);
    print_time("shortest_path", path_time);
    print_time("reverse_closure", reverse_time);
    print_time("all_degree_metrics", metrics_time);
    print_time("layers", layers_time);
    print_time("rollup", rollup_time);
    println!(
        "results sccs={} path_nodes={} reverse_nodes={} metrics={} subsystems={} checksum={:016x}",
        sccs.len(),
        path.len(),
        reverse.len(),
        metrics.len(),
        rollup.subsystems.len(),
        checksum.0
    );
    black_box((graph, layer_result, rollup));
    Ok(())
}

fn argument(index: usize, default: usize) -> Result<usize, Box<dyn std::error::Error>> {
    env::args()
        .nth(index)
        .map_or(Ok(default), |value| Ok(value.parse()?))
}

fn synthetic_records(nodes: usize, fan_out: usize) -> Vec<Record> {
    let mut records = Vec::with_capacity(nodes * (fan_out + 1));
    for index in 0..nodes {
        records.push(
            serde_json::from_value(json!({
                "record_type": "element",
                "id": node_id(index),
                "kind": "file",
                "semantic_locator": {
                    "kind": "file",
                    "repo_relative_path": format!("subsystem_{:03}/file_{index:08}.rs", index % 100)
                },
                "loc": 100
            }))
            .unwrap(),
        );
    }
    let mut seen = BTreeSet::new();
    for source in 0..nodes {
        for offset in 1..=fan_out {
            // The first edge forms a ring, while quadratic offsets add stable
            // long-range connectivity without randomness.
            let target = (source + offset * offset) % nodes;
            if seen.insert((source, target)) {
                records.push(
                    serde_json::from_value(json!({
                        "record_type": "dependency",
                        "id": format!("edge:{source:08}:{target:08}"),
                        "source": node_id(source),
                        "target": node_id(target),
                        "kind": "call"
                    }))
                    .unwrap(),
                );
            }
        }
    }
    records
}

fn node_id(index: usize) -> String {
    format!("file:{index:08}")
}

fn timed<T>(operation: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let result = operation();
    (result, start.elapsed())
}

fn print_time(label: &str, duration: Duration) {
    println!(
        "timing {label:<18} {:>10.3} ms",
        duration.as_secs_f64() * 1_000.0
    );
}

#[derive(Default)]
struct Checksum(u64);

impl Checksum {
    fn text(&mut self, value: &str) {
        for byte in value.bytes() {
            self.0 ^= u64::from(byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn usize(&mut self, value: usize) {
        self.text(&value.to_string());
        self.text("|");
    }
}
