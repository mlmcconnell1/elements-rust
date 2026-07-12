use std::path::{Path, PathBuf};

use arch_app::{
    DatasetContext,
    robot_layers::{LayersOptions, RollupOptions, layers, rollup},
};
use arch_schema::ElementKind;
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn minimal() -> DatasetContext {
    let root = root();
    DatasetContext::load(Some(Path::new("testdata/ccsm/minimal.jsonl")), &root).unwrap()
}
fn without_r1_projection_explanations(mut value: Value) -> Value {
    if let Some(subsystems) = value.get_mut("subsystems").and_then(Value::as_array_mut) {
        for subsystem in subsystems {
            if let Some(object) = subsystem.as_object_mut() {
                object.remove("projected_nodes");
                object.remove("fallback_nodes");
            }
        }
    }
    value
}

#[test]
fn minimal_layers_matches_pinned_go_contract() {
    let actual = serde_json::to_value(layers(&minimal(), &LayersOptions::default())).unwrap();
    assert_eq!(
        actual,
        json!({
            "scope":"all", "kinds":["all"], "coverage_mode":"effective_layer_assignment",
            "direct_annotated":0, "inherited_covered":0, "architectural_node_total":4,
            "architectural_node_covered":0, "layers":[],
            "unlabeled":["file:pkg/loader/ccsm.go","file:pkg/schema/ccsm.go","pkg:pkg/loader","pkg:pkg/schema"],
            "total_nodes":4, "total_layers":0
        })
    );
}

#[test]
fn minimal_rollup_matches_pinned_go_baseline() {
    let actual = serde_json::to_value(rollup(&minimal(), &RollupOptions::default())).unwrap();
    let expected: Value = serde_json::from_slice(
        &std::fs::read(root().join("testdata/compat/go-baseline/minimal-rollup.normalized"))
            .unwrap(),
    )
    .unwrap();
    // The pinned Go contract predates additive R1 projection explanations.
    assert_eq!(without_r1_projection_explanations(actual), expected);
}

#[test]
fn layers_limit_is_per_layer_and_does_not_change_totals() {
    let context = minimal();
    let mut options = LayersOptions {
        limit: Some(1),
        ..Default::default()
    };
    let value = layers(&context, &options);
    assert_eq!(value.total_nodes, 4);
    assert_eq!(value.unlabeled.len(), 1);
    options.limit = None;
    assert_eq!(layers(&context, &options).unlabeled.len(), 4);
}

#[test]
fn selfhost_production_layers_and_rollup_match_pinned_go_baselines() {
    let repository = root().join("../arch-viewer/testdata/selfhost/arch.scaffold.jsonl");
    if !repository.is_file() {
        eprintln!(
            "skipping cross-repository fixture: {}",
            repository.display()
        );
        return;
    }
    let context = DatasetContext::load(Some(&repository), &root()).unwrap();
    let layers_actual = serde_json::to_value(layers(
        &context,
        &LayersOptions {
            scope: "production".into(),
            kind_names: vec!["file".into(), "package".into()],
            kinds: BTreeSet::from([ElementKind::File, ElementKind::Package]),
            limit: Some(5),
            compact: true,
        },
    ))
    .unwrap();
    let rollup_actual = serde_json::to_value(rollup(
        &context,
        &RollupOptions {
            scope: "production".into(),
            kinds: BTreeSet::new(),
            limit: Some(5),
            compact: true,
        },
    ))
    .unwrap();
    for (actual, name) in [
        (layers_actual, "selfhost-layers"),
        (rollup_actual, "selfhost-rollup"),
    ] {
        let expected: Value = serde_json::from_slice(
            &std::fs::read(root().join(format!("testdata/compat/go-baseline/{name}.normalized")))
                .unwrap(),
        )
        .unwrap();
        let actual = if name == "selfhost-rollup" {
            without_r1_projection_explanations(actual)
        } else {
            actual
        };
        assert_eq!(
            actual, expected,
            "{name} drifted from the pinned Go contract"
        );
    }
}
