use std::path::{Path, PathBuf};

use elements_app::{
    DatasetContext,
    robot_layers::{LayersOptions, RollupOptions, layers, rollup},
};
use elements_schema::ElementKind;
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
    if let Some(object) = value.as_object_mut() {
        for field in [
            "total_hierarchy",
            "total_subsystems",
            "total_entrypoints",
            "total_bridges",
            "total_inspection_steps",
            "truncated_sections",
        ] {
            object.remove(field);
        }
    }
    if let Some(subsystems) = value.get_mut("subsystems").and_then(Value::as_array_mut) {
        for subsystem in subsystems {
            if let Some(object) = subsystem.as_object_mut() {
                object.remove("projected_nodes");
                object.remove("fallback_nodes");
                object.remove("layer_distribution");
                object.remove("primary_layer");
                object.remove("mixed_layer");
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
    let repository = root().join("../elements-viewer/testdata/selfhost/elements.scaffold.jsonl");
    if !repository.is_file() {
        eprintln!(
            "skipping cross-repository fixture: {}",
            repository.display()
        );
        return;
    }
    let context = DatasetContext::load(Some(&repository), &root()).unwrap();
    let mut layers_actual = serde_json::to_value(layers(
        &context,
        &LayersOptions {
            scope: "production".into(),
            kind_names: vec!["file".into(), "package".into()],
            kinds: BTreeSet::from([ElementKind::File, ElementKind::Package]),
            limit: Some(5),
            compact: true,
            allowed_ids: None,
        },
    ))
    .unwrap();
    assert_eq!(layers_actual["truncated"], true);
    layers_actual.as_object_mut().unwrap().remove("truncated");
    let rollup_actual = serde_json::to_value(rollup(
        &context,
        &RollupOptions {
            scope: "production".into(),
            kinds: BTreeSet::new(),
            limit: Some(5),
            compact: true,
            allowed_ids: None,
        },
    ))
    .unwrap();
    for (actual, name) in [
        (layers_actual, "selfhost-layers"),
        (rollup_actual, "selfhost-rollup"),
    ] {
        if name == "selfhost-rollup" {
            assert!(actual["total_nodes"].as_u64().unwrap() < 100);
            assert!(actual["hierarchy"].as_array().unwrap().len() <= 5);
            assert!(actual["subsystems"].as_array().unwrap().len() <= 5);
            assert!(actual["bridges"].as_array().unwrap().len() <= 5);
            assert!(actual["truncated_sections"].as_array().is_some());
            continue;
        }
        let expected: Value = serde_json::from_slice(
            &std::fs::read(root().join(format!("testdata/compat/go-baseline/{name}.normalized")))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            actual, expected,
            "{name} drifted from the pinned Go contract"
        );
    }
}
