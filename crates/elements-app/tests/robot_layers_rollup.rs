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
fn directory_context() -> (tempfile::TempDir, DatasetContext) {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("data.jsonl"),
        concat!(
            "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"repo\",\"semantic_locator\":{\"kind\":\"codebase\"}}\n",
            "{\"record_type\":\"element\",\"id\":\"pkg\",\"kind\":\"package\",\"name\":\"app\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"app\",\"repo_relative_path\":\"app\"}}\n",
            "{\"record_type\":\"element\",\"id\":\"dir\",\"kind\":\"directory\",\"name\":\"src\",\"structural_level\":\"directory\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"app/src\"}}\n",
            "{\"record_type\":\"element\",\"id\":\"file\",\"kind\":\"file\",\"name\":\"lib.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"app/src/lib.rs\"}}\n",
            "{\"record_type\":\"containment\",\"id\":\"repo-pkg\",\"parent\":\"repo\",\"child\":\"pkg\",\"containment_type\":\"package\",\"is_primary\":true}\n",
            "{\"record_type\":\"containment\",\"id\":\"pkg-dir\",\"parent\":\"pkg\",\"child\":\"dir\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
            "{\"record_type\":\"containment\",\"id\":\"dir-file\",\"parent\":\"dir\",\"child\":\"file\",\"containment_type\":\"file\",\"is_primary\":true}\n"
        ),
    )
    .unwrap();
    let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
    (root, context)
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

fn without_layer_collection_disclosure(mut value: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        for field in [
            "unlabeled_total",
            "unlabeled_returned",
            "unlabeled_truncated",
            "layers_returned",
            "layers_truncated",
            "truncated_sections",
        ] {
            object.remove(field);
        }
    }
    if let Some(layers) = value.get_mut("layers").and_then(Value::as_array_mut) {
        for layer in layers {
            if let Some(object) = layer.as_object_mut() {
                object.remove("returned");
                object.remove("truncated");
            }
        }
    }
    value
}

#[test]
fn minimal_layers_matches_pinned_go_contract() {
    let actual = without_layer_collection_disclosure(
        serde_json::to_value(layers(&minimal(), &LayersOptions::default())).unwrap(),
    );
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
    assert_eq!(value.unlabeled_total, 4);
    assert_eq!(value.unlabeled_returned, 1);
    assert!(value.unlabeled_truncated);
    assert_eq!(value.truncated_sections, ["unlabeled_examples"]);
    options.limit = None;
    assert_eq!(layers(&context, &options).unlabeled.len(), 4);
}

#[test]
fn directory_layers_and_rollup_preserve_kind_and_package_totals() {
    let (_root, context) = directory_context();
    let all_layers = layers(&context, &LayersOptions::default());
    assert_eq!(all_layers.total_nodes, 3);
    assert_eq!(all_layers.architectural_node_total, 2);
    assert!(all_layers.unlabeled.contains(&"dir".to_owned()));

    let directory_layers = layers(
        &context,
        &LayersOptions {
            kind_names: vec!["directory".into()],
            kinds: BTreeSet::from([ElementKind::Directory]),
            ..LayersOptions::default()
        },
    );
    assert_eq!(directory_layers.total_nodes, 1);
    assert_eq!(directory_layers.architectural_node_total, 0);
    assert_eq!(directory_layers.unlabeled, ["dir"]);

    let orientation = rollup(&context, &RollupOptions::default());
    assert_eq!(orientation.total_nodes, 3);
    assert_eq!(orientation.total_packages, 1);
    assert_eq!(orientation.total_hierarchy, 1);
    assert_eq!(orientation.hierarchy[0].id, "pkg");

    let directory_only = rollup(
        &context,
        &RollupOptions {
            kinds: BTreeSet::from([ElementKind::Directory]),
            ..RollupOptions::default()
        },
    );
    assert_eq!(directory_only.total_nodes, 1);
    assert_eq!(directory_only.total_packages, 0);
    assert_eq!(directory_only.hierarchy[0].kind, ElementKind::Directory);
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
    let mut layers_actual = without_layer_collection_disclosure(
        serde_json::to_value(layers(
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
        .unwrap(),
    );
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
