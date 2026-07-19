use std::path::{Path, PathBuf};

use elements_core::{
    ArchitectureModel, OrphanMode, Overlay, jsonl,
    registry::{Kind, Locator, MatchResult, Registry},
};
use elements_schema::{Annotation, AnnotationAi, ElementKind, Record};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/ccsm")
        .join(name)
}

fn load(name: &str) -> Vec<Record> {
    let report = jsonl::read_file(fixture(name)).expect("fixture is readable");
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    report.records
}

#[test]
fn intent_policy_fixture_is_versioned_valid_and_byte_stable() {
    let path = fixture("intent-policy.jsonl");
    let first = std::fs::read(&path).unwrap();
    let report = elements_core::intent::read(first.as_slice()).unwrap();
    assert!(report.is_valid(), "{:?}", report.diagnostics);
    assert_eq!(report.records.len(), 7);
    assert_eq!(
        report.records[4].record_type(),
        elements_schema::IntentRecordType::RelationshipRule
    );

    let mut encoded = Vec::new();
    for record in &report.records {
        serde_json::to_writer(&mut encoded, record).unwrap();
        encoded.push(b'\n');
    }
    let reread = elements_core::intent::read(encoded.as_slice()).unwrap();
    assert!(reread.is_valid(), "{:?}", reread.diagnostics);
    assert_eq!(reread.records, report.records);
}

fn annotation(id: &str, summary: &str, layer: &str) -> Annotation {
    Annotation {
        id: id.into(),
        summary: summary.into(),
        responsibilities: vec![format!("responsibility:{id}")],
        ai: AnnotationAi {
            architectural_layer: layer.into(),
            confidence: 0.9,
            ..AnnotationAi::default()
        },
        tags: vec!["conformance".into()],
        ..Annotation::default()
    }
}

#[test]
fn pinned_go_fixtures_round_trip_byte_stably_and_preserve_input_order() {
    for name in [
        "minimal.jsonl",
        "declarations.jsonl",
        "selfhost-slice.jsonl",
    ] {
        let records = load(name);
        let mut first = Vec::new();
        jsonl::write(&mut first, &records).unwrap();
        let reread = jsonl::read(first.as_slice()).unwrap();
        assert!(reread.is_valid());
        assert_eq!(reread.records, records, "round trip changed {name}");

        let mut second = Vec::new();
        jsonl::write(&mut second, &reread.records).unwrap();
        assert_eq!(second, first, "repeated encoding changed {name}");
    }
}

#[test]
fn malformed_and_unsupported_versions_are_diagnostics_not_partial_models() {
    let input = b"{broken\n{\"record_type\":\"model\",\"id\":\"future\",\"version\":\"99.0\"}\n{\"record_type\":\"model\",\"id\":\"current\",\"version\":\"0.1.0\"}\n";
    let report = jsonl::read(input.as_slice()).unwrap();
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.diagnostics.len(), 2);
    assert_eq!(report.diagnostics[0].line, 1);
    assert_eq!(report.diagnostics[1].line, 2);
    assert!(
        report.diagnostics[1]
            .message
            .contains("unsupported CCSM model version")
    );
}

#[test]
fn canonical_fixtures_build_complete_deterministically_ordered_indexes() {
    let minimal = ArchitectureModel::from_records(load("minimal.jsonl")).unwrap();
    assert_eq!(minimal.elements().len(), 5);
    assert_eq!(minimal.elements_by_kind(ElementKind::Package).len(), 2);
    assert_eq!(
        minimal.element_by_path("pkg/loader").unwrap().common.id,
        "pkg:pkg/loader"
    );
    assert_eq!(
        minimal.dependencies_from("file:pkg/loader/ccsm.go").len(),
        1
    );
    assert_eq!(minimal.dependencies_to("file:pkg/schema/ccsm.go").len(), 1);
    assert_eq!(minimal.children_of_parent("repo").len(), 2);

    let declarations = ArchitectureModel::from_records(load("declarations.jsonl")).unwrap();
    let ids: Vec<_> = declarations.element_ids().collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    assert_eq!(
        declarations.presentation_parents("el:method-loader-load")[0].parent,
        "el:type-loader"
    );
}

#[test]
fn registry_identity_survives_repeated_resolution_and_persistence() {
    let locator = Locator {
        language: "go".into(),
        repo_relative_path: "pkg/loader/loader.go".into(),
        ..Locator::default()
    };
    let mut registry = Registry::new();
    let (first, result) = registry
        .resolve(Kind::File, locator.clone(), "sha256:a")
        .unwrap();
    assert_eq!(result, MatchResult::Minted);
    let id = first.id.clone();
    let (again, result) = registry.resolve(Kind::File, locator, "sha256:a").unwrap();
    assert_eq!(result, MatchResult::Current);
    assert_eq!(again.id, id);

    let mut encoded = Vec::new();
    registry.save(&mut encoded).unwrap();
    let mut restored = Registry::load(encoded.as_slice()).unwrap();
    let moved = Locator {
        language: "go".into(),
        repo_relative_path: "pkg/load/loader.go".into(),
        ..Locator::default()
    };
    let (resolved, result) = restored.resolve(Kind::File, moved, "sha256:a").unwrap();
    assert_eq!(result, MatchResult::Fingerprint);
    assert_eq!(resolved.id, id);

    let mut stable_a = Vec::new();
    restored.save(&mut stable_a).unwrap();
    let restored_again = Registry::load(stable_a.as_slice()).unwrap();
    let mut stable_b = Vec::new();
    restored_again.save(&mut stable_b).unwrap();
    assert_eq!(stable_a, stable_b);
}

#[test]
fn direct_overlay_fields_win_while_structural_parents_inherit_missing_fields() {
    let model = ArchitectureModel::from_records(load("declarations.jsonl")).unwrap();
    let overlay = Overlay::build(
        &model,
        [
            annotation("el:pkg-loader", "direct package summary", ""),
            annotation("el:file-loader-go", "child file summary", "application"),
        ],
        OrphanMode::Reject,
    )
    .unwrap();

    let package = overlay.projection_for("el:pkg-loader").unwrap();
    assert_eq!(package.summary, "direct package summary");
    assert_eq!(package.ai.architectural_layer, "application");
    assert!(package.provenance.direct_fields.contains(&"summary".into()));
    assert!(
        package
            .provenance
            .inherited_fields
            .contains_key("architectural_layer")
    );

    let file = overlay.projection_for("el:file-loader-go").unwrap();
    assert_eq!(file.summary, "child file summary");
    assert_eq!(file.ai.architectural_layer, "application");
}

#[test]
fn repeated_model_and_overlay_runs_produce_identical_observations() {
    let records = load("declarations.jsonl");
    let annotations = [annotation("el:file-loader-go", "loader", "application")];
    let observe = || {
        let model = ArchitectureModel::from_records(records.clone()).unwrap();
        let overlay = Overlay::build(&model, annotations.clone(), OrphanMode::Reject).unwrap();
        (
            model.element_ids().map(str::to_owned).collect::<Vec<_>>(),
            overlay
                .annotated_ids()
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
            overlay.projection_for("el:pkg-loader").cloned(),
        )
    };
    assert_eq!(observe(), observe());
}
