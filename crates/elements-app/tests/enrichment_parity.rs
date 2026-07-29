use std::{fs, path::Path};

use elements_app::{
    DatasetContext,
    enrich_mutation::{self, MutationOptions},
    enrich_request::{self, RequestOptions},
    enrich_selection::{self, PendingOptions},
    enrich_views, merge, scaffold,
};
use serde::Deserialize;

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new("../../testdata/enrichment-parity").join(name)
}

fn copied_fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(".elements")).unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    let scaffold = root.path().join(".elements/elements.scaffold.jsonl");
    let annotations = root.path().join(".elements/elements.annotations.jsonl");
    fs::copy(fixture("scaffold.jsonl"), &scaffold).unwrap();
    fs::copy(fixture("annotations.jsonl"), &annotations).unwrap();
    fs::write(root.path().join("src/a.rs"), "use crate::b;\n").unwrap();
    fs::write(root.path().join("src/b.rs"), "pub fn b() {}\n").unwrap();
    fs::write(root.path().join("src/c.rs"), "pub fn c() {}\n").unwrap();
    (root, scaffold, annotations)
}

#[derive(Debug, Deserialize)]
struct ExpectedProgress {
    total: usize,
    complete: usize,
    partial: usize,
    missing: usize,
    pct_complete: f64,
    actionable: usize,
    orphan_ids: Vec<String>,
}

#[test]
fn incomplete_progress_dashboard_imports_and_dependencies_match_canonical_fixture() {
    let (_root, scaffold_path, annotations_path) = copied_fixture();
    let context = DatasetContext::load_with_annotation_path(
        Some(&scaffold_path),
        scaffold_path.parent().unwrap(),
        None,
        Some(&annotations_path),
    )
    .unwrap();
    let expected: ExpectedProgress =
        serde_json::from_slice(&fs::read(fixture("expected-progress.json")).unwrap()).unwrap();
    let pending = enrich_selection::pending(&context, &PendingOptions::default());
    let dashboard = enrich_views::progress(&context, &PendingOptions::default());
    let robot = enrich_views::robot_progress(&context);
    assert_eq!(pending.summary.total, expected.total);
    assert_eq!(pending.summary.complete, expected.complete);
    assert_eq!(pending.summary.partial, expected.partial);
    assert_eq!(pending.summary.missing, expected.missing);
    assert!((pending.summary.pct_complete - expected.pct_complete).abs() < f64::EPSILON);
    assert_eq!(dashboard.actionable.len(), expected.actionable);
    assert_eq!(dashboard.diagnostics.len(), 1);
    assert_eq!(context.overlay.orphan_ids(), expected.orphan_ids);
    assert_eq!(robot.total, expected.total);
    assert_eq!(robot.partial, expected.partial);

    let requests = enrich_request::request(
        &context,
        &RequestOptions {
            source: enrich_request::SourceMode::None,
            source_explicit: true,
            ..RequestOptions::default()
        },
    );
    let a = requests
        .iter()
        .find(|request| request.scaffold_record.common.id == "a")
        .unwrap();
    assert_eq!(a.dependencies, ["b"]);
    let b = requests
        .iter()
        .find(|request| request.scaffold_record.common.id == "b")
        .unwrap();
    assert_eq!(b.reverse_dependencies, ["a"]);

    let input = fs::read(fixture("import-aliases.jsonl")).unwrap();
    let records = enrich_mutation::parse_annotation_input(&input).unwrap();
    let imported = enrich_mutation::import_annotations(
        &context,
        records,
        &MutationOptions {
            strict: true,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!((imported.created, imported.rejected), (1, 1));
    assert_eq!(imported.changed_ids, ["a"]);
    assert_eq!(imported.diagnostics[0].code, "duplicate_id");

    let reloaded = DatasetContext::load_with_annotation_path(
        Some(&scaffold_path),
        scaffold_path.parent().unwrap(),
        None,
        Some(&annotations_path),
    )
    .unwrap();
    let annotation = reloaded.overlay.annotation_for("a").unwrap();
    assert_eq!(annotation.ai.architectural_layer, "application");
    assert!((annotation.ai.confidence - 0.9).abs() < f64::EPSILON);
    assert_eq!(annotation.ai.notes, "normalized aliases");
    assert_eq!(enrich_views::robot_progress(&reloaded).complete, 1);
}

#[test]
fn conflicts_staleness_and_merged_exports_are_deterministic_and_safe() {
    let (root, scaffold_path, annotations_path) = copied_fixture();
    let conflict = br#"{"id":"a","layer":"one","ai":{"architectural_layer":"two"}}"#;
    let error = enrich_mutation::parse_annotation_input(conflict).unwrap_err();
    assert!(error.message.contains("conflicting"));

    fs::write(root.path().join("src/a.rs"), "use crate::b; // changed\n").unwrap();
    assert_eq!(
        scaffold::freshness_status(Some(root.path()), &scaffold_path),
        "unknown",
        "legacy scaffolds without a content witness have unknown freshness"
    );

    let (first, result) = merge::export(&scaffold_path, Some(&annotations_path)).unwrap();
    let (second, _) = merge::export(&scaffold_path, Some(&annotations_path)).unwrap();
    assert_eq!(first, second);
    assert_eq!(result.record_count, 4);
    assert_eq!(result.orphan_ids, ["orphan"]);
    let lines = first
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 4);
    assert!(lines.iter().all(|line| {
        !line
            .windows(b"orphan".len())
            .any(|window| window == b"orphan")
    }));

    let (go_golden, _) = merge::export(
        Path::new("../../testdata/ccsm/minimal.jsonl"),
        Some(Path::new("../../testdata/merge/annotations.jsonl")),
    )
    .unwrap();
    assert_eq!(
        go_golden,
        fs::read("../../testdata/merge/expected.jsonl").unwrap()
    );
}
