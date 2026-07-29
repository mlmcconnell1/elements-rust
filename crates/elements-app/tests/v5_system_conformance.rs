use std::{fs, path::PathBuf, process::Command};

use elements_app::{
    DatasetContext,
    change_provider::planned_element_resolution_document,
    intent_migration::{V5MigrationAuditCategory, audit_v5},
    robot_plan::{PlanConformance, PlanOptions, plan},
    robot_reconcile::IntentEvaluationOptions,
};
use elements_core::{current_planned_elements, intent, planned_revision_counts};
use elements_schema::{
    IntentLifecycle, IntentRecord, PlannedElementFreshness, PlannedElementKind,
    PlannedElementRealizationState, PlannedElementResolutionStatus, ProjectId,
    V5_INTENT_SCHEMA_VERSION, validate_intent_records,
};

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/planned-intent")
}

fn fixture_records() -> Vec<IntentRecord> {
    let report = intent::read_file(fixture_root().join("elements.intent.jsonl")).unwrap();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    report.records
}

fn fixture_context() -> DatasetContext {
    let root = fixture_root();
    DatasetContext::load(Some(&root.join("elements.scaffold.jsonl")), &root).unwrap()
}

fn copied_fixture() -> (tempfile::TempDir, DatasetContext, PathBuf) {
    let source = fixture_root();
    let root = tempfile::tempdir().unwrap();
    let scaffold = root.path().join("elements.scaffold.jsonl");
    let intent = root.path().join("elements.intent.jsonl");
    let metadata = root.path().join("elements.project.json");
    fs::copy(source.join("elements.intent.jsonl"), intent).unwrap();
    fs::write(
        &metadata,
        r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:planned-intent-fixture"}"#,
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--quiet"])
            .arg(root.path())
            .status()
            .unwrap()
            .success()
    );
    fs::copy(source.join("elements.scaffold.jsonl"), &scaffold).unwrap();
    let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
    (root, context, metadata)
}

#[test]
fn v5_schema_conformance_is_revisioned_strict_and_authoritative() {
    let records = fixture_records();
    let validation = validate_intent_records(&records);
    assert!(!validation.has_errors(), "{:?}", validation.issues);

    let current = current_planned_elements(&records);
    let revisions = planned_revision_counts(&records);
    let application = current["plan:application"];
    let api = current["plan:api"];
    assert_eq!(application.plan_kind, Some(PlannedElementKind::Composed));
    assert!(application.primary_realization.is_none());
    assert_eq!(api.common.schema_version, V5_INTENT_SCHEMA_VERSION);
    assert_eq!(api.common.id, "plan-revision:api:2");
    assert_eq!(api.revision, 2);
    assert_eq!(api.lifecycle, IntentLifecycle::Accepted);
    assert_eq!(revisions["plan:api"], 2);
    assert_eq!(api.realization_work_refs.len(), 1);
    assert_eq!(
        serde_json::to_value(&api.realization_work_refs[0]).unwrap()["bead_ref"]["reference_version"],
        "4.0"
    );
}

#[test]
fn v5_behavior_conformance_projects_composition_and_singular_realization() {
    let (_root, context, _metadata) = copied_fixture();
    let response = plan(
        &context,
        &IntentEvaluationOptions::default(),
        &PlanOptions::default(),
    )
    .unwrap();
    let application = response
        .nodes
        .iter()
        .find(|node| node.id == "plan:application")
        .unwrap();
    let api = response
        .nodes
        .iter()
        .find(|node| node.id == "plan:api")
        .unwrap();
    assert_eq!(application.conformance, PlanConformance::Underspecified);
    assert_eq!(application.plan_kind, Some(PlannedElementKind::Composed));
    assert_eq!(
        application
            .composition
            .as_ref()
            .unwrap()
            .satisfied_child_ids,
        Vec::<String>::new()
    );
    assert_eq!(api.current_revision.as_ref().unwrap().revision, 2);
    assert_eq!(api.resolution_status, "indeterminate");
    let primary = api.primary_realization.as_ref().unwrap();
    assert_eq!(primary.status, "indeterminate");
    assert!(primary.observed_id.is_empty());
    assert!(primary.overlap_plan_ids.is_empty());
    assert_eq!(api.supporting_evidence[0].observed_id, "file:storage");
}

#[test]
fn v5_migration_audit_conformance_is_complete_read_only_and_deterministic() {
    let context = fixture_context();
    let records = fixture_records();
    let before = fs::read(fixture_root().join("elements.intent.jsonl")).unwrap();
    let first = audit_v5(&context.model, &records).unwrap();
    let second = audit_v5(&context.model, &records).unwrap();
    assert_eq!(first, second);
    assert!(first.read_only);
    assert_eq!(first.planned_record_count, 1);
    assert_eq!(first.counts.concrete_one_to_one_candidate, 1);
    assert_eq!(first.items[0].plan_id, "plan:legacy-report");
    assert_eq!(
        first.items[0].category,
        V5MigrationAuditCategory::ConcreteOneToOneCandidate
    );
    assert_eq!(first.items[0].observed_ids, ["file:legacy-report"]);
    assert_eq!(
        fs::read(fixture_root().join("elements.intent.jsonl")).unwrap(),
        before
    );
}

#[test]
fn v5_authority_boundary_conformance_rejects_cross_domain_claims() {
    let record = serde_json::from_str::<IntentRecord>(
        r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:boundary:1","planned_element_id":"plan:boundary","revision":1,"content_witness":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","recorded_at":"2026-07-25T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Boundary","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:boundary"},"realization_binding_revision_id":"binding:boundary:1","goal_id":"goal:wrong"}"#,
    )
    .unwrap();
    let validation = validate_intent_records([&record]);
    assert!(validation.issues.iter().any(|issue| {
        issue.field.ends_with("goal_id")
            && issue
                .message
                .contains("cross-domain authority is not valid")
    }));

    let wrong_work_provider = r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:wrong-work:1","planned_element_id":"plan:wrong-work","revision":1,"content_witness":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","recorded_at":"2026-07-25T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Wrong work","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:wrong"},"realization_binding_revision_id":"binding:wrong:1","realization_work_refs":[{"bead_ref":{"reference_version":"4.0","provider":"goals","record_kind":"goal","native_id":"goal:wrong"},"role":"realize","rationale":"wrong authority","provenance":"declared","recorded_at":"2026-07-25T00:00:00Z"}]}"#;
    assert!(serde_json::from_str::<IntentRecord>(wrong_work_provider).is_err());
}

#[test]
fn v5_degradation_conformance_is_typed_deterministic_and_non_guessing() {
    let (_root, context, metadata) = copied_fixture();
    let evaluation = IntentEvaluationOptions::default();
    let current_project = ProjectId::new("project:planned-intent-fixture").unwrap();
    let other_project = ProjectId::new("project:other").unwrap();

    let missing = planned_element_resolution_document(
        &context,
        &metadata,
        "plan:unknown",
        Some(&current_project),
        &evaluation,
        PlannedElementFreshness::Current,
    )
    .unwrap();
    let repeated = planned_element_resolution_document(
        &context,
        &metadata,
        "plan:unknown",
        Some(&current_project),
        &evaluation,
        PlannedElementFreshness::Current,
    )
    .unwrap();
    assert_eq!(
        missing.resolution(),
        PlannedElementResolutionStatus::Missing
    );
    assert_eq!(
        serde_json::to_vec(&missing).unwrap(),
        serde_json::to_vec(&repeated).unwrap()
    );

    let malformed = planned_element_resolution_document(
        &context,
        &metadata,
        "",
        None,
        &evaluation,
        PlannedElementFreshness::Current,
    )
    .unwrap();
    assert_eq!(
        malformed.resolution(),
        PlannedElementResolutionStatus::Malformed
    );

    for (id, project) in [
        ("plan:api", Some(&other_project)),
        ("plan:legacy-report", Some(&current_project)),
    ] {
        let document = planned_element_resolution_document(
            &context,
            &metadata,
            id,
            project,
            &evaluation,
            PlannedElementFreshness::Current,
        )
        .unwrap();
        assert_eq!(
            document.resolution(),
            PlannedElementResolutionStatus::Incompatible
        );
        assert!(document.planned_element().is_none());
    }

    let stale = planned_element_resolution_document(
        &context,
        &metadata,
        "plan:api",
        Some(&current_project),
        &evaluation,
        PlannedElementFreshness::Stale,
    )
    .unwrap();
    assert_eq!(
        stale.planned_element().unwrap().realization_state,
        PlannedElementRealizationState::Stale
    );
    assert!(
        stale
            .planned_element()
            .unwrap()
            .observed_element_id
            .is_none()
    );
}

#[test]
fn v5_exact_resolution_conformance_preserves_current_identity_and_bytes() {
    let (root, context, metadata) = copied_fixture();
    let intent_path = root.path().join("elements.intent.jsonl");
    let before = fs::read(&intent_path).unwrap();
    let project = ProjectId::new("project:planned-intent-fixture").unwrap();
    let first = planned_element_resolution_document(
        &context,
        &metadata,
        "plan:api",
        Some(&project),
        &IntentEvaluationOptions::default(),
        PlannedElementFreshness::Current,
    )
    .unwrap();
    let second = planned_element_resolution_document(
        &context,
        &metadata,
        "plan:api",
        Some(&project),
        &IntentEvaluationOptions::default(),
        PlannedElementFreshness::Current,
    )
    .unwrap();
    assert_eq!(first.resolution(), PlannedElementResolutionStatus::Resolved);
    let fact = first.planned_element().unwrap();
    assert_eq!(fact.native_id.as_str(), "plan:api");
    assert_eq!(fact.current_revision.id.as_str(), "plan-revision:api:2");
    assert_eq!(fact.current_revision.revision, 2);
    assert_eq!(
        fact.observed_element_id.as_ref().unwrap().as_str(),
        "file:api"
    );
    assert_eq!(
        fact.realization_binding_revision_id
            .as_ref()
            .unwrap()
            .as_str(),
        "binding:api:2"
    );
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
    assert_eq!(fs::read(intent_path).unwrap(), before);
}

#[test]
fn v5_shared_fixture_conformance_is_mixed_stable_and_reusable() {
    let records = fixture_records();
    let schema_versions = records
        .iter()
        .map(|record| record.common().schema_version.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        schema_versions,
        ["1.1", "elements.intent/2.0", "elements.intent/3.0"]
            .into_iter()
            .collect()
    );

    let (_root, context, _metadata) = copied_fixture();
    let first = plan(
        &context,
        &IntentEvaluationOptions::default(),
        &PlanOptions::default(),
    )
    .unwrap();
    let second = plan(
        &context,
        &IntentEvaluationOptions::default(),
        &PlanOptions::default(),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
    assert!(first.nodes.iter().any(|node| {
        node.id == "plan:api"
            && node.schema_version == V5_INTENT_SCHEMA_VERSION
            && node.revision_count == 2
    }));
    assert!(first.relationships.iter().any(|relationship| {
        relationship.id == "plan-rel:api-storage"
            && relationship.conformance == PlanConformance::Underspecified
    }));
}
