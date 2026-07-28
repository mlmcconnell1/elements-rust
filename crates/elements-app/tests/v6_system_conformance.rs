use std::{collections::BTreeSet, fs};

use elements_app::{
    change_provider::{decode_v6_workflow_dataset, native_v6_migration_provider_contract},
    v6_migration::{
        MigrationDisposition, MigrationReviewDecisions, MigrationSource, MigrationSourceKind,
        apply_v5_to_v6, audit_v5_to_v6,
    },
    workflow_v6::{
        ArchitectureEvidenceState, ArchitecturePresentationKind, ChangeContractEntry,
        ProposedChange, WorkflowDataset, WorkflowDetail, WorkflowItem, WorkflowOperationRequest,
        WorkflowPageRequest, WorkflowRequest, WorkflowRole, execute_dataset,
    },
};
use elements_core::{
    SemanticGraph,
    reconciliation_v6::{ReconciliationRun, ReconciliationService, subcode},
    semantic_graph::core_lenses,
};
use elements_schema::{
    AssertionLifecycle, AssertionStrength, ContentWitness, CorrespondenceCandidate, CoverageState,
    DirectRealization, ElementChangeLedgerRecord, MembershipMode, PlannedAssertionTarget,
    ReconciliationAspect, ReconciliationState, V6Identity, V6Record, V6ValidationCode,
    compute_v6_content_witness, validate_v6_records,
};
use serde_json::{Value, json};

const V6_FIXTURE: &str = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
const CHANGE_FIXTURE: &str =
    include_str!("../../../testdata/specification-v6/change-anchors.jsonl");
const V5_FIXTURE: &[u8] =
    include_bytes!("../../../testdata/specification-v6/migration-v5-intent.jsonl");

struct Fixture {
    records: Vec<V6Record>,
    changes: Vec<ElementChangeLedgerRecord>,
}

struct Criterion {
    id: &'static str,
    label: &'static str,
    check: fn(&Fixture),
}

impl Fixture {
    fn load() -> Self {
        let decoded =
            decode_v6_workflow_dataset(&jsonl_values(V6_FIXTURE), &jsonl_values(CHANGE_FIXTURE))
                .expect("committed Specification 6 fixtures must decode");
        Self {
            records: decoded.v6_records,
            changes: decoded.change_records,
        }
    }

    fn assertion(&self, id: &str) -> elements_schema::PlannedArchitectureAssertion {
        self.records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value) if value.assertion_id.as_str() == id => {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing fixture assertion {id}"))
    }

    fn observed(&self, id: &str) -> elements_schema::ObservedElementRecord {
        self.records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) if value.id.as_str() == id => Some(value.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing fixture observation {id}"))
    }

    fn definition(&self) -> elements_schema::RelationshipTypeDefinition {
        self.records
            .iter()
            .find_map(|record| match record {
                V6Record::RelationshipType(value) => Some(value.clone()),
                _ => None,
            })
            .expect("fixture relationship definition")
    }

    fn coverage(&self) -> elements_schema::ObservationCoverageRecord {
        self.records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservationCoverage(value) => Some(value.clone()),
                _ => None,
            })
            .expect("fixture observation coverage")
    }

    fn correspondence(&self) -> elements_schema::CorrespondenceRevision {
        self.records
            .iter()
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value.clone()),
                _ => None,
            })
            .expect("fixture correspondence")
    }
}

fn jsonl_values(input: &str) -> Vec<Value> {
    input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .map(|line| serde_json::from_str(line).expect("fixture line must be JSON"))
        .collect()
}

fn id(value: &str) -> V6Identity {
    V6Identity::new(value).expect("test identity")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("test witness")
}

fn finalize(mut record: V6Record) -> V6Record {
    match &mut record {
        V6Record::PlannedAssertion(value) => value.content_witness = zero_witness(),
        V6Record::RelationshipType(value) => value.content_witness = zero_witness(),
        V6Record::LensDefinition(value) => value.content_witness = zero_witness(),
        V6Record::ObservedElement(value) => value.content_witness = zero_witness(),
        V6Record::ObservedRelationship(value) => value.content_witness = zero_witness(),
        V6Record::ObservationCoverage(value) => value.content_witness = zero_witness(),
        V6Record::Correspondence(value) => value.content_witness = zero_witness(),
        V6Record::Reconciliation(value) => value.content_witness = zero_witness(),
    }
    let witness = compute_v6_content_witness(&record).expect("synthetic record must serialize");
    match &mut record {
        V6Record::PlannedAssertion(value) => value.content_witness = witness,
        V6Record::RelationshipType(value) => value.content_witness = witness,
        V6Record::LensDefinition(value) => value.content_witness = witness,
        V6Record::ObservedElement(value) => value.content_witness = witness,
        V6Record::ObservedRelationship(value) => value.content_witness = witness,
        V6Record::ObservationCoverage(value) => value.content_witness = witness,
        V6Record::Correspondence(value) => value.content_witness = witness,
        V6Record::Reconciliation(value) => value.content_witness = witness,
    }
    record
}

fn concise_orient() -> WorkflowRequest {
    WorkflowRequest {
        schema_version: elements_app::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
        role: WorkflowRole::Planner,
        detail: WorkflowDetail::Concise,
        page: WorkflowPageRequest::default(),
        operation: WorkflowOperationRequest::Orient {
            focus_element_ids: Vec::new(),
            applicability: None,
        },
    }
}

fn execute(
    fixture: &Fixture,
    request: &WorkflowRequest,
) -> elements_app::workflow_v6::WorkflowResponse {
    execute_dataset(
        WorkflowDataset {
            v6_records: &fixture.records,
            change_records: &fixture.changes,
        },
        request,
    )
    .expect("system-conformance workflow must execute")
}

fn synthetic_observed(
    fixture: &Fixture,
    element_id: &str,
    revision_id: &str,
    kind: &str,
) -> V6Record {
    let mut value = fixture.observed("el:api");
    value.id = id(element_id);
    value.revision_id = id(revision_id);
    value.element_kind = id(kind);
    value.name = Some(element_id.into());
    value.applicability.scope_element_ids = vec![id("el:api")];
    finalize(V6Record::ObservedElement(value))
}

fn synthetic_node_assertion(
    fixture: &Fixture,
    stable_id: &str,
    revision_id: &str,
    name: &str,
) -> V6Record {
    let mut value = fixture.assertion("plan:system");
    value.assertion_id = id(stable_id);
    value.id = id(revision_id);
    value.rationale = format!("Synthetic endpoint {name}");
    value.applicability = fixture.coverage().applicability;
    value.target = PlannedAssertionTarget::Node {
        name: id(name),
        description: None,
        element_kind: id("semantic/package"),
        direct_realization: DirectRealization::Permitted,
    };
    finalize(V6Record::PlannedAssertion(value))
}

fn synthetic_correspondence(
    fixture: &Fixture,
    stable_id: &str,
    revision_id: &str,
    assertion: &elements_schema::PlannedArchitectureAssertion,
    observed: &elements_schema::ObservedElementRecord,
) -> V6Record {
    let mut value = fixture.correspondence();
    value.correspondence_id = id(stable_id);
    value.revision_id = id(revision_id);
    value.planned_assertion_id = assertion.assertion_id.clone();
    value.planned_assertion_revision_id = assertion.id.clone();
    value.planned_assertion_witness = assertion.content_witness.clone();
    value.candidates = vec![CorrespondenceCandidate {
        observed_element_id: observed.id.clone(),
        observed_state_witness: observed.content_witness.clone(),
        disposition: elements_schema::CorrespondenceCandidateDisposition::Compatible,
        confidence: 1.0,
        rationale: id("system-conformance-reviewed"),
    }];
    value.selected_primary_element_id = Some(observed.id.clone());
    value.input_witnesses = vec![
        assertion.content_witness.clone(),
        observed.content_witness.clone(),
    ];
    value.applicability = fixture.coverage().applicability;
    finalize(V6Record::Correspondence(value))
}

#[allow(clippy::too_many_lines)] // Keep one auditable synthetic relationship authority together.
fn relationship_case(
    fixture: &Fixture,
    strength: AssertionStrength,
    coverage_state: CoverageState,
    observed_relationship: bool,
) -> (Vec<V6Record>, String, ReconciliationRun) {
    let source_assertion =
        synthetic_node_assertion(fixture, "plan:api", "assertion-revision:api:1", "API");
    let target_assertion = synthetic_node_assertion(
        fixture,
        "plan:storage",
        "assertion-revision:storage:1",
        "Storage",
    );
    let source_observed = fixture
        .records
        .iter()
        .find(|record| matches!(record, V6Record::ObservedElement(value) if value.id.as_str() == "el:api"))
        .cloned()
        .expect("API observation");
    let target_observed = synthetic_observed(
        fixture,
        "el:storage",
        "observed-element:storage:1",
        "semantic/package",
    );
    let V6Record::PlannedAssertion(source_assertion_value) = &source_assertion else {
        unreachable!()
    };
    let V6Record::PlannedAssertion(target_assertion_value) = &target_assertion else {
        unreachable!()
    };
    let V6Record::ObservedElement(source_observed_value) = &source_observed else {
        unreachable!()
    };
    let V6Record::ObservedElement(target_observed_value) = &target_observed else {
        unreachable!()
    };
    let source_correspondence = synthetic_correspondence(
        fixture,
        "correspondence:api",
        "correspondence-revision:api:1",
        source_assertion_value,
        source_observed_value,
    );
    let target_correspondence = synthetic_correspondence(
        fixture,
        "correspondence:storage",
        "correspondence-revision:storage:1",
        target_assertion_value,
        target_observed_value,
    );

    let mut assertion = fixture.assertion("assertion:no-bypass");
    assertion.assertion_id = id("assertion:dependency");
    assertion.id = id("assertion-revision:dependency:1");
    assertion.rationale = "Dependency constraint for the conformance matrix".into();
    let PlannedAssertionTarget::Relationship {
        strength: assertion_strength,
        ..
    } = &mut assertion.target
    else {
        unreachable!()
    };
    *assertion_strength = strength;
    let assertion_revision_id = assertion.id.to_string();
    let relationship_assertion = finalize(V6Record::PlannedAssertion(assertion));

    let definition = V6Record::RelationshipType(fixture.definition());
    let mut coverage = fixture.coverage();
    coverage.coverage_id = id("coverage:matrix");
    coverage.revision_id = id("coverage-revision:matrix:1");
    coverage.state = coverage_state;
    coverage.limitations = (coverage_state != CoverageState::Complete)
        .then(|| "The analyzer did not observe the complete dependency plane.".into());
    let coverage = finalize(V6Record::ObservationCoverage(coverage));

    let mut records = vec![
        source_assertion,
        target_assertion,
        relationship_assertion,
        definition.clone(),
        source_observed,
        target_observed,
        source_correspondence,
        target_correspondence,
        coverage,
    ];
    if observed_relationship {
        let mut relationship = fixture
            .records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedRelationship(value) => Some(value.clone()),
                _ => None,
            })
            .expect("fixture observed relationship");
        let V6Record::RelationshipType(definition) = &definition else {
            unreachable!()
        };
        relationship.id = id("rel:api-storage");
        relationship.revision_id = id("observed-relationship:api-storage:1");
        relationship.source_element_id = id("el:api");
        relationship.target_element_id = id("el:storage");
        relationship.relationship_type_id = definition.relationship_type_id.clone();
        relationship.relationship_definition_revision_id = Some(definition.id.clone());
        relationship.relationship_definition_witness = Some(definition.content_witness.clone());
        relationship.applicability = fixture.coverage().applicability;
        relationship.extensions.clear();
        records.push(finalize(V6Record::ObservedRelationship(relationship)));
    }
    let run = ReconciliationRun {
        applicability: fixture.coverage().applicability,
        snapshot: fixture.coverage().snapshot,
        producer_version: id("elements.reconciliation/system-conformance"),
        evaluated_at: id("2026-07-28T00:00:00Z"),
    };
    (records, assertion_revision_id, run)
}

fn relationship_outcome<'a>(
    outcomes: &'a [elements_core::reconciliation_v6::ReconciliationOutcome],
    assertion_revision_id: &str,
) -> &'a elements_core::reconciliation_v6::ReconciliationOutcome {
    outcomes
        .iter()
        .find(|outcome| {
            outcome.record.planned_assertion_revision_id.as_str() == assertion_revision_id
                && outcome.record.aspect == ReconciliationAspect::Aggregate
        })
        .expect("relationship reconciliation outcome")
}

fn criterion_01_partial_composition(fixture: &Fixture) {
    let system = fixture.assertion("plan:system");
    assert!(matches!(
        system.target,
        PlannedAssertionTarget::Node {
            direct_realization: DirectRealization::Permitted,
            ..
        }
    ));
    let correspondence = fixture.correspondence();
    assert_eq!(
        correspondence
            .selected_primary_element_id
            .as_ref()
            .map(V6Identity::as_str),
        Some("el:api")
    );
    assert!(fixture.records.iter().any(|record| {
        matches!(
            record,
            V6Record::PlannedAssertion(value)
                if matches!(
                    value.target,
                    PlannedAssertionTarget::Cardinality {
                        membership: MembershipMode::Open,
                        minimum: 1,
                        ..
                    }
                )
        )
    }));
}

fn criterion_02_extra_observed_is_unplanned(fixture: &Fixture) {
    let mut records = fixture.records.clone();
    records.push(synthetic_observed(
        fixture,
        "el:unplanned-function",
        "observed-element:unplanned-function:1",
        "semantic/function",
    ));
    let response = execute_dataset(
        WorkflowDataset {
            v6_records: &records,
            change_records: &fixture.changes,
        },
        &concise_orient(),
    )
    .expect("concise orientation");
    assert!(response.items.iter().any(|item| {
        matches!(
            item,
            WorkflowItem::ArchitectureProjection(row)
                if row.presentation_kind == ArchitecturePresentationKind::UnplannedConstituent
                    && row.assertion.is_none()
                    && row.observed.as_ref().is_some_and(|observed| observed.element_id == "el:unplanned-function")
        )
    }));
}

fn criterion_03_level_skip_has_no_synthetic_node(fixture: &Fixture) {
    let response = execute(fixture, &concise_orient());
    let ellipsis = response
        .items
        .iter()
        .find_map(|item| match item {
            WorkflowItem::ArchitectureProjection(row)
                if row.presentation_kind == ArchitecturePresentationKind::LevelSkipEllipsis =>
            {
                Some(row)
            }
            _ => None,
        })
        .expect("level-skipping presentation row");
    assert!(ellipsis.presentation_only);
    assert_eq!(ellipsis.parent_id.as_deref(), Some("plan:system"));
    assert_eq!(ellipsis.descendant_id.as_deref(), Some("plan:function"));
    assert!(ellipsis.observed.is_none());
    assert!(!fixture.records.iter().any(
        |record| matches!(record, V6Record::ObservedElement(value) if value.id.as_str() == ellipsis.id)
    ));
}

fn criterion_04_lenses_preserve_identity(fixture: &Fixture) {
    let (records, _, _) = relationship_case(
        fixture,
        AssertionStrength::Required,
        CoverageState::Complete,
        true,
    );
    let mut definition = records
        .iter()
        .find_map(|record| match record {
            V6Record::RelationshipType(value) => Some(value.clone()),
            _ => None,
        })
        .expect("relationship definition");
    definition.valid_source_kinds = vec![id("package")];
    definition.valid_target_kinds = vec![id("package")];
    let V6Record::RelationshipType(definition) = finalize(V6Record::RelationshipType(definition))
    else {
        unreachable!()
    };
    let observed = records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value) => {
                let mut value = value.clone();
                value.element_kind = id("package");
                Some(finalize(V6Record::ObservedElement(value)))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut relationship = records
        .iter()
        .find_map(|record| match record {
            V6Record::ObservedRelationship(value) => Some(value.clone()),
            _ => None,
        })
        .expect("observed dependency");
    relationship.relationship_definition_witness = Some(definition.content_witness.clone());
    let relationship = finalize(V6Record::ObservedRelationship(relationship));
    let graph_records = std::iter::once(V6Record::RelationshipType(definition))
        .chain(observed)
        .chain(std::iter::once(relationship))
        .collect::<Vec<_>>();
    let graph = SemanticGraph::from_records(&graph_records);
    let required = [
        "elements.lens/source",
        "elements.lens/semantic",
        "elements.lens/build",
        "elements.lens/dependency",
    ];
    let lenses = core_lenses();
    for lens_id in required {
        let lens = lenses
            .iter()
            .find(|lens| lens.lens_id.as_str() == lens_id)
            .expect("core lens");
        let projection = graph.project(lens);
        let observations = projection
            .elements
            .get("el:api")
            .unwrap_or_else(|| panic!("{lens_id} must retain el:api"));
        assert!(observations.iter().any(|value| {
            value.revision_id.as_str() == "observed-element:api:1"
                && value.snapshot.snapshot_id.as_str() == "snapshot:test"
        }));
    }
}

fn criterion_05_coverage_controls_absence(fixture: &Fixture) {
    let (complete, revision, run) = relationship_case(
        fixture,
        AssertionStrength::Required,
        CoverageState::Complete,
        false,
    );
    let complete_outcomes =
        ReconciliationService::evaluate(&complete, &run).expect("complete-coverage reconcile");
    let missing = relationship_outcome(&complete_outcomes, &revision);
    assert_eq!(missing.record.state, ReconciliationState::Missing);
    assert_eq!(
        missing.record.subcode.as_str(),
        subcode::RELATIONSHIP_REQUIRED_MISSING
    );
    assert!(missing.hard_gate);

    let (partial, revision, run) = relationship_case(
        fixture,
        AssertionStrength::Required,
        CoverageState::Partial,
        false,
    );
    let partial_outcomes =
        ReconciliationService::evaluate(&partial, &run).expect("partial-coverage reconcile");
    let indeterminate = relationship_outcome(&partial_outcomes, &revision);
    assert_eq!(
        indeterminate.record.state,
        ReconciliationState::Indeterminate
    );
    assert_eq!(
        indeterminate.record.subcode.as_str(),
        subcode::RELATIONSHIP_REQUIRED_INDETERMINATE
    );
    assert!(!indeterminate.hard_gate);
}

fn criterion_06_prohibition_is_explainable(fixture: &Fixture) {
    let (mut records, revision, run) = relationship_case(
        fixture,
        AssertionStrength::Prohibited,
        CoverageState::Partial,
        true,
    );
    let outcomes = ReconciliationService::evaluate(&records, &run).expect("prohibition reconcile");
    let violation = relationship_outcome(&outcomes, &revision);
    assert_eq!(violation.record.state, ReconciliationState::Violated);
    assert_eq!(
        violation.record.subcode.as_str(),
        subcode::RELATIONSHIP_PROHIBITED_FOUND
    );
    assert!(violation.hard_gate);
    let violation_revision = violation.record.revision_id.to_string();
    records.extend(
        outcomes
            .into_iter()
            .map(|outcome| V6Record::Reconciliation(outcome.record)),
    );
    let request = WorkflowRequest {
        schema_version: elements_app::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
        role: WorkflowRole::Reviewer,
        detail: WorkflowDetail::Expert,
        page: WorkflowPageRequest::default(),
        operation: WorkflowOperationRequest::ExplainViolation {
            reconciliation_revision_id: violation_revision,
        },
    };
    let explained = execute_dataset(WorkflowDataset::records_only(&records), &request)
        .expect("violation explanation");
    assert!(!explained.retrieval_trace.is_empty());
    assert!(explained.items.iter().any(
        |item| matches!(item, WorkflowItem::ObservedRelationship(value) if value.id.as_str() == "rel:api-storage")
    ));
}

fn criterion_07_witnesses_and_applicability_are_auditable(fixture: &Fixture) {
    let validation = validate_v6_records(&fixture.records);
    assert!(!validation.has_errors(), "{:#?}", validation.issues);
    for record in &fixture.records {
        assert_eq!(
            compute_v6_content_witness(record).expect("record witness"),
            *record.content_witness()
        );
    }
    let response = execute(fixture, &concise_orient());
    assert!(response.source_content_witness.starts_with("sha256:"));
    assert_eq!(response.freshness.snapshot_ids, ["snapshot:test"]);
    assert!(
        response
            .items
            .iter()
            .filter_map(|item| match item {
                WorkflowItem::ArchitectureProjection(row) => Some(row),
                _ => None,
            })
            .all(|row| !row.source_witnesses.is_empty())
    );
}

fn criterion_08_authorities_remain_separate(fixture: &Fixture) {
    let response = execute(fixture, &concise_orient());
    assert_eq!(response.authority.provider, "elements");
    assert_eq!(
        response
            .authority
            .unsupported_authority_claims
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "authorization",
            "bead_state",
            "goal_fulfillment",
            "work_execution"
        ])
    );

    let mut foreign = fixture
        .records
        .iter()
        .find_map(|record| match record {
            V6Record::ObservedRelationship(value) => Some(value.clone()),
            _ => None,
        })
        .expect("fixture relationship");
    foreign.extensions.insert(
        "vendor.runtime/foreign".into(),
        json!({"goal_status": "fulfilled", "bead_status": "closed"}),
    );
    let foreign = finalize(V6Record::ObservedRelationship(foreign));
    let validation = validate_v6_records(std::slice::from_ref(&foreign));
    assert!(
        validation
            .issues
            .iter()
            .any(|issue| issue.code == V6ValidationCode::ForeignAuthorityField)
    );
}

fn criterion_09_concise_flow_needs_no_graph_crud(fixture: &Fixture) {
    let response = execute(fixture, &concise_orient());
    assert!(response.retrieval_trace.is_empty());
    assert!(!response.items.is_empty());
    assert!(
        response
            .items
            .iter()
            .all(|item| matches!(item, WorkflowItem::ArchitectureProjection(_)))
    );
    assert!(response.page.returned_bytes <= WorkflowPageRequest::default().max_bytes);
}

fn criterion_10_change_contract_is_bounded(fixture: &Fixture) {
    let (records, _, _) = relationship_case(
        fixture,
        AssertionStrength::Prohibited,
        CoverageState::Partial,
        true,
    );
    let contract_fixture = Fixture {
        records,
        changes: fixture.changes.clone(),
    };
    let mut request = WorkflowRequest {
        schema_version: elements_app::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
        role: WorkflowRole::Implementer,
        detail: WorkflowDetail::Concise,
        page: WorkflowPageRequest {
            continuation: None,
            limit: 3,
            max_bytes: 32 * 1024,
            max_tokens: 8 * 1024,
        },
        operation: WorkflowOperationRequest::GetChangeContract {
            task: "modify dependency boundary".into(),
            scope_element_ids: Vec::new(),
            applicability: contract_fixture.coverage().applicability,
        },
    };
    let mut all_items = Vec::new();
    let mut saw_bounded_omission = false;
    loop {
        let response = execute(&contract_fixture, &request);
        assert!(response.page.returned <= 3);
        assert!(response.page.returned_bytes <= request.page.max_bytes);
        saw_bounded_omission |= response
            .omissions
            .iter()
            .any(|omission| omission.reason == "bounded_page");
        all_items.extend(response.items);
        let Some(continuation) = response.page.continuation else {
            break;
        };
        request.page.continuation = Some(continuation);
    }
    assert!(saw_bounded_omission);
    let summary = all_items
        .iter()
        .find_map(|item| match item {
            WorkflowItem::ChangeContract(value) => Some(value),
            _ => None,
        })
        .expect("change-contract summary");
    assert!(!summary.freedom_notes.is_empty());
    assert!(!summary.source_set_witness.is_empty());
    assert!(summary.unavailable_authorities.contains(&"rosetta"));
    assert!(all_items.iter().any(|item| matches!(
        item,
        WorkflowItem::ChangeContractEntry(ChangeContractEntry::ProhibitedAssertion(_))
    )));
    assert!(all_items.iter().any(|item| matches!(
        item,
        WorkflowItem::ChangeContractEntry(ChangeContractEntry::ObservedAnchor(_))
    )));
    assert!(all_items.iter().any(|item| matches!(
        item,
        WorkflowItem::ChangeContractEntry(ChangeContractEntry::ValidationExpectation(_))
    )));
    assert!(all_items.iter().any(|item| matches!(
        item,
        WorkflowItem::ChangeContractEntry(ChangeContractEntry::Omission(_))
    )));
    assert!(all_items.iter().any(|item| matches!(
        item,
        WorkflowItem::ChangeContractEntry(ChangeContractEntry::FollowUpHandle(_))
    )));
}

fn assert_conformance_drill_down(
    records: &[V6Record],
    assertion_revision_id: &str,
    aspect: ReconciliationAspect,
    expected_evidence: ArchitectureEvidenceState,
) {
    let local = Fixture {
        records: records.to_vec(),
        changes: Vec::new(),
    };
    let summary = execute(&local, &concise_orient());
    let row = summary
        .items
        .iter()
        .find_map(|item| match item {
            WorkflowItem::ArchitectureProjection(row)
                if row
                    .assertion
                    .as_ref()
                    .is_some_and(|assertion| assertion.revision_id == assertion_revision_id) =>
            {
                Some(row)
            }
            _ => None,
        })
        .expect("summarized assertion row");
    let conformance = match aspect {
        ReconciliationAspect::Local => &row.direct_conformance,
        ReconciliationAspect::Aggregate => &row.aggregate_conformance,
    };
    assert_eq!(conformance.evidence_state, expected_evidence);
    let reconciliation_revision_id = conformance
        .reconciliation_revision_id
        .as_deref()
        .expect("summarized retained reconciliation identity");
    let summarized_witness = conformance
        .content_witness
        .as_deref()
        .expect("summarized retained reconciliation witness");
    let request = WorkflowRequest {
        schema_version: elements_app::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
        role: WorkflowRole::Reviewer,
        detail: WorkflowDetail::Expert,
        page: WorkflowPageRequest::default(),
        operation: WorkflowOperationRequest::ExplainViolation {
            reconciliation_revision_id: reconciliation_revision_id.into(),
        },
    };
    let expert = execute(&local, &request);
    assert!(expert.retrieval_trace.iter().any(|trace| {
        trace.record_type == "reconciliation"
            && trace.revision_id == reconciliation_revision_id
            && trace.content_witness == summarized_witness
    }));
}

fn criterion_11_expert_drill_down_has_trace(fixture: &Fixture) {
    assert_conformance_drill_down(
        &fixture.records,
        "assertion-revision:system:1",
        ReconciliationAspect::Local,
        ArchitectureEvidenceState::ConfirmedPresent,
    );

    for (strength, coverage, expected) in [
        (
            AssertionStrength::Required,
            CoverageState::Complete,
            ArchitectureEvidenceState::Missing,
        ),
        (
            AssertionStrength::Required,
            CoverageState::Partial,
            ArchitectureEvidenceState::Indeterminate,
        ),
        (
            AssertionStrength::Prohibited,
            CoverageState::Complete,
            ArchitectureEvidenceState::ConfirmedAbsence,
        ),
    ] {
        let (mut records, assertion_revision_id, run) =
            relationship_case(fixture, strength, coverage, false);
        let outcomes =
            ReconciliationService::evaluate(&records, &run).expect("status matrix reconcile");
        records.extend(
            outcomes
                .into_iter()
                .map(|outcome| V6Record::Reconciliation(outcome.record)),
        );
        assert_conformance_drill_down(
            &records,
            &assertion_revision_id,
            ReconciliationAspect::Aggregate,
            expected,
        );
    }

    let mut proposed = fixture.assertion("plan:system");
    proposed.assertion_id = id("plan:proposed");
    proposed.id = id("assertion-revision:proposed:1");
    proposed.lifecycle = AssertionLifecycle::Proposed;
    proposed.lifecycle_decision = None;
    proposed.rationale = "Proposal remains non-normative until reviewed".into();
    let proposed = finalize(V6Record::PlannedAssertion(proposed));
    let mut proposed_records = fixture.records.clone();
    proposed_records.push(proposed.clone());
    let proposed_fixture = Fixture {
        records: proposed_records,
        changes: fixture.changes.clone(),
    };
    let summary = execute(&proposed_fixture, &concise_orient());
    assert!(summary.items.iter().any(|item| matches!(
        item,
        WorkflowItem::ArchitectureProjection(row)
            if row.assertion.as_ref().is_some_and(|assertion| assertion.revision_id == "assertion-revision:proposed:1")
                && row.direct_conformance.evidence_state == ArchitectureEvidenceState::NotEvaluated
    )));
    let mut expert_request = concise_orient();
    expert_request.detail = WorkflowDetail::Expert;
    expert_request.role = WorkflowRole::Reviewer;
    let expert = execute(&proposed_fixture, &expert_request);
    let proposed_witness = proposed.content_witness().as_str();
    assert!(expert.retrieval_trace.iter().any(|trace| {
        trace.record_type == "planned_architecture_assertion"
            && trace.revision_id == "assertion-revision:proposed:1"
            && trace.content_witness == proposed_witness
    }));
    assert!(
        expert
            .retrieval_trace
            .iter()
            .all(|trace| !trace.revision_id.is_empty()
                && trace.content_witness.starts_with("sha256:"))
    );
}

#[allow(clippy::too_many_lines)] // One criterion proves the complete retained migration chain.
fn criterion_12_v5_migration_and_anchors_are_recoverable(fixture: &Fixture) {
    let source = [MigrationSource {
        source_name: "migration-v5-intent.jsonl",
        kind: MigrationSourceKind::Intent,
        bytes: V5_FIXTURE,
    }];
    let provider = native_v6_migration_provider_contract().expect("migration capability");
    assert!(provider.retained_intent_v5_readable);
    assert!(provider.retained_change_v2_readable);
    let decisions = MigrationReviewDecisions::default();
    let audit = audit_v5_to_v6(&source, &provider, &decisions, b"", b"")
        .expect("deterministic migration audit");
    let repeated =
        audit_v5_to_v6(&source, &provider, &decisions, b"", b"").expect("repeated migration audit");
    assert_eq!(audit, repeated);
    assert!(audit.dry_run);
    assert!(!audit.blocked);
    assert_eq!(audit.total_source_records, audit.accounted_source_records);
    assert!(
        audit
            .items
            .iter()
            .any(|item| item.disposition == MigrationDisposition::Unsupported)
    );

    let root = tempfile::tempdir().expect("migration tempdir");
    let target = root.path().join("native-v6.jsonl");
    let links = root.path().join("migration-links.jsonl");
    let first = apply_v5_to_v6(
        &source,
        &provider,
        &decisions,
        &audit,
        &audit.audit_witness,
        &target,
        &links,
    )
    .expect("reviewed migration apply");
    assert_eq!(first.status, "applied");
    let retry = apply_v5_to_v6(
        &source,
        &provider,
        &decisions,
        &audit,
        &audit.audit_witness,
        &target,
        &links,
    )
    .expect("idempotent migration retry");
    assert_eq!(retry.status, "already_applied");
    assert_eq!(
        V5_FIXTURE,
        include_bytes!("../../../testdata/specification-v6/migration-v5-intent.jsonl")
    );

    let mut mixed = V5_FIXTURE.to_vec();
    mixed.extend(fs::read(&target).expect("applied native target"));
    let mixed_path = root.path().join("mixed.jsonl");
    fs::write(&mixed_path, mixed).expect("mixed retained stream");
    let loaded = elements_app::change_provider::load_v6_workflow_dataset(
        &mixed_path,
        &root.path().join("absent-change-ledger.jsonl"),
    )
    .expect("old and new records remain jointly readable");
    assert!(!loaded.v6_records.is_empty());

    let relationship_change = fixture
        .changes
        .iter()
        .find_map(|record| match record {
            ElementChangeLedgerRecord::Change(change)
                if change.change_id().as_str() == "change:v6-relationship" =>
            {
                Some(change)
            }
            _ => None,
        })
        .expect("relationship change fixture");
    assert_eq!(
        relationship_change.planned_assertion_anchors()[0]
            .assertion_revision_id
            .as_str(),
        "assertion-revision:relationship:1"
    );
    assert_eq!(
        relationship_change.correspondence_anchors()[0]
            .correspondence_revision_id
            .as_str(),
        "correspondence-revision:relationship:1"
    );
    assert_eq!(
        relationship_change.reconciliation_anchors()[0]
            .reconciliation_revision_id
            .as_str(),
        "reconciliation-revision:relationship:1"
    );
    assert!(fixture.changes.iter().any(|record| {
        match record {
            ElementChangeLedgerRecord::Change(change) => change
                .bead_refs()
                .iter()
                .any(|reference| reference.as_external().reference_version() == "4.0"),
            ElementChangeLedgerRecord::Amendment(_) => false,
        }
    }));
}

fn criterion_13_retrieval_is_not_edit_correctness(fixture: &Fixture) {
    let mut expert = concise_orient();
    expert.detail = WorkflowDetail::Expert;
    let retrieval = execute(fixture, &expert);
    assert!(!retrieval.retrieval_trace.is_empty());

    let proposal = ProposedChange {
        proposal_id: "proposal:rosetta-context".into(),
        touched_element_ids: vec!["el:api".into()],
        added_relationship_type_ids: vec!["elements.core/depends_on".into()],
        removed_relationship_type_ids: Vec::new(),
        artifact_paths: vec!["src/api.rs".into()],
        input_bytes: 256,
        estimated_tokens: 64,
    };
    let request = WorkflowRequest {
        schema_version: elements_app::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
        role: WorkflowRole::Reviewer,
        detail: WorkflowDetail::Concise,
        page: WorkflowPageRequest::default(),
        operation: WorkflowOperationRequest::CheckProposedChange {
            proposal,
            applicability: fixture.coverage().applicability,
        },
    };
    let decision_support = execute(fixture, &request);
    assert!(decision_support.items.iter().all(|item| matches!(
        item,
        WorkflowItem::ProposedConformanceEffect(effect) if !effect.hard_failure_claimed
    )));
    assert!(
        decision_support
            .authority
            .unsupported_authority_claims
            .contains(&"work_execution")
    );
}

fn criterion_14_guardrails_are_ready_not_dogfood_complete(fixture: &Fixture) {
    let (warning_records, warning_revision, warning_run) = relationship_case(
        fixture,
        AssertionStrength::Required,
        CoverageState::Partial,
        false,
    );
    let warnings = ReconciliationService::evaluate(&warning_records, &warning_run)
        .expect("safe warning guardrail");
    let warning = relationship_outcome(&warnings, &warning_revision);
    assert_eq!(warning.record.state, ReconciliationState::Indeterminate);
    assert!(!warning.hard_gate);

    let (gate_records, gate_revision, gate_run) = relationship_case(
        fixture,
        AssertionStrength::Prohibited,
        CoverageState::Complete,
        true,
    );
    let gates =
        ReconciliationService::evaluate(&gate_records, &gate_run).expect("accepted guardrail");
    let gate = relationship_outcome(&gates, &gate_revision);
    assert_eq!(gate.record.state, ReconciliationState::Violated);
    assert!(gate.hard_gate);

    let authority = execute(fixture, &concise_orient()).authority;
    assert!(
        authority
            .unsupported_authority_claims
            .contains(&"authorization")
    );
    assert!(
        authority
            .unsupported_authority_claims
            .contains(&"work_execution")
    );
}

#[test]
fn elements_owned_specification_6_acceptance_matrix() {
    let fixture = Fixture::load();
    let criteria = [
        Criterion {
            id: "AC01",
            label: "partial composition retains a direct primary",
            check: criterion_01_partial_composition,
        },
        Criterion {
            id: "AC02",
            label: "extra observed constituents remain unplanned",
            check: criterion_02_extra_observed_is_unplanned,
        },
        Criterion {
            id: "AC03",
            label: "level skipping uses presentation-only ellipses",
            check: criterion_03_level_skip_has_no_synthetic_node,
        },
        Criterion {
            id: "AC04",
            label: "source, semantic, build, and dependency lenses preserve identity",
            check: criterion_04_lenses_preserve_identity,
        },
        Criterion {
            id: "AC05",
            label: "coverage distinguishes missing from indeterminate",
            check: criterion_05_coverage_controls_absence,
        },
        Criterion {
            id: "AC06",
            label: "prohibited observed relationships are explainable",
            check: criterion_06_prohibition_is_explainable,
        },
        Criterion {
            id: "AC07",
            label: "identities, revisions, witnesses, and applicability are auditable",
            check: criterion_07_witnesses_and_applicability_are_auditable,
        },
        Criterion {
            id: "AC08",
            label: "architecture, Goals, Beads, and change evidence retain authority boundaries",
            check: criterion_08_authorities_remain_separate,
        },
        Criterion {
            id: "AC09",
            label: "normal orientation is concise and requires no graph CRUD",
            check: criterion_09_concise_flow_needs_no_graph_crud,
        },
        Criterion {
            id: "AC10",
            label: "change contracts are bounded and expose constraints and omissions",
            check: criterion_10_change_contract_is_bounded,
        },
        Criterion {
            id: "AC11",
            label: "expert drill-down exposes authoritative retrieval traces",
            check: criterion_11_expert_drill_down_has_trace,
        },
        Criterion {
            id: "AC12",
            label: "retained v5, exact anchors, and migration remain recoverable",
            check: criterion_12_v5_migration_and_anchors_are_recoverable,
        },
        Criterion {
            id: "AC13",
            label: "Rosetta-style retrieval support is separate from edit correctness",
            check: criterion_13_retrieval_is_not_edit_correctness,
        },
        Criterion {
            id: "AC14",
            label: "guardrails are ready without claiming dogfood completion",
            check: criterion_14_guardrails_are_ready_not_dogfood_complete,
        },
    ];
    assert_eq!(criteria.len(), 14);
    for criterion in criteria {
        eprintln!("{}: {}", criterion.id, criterion.label);
        (criterion.check)(&fixture);
    }
}
