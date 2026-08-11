//! In-memory construction of self-contained ephemeral reconciliation bundles.
//!
//! This service deliberately accepts an already composed [`WorkflowDataset`].
//! It neither discovers a second authority nor reads or writes repository,
//! temporary, cache, or Git state.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    ContentWitness, ElementChangeLedgerRecord, EphemeralReconciliationBundle,
    PlannedCorrespondenceEvidence, ReconciliationBundleProducer, ReconciliationBundleRequest,
    ReconciliationBundleRetention, ReconciliationRecord, V6Identity, V6Record,
    compute_reconciliation_bundle_content_witness, compute_reconciliation_bundle_id,
    compute_reconciliation_bundle_request_witness, compute_reconciliation_bundle_run_id,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    workflow_v6::{
        ReconciliationProjection, V6ArchitectureEvaluator, WorkflowDataset,
        WorkflowOperationRequest, WorkflowRequest, WorkflowResponse,
    },
};

/// The ordinary bounded workflow response and the complete ephemeral authority
/// produced from the same exact evaluation.
#[derive(Clone, Debug, PartialEq)]
pub struct ReconciliationBundleBuild {
    pub response: WorkflowResponse,
    pub bundle: EphemeralReconciliationBundle,
}

/// Evaluates one validated reconcile request and builds its complete bundle.
///
/// The ordinary response retains the caller's detail and page bounds. Bundle
/// construction independently collects every reconciliation outcome, so a
/// paged response can never truncate the bundle's authority.
///
/// # Errors
///
/// Returns a typed input error for a non-reconcile request, invalid workflow
/// inputs, malformed source records, incomplete evidence closure, or a bundle
/// which fails its schema/integrity validation.
#[allow(clippy::too_many_lines)] // Keeps one audit-visible request/evaluate/witness/validate transaction.
pub fn build_reconciliation_bundle(
    dataset: WorkflowDataset<'_>,
    request: &WorkflowRequest,
) -> Result<ReconciliationBundleBuild, MachineError> {
    build_reconciliation_bundle_with_planned(dataset, &[], request)
}

/// Builds a self-contained ephemeral bundle for the unified v6/v7 reconcile
/// surface. v7 revisions remain separately typed evidence in the bundle.
///
/// # Errors
///
/// Returns an error when the request is not a reconcile request or when bundle
/// construction encounters invalid records, bounds, or witnesses.
#[allow(clippy::too_many_lines)]
pub fn build_unified_reconciliation_bundle(
    dataset: WorkflowDataset<'_>,
    planned_correspondences: &[elements_schema::PlannedCorrespondenceRevision],
    request: &WorkflowRequest,
) -> Result<ReconciliationBundleBuild, MachineError> {
    build_reconciliation_bundle_with_planned(dataset, planned_correspondences, request)
}

#[allow(clippy::too_many_lines)]
fn build_reconciliation_bundle_with_planned(
    dataset: WorkflowDataset<'_>,
    planned_correspondences: &[elements_schema::PlannedCorrespondenceRevision],
    request: &WorkflowRequest,
) -> Result<ReconciliationBundleBuild, MachineError> {
    let WorkflowOperationRequest::Reconcile {
        applicability,
        snapshot,
        producer_version,
        evaluated_at,
    } = &request.operation
    else {
        return Err(invalid(
            "ephemeral reconciliation bundles require a reconcile workflow request",
        ));
    };

    // This is the public workflow validation boundary and produces the normal
    // response without changing its established paging semantics.
    let response = crate::workflow_v6::execute_unified_dataset(
        crate::workflow_v6::UnifiedWorkflowDataset {
            v6: dataset,
            planned_correspondences,
        },
        request,
    )?;
    let evaluator = V6ArchitectureEvaluator::new(dataset)?;
    let reconciliation_items =
        evaluator.reconcile(applicability, snapshot, producer_version, evaluated_at)?;
    let mut reconciliations = reconciliation_items
        .into_iter()
        .map(|item| match item {
            crate::workflow_v6::WorkflowItem::ReconciliationProjection(
                ReconciliationProjection { record, .. },
            ) => Ok(record),
            _ => Err(internal(
                "shared reconcile evaluator returned a non-reconciliation projection",
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    reconciliations.sort_by_key(reconciliation_key);

    let supporting_records = evidence_closure(dataset.v6_records, &reconciliations);
    let change_records = matching_change_closure(dataset.change_records, &reconciliations);
    let base_source_content_witness = ContentWitness::new(evaluator.source_content_witness())
        .map_err(|error| {
            internal(format!(
                "shared evaluator returned an invalid source witness: {error}"
            ))
        })?;
    let source_content_witness =
        unified_source_content_witness(&base_source_content_witness, planned_correspondences)?;
    let planned_resolutions = crate::workflow_v6::resolve_planned_correspondences(
        dataset.v6_records,
        planned_correspondences,
        applicability,
        snapshot,
    )?;

    let request_id = content_identity(
        "reconciliation-request",
        b"elements.reconciliation-bundle.request-id/1\0",
        request,
    )?;
    let mut bundle_request = ReconciliationBundleRequest {
        request_id,
        request_content_witness: zero_witness()?,
        applicability: applicability.clone(),
        snapshot: snapshot.clone(),
        producer_version: producer_version.clone(),
        evaluated_at: evaluated_at.clone(),
    };
    bundle_request.request_content_witness =
        compute_reconciliation_bundle_request_witness(&bundle_request).map_err(|error| {
            internal(format!(
                "compute ephemeral reconciliation request witness: {error}"
            ))
        })?;

    let run_id = compute_reconciliation_bundle_run_id(
        &bundle_request.request_content_witness,
        &source_content_witness,
        &reconciliations,
    )
    .map_err(|error| internal(format!("compute reconciliation run identity: {error}")))?;
    let bundle_id = compute_reconciliation_bundle_id(&run_id)
        .map_err(|error| internal(format!("compute reconciliation bundle identity: {error}")))?;
    let producer = ReconciliationBundleProducer {
        producer_id: V6Identity::new("elements-rust").map_err(|error| {
            internal(format!(
                "construct reconciliation bundle producer ID: {error}"
            ))
        })?,
        producer_version: producer_version.clone(),
        created_at: evaluated_at.clone(),
    };
    let mut bundle = EphemeralReconciliationBundle {
        schema_version: elements_schema::RECONCILIATION_BUNDLE_SCHEMA_VERSION.into(),
        bundle_id,
        retention: ReconciliationBundleRetention::Ephemeral,
        run_id,
        project_id: applicability.project_id.clone(),
        request: bundle_request,
        source_content_witness,
        producer,
        reconciliations,
        supporting_records,
        change_records,
        planned_correspondence_evidence: (!planned_correspondences.is_empty()).then(|| {
            PlannedCorrespondenceEvidence {
                revisions: planned_correspondences.to_vec(),
                resolutions: planned_resolutions,
            }
        }),
        intent_scaffold_coverage: response.intent_scaffold_coverage.clone(),
        content_witness: zero_witness()?,
    };
    bundle.canonicalize();
    bundle.content_witness =
        compute_reconciliation_bundle_content_witness(&bundle).map_err(|error| {
            internal(format!(
                "compute ephemeral reconciliation bundle witness: {error}"
            ))
        })?;
    let validation = bundle.validate();
    if validation.has_errors() {
        return Err(
            invalid("generated ephemeral reconciliation bundle failed validation")
                .with_detail("issue_count", validation.issues.len().to_string())
                .with_detail(
                    "issues",
                    serde_json::to_string(&validation.issues).unwrap_or_else(|_| "[]".into()),
                ),
        );
    }

    Ok(ReconciliationBundleBuild { response, bundle })
}

#[allow(clippy::too_many_lines)] // The family-specific closure rules are reviewed as one exhaustive match.
fn evidence_closure(
    source_records: &[V6Record],
    reconciliations: &[ReconciliationRecord],
) -> Vec<V6Record> {
    let mut closure = BTreeMap::<(u8, String, String), V6Record>::new();
    for reconciliation in reconciliations {
        insert_revision(
            &mut closure,
            source_records,
            reconciliation.planned_assertion_revision_id.as_str(),
            is_planned_assertion,
        );
        for revision_id in &reconciliation.endpoint_correspondence_revision_ids {
            if let Some(V6Record::Correspondence(correspondence)) =
                find_revision(source_records, revision_id.as_str(), is_correspondence)
            {
                insert_record(
                    &mut closure,
                    V6Record::Correspondence(correspondence.clone()),
                );
            }
        }
        for revision_id in &reconciliation.observed_record_revision_ids {
            if let Some(record) =
                find_revision(source_records, revision_id.as_str(), is_observed_record)
            {
                insert_record(&mut closure, record.clone());
            }
        }
        for revision_id in &reconciliation.relationship_definition_revision_ids {
            insert_revision(
                &mut closure,
                source_records,
                revision_id.as_str(),
                is_relationship_definition,
            );
        }
        for revision_id in &reconciliation.coverage_revision_ids {
            if let Some(V6Record::ObservationCoverage(coverage)) =
                find_revision(source_records, revision_id.as_str(), is_coverage)
            {
                insert_record(
                    &mut closure,
                    V6Record::ObservationCoverage(coverage.clone()),
                );
            }
        }
    }

    // Expand every referenced record transitively. Predecessor revisions are
    // included through the selected exact revision because the shared workflow
    // evaluator validates retained histories before explaining a bundle. This
    // keeps a bundle with a referenced revision N independently usable without
    // silently consulting the repository for revisions 1..N-1.
    loop {
        let before = closure.len();
        let selected = closure.values().cloned().collect::<Vec<_>>();
        for record in &selected {
            insert_predecessor_revisions(&mut closure, source_records, record);
            match record {
                V6Record::Correspondence(correspondence) => {
                    insert_revision(
                        &mut closure,
                        source_records,
                        correspondence.planned_assertion_revision_id.as_str(),
                        is_planned_assertion,
                    );
                    for candidate in &correspondence.candidates {
                        insert_observed_element(
                            &mut closure,
                            source_records,
                            candidate.observed_element_id.as_str(),
                            Some(candidate.observed_state_witness.as_str()),
                            None,
                        );
                    }
                    for evidence in &correspondence.supporting_evidence {
                        insert_observed_element(
                            &mut closure,
                            source_records,
                            evidence.observed_element_id.as_str(),
                            Some(evidence.observed_state_witness.as_str()),
                            None,
                        );
                    }
                    for definition_id in &correspondence.relationship_definition_revision_ids {
                        insert_revision(
                            &mut closure,
                            source_records,
                            definition_id.as_str(),
                            is_relationship_definition,
                        );
                    }
                }
                V6Record::ObservedRelationship(relationship) => {
                    insert_observed_element(
                        &mut closure,
                        source_records,
                        relationship.source_element_id.as_str(),
                        None,
                        Some(relationship.snapshot.content_witness.as_str()),
                    );
                    insert_observed_element(
                        &mut closure,
                        source_records,
                        relationship.target_element_id.as_str(),
                        None,
                        Some(relationship.snapshot.content_witness.as_str()),
                    );
                    if let Some(definition_id) = &relationship.relationship_definition_revision_id {
                        insert_revision(
                            &mut closure,
                            source_records,
                            definition_id.as_str(),
                            is_relationship_definition,
                        );
                    }
                }
                V6Record::ObservationCoverage(coverage) => {
                    for definition_id in &coverage.relationship_definition_revision_ids {
                        insert_revision(
                            &mut closure,
                            source_records,
                            definition_id.as_str(),
                            is_relationship_definition,
                        );
                    }
                }
                V6Record::PlannedAssertion(_)
                | V6Record::RelationshipType(_)
                | V6Record::ObservedElement(_)
                | V6Record::LensDefinition(_)
                | V6Record::Reconciliation(_) => {}
            }
        }
        if closure.len() == before {
            break;
        }
    }
    closure.into_values().collect()
}

fn insert_predecessor_revisions(
    closure: &mut BTreeMap<(u8, String, String), V6Record>,
    source_records: &[V6Record],
    selected: &V6Record,
) {
    let Some(selected_revision) = numeric_revision(selected) else {
        return;
    };
    for candidate in source_records {
        if std::mem::discriminant(candidate) == std::mem::discriminant(selected)
            && candidate.record_id() == selected.record_id()
            && numeric_revision(candidate).is_some_and(|revision| revision <= selected_revision)
        {
            insert_record(closure, candidate.clone());
        }
    }
}

const fn numeric_revision(record: &V6Record) -> Option<u64> {
    match record {
        V6Record::PlannedAssertion(value) => Some(value.revision),
        V6Record::RelationshipType(value) => Some(value.revision),
        V6Record::LensDefinition(value) => Some(value.revision),
        V6Record::ObservationCoverage(value) => Some(value.revision),
        V6Record::Correspondence(value) => Some(value.revision),
        V6Record::Reconciliation(value) => Some(value.revision),
        V6Record::ObservedElement(_) | V6Record::ObservedRelationship(_) => None,
    }
}

fn matching_change_closure(
    change_records: &[ElementChangeLedgerRecord],
    reconciliations: &[ReconciliationRecord],
) -> Vec<ElementChangeLedgerRecord> {
    let anchors = reconciliations
        .iter()
        .map(|record| (record.revision_id.as_str(), record.content_witness.as_str()))
        .collect::<BTreeSet<_>>();
    let matching_change_ids = change_records
        .iter()
        .filter_map(|record| match record {
            ElementChangeLedgerRecord::Change(change)
                if change.reconciliation_anchors().iter().any(|anchor| {
                    anchors.contains(&(
                        anchor.reconciliation_revision_id.as_str(),
                        anchor.reconciliation_content_witness.as_str(),
                    ))
                }) =>
            {
                Some(change.change_id().as_str())
            }
            ElementChangeLedgerRecord::Change(_) | ElementChangeLedgerRecord::Amendment(_) => None,
        })
        .collect::<BTreeSet<_>>();
    change_records
        .iter()
        .filter(|record| match record {
            ElementChangeLedgerRecord::Change(change) => {
                matching_change_ids.contains(change.change_id().as_str())
            }
            ElementChangeLedgerRecord::Amendment(amendment) => {
                matching_change_ids.contains(amendment.target_change_id().as_str())
            }
        })
        .cloned()
        .map(|record| (record.native_id().to_owned(), record))
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect()
}

fn insert_revision(
    closure: &mut BTreeMap<(u8, String, String), V6Record>,
    source_records: &[V6Record],
    revision_id: &str,
    family: fn(&V6Record) -> bool,
) {
    if let Some(record) = find_revision(source_records, revision_id, family) {
        insert_record(closure, record.clone());
    }
}

fn find_revision<'a>(
    source_records: &'a [V6Record],
    revision_id: &str,
    family: fn(&V6Record) -> bool,
) -> Option<&'a V6Record> {
    source_records
        .iter()
        .find(|record| family(record) && record.revision_id() == Some(revision_id))
}

fn insert_observed_element(
    closure: &mut BTreeMap<(u8, String, String), V6Record>,
    source_records: &[V6Record],
    element_id: &str,
    content_witness: Option<&str>,
    snapshot_witness: Option<&str>,
) {
    source_records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value)
                if value.id.as_str() == element_id
                    && content_witness
                        .is_none_or(|witness| value.content_witness.as_str() == witness)
                    && snapshot_witness.is_none_or(|witness| {
                        value.snapshot.content_witness.as_str() == witness
                    }) =>
            {
                Some(record.clone())
            }
            _ => None,
        })
        .for_each(|record| insert_record(closure, record));
}

fn insert_record(closure: &mut BTreeMap<(u8, String, String), V6Record>, record: V6Record) {
    closure.insert(record_key(&record), record);
}

fn record_key(record: &V6Record) -> (u8, String, String) {
    let family = match record {
        V6Record::PlannedAssertion(_) => 0,
        V6Record::RelationshipType(_) => 1,
        V6Record::ObservedElement(_) => 2,
        V6Record::ObservedRelationship(_) => 3,
        V6Record::ObservationCoverage(_) => 4,
        V6Record::Correspondence(_) => 5,
        V6Record::LensDefinition(_) => 6,
        V6Record::Reconciliation(_) => 7,
    };
    (
        family,
        record.record_id().to_owned(),
        record.revision_id().unwrap_or_default().to_owned(),
    )
}

const fn is_planned_assertion(record: &V6Record) -> bool {
    matches!(record, V6Record::PlannedAssertion(_))
}

const fn is_correspondence(record: &V6Record) -> bool {
    matches!(record, V6Record::Correspondence(_))
}

const fn is_observed_record(record: &V6Record) -> bool {
    matches!(
        record,
        V6Record::ObservedElement(_) | V6Record::ObservedRelationship(_)
    )
}

const fn is_relationship_definition(record: &V6Record) -> bool {
    matches!(record, V6Record::RelationshipType(_))
}

const fn is_coverage(record: &V6Record) -> bool {
    matches!(record, V6Record::ObservationCoverage(_))
}

fn reconciliation_key(record: &ReconciliationRecord) -> (String, String) {
    (
        record.reconciliation_id.to_string(),
        record.revision_id.to_string(),
    )
}

fn zero_witness() -> Result<ContentWitness, MachineError> {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .map_err(|error| internal(format!("construct bundle witness placeholder: {error}")))
}

fn unified_source_content_witness(
    v6_witness: &ContentWitness,
    planned: &[elements_schema::PlannedCorrespondenceRevision],
) -> Result<ContentWitness, MachineError> {
    if planned.is_empty() {
        return Ok(v6_witness.clone());
    }
    let bytes = serde_json::to_vec(&(v6_witness, planned))
        .map_err(|error| internal(format!("serialize unified source witness: {error}")))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.reconciliation.unified-source/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| internal(format!("construct unified source witness: {error}")))
}

fn content_identity(
    prefix: &str,
    domain: &[u8],
    value: &impl Serialize,
) -> Result<V6Identity, MachineError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| internal(format!("serialize reconciliation identity input: {error}")))?;
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    V6Identity::new(format!("{prefix}:{:x}", digest.finalize()))
        .map_err(|error| internal(format!("construct reconciliation identity: {error}")))
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, false)
}

#[cfg(test)]
mod tests {
    use elements_schema::{
        ApplicabilityContext, AssertionStrength, PlannedAssertionTarget, ReconciliationState,
        SnapshotWitness, V6Record, compute_v6_content_witness,
    };

    use super::*;
    use crate::workflow_v6::{
        MAX_WORKFLOW_PAGE_BYTES, MAX_WORKFLOW_PAGE_TOKENS, WORKFLOW_SCHEMA_VERSION, WorkflowDetail,
        WorkflowOperationRequest, WorkflowPageRequest, WorkflowRole, execute_dataset,
    };

    const GOLDEN: &str = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
    const SELFHOST_V6: &str = include_str!("../../../.elements/elements.v6.jsonl");
    const SELFHOST_CHANGES: &str = include_str!("../../../.elements/elements.changes.jsonl");
    const CHANGE: &str = r#"{"schema_version":"elements.change/3.0","record_type":"element_change","change_id":"change:api:v3","revision":1,"action":"modify","reason":"Implement exact relationship assertion","element_ids":["el:api"],"affected_observed_targets":[{"target_kind":"element","observed_element_id":"el:api","before_state_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","after_state_witness":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}],"planned_assertion_anchors":[{"assertion_id":"assertion:no-bypass","assertion_revision_id":"assertion-revision:no-bypass:1","assertion_kind":"relationship","assertion_content_witness":"sha256:75d686d0f62c7ea6df27a551a1496973daf231937d5ab38a11d35201f23a0877"}],"correspondence_anchors":[],"reconciliation_anchors":[{"reconciliation_id":"reconciliation:system-local","reconciliation_revision_id":"reconciliation-revision:system-local:1","reconciliation_content_witness":"sha256:252050e49a4d6aa602835dd65b244ce00b5038ef24583ee45fb7288ab180914a"}],"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work:api"}],"provenance":"managed","producer":"agent:codex","recorded_at":"2026-07-27T10:01:00Z","applicability":{"project_id":"project:test","repository":"widgets","commit":"def456"},"outcome":"completed"}"#;
    const AMENDMENT: &str = r#"{"schema_version":"elements.change_amendment/1.0","record_type":"change_amendment","amendment_id":"amendment:api-stale","target_change_id":"change:api:v3","revision":1,"action":{"kind":"staleness"},"reason":"Observation superseded","producer":"human:reviewer","recorded_at":"2026-07-28T01:00:00Z"}"#;

    fn fixture_records() -> Vec<V6Record> {
        GOLDEN
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn context() -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:test",
            "semantic_plane": "semantic",
            "scope_element_ids": ["el:api"]
        }))
        .unwrap()
    }

    fn snapshot(records: &[V6Record]) -> SnapshotWitness {
        records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.snapshot.clone()),
                _ => None,
            })
            .unwrap()
    }

    fn request(records: &[V6Record], limit: usize) -> WorkflowRequest {
        WorkflowRequest {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            role: WorkflowRole::Reviewer,
            detail: WorkflowDetail::Expert,
            page: WorkflowPageRequest {
                continuation: None,
                limit,
                max_bytes: MAX_WORKFLOW_PAGE_BYTES,
                max_tokens: MAX_WORKFLOW_PAGE_TOKENS,
            },
            operation: WorkflowOperationRequest::Reconcile {
                applicability: context(),
                snapshot: snapshot(records),
                producer_version: V6Identity::new("elements.reconciliation/2.0").unwrap(),
                evaluated_at: V6Identity::new("2026-07-27T12:08:00Z").unwrap(),
            },
        }
    }

    #[test]
    fn bundle_is_complete_when_the_normal_response_is_paged() {
        let records = fixture_records();
        let result = build_reconciliation_bundle(
            WorkflowDataset::records_only(&records),
            &request(&records, 1),
        )
        .unwrap();

        assert_eq!(result.response.items.len(), 1);
        assert!(result.response.page.has_more);
        assert!(result.bundle.reconciliations.len() > result.response.items.len());
        assert!(result.bundle.validate().issues.is_empty());
        assert_eq!(
            result.bundle.source_content_witness.as_str(),
            result.response.source_content_witness
        );
        assert_eq!(
            result.bundle.request.snapshot,
            match &request(&records, 1).operation {
                WorkflowOperationRequest::Reconcile { snapshot, .. } => snapshot.clone(),
                _ => unreachable!(),
            }
        );
    }

    #[test]
    fn shared_evidence_is_deduplicated_and_order_independent() {
        let records = fixture_records();
        let built = build_reconciliation_bundle(
            WorkflowDataset::records_only(&records),
            &request(&records, 128),
        )
        .unwrap();
        let system_assertions = built
            .bundle
            .supporting_records
            .iter()
            .filter(|record| {
                matches!(record, V6Record::PlannedAssertion(value)
                    if value.id.as_str() == "assertion-revision:system:1")
            })
            .count();
        assert_eq!(system_assertions, 1);
        assert!(
            built
                .bundle
                .reconciliations
                .iter()
                .filter(|record| {
                    record.planned_assertion_revision_id.as_str() == "assertion-revision:system:1"
                })
                .count()
                >= 2
        );

        let mut reordered = records;
        reordered.reverse();
        let reordered = build_reconciliation_bundle(
            WorkflowDataset::records_only(&reordered),
            &request(&reordered, 128),
        )
        .unwrap();
        assert_eq!(built.bundle, reordered.bundle);
    }

    #[test]
    fn selfhost_scale_bundle_and_response_respect_every_bound() {
        let records = SELFHOST_V6
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect::<Vec<V6Record>>();
        let changes = SELFHOST_CHANGES
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect::<Vec<ElementChangeLedgerRecord>>();
        let page = WorkflowPageRequest {
            continuation: None,
            limit: 7,
            max_bytes: 32 * 1024,
            max_tokens: 8 * 1024,
        };
        let workflow = WorkflowRequest {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            role: WorkflowRole::Reviewer,
            detail: WorkflowDetail::Expert,
            page: page.clone(),
            operation: WorkflowOperationRequest::Reconcile {
                applicability: serde_json::from_value(serde_json::json!({
                    "project_id": "project:elements-rust",
                    "semantic_plane": "semantic"
                }))
                .unwrap(),
                snapshot: serde_json::from_value(serde_json::json!({
                    "snapshot_id": "snapshot:selfhost-bundle-test",
                    "content_witness":
                        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "observed_at": "2026-07-30T23:30:00Z",
                    "provider_id": "elements",
                    "input_witnesses": [
                        "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                    ]
                }))
                .unwrap(),
                producer_version: V6Identity::new("elements.reconciliation/2.0").unwrap(),
                evaluated_at: V6Identity::new("2026-07-30T23:30:00Z").unwrap(),
            },
        };
        let built = build_reconciliation_bundle(
            WorkflowDataset {
                v6_records: &records,
                change_records: &changes,
            },
            &workflow,
        )
        .unwrap();

        assert_eq!(built.response.items.len(), page.limit);
        assert!(built.response.page.has_more);
        assert_eq!(
            built.response.page.total,
            built.bundle.reconciliations.len()
        );
        assert!(built.bundle.reconciliations.len() >= records.len());
        assert!(serde_json::to_vec(&built.response).unwrap().len() <= page.max_bytes);
        assert!(built.response.page.approximate_tokens <= page.max_tokens);
        assert!(
            serde_json::to_vec(&built.bundle).unwrap().len()
                <= elements_schema::RECONCILIATION_BUNDLE_MAX_BYTES
        );
        assert!(
            built.bundle.reconciliations.len()
                + built.bundle.supporting_records.len()
                + built.bundle.change_records.len()
                <= elements_schema::RECONCILIATION_BUNDLE_MAX_RECORDS
        );
        assert!(built.bundle.validate().issues.is_empty());
    }

    #[test]
    fn matching_change_and_every_amendment_are_included_exactly_once() {
        let records = fixture_records();
        let preliminary = build_reconciliation_bundle(
            WorkflowDataset::records_only(&records),
            &request(&records, 128),
        )
        .unwrap();
        let reconciliation = preliminary
            .bundle
            .reconciliations
            .iter()
            .find(|record| {
                record.planned_assertion_revision_id.as_str() == "assertion-revision:system:1"
                    && record.aspect == elements_schema::ReconciliationAspect::Local
            })
            .unwrap();
        let mut change: serde_json::Value = serde_json::from_str(CHANGE).unwrap();
        change["reconciliation_anchors"][0]["reconciliation_id"] =
            serde_json::json!(reconciliation.reconciliation_id.as_str());
        change["reconciliation_anchors"][0]["reconciliation_revision_id"] =
            serde_json::json!(reconciliation.revision_id.as_str());
        change["reconciliation_anchors"][0]["reconciliation_content_witness"] =
            serde_json::json!(reconciliation.content_witness.as_str());
        let changes = vec![
            serde_json::from_value(change).unwrap(),
            serde_json::from_str(AMENDMENT).unwrap(),
        ];
        let built = build_reconciliation_bundle(
            WorkflowDataset {
                v6_records: &records,
                change_records: &changes,
            },
            &request(&records, 128),
        )
        .unwrap();
        let ids = built
            .bundle
            .change_records
            .iter()
            .map(ElementChangeLedgerRecord::native_id)
            .collect::<Vec<_>>();
        assert_eq!(ids, ["amendment:api-stale", "change:api:v3"]);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // The fixture proves both retained histories through real explain.
    fn closure_retains_predecessors_needed_to_explain_non_first_revisions() {
        let mut records = fixture_records();
        let first_assertion = records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "plan:system" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let mut second_assertion = first_assertion.clone();
        second_assertion.id = V6Identity::new("assertion-revision:system:2").unwrap();
        second_assertion.revision = 2;
        second_assertion.recorded_at = V6Identity::new("2026-07-27T12:07:30Z").unwrap();
        second_assertion.rationale = "Clarify the same accepted system boundary".into();
        second_assertion.content_witness = zero_witness().unwrap();
        second_assertion.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(second_assertion.clone()))
                .unwrap();
        records.push(V6Record::PlannedAssertion(second_assertion.clone()));

        let first_correspondence = records
            .iter()
            .find_map(|record| match record {
                V6Record::Correspondence(value)
                    if value.correspondence_id.as_str() == "correspondence:system" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let mut second_correspondence = first_correspondence.clone();
        second_correspondence.revision_id =
            V6Identity::new("correspondence-revision:system:2").unwrap();
        second_correspondence.revision = 2;
        second_correspondence.planned_assertion_revision_id = second_assertion.id.clone();
        second_correspondence.planned_assertion_witness = second_assertion.content_witness.clone();
        second_correspondence.recorded_at = V6Identity::new("2026-07-27T12:07:31Z").unwrap();
        second_correspondence.content_witness = zero_witness().unwrap();
        second_correspondence.content_witness =
            compute_v6_content_witness(&V6Record::Correspondence(second_correspondence.clone()))
                .unwrap();
        records.push(V6Record::Correspondence(second_correspondence));

        let built = build_reconciliation_bundle(
            WorkflowDataset::records_only(&records),
            &request(&records, 128),
        )
        .unwrap();
        assert!(
            built
                .bundle
                .supporting_records
                .iter()
                .any(|record| { record.revision_id() == Some("assertion-revision:system:1") })
        );
        assert!(
            built
                .bundle
                .supporting_records
                .iter()
                .any(|record| { record.revision_id() == Some("assertion-revision:system:2") })
        );
        assert!(
            built
                .bundle
                .supporting_records
                .iter()
                .any(|record| { record.revision_id() == Some("correspondence-revision:system:1") })
        );
        assert!(
            built
                .bundle
                .supporting_records
                .iter()
                .any(|record| { record.revision_id() == Some("correspondence-revision:system:2") })
        );

        let revision_id = built
            .bundle
            .reconciliations
            .iter()
            .find(|record| {
                record.planned_assertion_revision_id.as_str() == "assertion-revision:system:2"
            })
            .unwrap()
            .revision_id
            .to_string();
        let mut bundled_records = built.bundle.supporting_records.clone();
        bundled_records.extend(
            built
                .bundle
                .reconciliations
                .iter()
                .cloned()
                .map(V6Record::Reconciliation),
        );
        let explanation = execute_dataset(
            WorkflowDataset {
                v6_records: &bundled_records,
                change_records: &built.bundle.change_records,
            },
            &WorkflowRequest {
                schema_version: WORKFLOW_SCHEMA_VERSION.into(),
                role: WorkflowRole::Reviewer,
                detail: WorkflowDetail::Expert,
                page: WorkflowPageRequest {
                    continuation: None,
                    limit: 128,
                    max_bytes: MAX_WORKFLOW_PAGE_BYTES,
                    max_tokens: MAX_WORKFLOW_PAGE_TOKENS,
                },
                operation: WorkflowOperationRequest::ExplainViolation {
                    reconciliation_revision_id: revision_id,
                },
            },
        )
        .unwrap();
        assert!(!explanation.items.is_empty());
    }

    #[test]
    fn generated_results_preserve_satisfied_missing_violated_and_indeterminate_states() {
        let satisfied_records = fixture_records();
        let satisfied_bundle = bundle_for(&satisfied_records);
        assert_explainable_state(&satisfied_bundle, ReconciliationState::Satisfied);
        assert!(
            satisfied_bundle
                .reconciliations
                .iter()
                .any(|record| record.state == ReconciliationState::Indeterminate),
            "the placement/cardinality fixtures intentionally lack complete endpoint evidence"
        );
        assert_explainable_state(&satisfied_bundle, ReconciliationState::Indeterminate);

        let missing_records = relationship_records(false, AssertionStrength::Required);
        let missing_bundle = bundle_for(&missing_records);
        assert_explainable_state(&missing_bundle, ReconciliationState::Missing);

        let violated_records = relationship_records(true, AssertionStrength::Prohibited);
        let violated_bundle = bundle_for(&violated_records);
        assert_explainable_state(&violated_bundle, ReconciliationState::Violated);
    }

    #[test]
    fn incomplete_transitive_source_is_rejected_instead_of_inferred() {
        let mut records = relationship_records(true, AssertionStrength::Prohibited);
        records.retain(|record| {
            !matches!(record, V6Record::ObservedElement(value)
                if value.id.as_str() == "el:storage")
        });
        let error = build_reconciliation_bundle(
            WorkflowDataset::records_only(&records),
            &request(&records, 128),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(
            error.message.contains("failed validation")
                || error.message.contains("observed")
                || error.message.contains("evidence")
        );
    }

    fn bundle_for(records: &[V6Record]) -> EphemeralReconciliationBundle {
        build_reconciliation_bundle(
            WorkflowDataset::records_only(records),
            &request(records, 128),
        )
        .unwrap()
        .bundle
    }

    fn assert_explainable_state(
        bundle: &EphemeralReconciliationBundle,
        expected_state: ReconciliationState,
    ) {
        let reconciliation = bundle
            .reconciliations
            .iter()
            .find(|record| record.state == expected_state)
            .unwrap_or_else(|| panic!("bundle did not contain {expected_state:?}"));
        let mut records = bundle.supporting_records.clone();
        records.extend(
            bundle
                .reconciliations
                .iter()
                .cloned()
                .map(V6Record::Reconciliation),
        );
        let response = execute_dataset(
            WorkflowDataset {
                v6_records: &records,
                change_records: &bundle.change_records,
            },
            &WorkflowRequest {
                schema_version: WORKFLOW_SCHEMA_VERSION.into(),
                role: WorkflowRole::Reviewer,
                detail: WorkflowDetail::Expert,
                page: WorkflowPageRequest {
                    continuation: None,
                    limit: 128,
                    max_bytes: MAX_WORKFLOW_PAGE_BYTES,
                    max_tokens: MAX_WORKFLOW_PAGE_TOKENS,
                },
                operation: WorkflowOperationRequest::ExplainViolation {
                    reconciliation_revision_id: reconciliation.revision_id.to_string(),
                },
            },
        )
        .unwrap();
        assert!(
            !response.items.is_empty(),
            "{expected_state:?} reconciliation produced no explanation"
        );
    }

    #[allow(clippy::too_many_lines)] // Builds one complete relationship evaluation fixture in place.
    fn relationship_records(
        include_relationship: bool,
        strength: AssertionStrength,
    ) -> Vec<V6Record> {
        let mut records = fixture_records();
        let system = records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "plan:system" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let api_assertion = renamed_node_assertion(&system, "plan:api", "api");
        let storage_assertion = renamed_node_assertion(&system, "plan:storage", "storage");
        records.extend([
            V6Record::PlannedAssertion(api_assertion.clone()),
            V6Record::PlannedAssertion(storage_assertion.clone()),
        ]);

        let api = records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) if value.id.as_str() == "el:api" => {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let mut storage = api.clone();
        storage.id = V6Identity::new("el:storage").unwrap();
        storage.revision_id = V6Identity::new("observed-element:storage:1").unwrap();
        storage.name = Some("Storage".into());
        storage.applicability = context();
        storage.content_witness = zero_witness().unwrap();
        storage.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(storage.clone())).unwrap();
        records.push(V6Record::ObservedElement(storage.clone()));

        let system_correspondence = records
            .iter()
            .find_map(|record| match record {
                V6Record::Correspondence(value)
                    if value.planned_assertion_id.as_str() == "plan:system" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        records.retain(|record| {
            !matches!(record, V6Record::Correspondence(value)
                if value.correspondence_id == system_correspondence.correspondence_id)
                && !matches!(record, V6Record::Reconciliation(_))
        });
        records.extend([
            V6Record::Correspondence(endpoint_correspondence(
                &system_correspondence,
                &api_assertion,
                &api,
                "api",
            )),
            V6Record::Correspondence(endpoint_correspondence(
                &system_correspondence,
                &storage_assertion,
                &storage,
                "storage",
            )),
        ]);

        let no_bypass = records.iter_mut().find_map(|record| match record {
            V6Record::PlannedAssertion(value)
                if value.assertion_id.as_str() == "assertion:no-bypass" =>
            {
                Some(value)
            }
            _ => None,
        });
        let no_bypass = no_bypass.unwrap();
        let PlannedAssertionTarget::Relationship {
            strength: assertion_strength,
            ..
        } = &mut no_bypass.target
        else {
            unreachable!()
        };
        *assertion_strength = strength;
        no_bypass.content_witness = zero_witness().unwrap();
        no_bypass.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(no_bypass.clone())).unwrap();

        if include_relationship {
            let mut relationship = records
                .iter()
                .find_map(|record| match record {
                    V6Record::ObservedRelationship(value) => Some(value.clone()),
                    _ => None,
                })
                .unwrap();
            let definition = records
                .iter()
                .find_map(|record| match record {
                    V6Record::RelationshipType(value)
                        if value.relationship_type_id.as_str() == "elements.core/depends_on" =>
                    {
                        Some(value)
                    }
                    _ => None,
                })
                .unwrap();
            relationship.id = V6Identity::new("relationship:api-storage").unwrap();
            relationship.revision_id =
                V6Identity::new("observed-relationship:api-storage:1").unwrap();
            relationship.source_element_id = api.id.clone();
            relationship.target_element_id = storage.id.clone();
            relationship.relationship_type_id = definition.relationship_type_id.clone();
            relationship.relationship_definition_revision_id = Some(definition.id.clone());
            relationship.relationship_definition_witness = Some(definition.content_witness.clone());
            relationship.applicability = context();
            relationship.extensions.clear();
            relationship.content_witness = zero_witness().unwrap();
            relationship.content_witness =
                compute_v6_content_witness(&V6Record::ObservedRelationship(relationship.clone()))
                    .unwrap();
            records.push(V6Record::ObservedRelationship(relationship));
        }
        records
    }

    fn renamed_node_assertion(
        template: &elements_schema::PlannedArchitectureAssertion,
        assertion_id: &str,
        suffix: &str,
    ) -> elements_schema::PlannedArchitectureAssertion {
        let mut assertion = template.clone();
        assertion.assertion_id = V6Identity::new(assertion_id).unwrap();
        assertion.id = V6Identity::new(format!("assertion-revision:{suffix}:1")).unwrap();
        if let PlannedAssertionTarget::Node { name, .. } = &mut assertion.target {
            *name = V6Identity::new(suffix).unwrap();
        }
        assertion.content_witness = zero_witness().unwrap();
        assertion.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
        assertion
    }

    fn endpoint_correspondence(
        template: &elements_schema::CorrespondenceRevision,
        assertion: &elements_schema::PlannedArchitectureAssertion,
        observed: &elements_schema::ObservedElementRecord,
        suffix: &str,
    ) -> elements_schema::CorrespondenceRevision {
        let mut correspondence = template.clone();
        correspondence.correspondence_id =
            V6Identity::new(format!("correspondence:{suffix}")).unwrap();
        correspondence.revision_id =
            V6Identity::new(format!("correspondence-revision:{suffix}:1")).unwrap();
        correspondence.planned_assertion_id = assertion.assertion_id.clone();
        correspondence.planned_assertion_revision_id = assertion.id.clone();
        correspondence.planned_assertion_witness = assertion.content_witness.clone();
        correspondence.candidates[0].observed_element_id = observed.id.clone();
        correspondence.candidates[0].observed_state_witness = observed.content_witness.clone();
        correspondence.selected_primary_element_id = Some(observed.id.clone());
        correspondence.input_witnesses = vec![
            assertion.content_witness.clone(),
            observed.content_witness.clone(),
        ];
        correspondence.content_witness = zero_witness().unwrap();
        correspondence.content_witness =
            compute_v6_content_witness(&V6Record::Correspondence(correspondence.clone())).unwrap();
        correspondence
    }
}
