//! Strict, self-contained ephemeral reconciliation evidence bundles.

use std::collections::{BTreeMap, BTreeSet};

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ApplicabilityContext, ContentWitness, ElementChangeLedgerRecord, PlannedCorrespondenceEvidence,
    ProjectId, ReconciliationRecord, SnapshotWitness, V6Identity, V6Record,
    current_correspondence_revision_ids,
};

/// Wire contract for a self-contained ephemeral reconciliation run.
pub const RECONCILIATION_BUNDLE_SCHEMA_VERSION: &str = "elements.reconciliation_bundle/1.0";
/// Maximum accepted encoded bundle size.
pub const RECONCILIATION_BUNDLE_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Maximum combined v6, reconciliation, and Element-change record count.
pub const RECONCILIATION_BUNDLE_MAX_RECORDS: usize = 100_000;

/// Explicitly non-canonical lifecycle of a reconciliation bundle.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationBundleRetention {
    /// Temporary evidence selected explicitly by its locator.
    Ephemeral,
}

/// Producer metadata for one bundle artifact.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationBundleProducer {
    pub producer_id: V6Identity,
    pub producer_version: V6Identity,
    pub created_at: V6Identity,
}

/// Schema-native identity of the exact reconcile request used for the run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationBundleRequest {
    pub request_id: V6Identity,
    pub request_content_witness: ContentWitness,
    pub applicability: ApplicabilityContext,
    pub snapshot: SnapshotWitness,
    pub producer_version: V6Identity,
    pub evaluated_at: V6Identity,
}

/// One explicitly selected, self-contained, non-canonical reconciliation authority.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EphemeralReconciliationBundle {
    pub schema_version: String,
    pub bundle_id: V6Identity,
    pub retention: ReconciliationBundleRetention,
    pub run_id: V6Identity,
    pub project_id: ProjectId,
    pub request: ReconciliationBundleRequest,
    pub source_content_witness: ContentWitness,
    pub producer: ReconciliationBundleProducer,
    pub reconciliations: Vec<ReconciliationRecord>,
    pub supporting_records: Vec<V6Record>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub change_records: Vec<ElementChangeLedgerRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_correspondence_evidence: Option<PlannedCorrespondenceEvidence>,
    /// The page-constant advisory returned by the ordinary reconcile run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_scaffold_coverage: Option<crate::IntentScaffoldCoverageReport>,
    pub content_witness: ContentWitness,
}

/// Stable machine-readable bundle validation failures.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationBundleValidationCode {
    UnsupportedSchemaVersion,
    BlankRequiredField,
    InvalidEvaluationTimestamp,
    InvalidRequestWitness,
    InvalidContentWitness,
    DuplicateIdentity,
    TooManyRecords,
    BundleTooLarge,
    ForeignRecordFamily,
    InvalidSupportingRecord,
    BrokenReference,
    ProjectMismatch,
    RunMismatch,
    IncompleteChangeHistory,
    UnrelatedChangeRecord,
}

/// One deterministic field-level validation issue.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationBundleValidationIssue {
    pub code: ReconciliationBundleValidationCode,
    pub field: String,
    pub message: String,
}

/// Deterministically ordered validation result.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationBundleValidationResult {
    pub issues: Vec<ReconciliationBundleValidationIssue>,
}

impl ReconciliationBundleValidationResult {
    /// True when validation found any malformed or unresolved condition.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.issues.is_empty()
    }

    fn error(
        &mut self,
        code: ReconciliationBundleValidationCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.issues.push(ReconciliationBundleValidationIssue {
            code,
            field: field.into(),
            message: message.into(),
        });
    }

    fn sort(&mut self) {
        self.issues.sort_by(|left, right| {
            (&left.field, left.code, &left.message).cmp(&(&right.field, right.code, &right.message))
        });
    }
}

/// Explicit validation bounds, primarily useful to bounded loaders and tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconciliationBundleLimits {
    pub max_bytes: usize,
    pub max_records: usize,
}

impl Default for ReconciliationBundleLimits {
    fn default() -> Self {
        Self {
            max_bytes: RECONCILIATION_BUNDLE_MAX_BYTES,
            max_records: RECONCILIATION_BUNDLE_MAX_RECORDS,
        }
    }
}

impl EphemeralReconciliationBundle {
    /// Sorts bundle-owned record collections into their canonical wire order.
    pub fn canonicalize(&mut self) {
        self.reconciliations.sort_by(|left, right| {
            (left.revision_id.as_str(), left.content_witness.as_str())
                .cmp(&(right.revision_id.as_str(), right.content_witness.as_str()))
        });
        self.supporting_records
            .sort_by_key(supporting_record_sort_key);
        self.change_records.sort_by(|left, right| {
            (left.native_id(), change_record_kind(left))
                .cmp(&(right.native_id(), change_record_kind(right)))
        });
        if let Some(evidence) = &mut self.planned_correspondence_evidence {
            evidence.revisions.sort_by(|left, right| {
                (left.planned_correspondence_id.as_str(), left.revision)
                    .cmp(&(right.planned_correspondence_id.as_str(), right.revision))
            });
            evidence.resolutions.sort_by(|left, right| {
                (
                    left.resolved.planned_correspondence_id.as_str(),
                    left.planned_correspondence_revision_id.as_str(),
                )
                    .cmp(&(
                        right.resolved.planned_correspondence_id.as_str(),
                        right.planned_correspondence_revision_id.as_str(),
                    ))
            });
        }
    }

    /// Validates the complete bundle using the normative limits.
    #[must_use]
    pub fn validate(&self) -> ReconciliationBundleValidationResult {
        validate_reconciliation_bundle(self)
    }
}

/// Computes the exact reconcile-request witness, excluding only its own field.
///
/// # Errors
///
/// Returns a serialization error if the typed request cannot be encoded.
pub fn compute_reconciliation_bundle_request_witness(
    request: &ReconciliationBundleRequest,
) -> Result<ContentWitness, serde_json::Error> {
    compute_witness(
        request,
        "request_content_witness",
        b"elements.reconciliation-bundle.request/1\0",
    )
}

/// Computes the whole-bundle witness after canonicalizing bundle-owned collections,
/// excluding only the whole-bundle `content_witness` field.
///
/// # Errors
///
/// Returns a serialization error if the typed bundle cannot be encoded.
pub fn compute_reconciliation_bundle_content_witness(
    bundle: &EphemeralReconciliationBundle,
) -> Result<ContentWitness, serde_json::Error> {
    let mut canonical = bundle.clone();
    canonical.canonicalize();
    compute_witness(
        &canonical,
        "content_witness",
        b"elements.reconciliation-bundle.content/1\0",
    )
}

/// Computes the stable identity of one exact reconciliation run.
///
/// # Errors
///
/// Returns a serialization error if the typed identity input cannot be encoded.
pub fn compute_reconciliation_bundle_run_id(
    request_content_witness: &ContentWitness,
    source_content_witness: &ContentWitness,
    reconciliations: &[ReconciliationRecord],
) -> Result<V6Identity, serde_json::Error> {
    let mut reconciliations = reconciliations.to_vec();
    reconciliations.sort_by(|left, right| {
        (left.revision_id.as_str(), left.content_witness.as_str())
            .cmp(&(right.revision_id.as_str(), right.content_witness.as_str()))
    });
    compute_identity(
        "reconciliation-run",
        b"elements.reconciliation-bundle.run-id/1\0",
        &(
            request_content_witness.as_str(),
            source_content_witness.as_str(),
            &reconciliations,
        ),
    )
}

/// Computes the stable bundle identity bound to one exact run.
///
/// # Errors
///
/// Returns a serialization error if the typed run identity cannot be encoded.
pub fn compute_reconciliation_bundle_id(
    run_id: &V6Identity,
) -> Result<V6Identity, serde_json::Error> {
    compute_identity(
        "reconciliation-bundle",
        b"elements.reconciliation-bundle.bundle-id/1\0",
        run_id,
    )
}

fn compute_identity<T: Serialize>(
    prefix: &str,
    domain: &[u8],
    value: &T,
) -> Result<V6Identity, serde_json::Error> {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(serde_json::to_vec(value)?);
    Ok(V6Identity::new(format!("{prefix}:{:x}", digest.finalize()))
        .expect("digest-derived reconciliation bundle identity is valid"))
}

fn compute_witness<T: Serialize>(
    value: &T,
    omitted_field: &str,
    domain: &[u8],
) -> Result<ContentWitness, serde_json::Error> {
    let mut value = serde_json::to_value(value)?;
    if let Value::Object(object) = &mut value {
        object.remove(omitted_field);
    }
    canonicalize_json(&mut value);
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(serde_json::to_vec(&value)?);
    Ok(
        ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
            .expect("SHA-256 formatting is a valid content witness"),
    )
}

fn canonicalize_json(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(canonicalize_json),
        Value::Object(object) => {
            let original = std::mem::take(object);
            let mut ordered = BTreeMap::new();
            for (key, mut value) in original {
                canonicalize_json(&mut value);
                ordered.insert(key, value);
            }
            object.extend(ordered);
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Validates a bundle against the normative encoded-size and record-count bounds.
#[must_use]
pub fn validate_reconciliation_bundle(
    bundle: &EphemeralReconciliationBundle,
) -> ReconciliationBundleValidationResult {
    validate_reconciliation_bundle_with_limits(bundle, ReconciliationBundleLimits::default())
}

/// Validates a bundle against explicit loader-provided bounds.
#[must_use]
pub fn validate_reconciliation_bundle_with_limits(
    bundle: &EphemeralReconciliationBundle,
    limits: ReconciliationBundleLimits,
) -> ReconciliationBundleValidationResult {
    let mut result = ReconciliationBundleValidationResult::default();
    validate_envelope(bundle, limits, &mut result);
    validate_records(bundle, &mut result);
    validate_changes(bundle, &mut result);
    validate_planned_correspondence_evidence(bundle, &mut result);
    result.sort();
    result
}

fn validate_planned_correspondence_evidence(
    bundle: &EphemeralReconciliationBundle,
    result: &mut ReconciliationBundleValidationResult,
) {
    let Some(evidence) = &bundle.planned_correspondence_evidence else {
        return;
    };
    let revisions = evidence
        .revisions
        .iter()
        .map(|revision| revision.planned_correspondence_id.as_str())
        .collect::<BTreeSet<_>>();
    for (index, revision) in evidence.revisions.iter().enumerate() {
        if let Err(error) = revision.validate() {
            result.error(
                ReconciliationBundleValidationCode::InvalidSupportingRecord,
                format!("planned_correspondence_evidence.revisions[{index}]"),
                error,
            );
        }
        if revision.record.applicability.project_id != bundle.project_id {
            result.error(
                ReconciliationBundleValidationCode::ProjectMismatch,
                format!("planned_correspondence_evidence.revisions[{index}].applicability"),
                "must equal bundle project_id",
            );
        }
    }
    for (index, resolution) in evidence.resolutions.iter().enumerate() {
        if !revisions.contains(resolution.resolved.planned_correspondence_id.as_str()) {
            result.error(
                ReconciliationBundleValidationCode::BrokenReference,
                format!("planned_correspondence_evidence.resolutions[{index}]"),
                "resolution references an absent planned correspondence revision",
            );
        }
        if resolution.resolved.planned_correspondence_witness
            != resolution.planned_correspondence_witness
        {
            result.error(
                ReconciliationBundleValidationCode::InvalidSupportingRecord,
                format!("planned_correspondence_evidence.resolutions[{index}]"),
                "resolution witness must match its wrapper witness",
            );
        }
    }
}

fn validate_envelope(
    bundle: &EphemeralReconciliationBundle,
    limits: ReconciliationBundleLimits,
    result: &mut ReconciliationBundleValidationResult,
) {
    if bundle.schema_version != RECONCILIATION_BUNDLE_SCHEMA_VERSION {
        result.error(
            ReconciliationBundleValidationCode::UnsupportedSchemaVersion,
            "schema_version",
            format!("must be {RECONCILIATION_BUNDLE_SCHEMA_VERSION:?}"),
        );
    }
    if bundle.project_id.as_str().trim().is_empty() {
        result.error(
            ReconciliationBundleValidationCode::BlankRequiredField,
            "project_id",
            "must not be blank",
        );
    }
    if bundle.request.applicability.project_id != bundle.project_id {
        result.error(
            ReconciliationBundleValidationCode::ProjectMismatch,
            "request.applicability.project_id",
            "must equal bundle project_id",
        );
    }
    if DateTime::parse_from_rfc3339(bundle.request.evaluated_at.as_str()).is_err() {
        result.error(
            ReconciliationBundleValidationCode::InvalidEvaluationTimestamp,
            "request.evaluated_at",
            "must be an RFC 3339 timestamp",
        );
    }
    validate_envelope_identities(bundle, result);
    let record_count = bundle.reconciliations.len()
        + bundle.supporting_records.len()
        + bundle.change_records.len();
    if record_count > limits.max_records {
        result.error(
            ReconciliationBundleValidationCode::TooManyRecords,
            "records",
            format!(
                "contains {record_count} records, exceeding limit {}",
                limits.max_records
            ),
        );
    }
    match serde_json::to_vec(bundle) {
        Ok(encoded) if encoded.len() <= limits.max_bytes => {}
        Ok(encoded) => result.error(
            ReconciliationBundleValidationCode::BundleTooLarge,
            "bundle",
            format!(
                "encoded size {} exceeds limit {}",
                encoded.len(),
                limits.max_bytes
            ),
        ),
        Err(error) => result.error(
            ReconciliationBundleValidationCode::BundleTooLarge,
            "bundle",
            error.to_string(),
        ),
    }
}

fn validate_envelope_identities(
    bundle: &EphemeralReconciliationBundle,
    result: &mut ReconciliationBundleValidationResult,
) {
    match compute_reconciliation_bundle_request_witness(&bundle.request) {
        Ok(expected) if expected == bundle.request.request_content_witness => {}
        Ok(expected) => result.error(
            ReconciliationBundleValidationCode::InvalidRequestWitness,
            "request.request_content_witness",
            format!("does not match canonical request content; expected {expected}"),
        ),
        Err(error) => result.error(
            ReconciliationBundleValidationCode::InvalidRequestWitness,
            "request.request_content_witness",
            error.to_string(),
        ),
    }
    match compute_reconciliation_bundle_content_witness(bundle) {
        Ok(expected) if expected == bundle.content_witness => {}
        Ok(expected) => result.error(
            ReconciliationBundleValidationCode::InvalidContentWitness,
            "content_witness",
            format!("does not match canonical bundle content; expected {expected}"),
        ),
        Err(error) => result.error(
            ReconciliationBundleValidationCode::InvalidContentWitness,
            "content_witness",
            error.to_string(),
        ),
    }
    match compute_reconciliation_bundle_run_id(
        &bundle.request.request_content_witness,
        &bundle.source_content_witness,
        &bundle.reconciliations,
    ) {
        Ok(expected) if expected == bundle.run_id => {}
        Ok(expected) => result.error(
            ReconciliationBundleValidationCode::RunMismatch,
            "run_id",
            format!("does not match exact request, source, and results; expected {expected}"),
        ),
        Err(error) => result.error(
            ReconciliationBundleValidationCode::RunMismatch,
            "run_id",
            error.to_string(),
        ),
    }
    match compute_reconciliation_bundle_id(&bundle.run_id) {
        Ok(expected) if expected == bundle.bundle_id => {}
        Ok(expected) => result.error(
            ReconciliationBundleValidationCode::RunMismatch,
            "bundle_id",
            format!("does not match exact run identity; expected {expected}"),
        ),
        Err(error) => result.error(
            ReconciliationBundleValidationCode::RunMismatch,
            "bundle_id",
            error.to_string(),
        ),
    }
}

fn validate_records(
    bundle: &EphemeralReconciliationBundle,
    result: &mut ReconciliationBundleValidationResult,
) {
    let mut revision_ids = BTreeSet::new();
    for (index, reconciliation) in bundle.reconciliations.iter().enumerate() {
        if !revision_ids.insert(reconciliation.revision_id.as_str()) {
            result.error(
                ReconciliationBundleValidationCode::DuplicateIdentity,
                format!("reconciliations[{index}].revision_id"),
                "duplicate revision identity",
            );
        }
        validate_reconciliation_identity(bundle, reconciliation, index, result);
        validate_v6_record(
            &V6Record::Reconciliation(reconciliation.clone()),
            format!("reconciliations[{index}]"),
            result,
        );
    }

    for (index, record) in bundle.supporting_records.iter().enumerate() {
        let field = format!("supporting_records[{index}]");
        if matches!(
            record,
            V6Record::LensDefinition(_) | V6Record::Reconciliation(_)
        ) {
            result.error(
                ReconciliationBundleValidationCode::ForeignRecordFamily,
                field,
                "bundle support permits only assertion, relationship-definition, observation, coverage, and correspondence records",
            );
            continue;
        }
        if let Some(revision_id) = record.revision_id()
            && !revision_ids.insert(revision_id)
        {
            result.error(
                ReconciliationBundleValidationCode::DuplicateIdentity,
                format!("supporting_records[{index}]"),
                format!("duplicate revision identity {revision_id:?}"),
            );
        }
        validate_v6_record(record, field, result);
        validate_supporting_identity(bundle, record, index, result);
    }
    validate_evidence_closure(bundle, result);
}

#[allow(clippy::needless_pass_by_value)]
fn validate_v6_record(
    record: &V6Record,
    field: String,
    result: &mut ReconciliationBundleValidationResult,
) {
    for issue in record.validate().issues {
        result.error(
            ReconciliationBundleValidationCode::InvalidSupportingRecord,
            format!("{field}.{}", issue.field),
            format!("{:?}: {}", issue.code, issue.message),
        );
    }
}

fn validate_reconciliation_identity(
    bundle: &EphemeralReconciliationBundle,
    record: &ReconciliationRecord,
    index: usize,
    result: &mut ReconciliationBundleValidationResult,
) {
    let prefix = format!("reconciliations[{index}]");
    if record.applicability.project_id != bundle.project_id {
        result.error(
            ReconciliationBundleValidationCode::ProjectMismatch,
            format!("{prefix}.applicability.project_id"),
            "must equal bundle project_id",
        );
    }
    if record.applicability != bundle.request.applicability
        || record.snapshot != bundle.request.snapshot
        || record.producer_version != bundle.request.producer_version
        || record.evaluated_at != bundle.request.evaluated_at
    {
        result.error(
            ReconciliationBundleValidationCode::RunMismatch,
            prefix,
            "reconciliation must match the exact request applicability, snapshot, producer version, and evaluation time",
        );
    }
}

fn validate_supporting_identity(
    bundle: &EphemeralReconciliationBundle,
    record: &V6Record,
    index: usize,
    result: &mut ReconciliationBundleValidationResult,
) {
    let applicability = match record {
        V6Record::PlannedAssertion(value) => Some(&value.applicability),
        V6Record::ObservedElement(value) => Some(&value.applicability),
        V6Record::ObservedRelationship(value) => Some(&value.applicability),
        V6Record::ObservationCoverage(value) => Some(&value.applicability),
        V6Record::Correspondence(value) => Some(&value.applicability),
        V6Record::RelationshipType(_)
        | V6Record::LensDefinition(_)
        | V6Record::Reconciliation(_) => None,
    };
    if let Some(applicability) = applicability
        && applicability.project_id != bundle.project_id
    {
        result.error(
            ReconciliationBundleValidationCode::ProjectMismatch,
            format!("supporting_records[{index}].applicability.project_id"),
            "must equal bundle project_id",
        );
    }
}

#[allow(clippy::too_many_lines)]
fn validate_evidence_closure(
    bundle: &EphemeralReconciliationBundle,
    result: &mut ReconciliationBundleValidationResult,
) {
    let mut assertions = BTreeMap::new();
    let mut observed_revisions = BTreeMap::new();
    let mut observed_id_witnesses = BTreeSet::new();
    let mut observed_id_snapshots = BTreeSet::new();
    let mut relationship_definitions = BTreeMap::new();
    let mut correspondences = BTreeMap::new();
    let current_correspondence_revision_ids =
        current_correspondence_revision_ids(&bundle.supporting_records);
    let mut coverage = BTreeSet::new();
    for record in &bundle.supporting_records {
        match record {
            V6Record::PlannedAssertion(value) => {
                assertions.insert(value.id.as_str(), value.content_witness.as_str());
            }
            V6Record::RelationshipType(value) => {
                relationship_definitions.insert(value.id.as_str(), value.content_witness.as_str());
            }
            V6Record::ObservedElement(value) => {
                observed_revisions
                    .insert(value.revision_id.as_str(), value.content_witness.as_str());
                observed_id_witnesses.insert((value.id.as_str(), value.content_witness.as_str()));
                observed_id_snapshots
                    .insert((value.id.as_str(), value.snapshot.content_witness.as_str()));
            }
            V6Record::ObservedRelationship(value) => {
                observed_revisions
                    .insert(value.revision_id.as_str(), value.content_witness.as_str());
            }
            V6Record::ObservationCoverage(value) => {
                coverage.insert(value.revision_id.as_str());
            }
            V6Record::Correspondence(value) => {
                if current_correspondence_revision_ids.contains(value.revision_id.as_str()) {
                    correspondences.insert(value.revision_id.as_str(), value);
                }
            }
            V6Record::LensDefinition(_) | V6Record::Reconciliation(_) => {}
        }
    }
    for (index, record) in bundle.reconciliations.iter().enumerate() {
        require_ref(
            assertions.contains_key(record.planned_assertion_revision_id.as_str()),
            format!("reconciliations[{index}].planned_assertion_revision_id"),
            result,
        );
        for (field, ids, available) in [
            (
                "endpoint_correspondence_revision_ids",
                &record.endpoint_correspondence_revision_ids,
                correspondences.keys().copied().collect::<BTreeSet<_>>(),
            ),
            (
                "observed_record_revision_ids",
                &record.observed_record_revision_ids,
                observed_revisions.keys().copied().collect::<BTreeSet<_>>(),
            ),
            (
                "relationship_definition_revision_ids",
                &record.relationship_definition_revision_ids,
                relationship_definitions
                    .keys()
                    .copied()
                    .collect::<BTreeSet<_>>(),
            ),
            (
                "coverage_revision_ids",
                &record.coverage_revision_ids,
                coverage.clone(),
            ),
        ] {
            for id in ids {
                require_ref(
                    available.contains(id.as_str()),
                    format!("reconciliations[{index}].{field}"),
                    result,
                );
            }
        }
    }
    for (index, record) in bundle.supporting_records.iter().enumerate() {
        match record {
            V6Record::Correspondence(value)
                if current_correspondence_revision_ids.contains(value.revision_id.as_str()) =>
            {
                require_ref(
                    assertions
                        .get(value.planned_assertion_revision_id.as_str())
                        .is_some_and(|witness| {
                            *witness == value.planned_assertion_witness.as_str()
                        }),
                    format!("supporting_records[{index}].planned_assertion_revision_id"),
                    result,
                );
                for candidate in &value.candidates {
                    require_ref(
                        observed_id_witnesses.contains(&(
                            candidate.observed_element_id.as_str(),
                            candidate.observed_state_witness.as_str(),
                        )),
                        format!("supporting_records[{index}].candidates"),
                        result,
                    );
                }
                for evidence in &value.supporting_evidence {
                    require_ref(
                        observed_id_witnesses.contains(&(
                            evidence.observed_element_id.as_str(),
                            evidence.observed_state_witness.as_str(),
                        )),
                        format!("supporting_records[{index}].supporting_evidence"),
                        result,
                    );
                }
                for (id, witness) in value
                    .relationship_definition_revision_ids
                    .iter()
                    .zip(&value.relationship_definition_witnesses)
                {
                    require_ref(
                        relationship_definitions
                            .get(id.as_str())
                            .is_some_and(|actual| *actual == witness.as_str()),
                        format!("supporting_records[{index}].relationship_definition_revision_ids"),
                        result,
                    );
                }
            }
            V6Record::ObservedRelationship(value) => {
                require_ref(
                    observed_id_snapshots.contains(&(
                        value.source_element_id.as_str(),
                        value.snapshot.content_witness.as_str(),
                    )),
                    format!("supporting_records[{index}].source_element_id"),
                    result,
                );
                require_ref(
                    observed_id_snapshots.contains(&(
                        value.target_element_id.as_str(),
                        value.snapshot.content_witness.as_str(),
                    )),
                    format!("supporting_records[{index}].target_element_id"),
                    result,
                );
                if let Some(id) = &value.relationship_definition_revision_id {
                    require_ref(
                        relationship_definitions
                            .get(id.as_str())
                            .is_some_and(|witness| {
                                value
                                    .relationship_definition_witness
                                    .as_ref()
                                    .is_some_and(|expected| expected.as_str() == *witness)
                            }),
                        format!("supporting_records[{index}].relationship_definition_revision_id"),
                        result,
                    );
                }
            }
            V6Record::ObservationCoverage(value) => {
                for id in &value.relationship_definition_revision_ids {
                    require_ref(
                        relationship_definitions.contains_key(id.as_str()),
                        format!("supporting_records[{index}].relationship_definition_revision_ids"),
                        result,
                    );
                }
            }
            V6Record::PlannedAssertion(_)
            | V6Record::RelationshipType(_)
            | V6Record::ObservedElement(_)
            | V6Record::Correspondence(_)
            | V6Record::LensDefinition(_)
            | V6Record::Reconciliation(_) => {}
        }
    }
}

fn require_ref(found: bool, field: String, result: &mut ReconciliationBundleValidationResult) {
    if !found {
        result.error(
            ReconciliationBundleValidationCode::BrokenReference,
            field,
            "referenced evidence is absent from this bundle",
        );
    }
}

#[allow(clippy::too_many_lines)]
fn validate_changes(
    bundle: &EphemeralReconciliationBundle,
    result: &mut ReconciliationBundleValidationResult,
) {
    let reconciliation_ids = bundle
        .reconciliations
        .iter()
        .map(|record| {
            (
                record.reconciliation_id.as_str(),
                record.revision_id.as_str(),
                record.content_witness.as_str(),
            )
        })
        .collect::<BTreeSet<_>>();
    let assertion_revisions = bundle
        .supporting_records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value) => {
                Some((value.id.as_str(), value.content_witness.as_str()))
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let correspondence_revisions = bundle
        .supporting_records
        .iter()
        .filter_map(|record| match record {
            V6Record::Correspondence(value) => Some((
                value.correspondence_id.as_str(),
                value.revision_id.as_str(),
                value.content_witness.as_str(),
            )),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let observed_ids = bundle
        .supporting_records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value) => Some(value.id.as_str()),
            V6Record::ObservedRelationship(value) => Some(value.id.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut native_ids = BTreeSet::new();
    let change_ids = bundle
        .change_records
        .iter()
        .filter_map(|record| match record {
            ElementChangeLedgerRecord::Change(change) => Some(change.change_id().as_str()),
            ElementChangeLedgerRecord::Amendment(_) => None,
        })
        .collect::<BTreeSet<_>>();
    for (index, record) in bundle.change_records.iter().enumerate() {
        if !native_ids.insert(record.native_id()) {
            result.error(
                ReconciliationBundleValidationCode::DuplicateIdentity,
                format!("change_records[{index}]"),
                "duplicate Element-change ledger identity",
            );
        }
        match record {
            ElementChangeLedgerRecord::Amendment(amendment) => {
                if !change_ids.contains(amendment.target_change_id().as_str()) {
                    result.error(
                        ReconciliationBundleValidationCode::IncompleteChangeHistory,
                        format!("change_records[{index}].target_change_id"),
                        "amendment target change is absent from this bundle",
                    );
                }
            }
            ElementChangeLedgerRecord::Change(change) => {
                if change
                    .applicability()
                    .project_id
                    .as_ref()
                    .is_some_and(|project_id| project_id != &bundle.project_id)
                {
                    result.error(
                        ReconciliationBundleValidationCode::ProjectMismatch,
                        format!("change_records[{index}].applicability.project_id"),
                        "must equal bundle project_id",
                    );
                }
                let related = change.reconciliation_anchors().iter().any(|anchor| {
                    reconciliation_ids.contains(&(
                        anchor.reconciliation_id.as_str(),
                        anchor.reconciliation_revision_id.as_str(),
                        anchor.reconciliation_content_witness.as_str(),
                    ))
                }) || change.planned_assertion_anchors().iter().any(|anchor| {
                    assertion_revisions.contains(&(
                        anchor.assertion_revision_id.as_str(),
                        anchor.assertion_content_witness.as_str(),
                    ))
                }) || change.correspondence_anchors().iter().any(|anchor| {
                    correspondence_revisions.contains(&(
                        anchor.correspondence_id.as_str(),
                        anchor.correspondence_revision_id.as_str(),
                        anchor.correspondence_content_witness.as_str(),
                    ))
                }) || change
                    .affected_observed_targets()
                    .iter()
                    .any(|target| observed_ids.contains(target.identity()));
                if !related {
                    result.error(
                        ReconciliationBundleValidationCode::UnrelatedChangeRecord,
                        format!("change_records[{index}]"),
                        "change does not match this reconciliation evidence closure",
                    );
                }
            }
        }
    }
}

fn supporting_record_sort_key(record: &V6Record) -> (u8, String, String) {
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
        record
            .revision_id()
            .unwrap_or(record.record_id())
            .to_owned(),
        record.content_witness().as_str().to_owned(),
    )
}

const fn change_record_kind(record: &ElementChangeLedgerRecord) -> u8 {
    match record {
        ElementChangeLedgerRecord::Change(_) => 0,
        ElementChangeLedgerRecord::Amendment(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        CorrespondenceCandidate, CorrespondenceCandidateDisposition,
        CorrespondenceSupersessionAnchor,
    };

    use super::*;

    const V6_FIXTURE: &str =
        include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");

    fn witness(fill: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", fill.to_string().repeat(64))).unwrap()
    }

    fn fixture_records() -> Vec<V6Record> {
        V6_FIXTURE
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn valid_bundle() -> EphemeralReconciliationBundle {
        let records = fixture_records();
        let reconciliation = records
            .iter()
            .find_map(|record| match record {
                V6Record::Reconciliation(value)
                    if value.revision_id.as_str() == "reconciliation-revision:system-local:1" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let supporting_records = records
            .into_iter()
            .filter(|record| {
                matches!(
                    record.revision_id(),
                    Some(
                        "assertion-revision:system:1"
                            | "observed-element:api:1"
                            | "correspondence-revision:system:1"
                    )
                )
            })
            .collect();
        let mut request = ReconciliationBundleRequest {
            request_id: V6Identity::new("reconciliation-request:test:1").unwrap(),
            request_content_witness: witness('0'),
            applicability: reconciliation.applicability.clone(),
            snapshot: reconciliation.snapshot.clone(),
            producer_version: reconciliation.producer_version.clone(),
            evaluated_at: reconciliation.evaluated_at.clone(),
        };
        request.request_content_witness =
            compute_reconciliation_bundle_request_witness(&request).unwrap();
        let source_content_witness = witness('a');
        let run_id = compute_reconciliation_bundle_run_id(
            &request.request_content_witness,
            &source_content_witness,
            std::slice::from_ref(&reconciliation),
        )
        .unwrap();
        let bundle_id = compute_reconciliation_bundle_id(&run_id).unwrap();
        let mut bundle = EphemeralReconciliationBundle {
            schema_version: RECONCILIATION_BUNDLE_SCHEMA_VERSION.to_owned(),
            bundle_id,
            retention: ReconciliationBundleRetention::Ephemeral,
            run_id,
            project_id: ProjectId::new("project:test").unwrap(),
            request,
            source_content_witness,
            producer: ReconciliationBundleProducer {
                producer_id: V6Identity::new("elements-rust/test").unwrap(),
                producer_version: V6Identity::new(env!("CARGO_PKG_VERSION")).unwrap(),
                created_at: V6Identity::new("2026-07-30T23:00:00Z").unwrap(),
            },
            reconciliations: vec![reconciliation],
            supporting_records,
            change_records: Vec::new(),
            planned_correspondence_evidence: None,
            intent_scaffold_coverage: None,
            content_witness: witness('0'),
        };
        bundle.canonicalize();
        bundle.content_witness = compute_reconciliation_bundle_content_witness(&bundle).unwrap();
        bundle
    }

    fn refresh_witness(bundle: &mut EphemeralReconciliationBundle) {
        bundle.canonicalize();
        bundle.content_witness = compute_reconciliation_bundle_content_witness(bundle).unwrap();
    }

    fn has_code(
        result: &ReconciliationBundleValidationResult,
        code: ReconciliationBundleValidationCode,
    ) -> bool {
        result.issues.iter().any(|issue| issue.code == code)
    }

    #[test]
    fn valid_bundle_round_trips_and_denies_unknown_fields() {
        let bundle = valid_bundle();
        assert_eq!(bundle.validate().issues, Vec::new());
        let encoded = serde_json::to_vec(&bundle).unwrap();
        let decoded: EphemeralReconciliationBundle = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            serde_json::to_value(decoded).unwrap(),
            serde_json::to_value(&bundle).unwrap()
        );

        let mut value = serde_json::to_value(&bundle).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("canonical_authority".into(), Value::Bool(true));
        assert!(serde_json::from_value::<EphemeralReconciliationBundle>(value).is_err());

        let mut value = serde_json::to_value(&bundle).unwrap();
        value["request"]["repository_fallback"] = Value::Bool(true);
        assert!(serde_json::from_value::<EphemeralReconciliationBundle>(value).is_err());
    }

    #[test]
    fn non_rfc3339_evaluation_timestamp_is_rejected_after_exact_identity_refresh() {
        let mut bundle = valid_bundle();
        bundle.request.evaluated_at = V6Identity::new("not-rfc3339").unwrap();
        for reconciliation in &mut bundle.reconciliations {
            reconciliation.evaluated_at = bundle.request.evaluated_at.clone();
            reconciliation.content_witness = crate::compute_v6_content_witness(
                &V6Record::Reconciliation(reconciliation.clone()),
            )
            .unwrap();
        }
        bundle.request.request_content_witness =
            compute_reconciliation_bundle_request_witness(&bundle.request).unwrap();
        bundle.run_id = compute_reconciliation_bundle_run_id(
            &bundle.request.request_content_witness,
            &bundle.source_content_witness,
            &bundle.reconciliations,
        )
        .unwrap();
        bundle.bundle_id = compute_reconciliation_bundle_id(&bundle.run_id).unwrap();
        refresh_witness(&mut bundle);

        let validation = bundle.validate();
        assert_eq!(validation.issues.len(), 1, "{:#?}", validation.issues);
        assert_eq!(
            validation.issues[0].code,
            ReconciliationBundleValidationCode::InvalidEvaluationTimestamp
        );
        assert_eq!(validation.issues[0].field, "request.evaluated_at");
    }

    #[test]
    fn witnesses_are_deterministic_across_bundle_collection_and_map_order() {
        let bundle = valid_bundle();
        let mut reordered = bundle.clone();
        reordered.supporting_records.reverse();
        reordered.request.applicability.extensions.insert(
            "provider.example/z".into(),
            serde_json::json!({"z": 1, "a": 2}),
        );
        reordered.request.applicability.extensions.insert(
            "provider.example/a".into(),
            serde_json::json!({"b": 3, "a": 4}),
        );
        reordered.request.request_content_witness =
            compute_reconciliation_bundle_request_witness(&reordered.request).unwrap();
        let mut alternate = reordered.clone();
        alternate.supporting_records.reverse();
        assert_eq!(
            compute_reconciliation_bundle_content_witness(&reordered).unwrap(),
            compute_reconciliation_bundle_content_witness(&alternate).unwrap()
        );
        reordered.canonicalize();
        alternate.canonicalize();
        assert_eq!(
            serde_json::to_vec(&reordered).unwrap(),
            serde_json::to_vec(&alternate).unwrap()
        );

        let mut second_reconciliation = bundle.reconciliations[0].clone();
        second_reconciliation.reconciliation_id =
            V6Identity::new("reconciliation:second-local").unwrap();
        second_reconciliation.revision_id =
            V6Identity::new("reconciliation-revision:second-local:1").unwrap();
        second_reconciliation.content_witness = crate::compute_v6_content_witness(
            &V6Record::Reconciliation(second_reconciliation.clone()),
        )
        .unwrap();
        let forward = vec![
            bundle.reconciliations[0].clone(),
            second_reconciliation.clone(),
        ];
        let reverse = vec![second_reconciliation, bundle.reconciliations[0].clone()];
        assert_eq!(
            compute_reconciliation_bundle_run_id(
                &bundle.request.request_content_witness,
                &bundle.source_content_witness,
                &forward,
            )
            .unwrap(),
            compute_reconciliation_bundle_run_id(
                &bundle.request.request_content_witness,
                &bundle.source_content_witness,
                &reverse,
            )
            .unwrap()
        );
    }

    #[test]
    fn tampering_and_request_witness_mismatch_are_rejected() {
        let bundle = valid_bundle();
        let mut tampered = bundle.clone();
        tampered.producer.created_at = V6Identity::new("2026-07-30T23:01:00Z").unwrap();
        let validation = tampered.validate();
        assert!(has_code(
            &validation,
            ReconciliationBundleValidationCode::InvalidContentWitness
        ));

        let mut request_tampered = bundle;
        request_tampered.request.evaluated_at = V6Identity::new("2026-07-30T23:02:00Z").unwrap();
        refresh_witness(&mut request_tampered);
        let validation = request_tampered.validate();
        assert!(has_code(
            &validation,
            ReconciliationBundleValidationCode::InvalidRequestWitness
        ));
        assert!(has_code(
            &validation,
            ReconciliationBundleValidationCode::RunMismatch
        ));

        let mut identity_tampered = valid_bundle();
        identity_tampered.run_id = V6Identity::new("reconciliation-run:forged").unwrap();
        identity_tampered.bundle_id =
            compute_reconciliation_bundle_id(&identity_tampered.run_id).unwrap();
        refresh_witness(&mut identity_tampered);
        assert!(has_code(
            &identity_tampered.validate(),
            ReconciliationBundleValidationCode::RunMismatch
        ));

        let mut bundle_id_tampered = valid_bundle();
        bundle_id_tampered.bundle_id = V6Identity::new("reconciliation-bundle:forged").unwrap();
        refresh_witness(&mut bundle_id_tampered);
        assert!(has_code(
            &bundle_id_tampered.validate(),
            ReconciliationBundleValidationCode::RunMismatch
        ));
    }

    #[test]
    fn historical_element_witnesses_do_not_overwrite_exact_correspondence_evidence() {
        let mut bundle = valid_bundle();
        let mut newer = bundle
            .supporting_records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        newer.revision_id = V6Identity::new("observed-element:api:2").unwrap();
        newer.content_witness = witness('b');
        newer.content_witness =
            crate::compute_v6_content_witness(&V6Record::ObservedElement(newer.clone())).unwrap();
        bundle
            .supporting_records
            .push(V6Record::ObservedElement(newer));
        refresh_witness(&mut bundle);
        assert_eq!(bundle.validate().issues, Vec::new());
    }

    #[test]
    fn incomplete_duplicate_and_foreign_record_families_are_rejected() {
        let mut incomplete = valid_bundle();
        incomplete
            .supporting_records
            .retain(|record| record.revision_id() != Some("observed-element:api:1"));
        refresh_witness(&mut incomplete);
        assert!(has_code(
            &incomplete.validate(),
            ReconciliationBundleValidationCode::BrokenReference
        ));

        let mut duplicate = valid_bundle();
        duplicate
            .supporting_records
            .push(duplicate.supporting_records[0].clone());
        refresh_witness(&mut duplicate);
        assert!(has_code(
            &duplicate.validate(),
            ReconciliationBundleValidationCode::DuplicateIdentity
        ));

        let mut foreign = valid_bundle();
        foreign
            .supporting_records
            .push(V6Record::Reconciliation(foreign.reconciliations[0].clone()));
        refresh_witness(&mut foreign);
        assert!(has_code(
            &foreign.validate(),
            ReconciliationBundleValidationCode::ForeignRecordFamily
        ));
    }

    #[test]
    fn historical_supporting_snapshots_are_valid_exact_evidence() {
        let mut bundle = valid_bundle();
        let correspondence = bundle
            .supporting_records
            .iter_mut()
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value),
                _ => None,
            })
            .unwrap();
        correspondence.snapshot.snapshot_id =
            V6Identity::new("snapshot:historical-correspondence").unwrap();
        correspondence.snapshot.content_witness = witness('b');
        let whole = V6Record::Correspondence(correspondence.clone());
        correspondence.content_witness = crate::compute_v6_content_witness(&whole).unwrap();
        refresh_witness(&mut bundle);

        assert!(
            !bundle.validate().has_errors(),
            "{:?}",
            bundle.validate().issues
        );
    }

    #[test]
    fn superseded_correspondence_candidates_are_retained_without_active_reference_errors() {
        let mut bundle = valid_bundle();
        let correspondence_index = bundle
            .supporting_records
            .iter()
            .position(|record| matches!(record, V6Record::Correspondence(_)))
            .unwrap();
        let original = match &bundle.supporting_records[correspondence_index] {
            V6Record::Correspondence(value) => value.clone(),
            _ => unreachable!(),
        };

        let mut historical = original.clone();
        historical.snapshot.snapshot_id = V6Identity::new("snapshot:0.1.8").unwrap();
        historical.snapshot.content_witness = witness('8');
        historical.candidates.push(CorrespondenceCandidate {
            observed_element_id: V6Identity::new("el:historical-only").unwrap(),
            observed_state_witness: witness('7'),
            disposition: CorrespondenceCandidateDisposition::Stale,
            confidence: 0.0,
            rationale: V6Identity::new("historical-only").unwrap(),
        });
        historical.content_witness =
            crate::compute_v6_content_witness(&V6Record::Correspondence(historical.clone()))
                .unwrap();

        let mut current = original.clone();
        current.revision = 2;
        current.revision_id = V6Identity::new("correspondence-revision:system:2").unwrap();
        current.supersedes = Some(CorrespondenceSupersessionAnchor {
            predecessor_correspondence_id: historical.correspondence_id.clone(),
            predecessor_revision_id: historical.revision_id.clone(),
            predecessor_content_witness: historical.content_witness.clone(),
            predecessor_selected_primary_element_id: historical
                .selected_primary_element_id
                .clone()
                .unwrap(),
            predecessor_observed_state_witness: historical.candidates[0]
                .observed_state_witness
                .clone(),
            predecessor_snapshot: historical.snapshot.clone(),
        });
        current.content_witness =
            crate::compute_v6_content_witness(&V6Record::Correspondence(current.clone())).unwrap();
        bundle.supporting_records[correspondence_index] = V6Record::Correspondence(historical);
        bundle
            .supporting_records
            .push(V6Record::Correspondence(current.clone()));

        let reconciliation = &mut bundle.reconciliations[0];
        reconciliation.endpoint_correspondence_revision_ids = vec![current.revision_id.clone()];
        reconciliation.content_witness =
            crate::compute_v6_content_witness(&V6Record::Reconciliation(reconciliation.clone()))
                .unwrap();
        bundle.run_id = compute_reconciliation_bundle_run_id(
            &bundle.request.request_content_witness,
            &bundle.source_content_witness,
            &bundle.reconciliations,
        )
        .unwrap();
        bundle.bundle_id = compute_reconciliation_bundle_id(&bundle.run_id).unwrap();
        refresh_witness(&mut bundle);

        let validation = bundle.validate();
        assert!(
            !validation.has_errors(),
            "retained history must not create active reference errors: {:?}",
            validation.issues
        );
        assert!(bundle.supporting_records.iter().any(|record| {
            matches!(record, V6Record::Correspondence(value) if value.revision_id == original.revision_id)
        }));
        assert!(bundle.supporting_records.iter().any(|record| {
            matches!(record, V6Record::Correspondence(value) if value.revision_id == current.revision_id)
        }));
    }

    #[test]
    fn unsupported_blank_cross_project_and_over_bound_bundles_are_rejected() {
        let mut unsupported = valid_bundle();
        unsupported.schema_version = "elements.reconciliation_bundle/9.0".into();
        refresh_witness(&mut unsupported);
        assert!(has_code(
            &unsupported.validate(),
            ReconciliationBundleValidationCode::UnsupportedSchemaVersion
        ));

        let mut blank = valid_bundle();
        blank.project_id = ProjectId::new(" ").unwrap();
        blank.request.applicability.project_id = blank.project_id.clone();
        refresh_witness(&mut blank);
        assert!(has_code(
            &blank.validate(),
            ReconciliationBundleValidationCode::BlankRequiredField
        ));

        let mut foreign_project = valid_bundle();
        foreign_project.reconciliations[0].applicability.project_id =
            ProjectId::new("project:foreign").unwrap();
        let whole = V6Record::Reconciliation(foreign_project.reconciliations[0].clone());
        foreign_project.reconciliations[0].content_witness =
            crate::compute_v6_content_witness(&whole).unwrap();
        refresh_witness(&mut foreign_project);
        let validation = foreign_project.validate();
        assert!(has_code(
            &validation,
            ReconciliationBundleValidationCode::ProjectMismatch
        ));
        assert!(has_code(
            &validation,
            ReconciliationBundleValidationCode::RunMismatch
        ));

        let bundle = valid_bundle();
        let validation = validate_reconciliation_bundle_with_limits(
            &bundle,
            ReconciliationBundleLimits {
                max_bytes: 1,
                max_records: 1,
            },
        );
        assert!(has_code(
            &validation,
            ReconciliationBundleValidationCode::BundleTooLarge
        ));
        assert!(has_code(
            &validation,
            ReconciliationBundleValidationCode::TooManyRecords
        ));
    }

    #[test]
    fn repeated_reconciliation_revision_ids_remain_bundle_scoped() {
        let first = valid_bundle();
        let mut second = first.clone();
        second.source_content_witness = witness('b');
        second.run_id = compute_reconciliation_bundle_run_id(
            &second.request.request_content_witness,
            &second.source_content_witness,
            &second.reconciliations,
        )
        .unwrap();
        second.bundle_id = compute_reconciliation_bundle_id(&second.run_id).unwrap();
        refresh_witness(&mut second);

        assert_eq!(
            first.reconciliations[0].revision_id,
            second.reconciliations[0].revision_id
        );
        assert_ne!(first.bundle_id, second.bundle_id);
        assert_ne!(first.content_witness, second.content_witness);
        assert!(!first.validate().has_errors());
        assert!(!second.validate().has_errors());
    }
}
