//! Bounded, digest-addressed withdrawal of current v6 intent assertions.
//!
//! A withdrawal is one prospective append: each selected assertion receives a
//! terminal withdrawn revision and every current correspondence for a selected
//! assertion receives a derived revision with its primary selection cleared.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use elements_core::{
    correspondence::RetainedCorrespondences,
    planned_assertions::{
        AssertionTransition, RetainedAssertions, ReviewAttribution, RevisionAttribution,
    },
};
use elements_schema::{
    AssertionEndpoint, AssertionLifecycle, ContentWitness, CorrespondenceCandidateDisposition,
    CorrespondenceRevision, PlannedArchitectureAssertion, PlannedAssertionTarget, V6Identity,
    V6Provenance, V6ProvenanceKind, V6Record, compute_v6_content_witness, decode_v6_record,
    validate_v6_records,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

pub const DEFAULT_V6_AUTHORITY: &str = ".elements/elements.v6.jsonl";
pub const DEFAULT_V6_OBSERVATIONS: &str = ".elements/elements.observations.jsonl";
pub const DEFAULT_ATOMIC_INTENT_WITHDRAWAL_RECEIPTS: &str =
    ".elements/elements.atomic-intent-withdrawal-receipts.jsonl";
pub const ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION: &str = "elements.atomic-intent-withdrawal/1.0";
pub const ATOMIC_INTENT_WITHDRAWAL_PLAN_SCHEMA_VERSION: &str =
    "elements.atomic-intent-withdrawal-plan/1.0";
pub const ATOMIC_INTENT_WITHDRAWAL_RECEIPT_SCHEMA_VERSION: &str =
    "elements.atomic-intent-withdrawal-receipt/1.0";
pub const ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS: usize = 256;
pub const ATOMIC_INTENT_WITHDRAWAL_MAX_DERIVED_RECORDS: usize = 64;
pub const ATOMIC_INTENT_WITHDRAWAL_MAX_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AtomicIntentWithdrawalContract {
    pub schema_version: &'static str,
    pub plan_schema_version: &'static str,
    pub description: &'static str,
    pub bounds: AtomicIntentWithdrawalContractBounds,
    pub request_schema: Value,
    pub examples: Vec<Value>,
    pub semantics: AtomicIntentWithdrawalSemantics,
    pub authorization: AtomicIntentWithdrawalAuthorization,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AtomicIntentWithdrawalAuthorization {
    pub planning_is_write_free_and_not_authorization: bool,
    pub apply_requires_the_exact_digest_bound_plan: bool,
    pub separate_elements_approval_record_required: bool,
    pub caller_is_responsible_for_external_authorization: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AtomicIntentWithdrawalContractBounds {
    pub maximum_items: usize,
    pub maximum_derived_records: usize,
    pub maximum_encoded_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AtomicIntentWithdrawalSemantics {
    pub exact_current_revision_witnesses_required: bool,
    pub proposed_and_deferred_are_rejected_into_withdrawn: bool,
    pub expansion_is_explicit_and_bounded: bool,
    pub clears_selected_primary_correspondence: bool,
    pub preserves_history: bool,
    pub apply_is_one_compare_and_set_append: bool,
}

#[must_use]
pub fn contract(include_examples: bool) -> AtomicIntentWithdrawalContract {
    AtomicIntentWithdrawalContract {
        schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION,
        plan_schema_version: ATOMIC_INTENT_WITHDRAWAL_PLAN_SCHEMA_VERSION,
        description: "Bounded withdrawal of exact current intent assertions with mandatory derived correspondence clearing.",
        bounds: AtomicIntentWithdrawalContractBounds {
            maximum_items: ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS,
            maximum_derived_records: ATOMIC_INTENT_WITHDRAWAL_MAX_DERIVED_RECORDS,
            maximum_encoded_bytes: ATOMIC_INTENT_WITHDRAWAL_MAX_BYTES,
        },
        request_schema: json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["schema_version", "withdrawals"],
            "properties": {
                "schema_version": {"const": ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION},
                "withdrawals": {"type": "array", "minItems": 1, "maxItems": ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS, "items": {"$ref": "#/$defs/selection"}},
                "expansion": {"description": "Additional assertions selected explicitly by the caller; no descendants or relationships are traversed implicitly.", "type": "array", "maxItems": ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS, "items": {"$ref": "#/$defs/selection"}}
            },
            "$defs": {
                "identity": {"type": "string", "minLength": 1},
                "witness": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "provenance": {"type": "object", "additionalProperties": false, "required": ["kind", "actor"], "properties": {"kind": {"enum": ["declared", "observed", "derived", "imported"]}, "actor": {"$ref": "#/$defs/identity"}, "authority_witness": {"$ref": "#/$defs/witness"}}},
                "selection": {"type": "object", "additionalProperties": false, "required": ["assertion_id", "expected_revision_id", "expected_content_witness", "revision_id", "recorded_at", "provenance", "actor", "authority_witness", "rationale"], "properties": {"assertion_id": {"$ref": "#/$defs/identity"}, "expected_revision_id": {"description": "Exact currently selected assertion revision; stale heads reject the whole transaction.", "$ref": "#/$defs/identity"}, "expected_content_witness": {"$ref": "#/$defs/witness"}, "revision_id": {"description": "Identity for the new withdrawn revision.", "$ref": "#/$defs/identity"}, "recorded_at": {"$ref": "#/$defs/identity"}, "provenance": {"$ref": "#/$defs/provenance"}, "actor": {"$ref": "#/$defs/identity"}, "authority_witness": {"$ref": "#/$defs/witness"}, "rationale": {"$ref": "#/$defs/identity"}}}
            }
        }),
        examples: if include_examples {
            vec![withdrawal_example()]
        } else {
            Vec::new()
        },
        authorization: AtomicIntentWithdrawalAuthorization {
            planning_is_write_free_and_not_authorization: true,
            apply_requires_the_exact_digest_bound_plan: true,
            separate_elements_approval_record_required: false,
            caller_is_responsible_for_external_authorization: true,
        },
        semantics: AtomicIntentWithdrawalSemantics {
            exact_current_revision_witnesses_required: true,
            proposed_and_deferred_are_rejected_into_withdrawn: true,
            expansion_is_explicit_and_bounded: true,
            clears_selected_primary_correspondence: true,
            preserves_history: true,
            apply_is_one_compare_and_set_append: true,
        },
    }
}

fn withdrawal_example() -> Value {
    json!({
        "schema_version": ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION,
        "withdrawals": [{"assertion_id": "plan:system", "expected_revision_id": "assertion-revision:system:1", "expected_content_witness": "sha256:acae41cc4d20efe1fddcee6ce4c980eba327c5d73da9920e8dc16c2de98b3f22", "revision_id": "assertion-revision:system:2", "recorded_at": "2026-08-05T12:00:00Z", "provenance": {"kind": "declared", "actor": "user:architect"}, "actor": "user:architect", "authority_witness": "sha256:9999999999999999999999999999999999999999999999999999999999999999", "rationale": "withdrawal:reviewed"}],
        "expansion": []
    })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AtomicIntentWithdrawalSelection {
    pub assertion_id: V6Identity,
    pub expected_revision_id: V6Identity,
    pub expected_content_witness: ContentWitness,
    pub revision_id: V6Identity,
    pub recorded_at: V6Identity,
    pub provenance: V6Provenance,
    pub actor: V6Identity,
    pub authority_witness: ContentWitness,
    pub rationale: V6Identity,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AtomicIntentWithdrawalHierarchyItem {
    pub assertion_id: V6Identity,
    pub lifecycle: AssertionLifecycle,
    pub target_kind: String,
    pub referenced_assertion_ids: Vec<V6Identity>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AtomicIntentWithdrawalRequest {
    pub schema_version: String,
    pub withdrawals: Vec<AtomicIntentWithdrawalSelection>,
    #[serde(default)]
    pub expansion: Vec<AtomicIntentWithdrawalSelection>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AtomicIntentWithdrawalPlan {
    pub schema_version: String,
    pub source_content_witness: ContentWitness,
    pub plan_digest: ContentWitness,
    pub requested_assertions: Vec<PlannedArchitectureAssertion>,
    pub derived_correspondences: Vec<CorrespondenceRevision>,
    pub hierarchy: Vec<AtomicIntentWithdrawalHierarchyItem>,
    pub live_assertion_ids: Vec<V6Identity>,
    pub withdrawn_assertion_ids: Vec<V6Identity>,
    pub released_observed_element_ids: Vec<V6Identity>,
    pub correspondence_coverage_before: usize,
    pub correspondence_coverage_after: usize,
    pub append_jsonl: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AtomicIntentWithdrawalApplyResponse {
    pub status: &'static str,
    pub receipt: AtomicIntentWithdrawalApplicationReceipt,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub withdrawn_assertion_ids: Vec<V6Identity>,
    pub correspondence_revision_ids: Vec<V6Identity>,
    pub released_observed_element_ids: Vec<V6Identity>,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AtomicIntentWithdrawalApplicationOutcome {
    Applied,
    RecoveredReceipt,
}

/// Immutable evidence that one exact withdrawal plan was committed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AtomicIntentWithdrawalApplicationReceipt {
    pub schema_version: String,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub withdrawn_assertion_ids: Vec<V6Identity>,
    pub correspondence_revision_ids: Vec<V6Identity>,
    pub released_observed_element_ids: Vec<V6Identity>,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
    pub outcome: AtomicIntentWithdrawalApplicationOutcome,
    pub record_witness: ContentWitness,
}

/// Builds a deterministic withdrawal plan from exact current revisions.
///
/// # Errors
///
/// Returns an error when the request, retained authority, observations, or
/// selected revision witnesses are invalid or stale.
#[allow(clippy::too_many_lines)]
pub fn plan_withdrawal(
    repository_root: &Path,
    request: AtomicIntentWithdrawalRequest,
) -> Result<AtomicIntentWithdrawalPlan, MachineError> {
    validate_request(&request)?;
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let source = read_optional(&authority_path)?;
    let mut records = decode_records(&source, &authority_path)?;
    let observations = read_observations(repository_root)?;
    let all_for_validation = records_with_observations(records.clone(), &observations);
    let assertions = records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let histories = RetainedAssertions::try_from_records(assertions.clone())
        .map_err(|error| invalid(error.to_string()))?;
    RetainedCorrespondences::try_from_records(all_for_validation)
        .map_err(|error| invalid(error.to_string()))?;

    let mut selections = request.withdrawals;
    selections.extend(request.expansion);
    selections.sort_by(|left, right| left.assertion_id.cmp(&right.assertion_id));
    if selections.is_empty() || selections.len() > ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS {
        return Err(invalid(format!(
            "atomic intent withdrawal must contain 1..={ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS} selections"
        )));
    }
    let mut selected_ids = BTreeSet::new();
    let mut requested = Vec::with_capacity(selections.len());
    let mut prospective_assertions = assertions;
    let mut local_histories = histories;
    for selection in selections {
        if !selected_ids.insert(selection.assertion_id.to_string()) {
            return Err(invalid(
                "atomic intent withdrawal contains a duplicate assertion identity",
            ));
        }
        let current = local_histories
            .current(selection.assertion_id.as_str())
            .ok_or_else(|| {
                not_found(format!(
                    "planned assertion {:?} is not retained",
                    selection.assertion_id.as_str()
                ))
            })?;
        if current.id != selection.expected_revision_id
            || current.content_witness != selection.expected_content_witness
        {
            return Err(stale(format!(
                "planned assertion {:?} current revision witness is stale",
                selection.assertion_id.as_str()
            )));
        }
        let transition = match current.lifecycle {
            AssertionLifecycle::Proposed | AssertionLifecycle::Deferred => {
                AssertionTransition::Reject(ReviewAttribution {
                    actor: selection.actor,
                    authority_witness: selection.authority_witness,
                    rationale: selection.rationale,
                })
            }
            AssertionLifecycle::Accepted => AssertionTransition::Withdraw(ReviewAttribution {
                actor: selection.actor,
                authority_witness: selection.authority_witness,
                rationale: selection.rationale,
            }),
            lifecycle => {
                return Err(invalid(format!(
                    "atomic intent withdrawal is invalid from terminal lifecycle {lifecycle:?}"
                )));
            }
        };
        let withdrawn = local_histories
            .preview_transition(
                selection.assertion_id.as_str(),
                RevisionAttribution {
                    revision_id: selection.revision_id,
                    recorded_at: selection.recorded_at,
                    provenance: selection.provenance,
                },
                transition,
            )
            .map_err(|error| invalid(error.to_string()))?;
        prospective_assertions.push(withdrawn.clone());
        local_histories = RetainedAssertions::try_from_records(prospective_assertions.clone())
            .map_err(|error| invalid(error.to_string()))?;
        requested.push(withdrawn);
    }

    let source_current_correspondences = current_correspondences(&records);
    let mut derived = Vec::new();
    let mut released = BTreeSet::new();
    for correspondence in source_current_correspondences.values() {
        let Some(withdrawn) = requested
            .iter()
            .find(|assertion| assertion.assertion_id == correspondence.planned_assertion_id)
        else {
            continue;
        };
        let mut next = correspondence.clone();
        next.revision = next.revision.saturating_add(1);
        next.revision_id = V6Identity::new(format!(
            "{}:withdrawal:{}",
            next.correspondence_id, withdrawn.revision
        ))
        .map_err(|error| invalid(error.to_string()))?;
        next.planned_assertion_revision_id = withdrawn.id.clone();
        next.planned_assertion_witness = withdrawn.content_witness.clone();
        // A terminal clear deliberately ends any replacement lineage. A
        // supersession anchor promises that its selected Element identity is
        // retained, which is incompatible with releasing that selection.
        next.supersedes = None;
        if let Some(selected) = next.selected_primary_element_id.take() {
            released.insert(selected.clone());
            for candidate in &mut next.candidates {
                if candidate.observed_element_id == selected {
                    candidate.disposition = CorrespondenceCandidateDisposition::Stale;
                    candidate.rationale =
                        V6Identity::new(format!("derived:withdrawn:{}", withdrawn.assertion_id))
                            .map_err(|error| invalid(error.to_string()))?;
                }
            }
        }
        next.ambiguous = false;
        next.confidence = None;
        next.recorded_at = withdrawn.recorded_at.clone();
        next.provenance = V6Provenance {
            kind: V6ProvenanceKind::Derived,
            actor: withdrawn.provenance.actor.clone(),
            authority_witness: withdrawn.provenance.authority_witness.clone(),
        };
        next.content_witness = zero_witness();
        next.content_witness = compute_v6_content_witness(&V6Record::Correspondence(next.clone()))
            .map_err(|error| internal(error.to_string()))?;
        derived.push(next);
    }
    if derived.len() > ATOMIC_INTENT_WITHDRAWAL_MAX_DERIVED_RECORDS {
        return Err(invalid(
            "atomic intent withdrawal derived-record bound exceeded",
        ));
    }

    records.extend(requested.iter().cloned().map(V6Record::PlannedAssertion));
    records.extend(derived.iter().cloned().map(V6Record::Correspondence));
    let prospective = records_with_observations(records.clone(), &observations);
    let validation = validate_v6_records(&prospective);
    if let Some(issue) = validation.issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    RetainedCorrespondences::try_from_records(prospective)
        .map_err(|error| invalid(error.to_string()))?;
    let live_assertion_ids = local_histories
        .current_revisions()
        .filter(|record| record.lifecycle != AssertionLifecycle::Withdrawn)
        .map(|record| record.assertion_id.clone())
        .collect::<Vec<_>>();
    let withdrawn_assertion_ids = requested
        .iter()
        .map(|record| record.assertion_id.clone())
        .collect();
    let hierarchy = local_histories
        .current_revisions()
        .map(hierarchy_item)
        .collect::<Vec<_>>();
    let append_jsonl = canonical_append(&requested, &derived)?;
    let coverage_before = source_current_correspondences
        .values()
        .filter(|record| record.selected_primary_element_id.is_some())
        .count();
    let coverage_after = source_current_correspondences
        .values()
        .filter(|record| {
            record.selected_primary_element_id.is_some()
                && !requested
                    .iter()
                    .any(|assertion| assertion.assertion_id == record.planned_assertion_id)
        })
        .count();
    let mut plan = AtomicIntentWithdrawalPlan {
        schema_version: ATOMIC_INTENT_WITHDRAWAL_PLAN_SCHEMA_VERSION.into(),
        source_content_witness: bytes_witness(&source)?,
        plan_digest: zero_witness(),
        requested_assertions: requested,
        derived_correspondences: derived,
        hierarchy,
        live_assertion_ids,
        withdrawn_assertion_ids,
        released_observed_element_ids: released.into_iter().collect(),
        correspondence_coverage_before: coverage_before,
        correspondence_coverage_after: coverage_after,
        append_jsonl,
    };
    plan.plan_digest = plan_digest(&plan)?;
    validate_plan_bound(&plan)?;
    Ok(plan)
}

/// Applies an exact withdrawal plan as one append, or returns an unchanged
/// success on retry.
///
/// # Errors
///
/// Returns an error when the plan is invalid, stale, conflicts with retained
/// authority, or cannot be durably appended with its receipt.
pub fn apply_withdrawal(
    repository_root: &Path,
    plan: &AtomicIntentWithdrawalPlan,
) -> Result<AtomicIntentWithdrawalApplyResponse, MachineError> {
    validate_plan_bound(plan)?;
    if plan.plan_digest != plan_digest(plan)? {
        return Err(invalid(
            "atomic intent withdrawal plan digest does not match its content",
        ));
    }
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let _lock = acquire_lock(&authority_path)?;
    let receipt_path = repository_root.join(DEFAULT_ATOMIC_INTENT_WITHDRAWAL_RECEIPTS);
    let _receipt_lock = acquire_receipt_lock(&receipt_path)?;
    let receipts = load_receipts(&receipt_path)?;
    let source = read_optional(&authority_path)?;
    let actual_source = bytes_witness(&source)?;
    let all_ids = plan_revision_ids(plan);
    if canonical_append(&plan.requested_assertions, &plan.derived_correspondences)?
        != plan.append_jsonl
    {
        return Err(invalid(
            "atomic intent withdrawal append bytes are not canonical",
        ));
    }
    let expected_after = expected_authority_after(plan, &source)?;
    if let Some(receipt) = receipts.iter().find(|receipt| {
        receipt.plan_digest == plan.plan_digest
            && receipt.source_content_witness_before == plan.source_content_witness
    }) {
        if bytes_witness(&expected_after)? != receipt.source_content_witness_after {
            return Err(conflict(
                "atomic intent withdrawal receipt does not match retained authority",
            ));
        }
        return Ok(response_from_receipt("already_applied", receipt));
    }
    if actual_source != plan.source_content_witness && !expected_after.is_empty() {
        let receipt = application_receipt(
            plan,
            &expected_after,
            AtomicIntentWithdrawalApplicationOutcome::RecoveredReceipt,
        )?;
        append_receipt(&receipt_path, &receipt)?;
        return Ok(response_from_receipt("recovered_receipt", &receipt));
    }
    if actual_source != plan.source_content_witness {
        let retained = decode_records(&source, &authority_path)?;
        if retained
            .iter()
            .any(|record| record.revision_id().is_some_and(|id| all_ids.contains(id)))
        {
            return Err(conflict(
                "atomic intent withdrawal has a partial retained history",
            ));
        }
        return Err(stale(
            "atomic intent withdrawal source changed after planning",
        ));
    }
    let mut after = source;
    if !after.is_empty() && !after.ends_with(b"\n") {
        after.push(b'\n');
    }
    after.extend_from_slice(plan.append_jsonl.as_bytes());
    let mut validation_records = decode_records(&after, &authority_path)?;
    validation_records.extend(read_observations(repository_root)?);
    let validation = validate_v6_records(&validation_records);
    if let Some(issue) = validation.issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    RetainedCorrespondences::try_from_records(validation_records)
        .map_err(|error| invalid(error.to_string()))?;
    crate::merge::write_file(&authority_path, &after)?;
    let receipt = application_receipt(
        plan,
        &after,
        AtomicIntentWithdrawalApplicationOutcome::Applied,
    )?;
    append_receipt(&receipt_path, &receipt)?;
    Ok(response_from_receipt("applied", &receipt))
}

/// Validates the exact digest, bounds, and canonical append payload of a plan.
///
/// # Errors
/// Rejects an altered, oversized, or malformed withdrawal plan.
pub fn validate_plan(plan: &AtomicIntentWithdrawalPlan) -> Result<(), MachineError> {
    validate_plan_bound(plan)?;
    if plan.plan_digest != plan_digest(plan)? {
        return Err(invalid(
            "atomic intent withdrawal plan digest does not match its content",
        ));
    }
    Ok(())
}

fn current_correspondences(records: &[V6Record]) -> BTreeMap<String, CorrespondenceRevision> {
    let mut current = BTreeMap::new();
    for record in records {
        if let V6Record::Correspondence(value) = record {
            current
                .entry(value.correspondence_id.to_string())
                .and_modify(|previous: &mut CorrespondenceRevision| {
                    if value.revision > previous.revision {
                        *previous = value.clone();
                    }
                })
                .or_insert_with(|| value.clone());
        }
    }
    current
}

fn records_with_observations(
    mut records: Vec<V6Record>,
    observations: &[V6Record],
) -> Vec<V6Record> {
    records.extend(observations.iter().cloned());
    records
}

fn read_observations(repository_root: &Path) -> Result<Vec<V6Record>, MachineError> {
    let path = repository_root.join(DEFAULT_V6_OBSERVATIONS);
    if path.is_file() {
        decode_records(
            &fs::read(&path).map_err(|error| io_error("read v6 observations", &path, &error))?,
            &path,
        )
    } else {
        Ok(Vec::new())
    }
}

fn validate_request(request: &AtomicIntentWithdrawalRequest) -> Result<(), MachineError> {
    if request.schema_version != ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION {
        return Err(invalid("unsupported atomic intent withdrawal schema"));
    }
    if request.withdrawals.is_empty()
        || request.withdrawals.len() + request.expansion.len() > ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS
    {
        return Err(invalid(format!(
            "atomic intent withdrawal must contain 1..={ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS} selections"
        )));
    }
    if serde_json::to_vec(request)
        .map_err(|error| internal(error.to_string()))?
        .len()
        > ATOMIC_INTENT_WITHDRAWAL_MAX_BYTES
    {
        return Err(invalid(
            "atomic intent withdrawal request exceeds encoded-byte bound",
        ));
    }
    Ok(())
}

fn canonical_append(
    assertions: &[PlannedArchitectureAssertion],
    correspondences: &[CorrespondenceRevision],
) -> Result<String, MachineError> {
    let mut bytes = Vec::new();
    for record in assertions
        .iter()
        .cloned()
        .map(V6Record::PlannedAssertion)
        .chain(
            correspondences
                .iter()
                .cloned()
                .map(V6Record::Correspondence),
        )
    {
        serde_json::to_writer(&mut bytes, &record).map_err(|error| internal(error.to_string()))?;
        bytes.push(b'\n');
    }
    String::from_utf8(bytes).map_err(|error| internal(error.to_string()))
}

fn plan_digest(plan: &AtomicIntentWithdrawalPlan) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct DigestInput<'a> {
        source_content_witness: &'a ContentWitness,
        requested_assertions: &'a [PlannedArchitectureAssertion],
        derived_correspondences: &'a [CorrespondenceRevision],
        hierarchy: &'a [AtomicIntentWithdrawalHierarchyItem],
        live_assertion_ids: &'a [V6Identity],
        withdrawn_assertion_ids: &'a [V6Identity],
        released_observed_element_ids: &'a [V6Identity],
        correspondence_coverage_before: usize,
        correspondence_coverage_after: usize,
        append_jsonl: &'a str,
    }
    let bytes = serde_json::to_vec(&DigestInput {
        source_content_witness: &plan.source_content_witness,
        requested_assertions: &plan.requested_assertions,
        derived_correspondences: &plan.derived_correspondences,
        hierarchy: &plan.hierarchy,
        live_assertion_ids: &plan.live_assertion_ids,
        withdrawn_assertion_ids: &plan.withdrawn_assertion_ids,
        released_observed_element_ids: &plan.released_observed_element_ids,
        correspondence_coverage_before: plan.correspondence_coverage_before,
        correspondence_coverage_after: plan.correspondence_coverage_after,
        append_jsonl: &plan.append_jsonl,
    })
    .map_err(|error| internal(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.atomic-intent-withdrawal-plan/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| internal(error.to_string()))
}

fn validate_plan_bound(plan: &AtomicIntentWithdrawalPlan) -> Result<(), MachineError> {
    if plan.schema_version != ATOMIC_INTENT_WITHDRAWAL_PLAN_SCHEMA_VERSION
        || plan.requested_assertions.is_empty()
        || plan.requested_assertions.len() > ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS
        || plan.derived_correspondences.len() > ATOMIC_INTENT_WITHDRAWAL_MAX_DERIVED_RECORDS
    {
        return Err(invalid("invalid atomic intent withdrawal plan bounds"));
    }
    if serde_json::to_vec(plan)
        .map_err(|error| internal(error.to_string()))?
        .len()
        > ATOMIC_INTENT_WITHDRAWAL_MAX_BYTES
    {
        return Err(invalid(
            "atomic intent withdrawal plan exceeds encoded-byte bound",
        ));
    }
    Ok(())
}

fn hierarchy_item(record: &PlannedArchitectureAssertion) -> AtomicIntentWithdrawalHierarchyItem {
    let (target_kind, endpoints): (&str, Vec<&AssertionEndpoint>) = match &record.target {
        PlannedAssertionTarget::Node { .. } => ("node", Vec::new()),
        PlannedAssertionTarget::Relationship { source, target, .. }
        | PlannedAssertionTarget::Placement {
            ancestor: source,
            descendant: target,
            ..
        } => ("relationship", vec![source, target]),
        PlannedAssertionTarget::Cardinality { subject, .. } => ("cardinality", vec![subject]),
    };
    AtomicIntentWithdrawalHierarchyItem {
        assertion_id: record.assertion_id.clone(),
        lifecycle: record.lifecycle,
        target_kind: target_kind.into(),
        referenced_assertion_ids: endpoints
            .into_iter()
            .filter_map(|endpoint| match endpoint {
                AssertionEndpoint::PlannedElement(value) => Some(value.planned_element_id.clone()),
                AssertionEndpoint::Selector(_) => None,
            })
            .collect(),
    }
}

fn plan_revision_ids(plan: &AtomicIntentWithdrawalPlan) -> BTreeSet<&str> {
    plan.requested_assertions
        .iter()
        .map(|record| record.id.as_str())
        .chain(
            plan.derived_correspondences
                .iter()
                .map(|record| record.revision_id.as_str()),
        )
        .collect()
}

fn expected_authority_after(
    plan: &AtomicIntentWithdrawalPlan,
    current: &[u8],
) -> Result<Vec<u8>, MachineError> {
    let append = plan.append_jsonl.as_bytes();
    for (start, candidate) in current.windows(append.len()).enumerate() {
        if candidate != append {
            continue;
        }
        let prefix = &current[..start];
        let exact = bytes_witness(prefix)? == plan.source_content_witness;
        let inserted_newline = prefix.last() == Some(&b'\n')
            && bytes_witness(&prefix[..prefix.len() - 1])? == plan.source_content_witness;
        if exact || inserted_newline {
            return Ok(current[..start + append.len()].to_vec());
        }
    }
    Ok(Vec::new())
}

fn application_receipt(
    plan: &AtomicIntentWithdrawalPlan,
    after: &[u8],
    outcome: AtomicIntentWithdrawalApplicationOutcome,
) -> Result<AtomicIntentWithdrawalApplicationReceipt, MachineError> {
    let mut receipt = AtomicIntentWithdrawalApplicationReceipt {
        schema_version: ATOMIC_INTENT_WITHDRAWAL_RECEIPT_SCHEMA_VERSION.into(),
        plan_digest: plan.plan_digest.clone(),
        source_content_witness_before: plan.source_content_witness.clone(),
        source_content_witness_after: bytes_witness(after)?,
        withdrawn_assertion_ids: plan.withdrawn_assertion_ids.clone(),
        correspondence_revision_ids: plan
            .derived_correspondences
            .iter()
            .map(|record| record.revision_id.clone())
            .collect(),
        released_observed_element_ids: plan.released_observed_element_ids.clone(),
        byte_count: after.len(),
        outcome,
        record_witness: zero_witness(),
    };
    receipt.record_witness = receipt_witness(&receipt)?;
    validate_receipt(&receipt)?;
    Ok(receipt)
}

fn response_from_receipt(
    status: &'static str,
    receipt: &AtomicIntentWithdrawalApplicationReceipt,
) -> AtomicIntentWithdrawalApplyResponse {
    AtomicIntentWithdrawalApplyResponse {
        status,
        receipt: receipt.clone(),
        plan_digest: receipt.plan_digest.clone(),
        source_content_witness_before: receipt.source_content_witness_before.clone(),
        source_content_witness_after: receipt.source_content_witness_after.clone(),
        withdrawn_assertion_ids: receipt.withdrawn_assertion_ids.clone(),
        correspondence_revision_ids: receipt.correspondence_revision_ids.clone(),
        released_observed_element_ids: receipt.released_observed_element_ids.clone(),
        byte_count: receipt.byte_count,
    }
}

fn receipt_witness(
    receipt: &AtomicIntentWithdrawalApplicationReceipt,
) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(receipt).map_err(|error| internal(error.to_string()))?;
    value
        .as_object_mut()
        .expect("withdrawal receipt serializes as an object")
        .remove("record_witness");
    let bytes = serde_json::to_vec(&value).map_err(|error| internal(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.atomic-intent-withdrawal-receipt/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| internal(error.to_string()))
}

fn validate_receipt(
    receipt: &AtomicIntentWithdrawalApplicationReceipt,
) -> Result<(), MachineError> {
    if receipt.schema_version != ATOMIC_INTENT_WITHDRAWAL_RECEIPT_SCHEMA_VERSION
        || receipt.withdrawn_assertion_ids.is_empty()
        || receipt.byte_count == 0
        || receipt_witness(receipt)? != receipt.record_witness
    {
        return Err(invalid(
            "invalid atomic intent withdrawal application receipt",
        ));
    }
    if serde_json::to_vec(receipt)
        .map_err(|error| internal(error.to_string()))?
        .len()
        > ATOMIC_INTENT_WITHDRAWAL_MAX_BYTES
    {
        return Err(invalid(
            "atomic intent withdrawal application receipt exceeds encoded-byte bound",
        ));
    }
    Ok(())
}

fn load_receipts(
    path: &Path,
) -> Result<Vec<AtomicIntentWithdrawalApplicationReceipt>, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(io_error(
                "read atomic intent withdrawal receipts",
                path,
                &error,
            ));
        }
    };
    std::str::from_utf8(&bytes)
        .map_err(|error| {
            invalid(format!(
                "atomic intent withdrawal receipts are not UTF-8: {error}"
            ))
        })?
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            if line.len() > ATOMIC_INTENT_WITHDRAWAL_MAX_BYTES {
                return Err(invalid(format!(
                    "{}:{}: atomic intent withdrawal receipt exceeds byte bound",
                    path.display(),
                    index + 1
                )));
            }
            let receipt = serde_json::from_str(line).map_err(|error| {
                invalid(format!(
                    "{}:{}: invalid atomic intent withdrawal receipt: {error}",
                    path.display(),
                    index + 1
                ))
            })?;
            validate_receipt(&receipt)?;
            Ok(receipt)
        })
        .collect()
}

fn append_receipt(
    path: &Path,
    receipt: &AtomicIntentWithdrawalApplicationReceipt,
) -> Result<(), MachineError> {
    if should_simulate_receipt_failure() {
        return Err(internal(
            "simulated atomic intent withdrawal receipt failure",
        ));
    }
    let mut bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(io_error(
                "read atomic intent withdrawal receipts",
                path,
                &error,
            ));
        }
    };
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    serde_json::to_writer(&mut bytes, receipt).map_err(|error| internal(error.to_string()))?;
    bytes.push(b'\n');
    crate::merge::write_file(path, &bytes)
}

fn acquire_receipt_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| {
        io_error(
            "create atomic intent withdrawal receipt directory",
            parent,
            &error,
        )
    })?;
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| {
            io_error(
                "open atomic intent withdrawal receipt lock",
                &lock_path,
                &error,
            )
        })?;
    file.lock()
        .map_err(|error| io_error("lock atomic intent withdrawal receipts", &lock_path, &error))?;
    Ok(file)
}

fn should_simulate_receipt_failure() -> bool {
    static FAILED_ONCE: AtomicBool = AtomicBool::new(false);
    match std::env::var("ELEMENTS_ATOMIC_INTENT_WITHDRAWAL_RECEIPT_FAILURE").as_deref() {
        Ok("always") => true,
        Ok("once") => !FAILED_ONCE.swap(true, Ordering::AcqRel),
        _ => false,
    }
}

fn read_optional(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io_error("read v6 authority", path, &error)),
    }
}

fn decode_records(bytes: &[u8], path: &Path) -> Result<Vec<V6Record>, MachineError> {
    std::str::from_utf8(bytes)
        .map_err(|error| invalid(error.to_string()))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            decode_v6_record(line).map_err(|error| invalid(format!("{}: {error}", path.display())))
        })
        .collect()
}

fn acquire_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| io_error("create v6 authority directory", parent, &error))?;
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| io_error("open v6 authority lock", &lock_path, &error))?;
    file.lock()
        .map_err(|error| io_error("lock v6 authority", &lock_path, &error))?;
    Ok(file)
}

fn bytes_witness(bytes: &[u8]) -> Result<ContentWitness, MachineError> {
    ContentWitness::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .map_err(|error| internal(error.to_string()))
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("fixed witness is valid")
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}
fn not_found(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::NotFound, message, false)
}
fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
}
fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message, true)
}
fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
}
fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        if error.kind() == io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        },
        format!("{operation} {}: {error}", path.display()),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const FIXTURE: &[u8] =
        include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl");

    fn fixture_records() -> Vec<V6Record> {
        std::str::from_utf8(FIXTURE)
            .unwrap()
            .lines()
            .map(|line| decode_v6_record(line).unwrap())
            .collect()
    }

    fn selection(records: &[V6Record]) -> AtomicIntentWithdrawalSelection {
        selection_for(records, "plan:system", "assertion-revision:system:2")
    }

    fn selection_for(
        records: &[V6Record],
        assertion_id: &str,
        revision_id: &str,
    ) -> AtomicIntentWithdrawalSelection {
        let assertion = records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == assertion_id =>
                {
                    Some(value)
                }
                _ => None,
            })
            .unwrap();
        AtomicIntentWithdrawalSelection {
            assertion_id: assertion.assertion_id.clone(),
            expected_revision_id: assertion.id.clone(),
            expected_content_witness: assertion.content_witness.clone(),
            revision_id: V6Identity::new(revision_id).unwrap(),
            recorded_at: V6Identity::new("2026-08-05T05:00:00Z").unwrap(),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: V6Identity::new("user:reviewer").unwrap(),
                authority_witness: None,
            },
            actor: V6Identity::new("user:reviewer").unwrap(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "9".repeat(64))).unwrap(),
            rationale: V6Identity::new("withdrawal:reviewed").unwrap(),
        }
    }

    #[test]
    fn expert_contract_example_is_a_complete_production_plan_request() {
        let contract = contract(true);
        assert_eq!(contract.bounds.maximum_items, 256);
        assert_eq!(contract.examples.len(), 1);
        assert!(
            contract.request_schema["properties"]["withdrawals"]["items"]
                .get("$ref")
                .is_some()
        );
        assert!(
            contract.request_schema["$defs"]["selection"]["properties"]["expected_content_witness"]
                .is_object()
        );
        let root = tempdir().unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        fs::write(&authority, FIXTURE).unwrap();
        let request: AtomicIntentWithdrawalRequest =
            serde_json::from_value(contract.examples[0].clone()).unwrap();
        let plan = plan_withdrawal(root.path(), request).unwrap();
        assert_eq!(
            plan.withdrawn_assertion_ids,
            vec![V6Identity::new("plan:system").unwrap()]
        );
        assert_eq!(plan.derived_correspondences.len(), 1);
        assert!(
            contract
                .authorization
                .planning_is_write_free_and_not_authorization
        );
        assert!(
            !contract
                .authorization
                .separate_elements_approval_record_required
        );
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn taxonomy_reset_plans_52_mixed_lifecycle_assertions_and_clears_24_correspondences() {
        let fixture = fixture_records();
        let base_assertion = fixture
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
        let base_correspondence = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        let mut authority_records = fixture
            .into_iter()
            .filter(|record| {
                !matches!(
                    record,
                    V6Record::PlannedAssertion(_)
                        | V6Record::Correspondence(_)
                        | V6Record::Reconciliation(_)
                )
            })
            .collect::<Vec<_>>();
        let mut assertions = Vec::new();
        for index in 0..52 {
            let mut assertion = base_assertion.clone();
            assertion.assertion_id = V6Identity::new(format!("plan:reset-{index}")).unwrap();
            assertion.id = V6Identity::new(format!("assertion-revision:reset-{index}:1")).unwrap();
            assertion.lifecycle = if index == 0 {
                AssertionLifecycle::Deferred
            } else if index < 38 {
                AssertionLifecycle::Proposed
            } else {
                AssertionLifecycle::Accepted
            };
            if assertion.lifecycle != AssertionLifecycle::Accepted {
                assertion.lifecycle_decision = None;
            }
            assertion.content_witness = zero_witness();
            assertion.content_witness =
                compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
            assertions.push(assertion);
        }
        for (index, assertion) in assertions.iter().take(24).enumerate() {
            let mut correspondence = base_correspondence.clone();
            correspondence.correspondence_id =
                V6Identity::new(format!("correspondence:reset-{index}")).unwrap();
            correspondence.revision_id =
                V6Identity::new(format!("correspondence-revision:reset-{index}:1")).unwrap();
            correspondence.planned_assertion_id = assertion.assertion_id.clone();
            correspondence.planned_assertion_revision_id = assertion.id.clone();
            let old_witness = correspondence.planned_assertion_witness.clone();
            correspondence.planned_assertion_witness = assertion.content_witness.clone();
            for witness in &mut correspondence.input_witnesses {
                if *witness == old_witness {
                    *witness = assertion.content_witness.clone();
                }
            }
            correspondence.content_witness = zero_witness();
            correspondence.content_witness =
                compute_v6_content_witness(&V6Record::Correspondence(correspondence.clone()))
                    .unwrap();
            authority_records.push(V6Record::Correspondence(correspondence));
        }
        authority_records.extend(assertions.iter().cloned().map(V6Record::PlannedAssertion));
        let root = tempdir().unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        let mut authority_bytes = Vec::new();
        for record in &authority_records {
            serde_json::to_writer(&mut authority_bytes, record).unwrap();
            authority_bytes.push(b'\n');
        }
        fs::write(&authority, authority_bytes).unwrap();
        let selections = assertions
            .iter()
            .enumerate()
            .map(|(index, assertion)| AtomicIntentWithdrawalSelection {
                assertion_id: assertion.assertion_id.clone(),
                expected_revision_id: assertion.id.clone(),
                expected_content_witness: assertion.content_witness.clone(),
                revision_id: V6Identity::new(format!("assertion-revision:reset-{index}:2"))
                    .unwrap(),
                recorded_at: V6Identity::new("2026-08-05T16:00:00Z").unwrap(),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: V6Identity::new("user:reviewer").unwrap(),
                    authority_witness: None,
                },
                actor: V6Identity::new("user:reviewer").unwrap(),
                authority_witness: ContentWitness::new(format!("sha256:{}", "9".repeat(64)))
                    .unwrap(),
                rationale: V6Identity::new("withdrawal:taxonomy-reset").unwrap(),
            })
            .collect();
        let plan = plan_withdrawal(
            root.path(),
            AtomicIntentWithdrawalRequest {
                schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
                withdrawals: selections,
                expansion: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(plan.requested_assertions.len(), 52);
        assert_eq!(plan.derived_correspondences.len(), 24);
        assert!(
            plan.requested_assertions
                .iter()
                .all(|record| record.lifecycle == AssertionLifecycle::Withdrawn)
        );
        assert!(
            plan.derived_correspondences
                .iter()
                .all(|record| record.selected_primary_element_id.is_none())
        );
        assert_eq!(
            apply_withdrawal(root.path(), &plan).unwrap().status,
            "applied"
        );
    }

    #[test]
    fn withdrawal_clears_primary_and_exact_retry_preserves_history() {
        let root = tempdir().unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        fs::write(&authority, FIXTURE).unwrap();
        let records = fixture_records();
        let request = AtomicIntentWithdrawalRequest {
            schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
            withdrawals: vec![selection(&records)],
            expansion: Vec::new(),
        };
        let plan = plan_withdrawal(root.path(), request).unwrap();
        assert_eq!(plan.derived_correspondences.len(), 1);
        assert!(
            plan.derived_correspondences[0]
                .selected_primary_element_id
                .is_none()
        );
        assert_eq!(
            plan.derived_correspondences[0].candidates[0].disposition,
            CorrespondenceCandidateDisposition::Stale
        );
        assert!(plan.derived_correspondences[0].supersedes.is_none());
        assert_eq!(
            apply_withdrawal(root.path(), &plan).unwrap().status,
            "applied"
        );
        assert_eq!(
            apply_withdrawal(root.path(), &plan).unwrap().status,
            "already_applied"
        );
        let retained = decode_records(&fs::read(&authority).unwrap(), &authority).unwrap();
        let assertions = retained
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let current = assertions
            .iter()
            .filter(|value| value.assertion_id.as_str() == "plan:system")
            .max_by_key(|value| value.revision)
            .unwrap();
        assert_eq!(current.lifecycle, AssertionLifecycle::Withdrawn);
        RetainedCorrespondences::try_from_records(retained).unwrap();
    }

    #[test]
    fn withdrawal_clears_a_selected_superseding_correspondence() {
        let root = tempdir().unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        let mut records = fixture_records();
        let predecessor = records
            .iter()
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        let selected = predecessor.selected_primary_element_id.clone().unwrap();
        let selected_witness = predecessor
            .candidates
            .iter()
            .find(|candidate| candidate.observed_element_id == selected)
            .unwrap()
            .observed_state_witness
            .clone();
        let mut successor = predecessor.clone();
        successor.revision = 2;
        successor.revision_id = V6Identity::new("correspondence-revision:system:2").unwrap();
        successor.supersedes = Some(elements_schema::CorrespondenceSupersessionAnchor {
            predecessor_correspondence_id: predecessor.correspondence_id.clone(),
            predecessor_revision_id: predecessor.revision_id.clone(),
            predecessor_content_witness: predecessor.content_witness.clone(),
            predecessor_selected_primary_element_id: selected,
            predecessor_observed_state_witness: selected_witness,
            predecessor_snapshot: predecessor.snapshot.clone(),
        });
        successor.content_witness = zero_witness();
        successor.content_witness =
            compute_v6_content_witness(&V6Record::Correspondence(successor.clone())).unwrap();
        records.push(V6Record::Correspondence(successor));
        let mut authority_bytes = Vec::new();
        for record in &records {
            serde_json::to_writer(&mut authority_bytes, record).unwrap();
            authority_bytes.push(b'\n');
        }
        fs::write(&authority, authority_bytes).unwrap();

        let plan = plan_withdrawal(
            root.path(),
            AtomicIntentWithdrawalRequest {
                schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
                withdrawals: vec![selection(&records)],
                expansion: Vec::new(),
            },
        )
        .unwrap();
        assert!(
            plan.derived_correspondences[0]
                .selected_primary_element_id
                .is_none()
        );
        assert!(plan.derived_correspondences[0].supersedes.is_none());
        assert_eq!(
            apply_withdrawal(root.path(), &plan).unwrap().status,
            "applied"
        );

        let retained = decode_records(&fs::read(&authority).unwrap(), &authority).unwrap();
        let correspondences = RetainedCorrespondences::try_from_records(retained).unwrap();
        let history = correspondences.history(predecessor.correspondence_id.as_str());
        assert_eq!(history.len(), 3);
        assert!(history[1].supersedes.is_some());
        assert!(history[2].supersedes.is_none());
    }

    #[test]
    fn stale_head_rejects_without_writing() {
        let root = tempdir().unwrap();
        let request = AtomicIntentWithdrawalRequest {
            schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
            withdrawals: vec![AtomicIntentWithdrawalSelection {
                assertion_id: V6Identity::new("plan:missing").unwrap(),
                expected_revision_id: V6Identity::new("assertion-revision:missing:1").unwrap(),
                expected_content_witness: zero_witness(),
                revision_id: V6Identity::new("assertion-revision:missing:2").unwrap(),
                recorded_at: V6Identity::new("2026-08-05T05:00:00Z").unwrap(),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: V6Identity::new("user:reviewer").unwrap(),
                    authority_witness: None,
                },
                actor: V6Identity::new("user:reviewer").unwrap(),
                authority_witness: zero_witness(),
                rationale: V6Identity::new("withdrawal:reviewed").unwrap(),
            }],
            expansion: Vec::new(),
        };
        assert!(plan_withdrawal(root.path(), request).is_err());
        assert!(!root.path().join(DEFAULT_V6_AUTHORITY).exists());
    }

    #[test]
    fn missing_receipt_is_recovered_after_a_later_valid_authority_append() {
        let root = tempdir().unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        fs::write(&authority, FIXTURE).unwrap();

        let first = plan_withdrawal(
            root.path(),
            AtomicIntentWithdrawalRequest {
                schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
                withdrawals: vec![selection(&fixture_records())],
                expansion: Vec::new(),
            },
        )
        .unwrap();
        let mut committed_without_receipt = fs::read(&authority).unwrap();
        committed_without_receipt.extend_from_slice(first.append_jsonl.as_bytes());
        fs::write(&authority, committed_without_receipt).unwrap();

        let current = decode_records(&fs::read(&authority).unwrap(), &authority).unwrap();
        let second = plan_withdrawal(
            root.path(),
            AtomicIntentWithdrawalRequest {
                schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
                withdrawals: vec![selection_for(
                    &current,
                    "assertion:no-bypass",
                    "assertion-revision:no-bypass:2",
                )],
                expansion: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            apply_withdrawal(root.path(), &second).unwrap().status,
            "applied"
        );

        let recovered = apply_withdrawal(root.path(), &first).unwrap();
        assert_eq!(recovered.status, "recovered_receipt");
        assert_eq!(
            recovered.receipt.outcome,
            AtomicIntentWithdrawalApplicationOutcome::RecoveredReceipt
        );
        assert_eq!(
            apply_withdrawal(root.path(), &first).unwrap().status,
            "already_applied"
        );
        assert_eq!(
            load_receipts(&root.path().join(DEFAULT_ATOMIC_INTENT_WITHDRAWAL_RECEIPTS))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn bounds_non_recursive_selection_stale_apply_and_partial_history_are_rejected() {
        let records = fixture_records();
        let mut oversized = vec![selection(&records); ATOMIC_INTENT_WITHDRAWAL_MAX_ITEMS + 1];
        for (index, item) in oversized.iter_mut().enumerate() {
            item.assertion_id = V6Identity::new(format!("plan:oversized:{index}")).unwrap();
        }
        let root = tempdir().unwrap();
        let error = plan_withdrawal(
            root.path(),
            AtomicIntentWithdrawalRequest {
                schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
                withdrawals: oversized,
                expansion: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(!root.path().join(DEFAULT_V6_AUTHORITY).exists());

        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        fs::write(&authority, FIXTURE).unwrap();
        let plan = plan_withdrawal(
            root.path(),
            AtomicIntentWithdrawalRequest {
                schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
                withdrawals: vec![selection(&records)],
                expansion: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(plan.requested_assertions.len(), 1);
        assert!(
            plan.live_assertion_ids
                .iter()
                .any(|id| id.as_str() == "assertion:no-bypass")
        );

        let original = fs::read(&authority).unwrap();
        fs::write(&authority, [original.as_slice(), b"\n"].concat()).unwrap();
        assert_eq!(
            apply_withdrawal(root.path(), &plan).unwrap_err().kind,
            ErrorKind::StaleState
        );

        fs::write(&authority, &original).unwrap();
        let first_line_end = plan.append_jsonl.find('\n').unwrap() + 1;
        fs::write(
            &authority,
            [
                original.as_slice(),
                &plan.append_jsonl.as_bytes()[..first_line_end],
            ]
            .concat(),
        )
        .unwrap();
        assert_eq!(
            apply_withdrawal(root.path(), &plan).unwrap_err().kind,
            ErrorKind::Conflict
        );
    }
}
