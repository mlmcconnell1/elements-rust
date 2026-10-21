//! Bounded, digest-addressed addition of a prospective v6 intent graph.
//!
//! This service deliberately keeps additions proposed.  It validates the
//! complete prospective graph and any explicitly supplied correspondence
//! evidence, then appends the resulting records as one compare-and-set write.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use elements_core::correspondence::RetainedCorrespondences;
use elements_core::planned_assertions::{
    AssertionProposal, RetainedAssertions, RevisionAttribution,
};
use elements_schema::{
    ApplicabilityContext, AssertionEndpoint, ContentWitness, CorrespondenceRevision,
    DirectRealization, PlannedArchitectureAssertion, PlannedAssertionTarget, ProjectId, V6Identity,
    V6Provenance, V6Record, compute_v6_content_witness, decode_v6_record, validate_v6_records,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

#[cfg(test)]
thread_local! {
    // Fault injection belongs to the invoking test, not other parallel tests.
    static SIMULATE_AUTHORITY_WRITE_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SIMULATE_RECEIPT_WRITE_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub const DEFAULT_V6_AUTHORITY: &str = ".elements/elements.v6.jsonl";
pub const DEFAULT_V6_OBSERVATIONS: &str = ".elements/elements.observations.jsonl";
pub const DEFAULT_ATOMIC_INTENT_ADDITION_RECEIPTS: &str =
    ".elements/elements.atomic-intent-addition-receipts.jsonl";
pub const ATOMIC_INTENT_ADDITION_SCHEMA_VERSION: &str = "elements.atomic_intent_addition/1.0";
pub const ATOMIC_INTENT_ADDITION_PLAN_SCHEMA_VERSION: &str =
    "elements.atomic_intent_addition_plan/1.0";
pub const ATOMIC_INTENT_ADDITION_RECEIPT_SCHEMA_VERSION: &str =
    "elements.atomic_intent_addition_receipt/1.0";
pub const ATOMIC_INTENT_ADDITION_MAX_ITEMS: usize = 256;
pub const ATOMIC_INTENT_ADDITION_MAX_DERIVED_RECORDS: usize = 512;
pub const ATOMIC_INTENT_ADDITION_MAX_ENCODED_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const ATOMIC_INTENT_ADDITION_MAX_ENCODED_PLAN_BYTES: usize = 4 * 1024 * 1024;
pub const ATOMIC_INTENT_ADDITION_MAX_ENCODED_APPEND_BYTES: usize = 4 * 1024 * 1024;
pub const ATOMIC_INTENT_ADDITION_MAX_BYTES: usize = ATOMIC_INTENT_ADDITION_MAX_ENCODED_PLAN_BYTES;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AtomicIntentAdditionContract {
    pub schema_version: &'static str,
    pub plan_schema_version: &'static str,
    pub description: &'static str,
    pub bounds: AtomicIntentAdditionContractBounds,
    pub request_schema: Value,
    pub examples: Vec<Value>,
    pub semantics: AtomicIntentAdditionSemantics,
    pub authorization: AtomicIntentAdditionAuthorization,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AtomicIntentAdditionAuthorization {
    pub planning_is_write_free_and_not_authorization: bool,
    pub apply_requires_the_exact_digest_bound_plan: bool,
    pub separate_elements_approval_record_required: bool,
    pub lifecycle_acceptance_remains_separate: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AtomicIntentAdditionContractBounds {
    pub maximum_items: usize,
    pub maximum_derived_records: usize,
    pub maximum_encoded_input_bytes: usize,
    pub maximum_encoded_plan_bytes: usize,
    pub maximum_encoded_append_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AtomicIntentAdditionSemantics {
    pub resolves_batch_local_references: bool,
    pub preserves_proposed_lifecycle: bool,
    pub correspondence_is_optional: bool,
    pub exact_observed_witnesses_required: bool,
    pub apply_is_one_compare_and_set_append: bool,
}

#[must_use]
pub fn contract(include_examples: bool) -> AtomicIntentAdditionContract {
    AtomicIntentAdditionContract {
        schema_version: ATOMIC_INTENT_ADDITION_SCHEMA_VERSION,
        plan_schema_version: ATOMIC_INTENT_ADDITION_PLAN_SCHEMA_VERSION,
        description: "Bounded prospective addition of proposed node and relationship assertions with optional exact correspondence evidence.",
        bounds: AtomicIntentAdditionContractBounds {
            maximum_items: ATOMIC_INTENT_ADDITION_MAX_ITEMS,
            maximum_derived_records: ATOMIC_INTENT_ADDITION_MAX_DERIVED_RECORDS,
            maximum_encoded_input_bytes: ATOMIC_INTENT_ADDITION_MAX_ENCODED_INPUT_BYTES,
            maximum_encoded_plan_bytes: ATOMIC_INTENT_ADDITION_MAX_ENCODED_PLAN_BYTES,
            maximum_encoded_append_bytes: ATOMIC_INTENT_ADDITION_MAX_ENCODED_APPEND_BYTES,
        },
        request_schema: addition_request_schema(),
        examples: if include_examples {
            vec![addition_example()]
        } else {
            Vec::new()
        },
        authorization: AtomicIntentAdditionAuthorization {
            planning_is_write_free_and_not_authorization: true,
            apply_requires_the_exact_digest_bound_plan: true,
            separate_elements_approval_record_required: false,
            lifecycle_acceptance_remains_separate: true,
        },
        semantics: AtomicIntentAdditionSemantics {
            resolves_batch_local_references: true,
            preserves_proposed_lifecycle: true,
            correspondence_is_optional: true,
            exact_observed_witnesses_required: true,
            apply_is_one_compare_and_set_append: true,
        },
    }
}

fn addition_request_schema() -> Value {
    let mut correspondence = crate::correspondence_request::request_schema();
    prefix_local_schema_refs(&mut correspondence, "#/$defs/correspondence/$defs/");
    json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["schema_version", "proposals"],
            "properties": {
                "schema_version": {"const": ATOMIC_INTENT_ADDITION_SCHEMA_VERSION},
                "proposals": {"type": "array", "minItems": 1, "maxItems": ATOMIC_INTENT_ADDITION_MAX_ITEMS, "items": {"$ref": "#/$defs/proposal"}},
                "correspondences": {"type": "array", "maxItems": ATOMIC_INTENT_ADDITION_MAX_DERIVED_RECORDS, "items": {"type": "object", "additionalProperties": false, "required": ["record"], "properties": {"record": {"$ref": "#/$defs/correspondence"}}}}
            },
            "$defs": {
                "identity": {"type": "string", "minLength": 1},
                "witness": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "provenance": {"type": "object", "additionalProperties": false, "required": ["kind", "actor"], "properties": {"kind": {"enum": ["declared", "observed", "derived", "imported"]}, "actor": {"$ref": "#/$defs/identity"}, "authority_witness": {"$ref": "#/$defs/witness"}}},
                "applicability": {"type": "object", "required": ["project_id"], "properties": {"project_id": {"$ref": "#/$defs/identity"}, "semantic_plane": {"$ref": "#/$defs/identity"}, "repository": {"$ref": "#/$defs/identity"}, "revision": {"$ref": "#/$defs/identity"}, "branch": {"$ref": "#/$defs/identity"}, "scope_element_ids": {"type": "array", "items": {"$ref": "#/$defs/identity"}}, "scope_path_patterns": {"type": "array", "items": {"$ref": "#/$defs/identity"}}}, "additionalProperties": true},
                "endpoint": {"oneOf": [{"type": "object", "additionalProperties": false, "required": ["planned_element_id"], "properties": {"planned_element_id": {"$ref": "#/$defs/identity"}}}, {"type": "object", "additionalProperties": false, "required": ["selector"], "properties": {"selector": {"type": "object"}}}]},
                "target": {"oneOf": [
                    {"type": "object", "required": ["kind", "name", "element_kind", "direct_realization"], "properties": {"kind": {"const": "node"}, "name": {"type": "string"}, "element_kind": {"$ref": "#/$defs/identity"}, "direct_realization": {"enum": ["unasserted", "permitted", "required"]}}, "additionalProperties": true},
                    {"type": "object", "required": ["kind", "source", "target", "relationship_type_id", "strength", "match"], "properties": {"kind": {"const": "relationship"}, "source": {"$ref": "#/$defs/endpoint"}, "target": {"$ref": "#/$defs/endpoint"}, "relationship_type_id": {"type": "string"}, "strength": {"enum": ["required", "prohibited"]}, "match": {"type": "object"}}, "additionalProperties": true},
                    {"type": "object", "required": ["kind", "ancestor", "descendant", "match"], "properties": {"kind": {"const": "placement"}, "ancestor": {"$ref": "#/$defs/endpoint"}, "descendant": {"$ref": "#/$defs/endpoint"}, "match": {"enum": ["direct", "descendant_path"]}}, "additionalProperties": true},
                    {"type": "object", "required": ["kind", "subject", "relationship_type_id", "direction", "minimum", "maximum", "membership"], "properties": {"kind": {"const": "cardinality"}, "subject": {"$ref": "#/$defs/endpoint"}, "relationship_type_id": {"type": "string"}, "direction": {"enum": ["incoming", "outgoing"]}, "minimum": {"type": "integer", "minimum": 0}, "maximum": {"oneOf": [{"type": "integer", "minimum": 0}, {"const": "unbounded"}]}, "membership": {"enum": ["open", "closed"]}}, "additionalProperties": true}
                ]},
                "proposal": {"type": "object", "additionalProperties": false, "required": ["assertion_id", "revision_id", "recorded_at", "project_id", "applicability", "provenance", "rationale", "target"], "properties": {"assertion_id": {"$ref": "#/$defs/identity"}, "revision_id": {"$ref": "#/$defs/identity"}, "recorded_at": {"$ref": "#/$defs/identity"}, "project_id": {"$ref": "#/$defs/identity"}, "applicability": {"$ref": "#/$defs/applicability"}, "provenance": {"$ref": "#/$defs/provenance"}, "rationale": {"type": "string", "minLength": 1}, "target": {"$ref": "#/$defs/target"}, "realization_work_refs": {"type": "array"}}},
                "correspondence": correspondence
            }
    })
}

fn prefix_local_schema_refs(value: &mut Value, prefix: &str) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get_mut("$ref")
                && let Some(name) = reference.strip_prefix("#/$defs/")
            {
                *reference = format!("{prefix}{name}");
            }
            for child in map.values_mut() {
                prefix_local_schema_refs(child, prefix);
            }
        }
        Value::Array(items) => {
            for item in items {
                prefix_local_schema_refs(item, prefix);
            }
        }
        _ => {}
    }
}

fn addition_example() -> Value {
    json!({
        "schema_version": ATOMIC_INTENT_ADDITION_SCHEMA_VERSION,
        "proposals": [{"assertion_id": "plan:new-service", "revision_id": "assertion-revision:new-service:1", "recorded_at": "2026-08-05T12:00:00Z", "project_id": "project:test", "applicability": {"project_id": "project:test", "semantic_plane": "semantic"}, "provenance": {"kind": "declared", "actor": "user:architect"}, "rationale": "Propose a service boundary", "target": {"kind": "node", "name": "New service", "element_kind": "semantic/package", "direct_realization": "required"}, "realization_work_refs": []}],
        "correspondences": []
    })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AtomicIntentAdditionProposal {
    pub assertion_id: V6Identity,
    pub revision_id: V6Identity,
    pub recorded_at: V6Identity,
    pub project_id: ProjectId,
    pub applicability: ApplicabilityContext,
    pub provenance: V6Provenance,
    pub rationale: String,
    pub target: PlannedAssertionTarget,
    #[serde(default)]
    pub realization_work_refs: Vec<elements_schema::V6RealizationWorkReference>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AtomicIntentCorrespondenceDeclaration {
    pub record: CorrespondenceRevision,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AtomicIntentAdditionRequest {
    pub schema_version: String,
    pub proposals: Vec<AtomicIntentAdditionProposal>,
    #[serde(default)]
    pub correspondences: Vec<AtomicIntentCorrespondenceDeclaration>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AtomicIntentHierarchyItem {
    pub assertion_id: String,
    pub target_kind: String,
    pub referenced_assertion_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AtomicIntentAdditionPlan {
    pub schema_version: String,
    pub source_content_witness: ContentWitness,
    pub plan_digest: ContentWitness,
    pub requested_assertions: Vec<PlannedArchitectureAssertion>,
    pub derived_correspondences: Vec<CorrespondenceRevision>,
    pub unmatched_required_assertion_ids: Vec<V6Identity>,
    pub hierarchy: Vec<AtomicIntentHierarchyItem>,
    pub append_jsonl: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AtomicIntentAdditionApplyResponse {
    pub status: &'static str,
    pub receipt: AtomicIntentAdditionApplicationReceipt,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub requested_assertion_ids: Vec<V6Identity>,
    pub correspondence_revision_ids: Vec<V6Identity>,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AtomicIntentAdditionApplicationOutcome {
    Applied,
    RecoveredReceipt,
}

/// Immutable evidence that one exact addition plan was committed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AtomicIntentAdditionApplicationReceipt {
    pub schema_version: String,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub requested_assertion_ids: Vec<V6Identity>,
    pub correspondence_revision_ids: Vec<V6Identity>,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
    pub outcome: AtomicIntentAdditionApplicationOutcome,
    pub record_witness: ContentWitness,
}

/// Builds a deterministic plan from a complete bounded addition request.
///
/// # Errors
///
/// Returns an error when the request, retained authority, observations, or
/// correspondence declarations are invalid or inconsistent.
///
/// # Panics
///
/// Panics only if an already validated correspondence refers to an assertion
/// that is absent from the requested additions; validation establishes that
/// this cannot occur.
#[allow(clippy::too_many_lines)]
pub fn plan_addition(
    repository_root: &Path,
    request: AtomicIntentAdditionRequest,
) -> Result<AtomicIntentAdditionPlan, MachineError> {
    validate_request(&request)?;
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let source = read_optional(&authority_path)?;
    let mut records = decode_records(&source, &authority_path)?;
    let observations_path = repository_root.join(DEFAULT_V6_OBSERVATIONS);
    let mut observation_records = Vec::new();
    if observations_path.is_file() {
        observation_records = decode_records(
            &fs::read(&observations_path)
                .map_err(|error| io_error("read v6 observations", &observations_path, &error))?,
            &observations_path,
        )?;
    }
    let histories = RetainedAssertions::try_from_records(
        records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>(),
    )
    .map_err(|error| invalid(error.to_string()))?;

    let mut proposals = request.proposals;
    proposals.sort_by(|left, right| left.assertion_id.cmp(&right.assertion_id));
    let mut seen = BTreeSet::new();
    let mut requested = Vec::with_capacity(proposals.len());
    let mut prospective_histories = records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut local_histories = histories;
    for proposal in proposals {
        if !seen.insert(proposal.assertion_id.to_string()) {
            return Err(invalid(
                "atomic addition contains a duplicate assertion identity",
            ));
        }
        if local_histories
            .current(proposal.assertion_id.as_str())
            .is_some()
        {
            return Err(conflict(format!(
                "planned assertion {:?} already exists",
                proposal.assertion_id.as_str()
            )));
        }
        let record = local_histories
            .preview_proposal(
                RevisionAttribution {
                    revision_id: proposal.revision_id,
                    recorded_at: proposal.recorded_at,
                    provenance: proposal.provenance,
                },
                AssertionProposal {
                    assertion_id: proposal.assertion_id,
                    project_id: proposal.project_id,
                    applicability: proposal.applicability,
                    rationale: proposal.rationale,
                    target: proposal.target,
                    realization_work_refs: proposal.realization_work_refs,
                },
            )
            .map_err(|error| invalid(error.to_string()))?;
        prospective_histories.push(record.clone());
        local_histories = RetainedAssertions::try_from_records(prospective_histories.clone())
            .map_err(|error| invalid(error.to_string()))?;
        requested.push(record);
    }
    if requested.is_empty() {
        return Err(invalid("atomic addition requires at least one proposal"));
    }
    let known_assertions = prospective_histories
        .iter()
        .map(|record| record.assertion_id.as_str())
        .collect::<BTreeSet<_>>();
    let hierarchy = requested
        .iter()
        .map(|record| hierarchy_item(record, &known_assertions))
        .collect::<Result<Vec<_>, _>>()?;

    let requested_ids = requested
        .iter()
        .map(|record| record.assertion_id.clone())
        .collect::<BTreeSet<_>>();
    let mut declarations = request.correspondences;
    declarations.sort_by(|left, right| {
        left.record
            .correspondence_id
            .cmp(&right.record.correspondence_id)
    });
    let mut correspondence_for = BTreeSet::new();
    let mut correspondences = Vec::with_capacity(declarations.len());
    for declaration in declarations {
        let mut record = declaration.record;
        if !requested_ids.contains(&record.planned_assertion_id) {
            return Err(invalid(
                "correspondence must reference an assertion proposed in this addition",
            ));
        }
        if !correspondence_for.insert(record.planned_assertion_id.to_string()) {
            return Err(invalid(
                "atomic addition contains multiple correspondences for one assertion",
            ));
        }
        let assertion = requested
            .iter()
            .find(|candidate| candidate.assertion_id == record.planned_assertion_id)
            .expect("requested correspondence assertion is present");
        if node_direct_realization(&assertion.target)? == DirectRealization::Unasserted {
            return Err(invalid(
                "correspondence is forbidden for a node with unasserted direct realization",
            ));
        }
        if record.planned_assertion_revision_id != assertion.id
            || record.planned_assertion_witness != assertion.content_witness
        {
            return Err(invalid(
                "correspondence is not pinned to the proposed revision",
            ));
        }
        let whole = V6Record::Correspondence(record.clone());
        record.content_witness =
            compute_v6_content_witness(&whole).map_err(|error| internal(error.to_string()))?;
        correspondences.push(record);
    }
    let unmatched_required_assertion_ids = requested
        .iter()
        .filter(|record| {
            matches!(
                node_direct_realization(&record.target),
                Ok(DirectRealization::Required)
            ) && !correspondence_for.contains(record.assertion_id.as_str())
        })
        .map(|record| record.assertion_id.clone())
        .collect::<Vec<_>>();

    records.extend(requested.iter().cloned().map(V6Record::PlannedAssertion));
    records.extend(
        correspondences
            .iter()
            .cloned()
            .map(V6Record::Correspondence),
    );
    let validation = validate_v6_records(&records_with_observations(
        records.clone(),
        &observation_records,
    ));
    if let Some(issue) = validation.issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    RetainedCorrespondences::try_from_records(records_with_observations(
        records.clone(),
        &observation_records,
    ))
    .map_err(|error| invalid(error.to_string()))?;
    let append_jsonl = canonical_append(&requested, &correspondences)?;
    let source_content_witness = bytes_witness(&source)?;
    let mut plan = AtomicIntentAdditionPlan {
        schema_version: ATOMIC_INTENT_ADDITION_PLAN_SCHEMA_VERSION.into(),
        source_content_witness,
        plan_digest: zero_witness(),
        requested_assertions: requested,
        derived_correspondences: correspondences,
        unmatched_required_assertion_ids,
        hierarchy,
        append_jsonl,
    };
    plan.plan_digest = plan_digest(&plan)?;
    validate_plan_bound(&plan)?;
    Ok(plan)
}

/// Applies an exact plan as one append, or returns an unchanged success on retry.
///
/// # Errors
///
/// Returns an error when the plan is invalid, stale, conflicts with retained
/// authority, or cannot be durably appended with its receipt.
pub fn apply_addition(
    repository_root: &Path,
    plan: &AtomicIntentAdditionPlan,
) -> Result<AtomicIntentAdditionApplyResponse, MachineError> {
    validate_plan_bound(plan)?;
    if plan.plan_digest != plan_digest(plan)? {
        return Err(invalid(
            "atomic addition plan digest does not match its content",
        ));
    }
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let _lock = acquire_lock(&authority_path)?;
    let receipt_path = repository_root.join(DEFAULT_ATOMIC_INTENT_ADDITION_RECEIPTS);
    let _receipt_lock = acquire_receipt_lock(&receipt_path)?;
    let receipts = load_receipts(&receipt_path)?;
    let source = read_optional(&authority_path)?;
    let actual_source = bytes_witness(&source)?;
    let all_ids = plan_revision_ids(plan);
    let expected_append =
        canonical_append(&plan.requested_assertions, &plan.derived_correspondences)?;
    if expected_append != plan.append_jsonl {
        return Err(invalid("atomic addition append bytes are not canonical"));
    }
    if let Some(receipt) = receipts.iter().find(|receipt| {
        receipt.plan_digest == plan.plan_digest
            && receipt.source_content_witness_before == plan.source_content_witness
    }) {
        let committed = expected_authority_after(plan, &source)?;
        if committed.is_empty()
            || bytes_witness(&committed)? != receipt.source_content_witness_after
        {
            return Err(conflict(
                "atomic addition receipt does not match retained authority",
            ));
        }
        return Ok(response_from_receipt("already_applied", receipt));
    }
    let committed = expected_authority_after(plan, &source)?;
    if actual_source != plan.source_content_witness && !committed.is_empty() {
        let receipt = application_receipt(
            plan,
            &committed,
            AtomicIntentAdditionApplicationOutcome::RecoveredReceipt,
        )?;
        append_receipt(&receipt_path, &receipt)?;
        return Ok(response_from_receipt("recovered_receipt", &receipt));
    }
    if actual_source != plan.source_content_witness {
        let retained = decode_records(&source, &authority_path)?;
        if retained.iter().any(|record| {
            record
                .revision_id()
                .is_some_and(|revision| all_ids.contains(revision))
        }) {
            return Err(conflict("atomic addition has a partial retained history"));
        }
        return Err(stale("atomic addition source changed after planning"));
    }
    let mut after = source;
    append_bytes_checked(
        &mut after,
        plan.append_jsonl.as_bytes(),
        "atomic intent addition authority",
    )?;
    let mut validation_records = decode_records(&after, &authority_path)?;
    let observations_path = repository_root.join(DEFAULT_V6_OBSERVATIONS);
    if observations_path.is_file() {
        validation_records.extend(decode_records(
            &fs::read(&observations_path)
                .map_err(|error| io_error("read v6 observations", &observations_path, &error))?,
            &observations_path,
        )?);
    }
    let validation = validate_v6_records(&validation_records);
    if let Some(issue) = validation.issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    #[cfg(test)]
    if SIMULATE_AUTHORITY_WRITE_FAILURE.replace(false) {
        return Err(internal(
            "simulated atomic intent addition authority failure",
        ));
    }
    crate::merge::write_file(&authority_path, &after)?;
    let receipt = application_receipt(
        plan,
        &after,
        AtomicIntentAdditionApplicationOutcome::Applied,
    )?;
    append_receipt(&receipt_path, &receipt)?;
    Ok(response_from_receipt("applied", &receipt))
}

/// Validates the exact digest, bounds, and canonical append payload of a plan.
///
/// # Errors
/// Rejects an altered, oversized, or malformed addition plan.
pub fn validate_plan(plan: &AtomicIntentAdditionPlan) -> Result<(), MachineError> {
    validate_plan_bound(plan)?;
    if plan.plan_digest != plan_digest(plan)? {
        return Err(invalid(
            "atomic addition plan digest does not match its content",
        ));
    }
    Ok(())
}

fn validate_request(request: &AtomicIntentAdditionRequest) -> Result<(), MachineError> {
    if request.schema_version != ATOMIC_INTENT_ADDITION_SCHEMA_VERSION {
        return Err(invalid("unsupported atomic intent addition schema"));
    }
    if request.proposals.is_empty() || request.proposals.len() > ATOMIC_INTENT_ADDITION_MAX_ITEMS {
        return Err(invalid(format!(
            "atomic intent addition must contain 1..={ATOMIC_INTENT_ADDITION_MAX_ITEMS} proposals"
        )));
    }
    let encoded = serde_json::to_vec(request).map_err(|error| internal(error.to_string()))?;
    if encoded.len() > ATOMIC_INTENT_ADDITION_MAX_ENCODED_INPUT_BYTES {
        return Err(invalid(
            "atomic intent addition request exceeds encoded-byte bound",
        ));
    }
    if request.correspondences.len() > ATOMIC_INTENT_ADDITION_MAX_DERIVED_RECORDS {
        return Err(invalid(
            "atomic intent addition correspondence bound exceeded",
        ));
    }
    Ok(())
}

fn hierarchy_item(
    record: &PlannedArchitectureAssertion,
    known: &BTreeSet<&str>,
) -> Result<AtomicIntentHierarchyItem, MachineError> {
    let (target_kind, endpoints) = match &record.target {
        PlannedAssertionTarget::Node { .. } => ("node", Vec::new()),
        PlannedAssertionTarget::Relationship { source, target, .. }
        | PlannedAssertionTarget::Placement {
            ancestor: source,
            descendant: target,
            ..
        } => ("relationship", vec![source, target]),
        PlannedAssertionTarget::Cardinality { subject, .. } => ("cardinality", vec![subject]),
    };
    let referenced_assertion_ids = endpoints
        .into_iter()
        .filter_map(endpoint_id)
        .map(|id| {
            if known.contains(id.as_str()) {
                Ok(id.to_string())
            } else {
                Err(invalid(format!(
                    "unresolved planned assertion reference {:?}",
                    id.as_str()
                )))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(AtomicIntentHierarchyItem {
        assertion_id: record.assertion_id.to_string(),
        target_kind: target_kind.to_owned(),
        referenced_assertion_ids,
    })
}

fn endpoint_id(endpoint: &AssertionEndpoint) -> Option<V6Identity> {
    match endpoint {
        AssertionEndpoint::PlannedElement(value) => Some(value.planned_element_id.clone()),
        AssertionEndpoint::Selector(_) => None,
    }
}

fn node_direct_realization(
    target: &PlannedAssertionTarget,
) -> Result<DirectRealization, MachineError> {
    match target {
        PlannedAssertionTarget::Node {
            direct_realization, ..
        } => Ok(*direct_realization),
        _ => Err(invalid(
            "correspondence is only allowed for node assertions",
        )),
    }
}

fn records_with_observations(mut records: Vec<V6Record>, existing: &[V6Record]) -> Vec<V6Record> {
    records.extend(existing.iter().filter_map(|record| match record {
        V6Record::ObservedElement(_)
        | V6Record::ObservedRelationship(_)
        | V6Record::RelationshipType(_)
        | V6Record::LensDefinition(_)
        | V6Record::ObservationCoverage(_) => Some(record.clone()),
        _ => None,
    }));
    records
}

fn canonical_append(
    assertions: &[PlannedArchitectureAssertion],
    correspondences: &[CorrespondenceRevision],
) -> Result<String, MachineError> {
    let mut bytes = Vec::new();
    for record in assertions {
        append_record_bytes(&mut bytes, record)?;
    }
    for record in correspondences {
        append_record_bytes(&mut bytes, record)?;
    }
    String::from_utf8(bytes).map_err(|error| internal(error.to_string()))
}

fn append_record_bytes<T: Serialize>(bytes: &mut Vec<u8>, record: &T) -> Result<(), MachineError> {
    let encoded = serde_json::to_vec(record).map_err(|error| internal(error.to_string()))?;
    let required = encoded
        .len()
        .checked_add(1)
        .ok_or_else(|| invalid("atomic intent addition append size overflow"))?;
    let total = bytes
        .len()
        .checked_add(required)
        .ok_or_else(|| invalid("atomic intent addition append size overflow"))?;
    if total > ATOMIC_INTENT_ADDITION_MAX_ENCODED_APPEND_BYTES {
        return Err(invalid(
            "atomic intent addition append exceeds encoded-byte bound",
        ));
    }
    bytes
        .try_reserve(required)
        .map_err(|_| internal("reserve atomic intent addition append bytes"))?;
    bytes.extend_from_slice(&encoded);
    bytes.push(b'\n');
    Ok(())
}

fn append_bytes_checked(
    bytes: &mut Vec<u8>,
    append: &[u8],
    description: &str,
) -> Result<(), MachineError> {
    let separator = usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"));
    let required = checked_append_size(bytes.len(), append.len(), separator, description)?;
    bytes
        .try_reserve(required)
        .map_err(|_| internal(format!("reserve {description} bytes")))?;
    if separator == 1 {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(append);
    Ok(())
}

fn checked_append_size(
    current: usize,
    append: usize,
    separator: usize,
    description: &str,
) -> Result<usize, MachineError> {
    separator
        .checked_add(append)
        .and_then(|required| current.checked_add(required).map(|_| required))
        .ok_or_else(|| invalid(format!("{description} size overflow")))
}

fn plan_digest(plan: &AtomicIntentAdditionPlan) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct DigestInput<'a> {
        source_content_witness: &'a ContentWitness,
        requested_assertions: &'a [PlannedArchitectureAssertion],
        derived_correspondences: &'a [CorrespondenceRevision],
        unmatched_required_assertion_ids: &'a [V6Identity],
        hierarchy: &'a [AtomicIntentHierarchyItem],
        append_jsonl: &'a str,
    }
    let bytes = serde_json::to_vec(&DigestInput {
        source_content_witness: &plan.source_content_witness,
        requested_assertions: &plan.requested_assertions,
        derived_correspondences: &plan.derived_correspondences,
        unmatched_required_assertion_ids: &plan.unmatched_required_assertion_ids,
        hierarchy: &plan.hierarchy,
        append_jsonl: &plan.append_jsonl,
    })
    .map_err(|error| internal(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.atomic-intent-addition-plan/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| internal(error.to_string()))
}

fn validate_plan_bound(plan: &AtomicIntentAdditionPlan) -> Result<(), MachineError> {
    if plan.schema_version != ATOMIC_INTENT_ADDITION_PLAN_SCHEMA_VERSION
        || plan.requested_assertions.is_empty()
        || plan.requested_assertions.len() > ATOMIC_INTENT_ADDITION_MAX_ITEMS
        || plan.derived_correspondences.len() > ATOMIC_INTENT_ADDITION_MAX_DERIVED_RECORDS
    {
        return Err(invalid("invalid atomic intent addition plan bounds"));
    }
    if plan.append_jsonl.len() > ATOMIC_INTENT_ADDITION_MAX_ENCODED_APPEND_BYTES {
        return Err(invalid(
            "atomic intent addition append exceeds encoded-byte bound",
        ));
    }
    if serde_json::to_vec(plan)
        .map_err(|error| internal(error.to_string()))?
        .len()
        > ATOMIC_INTENT_ADDITION_MAX_ENCODED_PLAN_BYTES
    {
        return Err(invalid(
            "atomic intent addition plan exceeds encoded-byte bound",
        ));
    }
    Ok(())
}

fn plan_revision_ids(plan: &AtomicIntentAdditionPlan) -> BTreeSet<&str> {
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
    plan: &AtomicIntentAdditionPlan,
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
    plan: &AtomicIntentAdditionPlan,
    after: &[u8],
    outcome: AtomicIntentAdditionApplicationOutcome,
) -> Result<AtomicIntentAdditionApplicationReceipt, MachineError> {
    let mut receipt = AtomicIntentAdditionApplicationReceipt {
        schema_version: ATOMIC_INTENT_ADDITION_RECEIPT_SCHEMA_VERSION.into(),
        plan_digest: plan.plan_digest.clone(),
        source_content_witness_before: plan.source_content_witness.clone(),
        source_content_witness_after: bytes_witness(after)?,
        requested_assertion_ids: plan
            .requested_assertions
            .iter()
            .map(|record| record.assertion_id.clone())
            .collect(),
        correspondence_revision_ids: plan
            .derived_correspondences
            .iter()
            .map(|record| record.revision_id.clone())
            .collect(),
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
    receipt: &AtomicIntentAdditionApplicationReceipt,
) -> AtomicIntentAdditionApplyResponse {
    AtomicIntentAdditionApplyResponse {
        status,
        receipt: receipt.clone(),
        plan_digest: receipt.plan_digest.clone(),
        source_content_witness_before: receipt.source_content_witness_before.clone(),
        source_content_witness_after: receipt.source_content_witness_after.clone(),
        requested_assertion_ids: receipt.requested_assertion_ids.clone(),
        correspondence_revision_ids: receipt.correspondence_revision_ids.clone(),
        byte_count: receipt.byte_count,
    }
}

fn receipt_witness(
    receipt: &AtomicIntentAdditionApplicationReceipt,
) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(receipt).map_err(|error| internal(error.to_string()))?;
    value
        .as_object_mut()
        .expect("addition receipt serializes as an object")
        .remove("record_witness");
    let bytes = serde_json::to_vec(&value).map_err(|error| internal(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.atomic-intent-addition-receipt/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| internal(error.to_string()))
}

fn validate_receipt(receipt: &AtomicIntentAdditionApplicationReceipt) -> Result<(), MachineError> {
    if receipt.schema_version != ATOMIC_INTENT_ADDITION_RECEIPT_SCHEMA_VERSION
        || receipt.requested_assertion_ids.is_empty()
        || receipt.byte_count == 0
        || receipt_witness(receipt)? != receipt.record_witness
    {
        return Err(invalid(
            "invalid atomic intent addition application receipt",
        ));
    }
    let bytes = serde_json::to_vec(receipt).map_err(|error| internal(error.to_string()))?;
    if bytes.len() > ATOMIC_INTENT_ADDITION_MAX_BYTES {
        return Err(invalid(
            "atomic intent addition application receipt exceeds encoded-byte bound",
        ));
    }
    Ok(())
}

fn load_receipts(path: &Path) -> Result<Vec<AtomicIntentAdditionApplicationReceipt>, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(io_error(
                "read atomic intent addition receipts",
                path,
                &error,
            ));
        }
    };
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        invalid(format!(
            "atomic intent addition receipts are not UTF-8: {error}"
        ))
    })?;
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            if line.len() > ATOMIC_INTENT_ADDITION_MAX_ENCODED_PLAN_BYTES {
                return Err(invalid(format!(
                    "{}:{}: atomic intent addition receipt exceeds byte bound",
                    path.display(),
                    index + 1
                )));
            }
            let receipt = serde_json::from_str(line).map_err(|error| {
                invalid(format!(
                    "{}:{}: invalid atomic intent addition receipt: {error}",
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
    receipt: &AtomicIntentAdditionApplicationReceipt,
) -> Result<(), MachineError> {
    if should_simulate_receipt_failure() {
        return Err(internal("simulated atomic intent addition receipt failure"));
    }
    let mut bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(io_error(
                "read atomic intent addition receipts",
                path,
                &error,
            ));
        }
    };
    let mut encoded = serde_json::to_vec(receipt).map_err(|error| internal(error.to_string()))?;
    encoded.push(b'\n');
    append_bytes_checked(
        &mut bytes,
        &encoded,
        "atomic intent addition receipt ledger",
    )?;
    crate::merge::write_file(path, &bytes)
}

fn acquire_receipt_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| {
        io_error(
            "create atomic intent addition receipt directory",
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
                "open atomic intent addition receipt lock",
                &lock_path,
                &error,
            )
        })?;
    file.lock()
        .map_err(|error| io_error("lock atomic intent addition receipts", &lock_path, &error))?;
    Ok(file)
}

fn should_simulate_receipt_failure() -> bool {
    static FAILED_ONCE: AtomicBool = AtomicBool::new(false);
    #[cfg(test)]
    if SIMULATE_RECEIPT_WRITE_FAILURE.replace(false) {
        return true;
    }
    match std::env::var("ELEMENTS_ATOMIC_INTENT_ADDITION_RECEIPT_FAILURE").as_deref() {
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
    let text = std::str::from_utf8(bytes).map_err(|error| invalid(error.to_string()))?;
    text.lines()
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

    #[test]
    fn simulated_write_failures_are_isolated_between_test_threads() {
        SIMULATE_AUTHORITY_WRITE_FAILURE.set(true);
        SIMULATE_RECEIPT_WRITE_FAILURE.set(true);

        let other_thread = std::thread::spawn(|| {
            (
                SIMULATE_AUTHORITY_WRITE_FAILURE.replace(false),
                SIMULATE_RECEIPT_WRITE_FAILURE.replace(false),
            )
        })
        .join()
        .expect("fault-isolation probe must not panic");

        assert_eq!(other_thread, (false, false));
        assert!(SIMULATE_AUTHORITY_WRITE_FAILURE.replace(false));
        assert!(SIMULATE_RECEIPT_WRITE_FAILURE.replace(false));
    }
    use elements_schema::{AssertionLifecycle, ProjectId, V6ProvenanceKind};
    use tempfile::tempdir;

    fn identity(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn proposal(
        id: &str,
        revision: &str,
        target: PlannedAssertionTarget,
    ) -> AtomicIntentAdditionProposal {
        AtomicIntentAdditionProposal {
            assertion_id: identity(id),
            revision_id: identity(revision),
            recorded_at: identity("2026-08-05T02:00:00Z"),
            project_id: ProjectId::new("project:test").unwrap(),
            applicability: serde_json::from_value(serde_json::json!({
                "project_id": "project:test",
                "semantic_plane": "semantic"
            }))
            .unwrap(),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: identity("user:test"),
                authority_witness: None,
            },
            rationale: "test proposal".into(),
            target,
            realization_work_refs: Vec::new(),
        }
    }

    fn node(name: &str) -> PlannedAssertionTarget {
        serde_json::from_value(serde_json::json!({
            "kind": "node",
            "name": name,
            "element_kind": "semantic/package",
            "direct_realization": "permitted"
        }))
        .unwrap()
    }

    fn relationship(source: &str, target: &str) -> PlannedAssertionTarget {
        serde_json::from_value(serde_json::json!({
            "kind": "relationship",
            "source": {"planned_element_id": source},
            "target": {"planned_element_id": target},
            "relationship_type_id": "elements.core/depends_on",
            "strength": "required",
            "match": {"kind": "direct"}
        }))
        .unwrap()
    }

    fn request(proposals: Vec<AtomicIntentAdditionProposal>) -> AtomicIntentAdditionRequest {
        AtomicIntentAdditionRequest {
            schema_version: ATOMIC_INTENT_ADDITION_SCHEMA_VERSION.into(),
            proposals,
            correspondences: Vec::new(),
        }
    }

    #[test]
    fn expert_contract_example_is_a_complete_production_plan_request() {
        let contract = contract(true);
        assert_eq!(
            contract.bounds.maximum_items,
            ATOMIC_INTENT_ADDITION_MAX_ITEMS
        );
        assert_eq!(contract.examples.len(), 1);
        assert!(
            contract.request_schema["properties"]["proposals"]["items"]
                .get("$ref")
                .is_some()
        );
        assert!(
            contract.request_schema["$defs"]["correspondence"]["properties"]["snapshot"]
                .is_object()
        );
        let request: AtomicIntentAdditionRequest =
            serde_json::from_value(contract.examples[0].clone()).unwrap();
        let root = tempdir().unwrap();
        let plan = plan_addition(root.path(), request).unwrap();
        assert_eq!(plan.requested_assertions.len(), 1);
        assert_eq!(
            plan.unmatched_required_assertion_ids,
            vec![identity("plan:new-service")]
        );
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

    #[test]
    fn forward_references_are_order_independent_and_previewed() {
        let root = tempdir().unwrap();
        let first = request(vec![
            proposal(
                "plan:z",
                "assertion-revision:z:1",
                relationship("plan:a", "plan:b"),
            ),
            proposal("plan:b", "assertion-revision:b:1", node("B")),
            proposal("plan:a", "assertion-revision:a:1", node("A")),
        ]);
        let second = request(vec![
            first.proposals[2].clone(),
            first.proposals[0].clone(),
            first.proposals[1].clone(),
        ]);
        let left = plan_addition(root.path(), first).unwrap();
        let right = plan_addition(root.path(), second).unwrap();
        assert_eq!(left.plan_digest, right.plan_digest);
        assert_eq!(left.requested_assertions.len(), 3);
        assert!(left.unmatched_required_assertion_ids.is_empty());
        assert_eq!(
            left.hierarchy[2].referenced_assertion_ids,
            vec!["plan:a", "plan:b"]
        );
    }

    #[test]
    fn unresolved_reference_changes_nothing() {
        let root = tempdir().unwrap();
        let result = plan_addition(
            root.path(),
            request(vec![proposal(
                "plan:z",
                "assertion-revision:z:1",
                relationship("plan:missing", "plan:z"),
            )]),
        );
        assert!(result.is_err());
        assert!(!root.path().join(DEFAULT_V6_AUTHORITY).exists());
    }

    #[test]
    fn apply_and_exact_retry_do_not_duplicate_records() {
        let root = tempdir().unwrap();
        let plan = plan_addition(
            root.path(),
            request(vec![proposal(
                "plan:a",
                "assertion-revision:a:1",
                node("A"),
            )]),
        )
        .unwrap();
        assert_eq!(
            apply_addition(root.path(), &plan).unwrap().status,
            "applied"
        );
        assert_eq!(
            apply_addition(root.path(), &plan).unwrap().status,
            "already_applied"
        );
        let bytes = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();
        assert_eq!(
            bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .count(),
            1
        );
        let receipts =
            load_receipts(&root.path().join(DEFAULT_ATOMIC_INTENT_ADDITION_RECEIPTS)).unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(
            receipts[0].outcome,
            AtomicIntentAdditionApplicationOutcome::Applied
        );
    }

    #[test]
    fn exact_authority_append_recovers_a_missing_receipt() {
        let root = tempdir().unwrap();
        let plan = plan_addition(
            root.path(),
            request(vec![proposal(
                "plan:a",
                "assertion-revision:a:1",
                node("A"),
            )]),
        )
        .unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        crate::merge::write_file(&authority, plan.append_jsonl.as_bytes()).unwrap();

        let recovered = apply_addition(root.path(), &plan).unwrap();
        assert_eq!(recovered.status, "recovered_receipt");
        assert_eq!(
            recovered.receipt.outcome,
            AtomicIntentAdditionApplicationOutcome::RecoveredReceipt
        );
        assert_eq!(
            apply_addition(root.path(), &plan).unwrap().status,
            "already_applied"
        );
        assert_eq!(
            load_receipts(&root.path().join(DEFAULT_ATOMIC_INTENT_ADDITION_RECEIPTS))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn durable_receipt_supports_exact_retry_after_later_valid_append() {
        let root = tempdir().unwrap();
        let first = plan_addition(
            root.path(),
            request(vec![proposal(
                "plan:a",
                "assertion-revision:a:1",
                node("A"),
            )]),
        )
        .unwrap();
        assert_eq!(
            apply_addition(root.path(), &first).unwrap().status,
            "applied"
        );
        let second = plan_addition(
            root.path(),
            request(vec![proposal(
                "plan:b",
                "assertion-revision:b:1",
                node("B"),
            )]),
        )
        .unwrap();
        assert_eq!(
            apply_addition(root.path(), &second).unwrap().status,
            "applied"
        );
        assert_eq!(
            apply_addition(root.path(), &first).unwrap().status,
            "already_applied"
        );
        assert_eq!(
            load_receipts(&root.path().join(DEFAULT_ATOMIC_INTENT_ADDITION_RECEIPTS))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn item_bound_stale_apply_and_partial_history_preserve_atomicity() {
        let root = tempdir().unwrap();
        let oversized = (0..=ATOMIC_INTENT_ADDITION_MAX_ITEMS)
            .map(|index| {
                proposal(
                    &format!("plan:{index}"),
                    &format!("assertion-revision:{index}:1"),
                    node(&format!("Node {index}")),
                )
            })
            .collect();
        assert_eq!(
            plan_addition(root.path(), request(oversized))
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        assert!(!root.path().join(DEFAULT_V6_AUTHORITY).exists());
        let mut oversized_bytes = proposal(
            "plan:oversized",
            "assertion-revision:oversized:1",
            node("Oversized"),
        );
        oversized_bytes.rationale = "x".repeat(ATOMIC_INTENT_ADDITION_MAX_BYTES);
        assert_eq!(
            plan_addition(root.path(), request(vec![oversized_bytes]))
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        assert!(!root.path().join(DEFAULT_V6_AUTHORITY).exists());

        let plan = plan_addition(
            root.path(),
            request(vec![
                proposal("plan:a", "assertion-revision:a:1", node("A")),
                proposal("plan:b", "assertion-revision:b:1", node("B")),
            ]),
        )
        .unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        fs::write(&authority, b"\n").unwrap();
        assert_eq!(
            apply_addition(root.path(), &plan).unwrap_err().kind,
            ErrorKind::StaleState
        );

        let first_line_end = plan.append_jsonl.find('\n').unwrap() + 1;
        fs::write(&authority, &plan.append_jsonl.as_bytes()[..first_line_end]).unwrap();
        let error = apply_addition(root.path(), &plan).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
    }

    #[test]
    fn maximum_item_transaction_is_accepted_and_checked_arithmetic_rejects_overflow() {
        let root = tempdir().unwrap();
        let proposals = (0..ATOMIC_INTENT_ADDITION_MAX_ITEMS)
            .map(|index| {
                proposal(
                    &format!("plan:max:{index}"),
                    &format!("assertion-revision:max:{index}:1"),
                    node(&format!("Node {index}")),
                )
            })
            .collect();
        let plan = plan_addition(root.path(), request(proposals)).unwrap();
        assert_eq!(
            plan.requested_assertions.len(),
            ATOMIC_INTENT_ADDITION_MAX_ITEMS
        );
        assert!(plan.append_jsonl.len() <= ATOMIC_INTENT_ADDITION_MAX_ENCODED_APPEND_BYTES);
        assert_eq!(
            checked_append_size(usize::MAX, 1, 0, "test")
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        assert_eq!(
            checked_append_size(0, usize::MAX, 1, "test")
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn transaction_plans_more_than_eighty_seven_correspondence_effects() {
        const EFFECTS: usize = 88;
        let root = tempdir().unwrap();
        let proposals = (0..EFFECTS)
            .map(|index| {
                proposal(
                    &format!("plan:effect:{index}"),
                    &format!("assertion-revision:effect:{index}:1"),
                    node(&format!("Effect {index}")),
                )
            })
            .collect::<Vec<_>>();
        let preview = plan_addition(root.path(), request(proposals.clone())).unwrap();
        let fixture = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
            .lines()
            .find_map(|line| match decode_v6_record(line).unwrap() {
                V6Record::Correspondence(record) => Some(record),
                _ => None,
            })
            .unwrap();
        let correspondences = preview
            .requested_assertions
            .iter()
            .enumerate()
            .map(|(index, assertion)| {
                let mut record = fixture.clone();
                record.correspondence_id = identity(&format!("correspondence:effect:{index}"));
                record.revision_id = identity(&format!("correspondence-revision:effect:{index}:1"));
                record.planned_assertion_id = assertion.assertion_id.clone();
                record.planned_assertion_revision_id = assertion.id.clone();
                record.planned_assertion_witness = assertion.content_witness.clone();
                record.candidates.clear();
                record.supporting_evidence.clear();
                record.selected_primary_element_id = None;
                record.ambiguous = false;
                record.confidence = None;
                record.input_witnesses = vec![assertion.content_witness.clone()];
                record.applicability = assertion.applicability.clone();
                AtomicIntentCorrespondenceDeclaration { record }
            })
            .collect();
        let plan = plan_addition(
            root.path(),
            AtomicIntentAdditionRequest {
                schema_version: ATOMIC_INTENT_ADDITION_SCHEMA_VERSION.into(),
                proposals,
                correspondences,
            },
        )
        .unwrap();
        assert_eq!(plan.derived_correspondences.len(), EFFECTS);
    }

    #[test]
    fn malformed_authority_and_simulated_writes_preserve_or_recover_bytes() {
        let root = tempdir().unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        let malformed = b"{truncated".to_vec();
        fs::write(&authority, &malformed).unwrap();
        let request_a = request(vec![proposal(
            "plan:a",
            "assertion-revision:a:1",
            node("A"),
        )]);
        assert_eq!(
            plan_addition(root.path(), request_a).unwrap_err().kind,
            ErrorKind::InvalidInput
        );
        assert_eq!(fs::read(&authority).unwrap(), malformed);

        fs::write(&authority, b"").unwrap();
        let plan = plan_addition(
            root.path(),
            request(vec![proposal(
                "plan:a",
                "assertion-revision:a:1",
                node("A"),
            )]),
        )
        .unwrap();
        SIMULATE_AUTHORITY_WRITE_FAILURE.set(true);
        assert_eq!(
            apply_addition(root.path(), &plan).unwrap_err().kind,
            ErrorKind::Internal
        );
        assert_eq!(fs::read(&authority).unwrap(), b"");
        assert!(
            !root
                .path()
                .join(DEFAULT_ATOMIC_INTENT_ADDITION_RECEIPTS)
                .exists()
        );

        SIMULATE_RECEIPT_WRITE_FAILURE.set(true);
        assert_eq!(
            apply_addition(root.path(), &plan).unwrap_err().kind,
            ErrorKind::Internal
        );
        assert_eq!(fs::read(&authority).unwrap(), plan.append_jsonl.as_bytes());
        assert!(
            !root
                .path()
                .join(DEFAULT_ATOMIC_INTENT_ADDITION_RECEIPTS)
                .exists()
        );
        assert_eq!(
            apply_addition(root.path(), &plan).unwrap().status,
            "recovered_receipt"
        );
    }

    #[test]
    fn required_nodes_are_reported_unmatched_without_being_silently_satisfied() {
        let root = tempdir().unwrap();
        let mut item = proposal("plan:a", "assertion-revision:a:1", node("A"));
        item.target = serde_json::from_value(serde_json::json!({
            "kind": "node", "name": "A", "element_kind": "semantic/package",
            "direct_realization": "required"
        }))
        .unwrap();
        let plan = plan_addition(root.path(), request(vec![item])).unwrap();
        assert_eq!(
            plan.unmatched_required_assertion_ids,
            vec![identity("plan:a")]
        );
        assert_eq!(
            plan.requested_assertions[0].lifecycle,
            AssertionLifecycle::Proposed
        );
    }
}
