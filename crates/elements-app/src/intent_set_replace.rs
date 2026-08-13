//! Reviewed replacement of one complete active rooted intent set.
//!
//! A replacement never rewrites the old set. It appends terminal assertion
//! revisions, clears selected correspondence heads, and appends a new root
//! with an optional caller-supplied graph in one transaction-gate plan.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

use elements_core::{
    correspondence::RetainedCorrespondences,
    intent_set::{SEMANTIC_CODEBASE_KIND, analyze_rooted_intent_set},
    planned_assertions::{
        AssertionTransition, RetainedAssertions, ReviewAttribution, RevisionAttribution,
    },
};
use elements_schema::{
    ApplicabilityContext, AssertionLifecycle, AssertionLifecycleDecision,
    AssertionLifecycleDecisionKind, ContentWitness, CorrespondenceCandidateDisposition,
    CorrespondenceRevision, DirectRealization, INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS,
    INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS,
    INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES, IntentSetAssertionEffect,
    IntentSetCorrespondenceEffect, IntentSetEffectOperation, IntentSetTransactionOperation,
    IntentSetTransactionPlan, PlannedArchitectureAssertion, PlannedAssertionTarget,
    V6_PLANNED_ASSERTION_SCHEMA_VERSION, V6Identity, V6Provenance, V6ProvenanceKind, V6Record,
    compute_v6_content_witness, decode_v6_record, validate_v6_records,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::intent_set_transaction_gate::{
    DEFAULT_V6_AUTHORITY, INTENT_SET_TRANSACTION_SCHEMA_VERSION, finalize_plan,
};
use crate::{ErrorKind, MachineError};

pub const INTENT_SET_REPLACE_SCHEMA_VERSION: &str = "elements.intent_set_replace/1.0";

/// Exact inputs for replacing one active rooted intent set.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSetReplaceRequest {
    pub schema_version: String,
    pub root_assertion_id: V6Identity,
    pub root_revision_id: V6Identity,
    pub root_name: V6Identity,
    #[serde(default)]
    pub replacement_assertions: Vec<PlannedArchitectureAssertion>,
    pub applicability: ApplicabilityContext,
    pub actor: V6Identity,
    pub recorded_at: V6Identity,
    pub authority_witness: ContentWitness,
    pub rationale: String,
}

/// Build a complete replacement transaction without changing repository state.
///
/// The old active normative closure must be concrete and complete. Every one
/// of its current assertion heads receives an append-only withdrawn revision;
/// selected correspondence heads receive an append-only cleared revision. The
/// new root and optional replacement assertions are then appended as a single
/// prospective authority transition.
///
/// # Errors
/// Returns an error for malformed input, an invalid or incomplete old rooted
/// set, identity collisions, invalid replacement records, or an oversized
/// transaction.
///
/// # Panics
/// Panics only if a compile-time Elements identity constant is invalid or an
/// internally constructed predecessor disappears.
#[allow(clippy::too_many_lines)]
pub fn plan_replace(
    repository_root: &Path,
    request: &IntentSetReplaceRequest,
) -> Result<IntentSetTransactionPlan, MachineError> {
    validate_request(request)?;
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let source = read_optional(&authority_path)?;
    let authority_records = decode_records(&source, &authority_path)?;
    let observations = read_observations(repository_root)?;
    let mut validation_records = authority_records.clone();
    validation_records.extend(observations.iter().cloned());
    validate_records(&validation_records)?;

    let assertions = authority_records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let retained = RetainedAssertions::try_from_records(assertions.clone())
        .map_err(|error| invalid(error.to_string()))?;
    let report = analyze_rooted_intent_set(&retained, &request.applicability);
    if !report.is_valid()
        || report.lifecycle != elements_core::intent_set::IntentSetLifecycle::Concrete
        || report.applicability != elements_core::intent_set::IntentSetApplicability::Applicable
    {
        return Err(invalid(
            "replacement requires one complete, applicable rooted intent set",
        ));
    }
    let retiring = retained
        .normative(&request.applicability)
        .cloned()
        .collect::<Vec<_>>();
    if retiring.is_empty() || retiring.len() != report.active_assertions.len() {
        return Err(invalid(
            "replacement could not enumerate every active normative assertion",
        ));
    }

    let existing_assertion_ids = assertions
        .iter()
        .map(|record| record.assertion_id.to_string())
        .collect::<BTreeSet<_>>();
    let existing_revision_ids = authority_records
        .iter()
        .filter_map(V6Record::revision_id)
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let replacement_assertions =
        validate_replacement_assertions(request, &existing_assertion_ids, &existing_revision_ids)?;
    if existing_assertion_ids.contains(request.root_assertion_id.as_str())
        || existing_revision_ids.contains(request.root_revision_id.as_str())
        || replacement_assertions
            .iter()
            .any(|record| record.assertion_id == request.root_assertion_id)
        || replacement_assertions
            .iter()
            .any(|record| record.id == request.root_revision_id)
    {
        return Err(invalid("replacement root identity is already retained"));
    }
    if retiring.len() + replacement_assertions.len() + 1
        > INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS
    {
        return Err(invalid("replacement exceeds the assertion-effect bound"));
    }

    let root = accepted_root(request)?;
    let mut prospective_assertions = assertions.clone();
    let mut terminal_assertions = Vec::with_capacity(retiring.len());
    for assertion in &retiring {
        let revision_id = V6Identity::new(format!(
            "{}:replace:{}:revision:{}",
            assertion.assertion_id,
            request.root_assertion_id,
            assertion.revision + 1
        ))
        .map_err(|error| invalid(format!("replacement revision identity: {error}")))?;
        if existing_revision_ids.contains(revision_id.as_str()) {
            return Err(invalid(
                "replacement terminal revision identity is retained",
            ));
        }
        let terminal = retained
            .preview_transition(
                assertion.assertion_id.as_str(),
                RevisionAttribution {
                    revision_id,
                    recorded_at: request.recorded_at.clone(),
                    provenance: replacement_provenance(request),
                },
                AssertionTransition::Withdraw(ReviewAttribution {
                    actor: request.actor.clone(),
                    authority_witness: request.authority_witness.clone(),
                    rationale: V6Identity::new(request.rationale.clone())
                        .map_err(|error| invalid(format!("replacement rationale: {error}")))?,
                }),
            )
            .map_err(|error| invalid(error.to_string()))?;
        prospective_assertions.push(terminal.clone());
        terminal_assertions.push(terminal);
    }
    prospective_assertions.push(root.clone());
    prospective_assertions.extend(replacement_assertions.iter().cloned());
    let prospective_retained = RetainedAssertions::try_from_records(prospective_assertions.clone())
        .map_err(|error| invalid(error.to_string()))?;
    let prospective_report =
        analyze_rooted_intent_set(&prospective_retained, &request.applicability);
    if !prospective_report.is_valid() {
        return Err(invalid(
            "replacement graph does not produce a valid rooted active set",
        ));
    }

    let terminal_by_assertion = terminal_assertions
        .iter()
        .map(|record| (record.assertion_id.to_string(), record))
        .collect::<BTreeMap<_, _>>();
    let current_correspondences = current_correspondences(&authority_records);
    let mut cleared_correspondences = Vec::new();
    for correspondence in current_correspondences.values() {
        if correspondence.selected_primary_element_id.is_none()
            || !terminal_by_assertion.contains_key(correspondence.planned_assertion_id.as_str())
        {
            continue;
        }
        let Some(terminal) =
            terminal_by_assertion.get(correspondence.planned_assertion_id.as_str())
        else {
            return Err(invalid(
                "selected correspondence lacks a retiring assertion",
            ));
        };
        let mut next = correspondence.clone();
        next.revision = next
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("correspondence revision cannot be incremented"))?;
        next.revision_id = V6Identity::new(format!(
            "{}:replace:{}:revision:{}",
            correspondence.correspondence_id, request.root_assertion_id, next.revision
        ))
        .map_err(|error| invalid(format!("replacement correspondence identity: {error}")))?;
        if existing_revision_ids.contains(next.revision_id.as_str()) {
            return Err(invalid(
                "replacement correspondence revision identity is retained",
            ));
        }
        let selected = next.selected_primary_element_id.take();
        if let Some(selected) = selected {
            for candidate in &mut next.candidates {
                if candidate.observed_element_id == selected {
                    candidate.disposition = CorrespondenceCandidateDisposition::Stale;
                    candidate.rationale = V6Identity::new(format!(
                        "derived:replacement:{}",
                        request.root_assertion_id
                    ))
                    .map_err(|error| invalid(format!("clear rationale: {error}")))?;
                }
            }
        }
        next.planned_assertion_revision_id = terminal.id.clone();
        next.planned_assertion_witness = terminal.content_witness.clone();
        // A terminal clear deliberately ends any replacement lineage. A
        // supersession anchor promises that its selected Element identity is
        // retained, which is incompatible with releasing that selection.
        next.supersedes = None;
        next.ambiguous = false;
        next.confidence = None;
        next.recorded_at = request.recorded_at.clone();
        next.provenance = replacement_provenance(request);
        next.content_witness = zero_witness();
        next.content_witness = compute_v6_content_witness(&V6Record::Correspondence(next.clone()))
            .map_err(|error| invalid(format!("compute correspondence witness: {error}")))?;
        cleared_correspondences.push(next);
    }
    cleared_correspondences.sort_by(|left, right| {
        left.correspondence_id
            .cmp(&right.correspondence_id)
            .then(left.revision.cmp(&right.revision))
    });
    if cleared_correspondences.len() > INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS {
        return Err(invalid(
            "replacement exceeds the correspondence-effect bound",
        ));
    }

    let append_records = terminal_assertions
        .iter()
        .cloned()
        .map(V6Record::PlannedAssertion)
        .chain(std::iter::once(V6Record::PlannedAssertion(root.clone())))
        .chain(
            replacement_assertions
                .iter()
                .cloned()
                .map(V6Record::PlannedAssertion),
        )
        .chain(
            cleared_correspondences
                .iter()
                .cloned()
                .map(V6Record::Correspondence),
        )
        .collect::<Vec<_>>();
    let append_jsonl = canonical_append(&append_records)?;

    let mut assertion_effects = terminal_assertions
        .iter()
        .map(|record| IntentSetAssertionEffect {
            operation: IntentSetEffectOperation::Retire,
            assertion_id: record.assertion_id.clone(),
            previous_revision_id: Some(
                retiring
                    .iter()
                    .find(|previous| previous.assertion_id == record.assertion_id)
                    .expect("terminal assertion has predecessor")
                    .id
                    .clone(),
            ),
            previous_content_witness: Some(
                retiring
                    .iter()
                    .find(|previous| previous.assertion_id == record.assertion_id)
                    .expect("terminal assertion has predecessor")
                    .content_witness
                    .clone(),
            ),
            revision_id: record.id.clone(),
            revision_content_witness: record.content_witness.clone(),
        })
        .collect::<Vec<_>>();
    assertion_effects.push(IntentSetAssertionEffect {
        operation: IntentSetEffectOperation::Append,
        assertion_id: root.assertion_id.clone(),
        previous_revision_id: None,
        previous_content_witness: None,
        revision_id: root.id.clone(),
        revision_content_witness: root.content_witness.clone(),
    });
    assertion_effects.extend(replacement_assertions.iter().map(|record| {
        IntentSetAssertionEffect {
            operation: IntentSetEffectOperation::Append,
            assertion_id: record.assertion_id.clone(),
            previous_revision_id: None,
            previous_content_witness: None,
            revision_id: record.id.clone(),
            revision_content_witness: record.content_witness.clone(),
        }
    }));
    let correspondence_effects = cleared_correspondences
        .iter()
        .map(|record| {
            let predecessor = current_correspondences
                .get(record.correspondence_id.as_str())
                .expect("cleared correspondence has predecessor");
            IntentSetCorrespondenceEffect {
                operation: IntentSetEffectOperation::Clear,
                correspondence_id: record.correspondence_id.clone(),
                planned_assertion_id: record.planned_assertion_id.clone(),
                previous_revision_id: Some(predecessor.revision_id.clone()),
                previous_content_witness: Some(predecessor.content_witness.clone()),
                revision_id: record.revision_id.clone(),
                revision_content_witness: record.content_witness.clone(),
            }
        })
        .collect::<Vec<_>>();
    let affected_revision_ids = assertion_effects
        .iter()
        .map(|effect| effect.revision_id.clone())
        .chain(
            correspondence_effects
                .iter()
                .map(|effect| effect.revision_id.clone()),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    finalize_plan(IntentSetTransactionPlan {
        schema_version: INTENT_SET_TRANSACTION_SCHEMA_VERSION.into(),
        operation: IntentSetTransactionOperation::Replace,
        source_content_witness: bytes_witness(&source),
        basis_source_content_witness: None,
        plan_digest: zero_witness(),
        assertion_effects,
        correspondence_effects,
        affected_revision_ids,
        append_jsonl,
        basis_append_jsonl: String::new(),
    })
}

fn validate_request(request: &IntentSetReplaceRequest) -> Result<(), MachineError> {
    if request.schema_version != INTENT_SET_REPLACE_SCHEMA_VERSION {
        return Err(invalid("unsupported intent-set replace request schema"));
    }
    if request.rationale.trim().is_empty() || request.rationale.len() > 4096 {
        return Err(invalid("replacement rationale is blank or oversized"));
    }
    V6Identity::new(request.rationale.clone())
        .map_err(|error| invalid(format!("replacement rationale identity: {error}")))?;
    let encoded = serde_json::to_vec(request)
        .map_err(|error| invalid(format!("encode replacement request: {error}")))?;
    if encoded.len() > INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES {
        return Err(invalid("replacement request exceeds encoded plan bound"));
    }
    Ok(())
}

fn validate_replacement_assertions(
    request: &IntentSetReplaceRequest,
    existing_assertion_ids: &BTreeSet<String>,
    existing_revision_ids: &BTreeSet<String>,
) -> Result<Vec<PlannedArchitectureAssertion>, MachineError> {
    let mut assertions = request.replacement_assertions.clone();
    assertions.sort_by(|left, right| {
        left.assertion_id
            .cmp(&right.assertion_id)
            .then(left.id.cmp(&right.id))
    });
    let mut assertion_ids = BTreeSet::new();
    let mut revision_ids = BTreeSet::new();
    for assertion in &assertions {
        let record = V6Record::PlannedAssertion(assertion.clone());
        if let Some(issue) = record.validate().issues.first() {
            return Err(invalid(format!(
                "replacement assertion {} {}: {}",
                issue.record_id, issue.field, issue.message
            )));
        }
        let computed_witness = compute_v6_content_witness(&record).map_err(|error| {
            invalid(format!(
                "compute replacement assertion {} witness: {error}",
                assertion.id
            ))
        })?;
        if assertion.content_witness != computed_witness {
            return Err(invalid(format!(
                "replacement assertion {} content witness does not match canonical content",
                assertion.id
            )));
        }
        if assertion.revision != 1
            || !assertion_ids.insert(assertion.assertion_id.to_string())
            || existing_assertion_ids.contains(assertion.assertion_id.as_str())
            || !revision_ids.insert(assertion.id.to_string())
            || existing_revision_ids.contains(assertion.id.as_str())
        {
            return Err(invalid(
                "replacement assertions must be new, unique initial revisions",
            ));
        }
        if assertion.project_id != request.applicability.project_id
            || assertion.applicability != request.applicability
        {
            return Err(invalid(
                "replacement assertion applicability must match the replacement context",
            ));
        }
        if matches!(
            &assertion.target,
            PlannedAssertionTarget::Node { element_kind, .. }
                if element_kind.as_str() == SEMANTIC_CODEBASE_KIND
        ) {
            return Err(invalid(
                "replacement graph must not introduce a second semantic/codebase root",
            ));
        }
        if !matches!(
            assertion.lifecycle,
            AssertionLifecycle::Proposed | AssertionLifecycle::Accepted
        ) {
            return Err(invalid(
                "replacement assertions must be proposed or accepted",
            ));
        }
    }
    Ok(assertions)
}

fn accepted_root(
    request: &IntentSetReplaceRequest,
) -> Result<PlannedArchitectureAssertion, MachineError> {
    let mut root = PlannedArchitectureAssertion {
        schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
        record_type: "planned_architecture_assertion".into(),
        id: request.root_revision_id.clone(),
        assertion_id: request.root_assertion_id.clone(),
        revision: 1,
        content_witness: zero_witness(),
        recorded_at: request.recorded_at.clone(),
        project_id: request.applicability.project_id.clone(),
        lifecycle: AssertionLifecycle::Accepted,
        applicability: request.applicability.clone(),
        provenance: replacement_provenance(request),
        rationale: request.rationale.clone(),
        target: PlannedAssertionTarget::Node {
            name: request.root_name.clone(),
            description: Some("replacement semantic/codebase root".into()),
            element_kind: V6Identity::new(SEMANTIC_CODEBASE_KIND).expect("static kind"),
            direct_realization: DirectRealization::Required,
        },
        realization_work_refs: Vec::new(),
        lifecycle_decision: Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor: request.actor.clone(),
            authority_witness: request.authority_witness.clone(),
            decided_at: request.recorded_at.clone(),
            rationale: V6Identity::new(request.rationale.clone())
                .map_err(|error| invalid(format!("replacement rationale: {error}")))?,
            replacement_assertion_id: None,
        }),
    };
    root.content_witness = compute_v6_content_witness(&V6Record::PlannedAssertion(root.clone()))
        .map_err(|error| invalid(format!("compute root witness: {error}")))?;
    if let Some(issue) = V6Record::PlannedAssertion(root.clone())
        .validate()
        .issues
        .first()
    {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    Ok(root)
}

fn replacement_provenance(request: &IntentSetReplaceRequest) -> V6Provenance {
    V6Provenance {
        kind: V6ProvenanceKind::Imported,
        actor: request.actor.clone(),
        authority_witness: Some(request.authority_witness.clone()),
    }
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

fn canonical_append(records: &[V6Record]) -> Result<String, MachineError> {
    let mut bytes = Vec::new();
    for record in records {
        serde_json::to_writer(&mut bytes, record)
            .map_err(|error| invalid(format!("encode replacement append: {error}")))?;
        bytes.push(b'\n');
    }
    String::from_utf8(bytes).map_err(|error| invalid(format!("replacement append UTF-8: {error}")))
}

fn read_optional(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(crate::io_machine_error(
            "read intent-set authority",
            path,
            &error,
        )),
    }
}

fn read_observations(repository_root: &Path) -> Result<Vec<V6Record>, MachineError> {
    let path = repository_root.join(".elements/elements.observations.jsonl");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    decode_records(
        &fs::read(&path).map_err(|error| {
            crate::io_machine_error("read intent-set observations", &path, &error)
        })?,
        &path,
    )
}

fn decode_records(bytes: &[u8], path: &Path) -> Result<Vec<V6Record>, MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("{} is not UTF-8: {error}", path.display())))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            decode_v6_record(line)
                .map_err(|error| invalid(format!("decode {}: {error}", path.display())))
        })
        .collect()
}

fn validate_records(records: &[V6Record]) -> Result<(), MachineError> {
    if let Some(issue) = validate_v6_records(records).issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    RetainedCorrespondences::try_from_records(records.to_vec())
        .map_err(|error| invalid(error.to_string()))?;
    Ok(())
}

fn bytes_witness(bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).expect("sha256 witness")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness")
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, path::Path};

    use elements_core::intent_set::{IntentSetLifecycle, analyze_rooted_intent_set};
    use elements_schema::{
        AssertionEndpoint, CorrespondenceCandidate, CorrespondenceCandidateDisposition,
        CorrespondenceMechanism, ProjectId, RelationshipTypeId,
    };
    use tempfile::TempDir;

    const PLANE: &str = "semantic:rust";

    fn context() -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:replace",
            "semantic_plane": PLANE
        }))
        .unwrap()
    }

    fn witness(character: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", character.to_string().repeat(64))).unwrap()
    }

    fn provenance(actor: &str) -> V6Provenance {
        V6Provenance {
            kind: V6ProvenanceKind::Declared,
            actor: V6Identity::new(actor).unwrap(),
            authority_witness: None,
        }
    }

    fn accepted_initial(
        assertion_id: &str,
        revision_id: &str,
        target: PlannedAssertionTarget,
    ) -> PlannedArchitectureAssertion {
        let mut record = PlannedArchitectureAssertion {
            schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
            record_type: "planned_architecture_assertion".into(),
            id: V6Identity::new(revision_id).unwrap(),
            assertion_id: V6Identity::new(assertion_id).unwrap(),
            revision: 1,
            content_witness: zero_witness(),
            recorded_at: V6Identity::new("2026-08-12T00:00:00Z").unwrap(),
            project_id: ProjectId::new("project:replace").unwrap(),
            lifecycle: AssertionLifecycle::Accepted,
            applicability: context(),
            provenance: provenance("actor:legacy"),
            rationale: "accepted assertion".into(),
            target,
            realization_work_refs: Vec::new(),
            lifecycle_decision: Some(AssertionLifecycleDecision {
                kind: AssertionLifecycleDecisionKind::Acceptance,
                actor: V6Identity::new("actor:legacy-reviewer").unwrap(),
                authority_witness: witness('a'),
                decided_at: V6Identity::new("2026-08-12T00:00:01Z").unwrap(),
                rationale: V6Identity::new("accepted assertion").unwrap(),
                replacement_assertion_id: None,
            }),
        };
        record.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(record.clone())).unwrap();
        record
    }

    fn node(assertion_id: &str, revision_id: &str, kind: &str) -> PlannedArchitectureAssertion {
        accepted_initial(
            assertion_id,
            revision_id,
            PlannedAssertionTarget::Node {
                name: V6Identity::new(assertion_id).unwrap(),
                description: None,
                element_kind: V6Identity::new(kind).unwrap(),
                direct_realization: DirectRealization::Unasserted,
            },
        )
    }

    fn placement(
        assertion_id: &str,
        revision_id: &str,
        parent: &str,
        child: &str,
    ) -> PlannedArchitectureAssertion {
        accepted_initial(
            assertion_id,
            revision_id,
            PlannedAssertionTarget::Placement {
                ancestor: AssertionEndpoint::PlannedElement(
                    elements_schema::PlannedElementEndpoint {
                        planned_element_id: V6Identity::new(parent).unwrap(),
                    },
                ),
                descendant: AssertionEndpoint::PlannedElement(
                    elements_schema::PlannedElementEndpoint {
                        planned_element_id: V6Identity::new(child).unwrap(),
                    },
                ),
                match_semantics: elements_schema::PlacementMatch::Direct,
                composition_type_ids: vec![
                    RelationshipTypeId::new("elements.core/semantic_member_of").unwrap(),
                ],
                composition_family_id: None,
                allowed_intermediate_kinds: Vec::new(),
                prohibited_intermediate_kinds: Vec::new(),
            },
        )
    }

    fn old_set() -> Vec<V6Record> {
        vec![
            V6Record::PlannedAssertion(node(
                "plan:old-root",
                "revision:old-root:1",
                SEMANTIC_CODEBASE_KIND,
            )),
            V6Record::PlannedAssertion(node(
                "plan:old-node",
                "revision:old-node:1",
                "semantic:package",
            )),
            V6Record::PlannedAssertion(placement(
                "place:old-node",
                "revision:place:old-node:1",
                "plan:old-root",
                "plan:old-node",
            )),
        ]
    }

    fn large_old_set(count: usize) -> Vec<V6Record> {
        let mut records = vec![V6Record::PlannedAssertion(node(
            "plan:old-root",
            "revision:old-root:1",
            SEMANTIC_CODEBASE_KIND,
        ))];
        for index in 0..count {
            let node_id = format!("plan:old-node:{index}");
            records.push(V6Record::PlannedAssertion(node(
                &node_id,
                &format!("revision:old-node:{index}:1"),
                "semantic:package",
            )));
            records.push(V6Record::PlannedAssertion(placement(
                &format!("place:old-node:{index}"),
                &format!("revision:place:old-node:{index}:1"),
                "plan:old-root",
                &node_id,
            )));
        }
        records
    }

    fn request() -> IntentSetReplaceRequest {
        IntentSetReplaceRequest {
            schema_version: INTENT_SET_REPLACE_SCHEMA_VERSION.into(),
            root_assertion_id: V6Identity::new("plan:new-root").unwrap(),
            root_revision_id: V6Identity::new("revision:new-root:1").unwrap(),
            root_name: V6Identity::new("Replacement").unwrap(),
            replacement_assertions: Vec::new(),
            applicability: context(),
            actor: V6Identity::new("actor:replacement").unwrap(),
            recorded_at: V6Identity::new("2026-08-12T01:00:00Z").unwrap(),
            authority_witness: witness('b'),
            rationale: "reviewed replacement of the active rooted intent set".into(),
        }
    }

    fn write_records(root: &TempDir, records: &[V6Record]) {
        let path = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, canonical_append(records).unwrap()).unwrap();
    }

    fn read_records(root: &Path) -> Vec<V6Record> {
        let path = root.join(DEFAULT_V6_AUTHORITY);
        decode_records(&fs::read(&path).unwrap(), &path).unwrap()
    }

    fn apply(root: &Path, plan: &IntentSetTransactionPlan) {
        crate::intent_set_transaction_gate::retain_plan(root, plan).unwrap();
        crate::intent_set_transaction_gate::record_decision(
            root,
            plan,
            crate::intent_set_transaction_gate::IntentSetDecisionInput {
                decision: elements_schema::IntentSetDecisionDisposition::Accept,
                actor: V6Identity::new("actor:replacement-reviewer").unwrap(),
                reason: "accept complete replacement effect manifest".into(),
                decided_at: V6Identity::new("2026-08-12T01:01:00Z").unwrap(),
            },
        )
        .unwrap();
        crate::intent_set_transaction_gate::apply_approved(
            root,
            plan,
            &crate::intent_set_transaction_gate::IntentSetApplyInput {
                actor: V6Identity::new("actor:replacement-reviewer").unwrap(),
                applied_at: V6Identity::new("2026-08-12T01:02:00Z").unwrap(),
            },
        )
        .unwrap();
    }

    #[test]
    fn root_only_restart_retires_old_set_and_preserves_history() {
        let root = tempfile::tempdir().unwrap();
        write_records(&root, &old_set());
        let before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();
        let plan = plan_replace(root.path(), &request()).unwrap();
        assert_eq!(plan.operation, IntentSetTransactionOperation::Replace);
        assert_eq!(plan.assertion_effects.len(), 4);
        assert!(plan.correspondence_effects.is_empty());
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            before
        );
        apply(root.path(), &plan);

        let assertions = read_records(root.path())
            .into_iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        let retained = RetainedAssertions::try_from_records(assertions).unwrap();
        let report = analyze_rooted_intent_set(&retained, &context());
        assert_eq!(report.lifecycle, IntentSetLifecycle::Concrete);
        assert_eq!(report.roots, vec!["plan:new-root"]);
        assert!(report.is_valid());
        assert_eq!(retained.history("plan:old-root").len(), 2);
        assert_eq!(
            retained.current("plan:old-root").unwrap().lifecycle,
            AssertionLifecycle::Withdrawn
        );
    }

    #[test]
    fn populated_replacement_validates_new_rooted_graph() {
        let root = tempfile::tempdir().unwrap();
        write_records(&root, &old_set());
        let mut replacement = request();
        replacement.replacement_assertions = vec![
            node("plan:new-node", "revision:new-node:1", "semantic:package"),
            placement(
                "place:new-node",
                "revision:place:new-node:1",
                "plan:new-root",
                "plan:new-node",
            ),
        ];
        let plan = plan_replace(root.path(), &replacement).unwrap();
        assert_eq!(plan.assertion_effects.len(), 6);
        apply(root.path(), &plan);
        let assertions = read_records(root.path())
            .into_iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        let retained = RetainedAssertions::try_from_records(assertions).unwrap();
        let report = analyze_rooted_intent_set(&retained, &context());
        assert!(report.is_valid());
        assert_eq!(report.roots, vec!["plan:new-root"]);
        assert!(report.node_closure.contains(&"plan:new-node".to_owned()));
        assert!(!report.node_closure.contains(&"plan:old-node".to_owned()));
    }

    #[test]
    fn replacement_rejects_tampered_assertion_witness_during_planning() {
        let root = tempfile::tempdir().unwrap();
        write_records(&root, &old_set());
        let mut replacement = request();
        let mut replacement_node = node("plan:new-node", "revision:new-node:1", "semantic:package");
        replacement_node.content_witness = witness('f');
        replacement.replacement_assertions = vec![replacement_node];

        let error = plan_replace(root.path(), &replacement).unwrap_err();

        assert!(error.message.contains("content_witness"));
    }

    #[test]
    fn replacement_rejects_malformed_assertion_during_planning() {
        let root = tempfile::tempdir().unwrap();
        write_records(&root, &old_set());
        let mut replacement = request();
        let mut replacement_node = node("plan:new-node", "revision:new-node:1", "semantic:package");
        replacement_node.schema_version = "elements.planned-assertion/unsupported".into();
        replacement_node.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(replacement_node.clone()))
                .unwrap();
        replacement.replacement_assertions = vec![replacement_node];

        let error = plan_replace(root.path(), &replacement).unwrap_err();

        assert!(error.message.contains("schema_version"));
    }

    #[test]
    fn selected_correspondence_is_cleared_and_its_history_remains_queryable() {
        let root = tempfile::tempdir().unwrap();
        let mut records = large_old_set(65);
        let fixture = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
            .lines()
            .filter_map(|line| decode_v6_record(line).ok())
            .collect::<Vec<_>>();
        let mut observed = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        observed.applicability = context();
        observed.content_witness = zero_witness();
        observed.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(observed.clone())).unwrap();
        let correspondence = fixture
            .iter()
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        let old_nodes = records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if matches!(value.target, PlannedAssertionTarget::Node { .. })
                        && value.assertion_id.as_str() != "plan:old-root" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        for (index, old_node) in old_nodes.iter().enumerate() {
            let mut current = correspondence.clone();
            current.correspondence_id =
                V6Identity::new(format!("correspondence:old-node:{index}")).unwrap();
            current.revision_id =
                V6Identity::new(format!("revision:correspondence:old-node:{index}:1")).unwrap();
            current.planned_assertion_id = old_node.assertion_id.clone();
            current.planned_assertion_revision_id = old_node.id.clone();
            current.planned_assertion_witness = old_node.content_witness.clone();
            current.semantic_plane = V6Identity::new(PLANE).unwrap();
            current.applicability = context();
            current.snapshot = observed.snapshot.clone();
            current.candidates = vec![CorrespondenceCandidate {
                observed_element_id: observed.id.clone(),
                observed_state_witness: observed.content_witness.clone(),
                disposition: CorrespondenceCandidateDisposition::Compatible,
                confidence: 1.0,
                rationale: V6Identity::new("reviewed selected counterpart").unwrap(),
            }];
            current.selected_primary_element_id = Some(observed.id.clone());
            current.ambiguous = false;
            current.confidence = Some(1.0);
            current.mechanism = CorrespondenceMechanism::Migration;
            current.mechanism_evidence = V6Identity::new("migration:legacy").unwrap();
            current.input_witnesses = vec![old_node.content_witness.clone()];
            current.supersedes = None;
            current.content_witness = zero_witness();
            current.content_witness =
                compute_v6_content_witness(&V6Record::Correspondence(current.clone())).unwrap();
            records.push(V6Record::Correspondence(current.clone()));
            if index == 0 {
                let mut selected_successor = current.clone();
                selected_successor.revision = 2;
                selected_successor.revision_id =
                    V6Identity::new("revision:correspondence:old-node:0:2").unwrap();
                selected_successor.supersedes =
                    Some(elements_schema::CorrespondenceSupersessionAnchor {
                        predecessor_correspondence_id: current.correspondence_id.clone(),
                        predecessor_revision_id: current.revision_id.clone(),
                        predecessor_content_witness: current.content_witness.clone(),
                        predecessor_selected_primary_element_id: observed.id.clone(),
                        predecessor_observed_state_witness: observed.content_witness.clone(),
                        predecessor_snapshot: current.snapshot.clone(),
                    });
                selected_successor.content_witness = zero_witness();
                selected_successor.content_witness = compute_v6_content_witness(
                    &V6Record::Correspondence(selected_successor.clone()),
                )
                .unwrap();
                records.push(V6Record::Correspondence(selected_successor));
            }
        }
        write_records(&root, &records);
        let observation_path = root.path().join(".elements/elements.observations.jsonl");
        fs::write(
            &observation_path,
            serde_json::to_string(&V6Record::ObservedElement(observed)).unwrap() + "\n",
        )
        .unwrap();

        let plan = plan_replace(root.path(), &request()).unwrap();
        assert_eq!(plan.correspondence_effects.len(), 65);
        apply(root.path(), &plan);
        let records = read_records(root.path());
        let retained = RetainedCorrespondences::try_from_records({
            let mut all = records.clone();
            all.push(
                decode_records(&fs::read(&observation_path).unwrap(), &observation_path)
                    .unwrap()
                    .remove(0),
            );
            all
        })
        .unwrap();
        let history = retained.history("correspondence:old-node:0");
        assert_eq!(history.len(), 3);
        assert!(history[0].selected_primary_element_id.is_some());
        assert!(history[1].supersedes.is_some());
        assert!(history[2].selected_primary_element_id.is_none());
        assert!(history[2].supersedes.is_none());
    }

    #[test]
    fn stale_source_rejects_before_decision_or_authority_write() {
        let root = tempfile::tempdir().unwrap();
        write_records(&root, &old_set());
        let plan = plan_replace(root.path(), &request()).unwrap();
        crate::intent_set_transaction_gate::retain_plan(root.path(), &plan).unwrap();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        let before = fs::read(&authority).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&authority)
            .unwrap()
            .write_all(b"\n")
            .unwrap();
        let result = crate::intent_set_transaction_gate::record_decision(
            root.path(),
            &plan,
            crate::intent_set_transaction_gate::IntentSetDecisionInput {
                decision: elements_schema::IntentSetDecisionDisposition::Accept,
                actor: V6Identity::new("actor:replacement-reviewer").unwrap(),
                reason: "stale decision".into(),
                decided_at: V6Identity::new("2026-08-12T01:01:00Z").unwrap(),
            },
        );
        assert!(result.is_err());
        assert_ne!(fs::read(authority).unwrap(), before);
    }
}
