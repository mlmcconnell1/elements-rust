//! Translation of a proposed as-built baseline into one reviewed v6 bootstrap transaction.

use std::{collections::BTreeMap, fs, path::Path};

use elements_core::planned_assertions::RetainedAssertions;
use elements_schema::{
    AssertionBasisRecord, AssertionLifecycle, AssertionLifecycleDecision,
    AssertionLifecycleDecisionKind, ContentWitness, IntentSetAssertionEffect,
    IntentSetEffectOperation, IntentSetTransactionOperation, IntentSetTransactionPlan, V6Identity,
    V6Record, compute_assertion_basis_witness, compute_v6_content_witness,
    current_correspondence_revision_ids, decode_v6_record,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    as_built_baseline::AsBuiltBaselinePlan,
    assertion_basis_store::DEFAULT_ASSERTION_BASIS_STORE,
    intent_set_transaction_gate::{
        DEFAULT_V6_AUTHORITY, INTENT_SET_TRANSACTION_SCHEMA_VERSION, finalize_plan,
    },
};

pub const AS_BUILT_BOOTSTRAP_PLAN_SCHEMA_VERSION: &str = "elements.as-built-bootstrap-plan/1.0";

/// Review attribution fixed into the accepted assertion revisions before the
/// normal intent-set transaction is retained.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AsBuiltBootstrapAttribution {
    pub actor: V6Identity,
    pub authority_witness: ContentWitness,
    pub decided_at: V6Identity,
    pub rationale: V6Identity,
}

/// Inputs for a fully repository-derived bootstrap package. Keeping the
/// baseline request here makes the CLI and session operation self-contained:
/// callers cannot substitute an unverified serialized baseline proposal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AsBuiltBootstrapRequest {
    pub baseline: crate::as_built_baseline::AsBuiltBaselineRequest,
    pub attribution: AsBuiltBootstrapAttribution,
}

/// Complete no-write bootstrap package. The basis records are deliberately
/// retained beside the v6 transaction rather than being folded into v6 bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AsBuiltBootstrapPlan {
    pub schema_version: &'static str,
    pub record_type: &'static str,
    pub baseline_plan_digest: ContentWitness,
    pub v6_transaction: IntentSetTransactionPlan,
    pub basis_source_content_witness: ContentWitness,
    pub basis_records: Vec<AssertionBasisRecord>,
    pub bootstrap_digest: ContentWitness,
}

/// Derive a current baseline and translate it immediately into its exact
/// reviewed bootstrap package without writing either authority.
///
/// # Errors
///
/// Returns an error when observations, request metadata, or either bootstrap
/// authority cannot support one complete current package.
pub fn plan_as_built_bootstrap_request(
    repository_root: &Path,
    request: &AsBuiltBootstrapRequest,
) -> Result<AsBuiltBootstrapPlan, MachineError> {
    let baseline =
        crate::as_built_baseline::plan_as_built_baseline(repository_root, &request.baseline)?;
    plan_as_built_bootstrap(repository_root, &baseline, &request.attribution)
}

/// Builds the exact accepted v6 append and matching immutable basis records.
/// It writes neither the v6 authority nor the basis authority.
///
/// # Errors
///
/// Returns an error for malformed authorities, current accepted intent,
/// altered baseline records, and any invalid accepted assertion or basis
/// conversion. Terminal retained history and its matching basis records remain
/// part of the append-only authorities and are valid bootstrap predecessors.
pub fn plan_as_built_bootstrap(
    repository_root: &Path,
    baseline: &AsBuiltBaselinePlan,
    attribution: &AsBuiltBootstrapAttribution,
) -> Result<AsBuiltBootstrapPlan, MachineError> {
    let authority = repository_root.join(DEFAULT_V6_AUTHORITY);
    let source = read_optional(&authority)?;
    let existing = decode_records(&source, &authority)?;
    let basis_path = repository_root.join(DEFAULT_ASSERTION_BASIS_STORE);
    let basis_source = read_optional(&basis_path)?;
    let retained_bases = crate::assertion_basis_store::load_assertion_bases(repository_root)?;
    validate_baseline_completeness(baseline)?;
    let selection = select_uncovered_assertions(&existing, &retained_bases, baseline)?;
    if selection.additions.is_empty()
        && selection.attachments.is_empty()
        && selection.root_successor.is_none()
    {
        return Err(invalid("as-built addition has no uncovered assertions"));
    }
    let SelectedAssertions {
        additions,
        attachments: selected_attachments,
        superseded_root,
        root_successor: selected_successor,
    } = selection;
    let mut accepted =
        Vec::with_capacity(additions.len() + usize::from(selected_successor.is_some()));
    let mut bases = Vec::with_capacity(accepted.capacity() + selected_attachments.len());
    for (proposal, basis) in additions {
        if proposal.lifecycle != AssertionLifecycle::Proposed
            || basis.assertion_id != proposal.assertion_id
            || basis.assertion_revision_id != proposal.id
        {
            return Err(invalid("baseline proposal and basis records do not align"));
        }
        let mut assertion = proposal.clone();
        assertion.lifecycle = AssertionLifecycle::Accepted;
        assertion.lifecycle_decision = Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor: attribution.actor.clone(),
            authority_witness: attribution.authority_witness.clone(),
            decided_at: attribution.decided_at.clone(),
            rationale: attribution.rationale.clone(),
            replacement_assertion_id: None,
        });
        assertion.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone()))
                .map_err(|error| invalid(error.to_string()))?;
        let mut accepted_basis = basis.clone();
        accepted_basis.assertion_revision_id = assertion.id.clone();
        accepted_basis.assertion_id = assertion.assertion_id.clone();
        accepted_basis.content_witness =
            compute_assertion_basis_witness(&accepted_basis).map_err(invalid)?;
        accepted.push(assertion);
        bases.push(accepted_basis);
    }
    let root_successor = selected_successor
        .map(|(proposal, basis, current)| {
            accept_root_successor(proposal, basis, &current, baseline, attribution)
        })
        .transpose()?;
    if let Some((assertion, basis, _)) = &root_successor {
        accepted.push(assertion.clone());
        bases.push(basis.clone());
    }
    let attachments = selected_attachments
        .into_iter()
        .map(|(proposal, basis, current)| {
            let mut accepted_basis = basis.clone();
            accepted_basis.assertion_revision_id = current.id.clone();
            accepted_basis.assertion_id = current.assertion_id.clone();
            accepted_basis.content_witness =
                compute_assertion_basis_witness(&accepted_basis).map_err(invalid)?;
            Ok((proposal, current, accepted_basis))
        })
        .collect::<Result<Vec<_>, MachineError>>()?;
    let superseded = superseded_root
        .as_ref()
        .map(|current| supersede_clean_root(current, baseline, attribution))
        .transpose()?;
    let append_records = superseded
        .iter()
        .cloned()
        .chain(accepted.iter().cloned())
        .collect::<Vec<_>>();
    let append_jsonl = canonical_append(&append_records)?;
    let transaction = finalize_plan(IntentSetTransactionPlan {
        schema_version: INTENT_SET_TRANSACTION_SCHEMA_VERSION.into(),
        operation: if existing.iter().any(|record| matches!(record, V6Record::PlannedAssertion(value) if value.lifecycle == AssertionLifecycle::Accepted)) {
            IntentSetTransactionOperation::AsBuiltAddition
        } else {
            IntentSetTransactionOperation::Bootstrap
        },
        source_content_witness: bytes_witness(&source),
        basis_source_content_witness: Some(bytes_witness(&basis_source)),
        plan_digest: zero_witness(),
        assertion_effects: superseded
            .iter()
            .map(|assertion| IntentSetAssertionEffect {
                operation: IntentSetEffectOperation::Supersede,
                assertion_id: assertion.assertion_id.clone(),
                previous_revision_id: superseded_root.as_ref().map(|value| value.id.clone()),
                previous_content_witness: superseded_root.as_ref().map(|value| value.content_witness.clone()),
                revision_id: assertion.id.clone(),
                revision_content_witness: assertion.content_witness.clone(),
            })
            .chain(accepted.iter().map(|assertion| {
                let predecessor = root_successor.as_ref().and_then(|(successor, _, current)| {
                    (successor.id == assertion.id).then_some(current)
                });
                IntentSetAssertionEffect {
                    operation: if predecessor.is_some() { IntentSetEffectOperation::Replace } else { IntentSetEffectOperation::Append },
                    assertion_id: assertion.assertion_id.clone(),
                    previous_revision_id: predecessor.map(|value| value.id.clone()),
                    previous_content_witness: predecessor.map(|value| value.content_witness.clone()),
                    revision_id: assertion.id.clone(),
                    revision_content_witness: assertion.content_witness.clone(),
                }
            }))
            .chain(attachments.iter().map(|(_, current, _)| IntentSetAssertionEffect {
                operation: IntentSetEffectOperation::AttachBasis,
                assertion_id: current.assertion_id.clone(),
                previous_revision_id: Some(current.id.clone()),
                previous_content_witness: Some(current.content_witness.clone()),
                revision_id: current.id.clone(),
                revision_content_witness: current.content_witness.clone(),
            }))
            .collect(),
        correspondence_effects: vec![],
        affected_revision_ids: {
            let mut ids = accepted
                .iter()
                .map(|assertion| assertion.id.clone())
                .chain(superseded.iter().map(|assertion| assertion.id.clone()))
                .chain(attachments.iter().map(|(_, current, _)| current.id.clone()))
                .collect::<Vec<_>>();
            ids.sort();
            ids
        },
        append_jsonl,
        basis_append_jsonl: {
            bases.extend(attachments.iter().map(|(_, _, basis)| basis.clone()));
            canonical_basis_append(&bases)?
        },
    })?;
    let mut result = AsBuiltBootstrapPlan {
        schema_version: AS_BUILT_BOOTSTRAP_PLAN_SCHEMA_VERSION,
        record_type: "as_built_bootstrap_plan",
        baseline_plan_digest: baseline.plan_digest.clone(),
        v6_transaction: transaction,
        basis_source_content_witness: bytes_witness(&basis_source),
        basis_records: bases,
        bootstrap_digest: zero_witness(),
    };
    result.bootstrap_digest = bootstrap_witness(&result)?;
    let encoded = serde_json::to_vec(&result).map_err(|error| invalid(error.to_string()))?;
    if encoded.len() > baseline.output_budget_bytes {
        return Err(
            invalid("as-built bootstrap package exceeds requested output budget")
                .with_detail("encoded_bytes", encoded.len().to_string())
                .with_detail(
                    "output_budget_bytes",
                    baseline.output_budget_bytes.to_string(),
                )
                .with_detail(
                    "assertion_effects",
                    result.v6_transaction.assertion_effects.len().to_string(),
                )
                .with_detail("basis_records", result.basis_records.len().to_string()),
        );
    }
    Ok(result)
}

fn select_uncovered_assertions<'a>(
    records: &[V6Record],
    retained_bases: &[AssertionBasisRecord],
    baseline: &'a AsBuiltBaselinePlan,
) -> Result<SelectedAssertions<'a>, MachineError> {
    let retained =
        RetainedAssertions::try_from_records(records.iter().filter_map(|record| match record {
            V6Record::PlannedAssertion(assertion) => Some(assertion.clone()),
            _ => None,
        }))
        .map_err(|error| invalid(error.to_string()))?;
    let bases = retained_bases
        .iter()
        .map(|basis| (basis.assertion_revision_id.as_str(), basis))
        .collect::<BTreeMap<_, _>>();
    let has_accepted = retained
        .current_revisions()
        .any(|assertion| assertion.lifecycle == AssertionLifecycle::Accepted);
    let mut selected = SelectedAssertions::default();
    if has_accepted
        && baseline
            .assertions
            .first()
            .is_some_and(|root| retained.current(root.assertion_id.as_str()).is_none())
    {
        let roots = retained.current_revisions().filter(|assertion| {
            assertion.lifecycle == AssertionLifecycle::Accepted
                && matches!(&assertion.target, elements_schema::PlannedAssertionTarget::Node { element_kind, .. } if element_kind.as_str() == "semantic/codebase")
        }).cloned().collect::<Vec<_>>();
        if roots.len() != 1
            || retained
                .current_revisions()
                .filter(|assertion| assertion.lifecycle == AssertionLifecycle::Accepted)
                .count()
                != 1
            || has_selected_current_correspondence(records)
        {
            return Err(invalid(
                "as-built clean-slate adoption requires a root with no live child assertions, placements, or correspondences",
            ));
        }
        selected.superseded_root = Some(roots.into_iter().next().expect("exactly one root"));
    }
    for (proposal, basis) in baseline.assertions.iter().zip(&baseline.basis_records) {
        let Some(current) = retained.current(proposal.assertion_id.as_str()) else {
            selected.additions.push((proposal, basis));
            continue;
        };
        if current.lifecycle == AssertionLifecycle::Accepted
            && bases
                .get(current.id.as_str())
                .is_some_and(|retained_basis| {
                    retained_basis.assertion_id == proposal.assertion_id
                        && retained_basis.basis == basis.basis
                })
        {
            continue;
        }
        if proposal == baseline.assertions.first().expect("baseline is nonempty")
            && current.lifecycle == AssertionLifecycle::Accepted
            && is_semantic_codebase_root(current)
            && is_semantic_codebase_root(proposal)
            && current.applicability == proposal.applicability
            && bases.get(current.id.as_str()).is_none()
        {
            selected
                .attachments
                .push((proposal, basis, current.clone()));
            continue;
        }
        if proposal == baseline.assertions.first().expect("baseline is nonempty")
            && current.lifecycle == AssertionLifecycle::Accepted
            && is_semantic_codebase_root(current)
            && is_semantic_codebase_root(proposal)
        {
            require_clean_root_adoption(&retained, records)?;
            selected.superseded_root = Some(current.clone());
            selected.root_successor = Some((proposal, basis, current.clone()));
            continue;
        }
        return Err(invalid(
            "as-built addition collides with retained planned assertion",
        ));
    }
    Ok(selected)
}

fn is_semantic_codebase_root(assertion: &elements_schema::PlannedArchitectureAssertion) -> bool {
    matches!(
        &assertion.target,
        elements_schema::PlannedAssertionTarget::Node { element_kind, .. }
            if element_kind.as_str() == "semantic/codebase"
    )
}

#[derive(Default)]
struct SelectedAssertions<'a> {
    additions: Vec<(
        &'a elements_schema::PlannedArchitectureAssertion,
        &'a AssertionBasisRecord,
    )>,
    attachments: Vec<(
        &'a elements_schema::PlannedArchitectureAssertion,
        &'a AssertionBasisRecord,
        elements_schema::PlannedArchitectureAssertion,
    )>,
    superseded_root: Option<elements_schema::PlannedArchitectureAssertion>,
    root_successor: Option<(
        &'a elements_schema::PlannedArchitectureAssertion,
        &'a AssertionBasisRecord,
        elements_schema::PlannedArchitectureAssertion,
    )>,
}

fn require_clean_root_adoption(
    retained: &RetainedAssertions,
    records: &[V6Record],
) -> Result<(), MachineError> {
    if retained
        .current_revisions()
        .filter(|assertion| assertion.lifecycle == AssertionLifecycle::Accepted)
        .count()
        != 1
        || has_selected_current_correspondence(records)
    {
        return Err(invalid(
            "as-built clean-slate adoption requires a root with no live child assertions, placements, or correspondences",
        ));
    }
    Ok(())
}

fn has_selected_current_correspondence(records: &[V6Record]) -> bool {
    let current_revision_ids = current_correspondence_revision_ids(records);
    records.iter().any(|record| {
        matches!(
            record,
            V6Record::Correspondence(value)
                if current_revision_ids.contains(value.revision_id.as_str())
                    && value.selected_primary_element_id.is_some()
        )
    })
}

fn accept_root_successor(
    proposal: &elements_schema::PlannedArchitectureAssertion,
    basis: &AssertionBasisRecord,
    current: &elements_schema::PlannedArchitectureAssertion,
    baseline: &AsBuiltBaselinePlan,
    attribution: &AsBuiltBootstrapAttribution,
) -> Result<
    (
        elements_schema::PlannedArchitectureAssertion,
        AssertionBasisRecord,
        elements_schema::PlannedArchitectureAssertion,
    ),
    MachineError,
> {
    let mut assertion = proposal.clone();
    assertion.id = V6Identity::new(format!(
        "{}:as-built-successor:{}",
        current.id, baseline.plan_id
    ))
    .map_err(|error| {
        invalid(format!(
            "derive as-built successor root revision identity: {error}"
        ))
    })?;
    assertion.revision = current
        .revision
        .checked_add(2)
        .ok_or_else(|| invalid("as-built successor root revision overflow"))?;
    assertion.lifecycle = AssertionLifecycle::Accepted;
    assertion.lifecycle_decision = Some(AssertionLifecycleDecision {
        kind: AssertionLifecycleDecisionKind::Acceptance,
        actor: attribution.actor.clone(),
        authority_witness: attribution.authority_witness.clone(),
        decided_at: attribution.decided_at.clone(),
        rationale: attribution.rationale.clone(),
        replacement_assertion_id: None,
    });
    assertion.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone()))
            .map_err(|error| invalid(error.to_string()))?;
    let mut accepted_basis = basis.clone();
    accepted_basis.assertion_id = assertion.assertion_id.clone();
    accepted_basis.assertion_revision_id = assertion.id.clone();
    accepted_basis.content_witness =
        compute_assertion_basis_witness(&accepted_basis).map_err(invalid)?;
    Ok((assertion, accepted_basis, current.clone()))
}

fn supersede_clean_root(
    current: &elements_schema::PlannedArchitectureAssertion,
    baseline: &AsBuiltBaselinePlan,
    attribution: &AsBuiltBootstrapAttribution,
) -> Result<elements_schema::PlannedArchitectureAssertion, MachineError> {
    let mut next = current.clone();
    next.id = V6Identity::new(format!(
        "{}:as-built-superseded:{}",
        current.id, baseline.plan_id
    ))
    .map_err(|error| {
        invalid(format!(
            "derive clean-slate root revision identity: {error}"
        ))
    })?;
    next.revision = next
        .revision
        .checked_add(1)
        .ok_or_else(|| invalid("clean-slate root revision overflow"))?;
    next.recorded_at = attribution.decided_at.clone();
    next.lifecycle = AssertionLifecycle::Superseded;
    next.lifecycle_decision = Some(AssertionLifecycleDecision {
        kind: AssertionLifecycleDecisionKind::Supersession,
        actor: attribution.actor.clone(),
        authority_witness: attribution.authority_witness.clone(),
        decided_at: attribution.decided_at.clone(),
        rationale: attribution.rationale.clone(),
        replacement_assertion_id: Some(
            baseline
                .assertions
                .first()
                .expect("baseline is nonempty")
                .assertion_id
                .clone(),
        ),
    });
    next.content_witness = compute_v6_content_witness(&V6Record::PlannedAssertion(next.clone()))
        .map_err(|error| invalid(error.to_string()))?;
    Ok(next)
}

fn validate_baseline_completeness(baseline: &AsBuiltBaselinePlan) -> Result<(), MachineError> {
    if baseline.assertions.len() != baseline.basis_records.len()
        || baseline.assertions.len() != baseline.effect_manifest.len()
        || baseline.assertions.is_empty()
    {
        return Err(invalid(
            "baseline plan does not fully enumerate assertions, bases, and effects",
        ));
    }
    Ok(())
}

fn canonical_append(
    records: &[elements_schema::PlannedArchitectureAssertion],
) -> Result<String, MachineError> {
    let mut bytes = Vec::new();
    for value in records {
        serde_json::to_writer(&mut bytes, value).map_err(|error| invalid(error.to_string()))?;
        bytes.push(b'\n');
    }
    String::from_utf8(bytes).map_err(|error| invalid(error.to_string()))
}

fn canonical_basis_append(records: &[AssertionBasisRecord]) -> Result<String, MachineError> {
    let mut bytes = Vec::new();
    for value in records {
        serde_json::to_writer(&mut bytes, value).map_err(|error| invalid(error.to_string()))?;
        bytes.push(b'\n');
    }
    String::from_utf8(bytes).map_err(|error| invalid(error.to_string()))
}
fn read_optional(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(error) => Err(crate::io_machine_error(
            "read as-built bootstrap authority",
            path,
            &error,
        )),
    }
}
fn decode_records(bytes: &[u8], path: &Path) -> Result<Vec<V6Record>, MachineError> {
    std::str::from_utf8(bytes)
        .map_err(|error| invalid(error.to_string()))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            decode_v6_record(line)
                .map_err(|error| invalid(format!("decode {}: {error}", path.display())))
        })
        .collect()
}
fn bytes_witness(bytes: &[u8]) -> ContentWitness {
    ContentWitness::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("sha256 witness")
}
fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("valid witness")
}
fn bootstrap_witness(plan: &AsBuiltBootstrapPlan) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(plan).map_err(|error| invalid(error.to_string()))?;
    if let serde_json::Value::Object(object) = &mut value {
        object.remove("bootstrap_digest");
    }
    ContentWitness::new(format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&value).map_err(|error| invalid(error.to_string()))?)
    ))
    .map_err(|error| invalid(error.to_string()))
}
fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}
