//! Fail-closed validation of externally asserted automation delegations.
//!
//! This service validates whether one exact delegation revision permits one
//! concrete use. It does not issue authority and it does not mutate replay
//! state. A successful caller must atomically reserve the returned replay
//! witness before mutating repository state.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    AUTOMATION_MAX_COLLECTION_ITEMS, AUTOMATION_MAX_ID_BYTES, AUTOMATION_MAX_REVIEWERS,
    AUTOMATION_MAX_TEXT_BYTES, AutomationActionClass, AutomationActor,
    AutomationDefinitionLifecycle, AutomationDelegationRevision, AutomationDelegationWitness,
    AutomationGovernanceRecord, AutomationHandling, AutomationPolicyRevision, AutomationPolicyRule,
    AutomationPolicyWitness, AutomationReview, AutomationReviewDecision, AutomationReviewMode,
    AutomationReviewTiming, AutomationRiskSeverity, AutomationRoleSeparation, AutomationScope,
    ContentWitness, DelegationAuthorityKind, DelegationValidationOutcome,
    ElementsDelegationValidation, ExternalDelegationAssertion, V6Identity,
    is_canonical_automation_timestamp,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

const EXTERNAL_ASSERTION_BOUNDARY: &str = "externally_asserted_not_verified_or_issued_by_elements";

/// The role in which the delegation subject is acting for this validation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegatedRole {
    Proposer,
    Reviewer,
    Applier,
}

/// Explicit authority boundary attached to every successful validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationAuthorityBoundary {
    /// Elements validated an externally supplied assertion but did not issue or
    /// independently verify the asserted organizational authority.
    ExternallyAssertedNotElementsAuthority,
}

/// Caller-resolved fact binding one subordinate resource selector to a project.
///
/// Project-wide delegation scopes cover a path, planned element, relationship,
/// ownership selector, or canonical selector only when an exact fact for that
/// selector binds it to the requested project. Elements never infers project
/// membership from resource names.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedScopeProject {
    pub scope: AutomationScope,
    pub project_id: V6Identity,
    pub status: ScopeResolutionStatus,
    pub resolution_witness: ContentWitness,
}

/// Freshness and completeness reported by a trusted typed-scope resolver.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeResolutionStatus {
    Current,
    Stale,
    Ambiguous,
    Partial,
    Missing,
    Unsupported,
}

/// Review controls retained for queueing after proposer or reviewer authority
/// validation and enforced before applier authority is granted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct EffectiveReviewRequirement {
    /// Exact proposer whose authority was validated.
    pub authorized_proposer: AutomationActor,
    /// Exact application actor validated for this use, when application was requested.
    pub authorized_applier: Option<AutomationActor>,
    /// Both the policy rule and delegation permit proposer self-approval.
    pub same_actor_approval_allowed: bool,
    /// Both the policy rule and delegation permit proposer self-application.
    pub same_actor_application_allowed: bool,
    pub policy_review_mode: AutomationReviewMode,
    pub policy_quorum: u16,
    pub delegation_review_mode: AutomationReviewMode,
    pub delegation_quorum: u16,
    pub review_timing: AutomationReviewTiming,
    pub role_separation: AutomationRoleSeparation,
    pub completion_required_before_apply: bool,
    pub completion_required_after_apply: bool,
}

/// Complete context for validating one use of an exact delegation revision.
pub struct DelegationValidationRequest<'a> {
    pub delegation: &'a AutomationDelegationRevision,
    /// Exact current-head witness supplied by the authoritative delegation
    /// store. This is distinct from the revision a request claims to use.
    pub current_delegation_head: &'a AutomationDelegationWitness,
    pub expected_delegation: &'a AutomationDelegationWitness,
    pub expected_authority: &'a ExternalDelegationAssertion,
    /// Result obtained from a trusted verifier/store independently of the
    /// caller-supplied envelope. The evaluator never trusts the embedded
    /// `delegation.validation` result by itself.
    pub trusted_validation: &'a ElementsDelegationValidation,
    pub expected_subject: &'a AutomationActor,
    pub project_id: &'a V6Identity,
    pub policy: &'a AutomationPolicyRevision,
    /// Exact current-head witness supplied independently by the authoritative
    /// policy catalog or selection service.
    pub current_policy_head: &'a AutomationPolicyWitness,
    pub expected_policy: &'a AutomationPolicyWitness,
    pub policy_rule_id: &'a V6Identity,
    pub action_class: AutomationActionClass,
    pub scopes: &'a [AutomationScope],
    pub risk: AutomationRiskSeverity,
    pub impact: u64,
    pub proposer: &'a AutomationActor,
    pub reviewers: &'a [AutomationReview],
    pub applier: Option<&'a AutomationActor>,
    pub delegated_role: DelegatedRole,
    /// Canonical selectors currently resolved by the caller. Canonical scopes
    /// are accepted only when their exact type, identity, and state witness are
    /// present here.
    pub canonical_scope_state: &'a [AutomationScope],
    /// Exact same-project resolution facts for subordinate scopes. Required
    /// for every non-project resource, including paths and canonical selectors.
    pub resolved_scope_projects: &'a [ResolvedScopeProject],
    pub evaluated_at: &'a V6Identity,
    /// Exact witness for the proposed operation or review payload.
    pub operation_witness: &'a ContentWitness,
    /// Exact risk preflight that supplied the risk, impact, operation, and
    /// selected policy rule validated by this request.
    pub risk_preflight_witness: &'a ContentWitness,
    /// Replay witnesses already durably consumed by the caller.
    pub consumed_replay_witnesses: &'a BTreeSet<ContentWitness>,
}

/// Exact context that a successful validation authorized.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ValidatedDelegationContext {
    pub project_id: V6Identity,
    pub action_class: AutomationActionClass,
    pub scopes: Vec<AutomationScope>,
    pub risk: AutomationRiskSeverity,
    pub impact: u64,
    pub operation_witness: ContentWitness,
    pub risk_preflight_witness: ContentWitness,
    pub delegated_role: DelegatedRole,
    pub evaluated_at: V6Identity,
    pub context_witness: ContentWitness,
}

/// Successful, mutation-free delegation validation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ValidatedDelegation {
    pub status: &'static str,
    pub authority_boundary: DelegationAuthorityBoundary,
    pub authority_boundary_code: &'static str,
    pub delegation: AutomationDelegationWitness,
    pub policy: AutomationPolicyWitness,
    pub policy_rule_id: V6Identity,
    pub review_requirement: EffectiveReviewRequirement,
    pub validated_context: ValidatedDelegationContext,
    /// Must be atomically reserved before applying a mutation.
    pub replay_witness: ContentWitness,
    validation_witness: ContentWitness,
}

impl ValidatedDelegation {
    #[must_use]
    pub const fn validation_witness(&self) -> &ContentWitness {
        &self.validation_witness
    }
}

/// Validates one exact delegation use without mutating repository or replay
/// state.
///
/// # Errors
///
/// Returns a stable, fail-closed [`MachineError`] for malformed or stale
/// witnesses, an invalid external assertion boundary, subject/project/action
/// mismatch, unsupported or underscoped selectors, policy mismatch, invalid
/// roles or reviews, expiry/revocation, excessive risk or impact, or replay.
pub fn validate_delegation(
    request: &DelegationValidationRequest<'_>,
) -> Result<ValidatedDelegation, MachineError> {
    validate_request_bounds(request)?;
    validate_resolution_inputs(request)?;
    validate_delegation_record(request)?;
    validate_exact_delegation(request)?;
    validate_external_assertion(request)?;
    validate_time(request)?;
    validate_subject_and_project(request)?;

    let policy_witness = validate_policy(request)?;
    let rule = policy_rule(request)?;
    validate_action_and_limits(request, rule)?;
    validate_scopes(request, rule)?;
    let review_requirement = validate_roles_and_reviews(request, rule)?;

    let validated_context = validated_context(request)?;
    let replay_witness = compute_replay_witness(request, rule, &validated_context)?;
    if request.consumed_replay_witnesses.contains(&replay_witness) {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "replay_detected",
            "delegation use replay witness was already consumed",
        )
        .with_detail("replay_witness", replay_witness.to_string()));
    }

    let mut validated = ValidatedDelegation {
        status: "authorized",
        authority_boundary: DelegationAuthorityBoundary::ExternallyAssertedNotElementsAuthority,
        authority_boundary_code: EXTERNAL_ASSERTION_BOUNDARY,
        delegation: delegation_witness(request.delegation),
        policy: policy_witness,
        policy_rule_id: rule.rule_id.clone(),
        review_requirement,
        validated_context,
        replay_witness,
        validation_witness: domain_witness(
            b"elements.automation-delegation.validation-placeholder/1\0",
            b"",
        ),
    };
    validated.validation_witness = validated_delegation_witness(&validated)?;
    Ok(validated)
}

pub(crate) fn verify_validated_delegation(
    validated: &ValidatedDelegation,
) -> Result<(), MachineError> {
    if validated_delegation_witness(validated)? != validated.validation_witness {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "invalid_validated_delegation",
            "validated delegation fields do not match the service witness",
        ));
    }
    Ok(())
}

fn validated_delegation_witness(
    validated: &ValidatedDelegation,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        status: &'a str,
        authority_boundary: DelegationAuthorityBoundary,
        authority_boundary_code: &'a str,
        delegation: &'a AutomationDelegationWitness,
        policy: &'a AutomationPolicyWitness,
        policy_rule_id: &'a V6Identity,
        review_requirement: &'a EffectiveReviewRequirement,
        validated_context: &'a ValidatedDelegationContext,
        replay_witness: &'a ContentWitness,
    }
    let bytes = serde_json::to_vec(&Input {
        status: validated.status,
        authority_boundary: validated.authority_boundary,
        authority_boundary_code: validated.authority_boundary_code,
        delegation: &validated.delegation,
        policy: &validated.policy,
        policy_rule_id: &validated.policy_rule_id,
        review_requirement: &validated.review_requirement,
        validated_context: &validated.validated_context,
        replay_witness: &validated.replay_witness,
    })
    .map_err(|error| {
        delegation_error(
            ErrorKind::Internal,
            "validated_delegation_witness_failed",
            format!("serialize validated delegation: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-delegation.validated/1\0",
        &bytes,
    ))
}

fn validate_request_bounds(request: &DelegationValidationRequest<'_>) -> Result<(), MachineError> {
    for (field, len, allow_empty) in [
        ("scopes", request.scopes.len(), false),
        ("reviewers", request.reviewers.len(), true),
        (
            "canonical_scope_state",
            request.canonical_scope_state.len(),
            true,
        ),
        (
            "resolved_scope_projects",
            request.resolved_scope_projects.len(),
            true,
        ),
        (
            "consumed_replay_witnesses",
            request.consumed_replay_witnesses.len(),
            true,
        ),
    ] {
        if (!allow_empty && len == 0) || len > AUTOMATION_MAX_COLLECTION_ITEMS {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "invalid_request_bounds",
                "delegation validation collection is empty or exceeds its bound",
            )
            .with_detail("field", field)
            .with_detail("count", len.to_string()));
        }
    }
    if request.reviewers.len() > AUTOMATION_MAX_REVIEWERS {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "too_many_reviews",
            "delegation validation exceeds the reviewer bound",
        )
        .with_detail("count", request.reviewers.len().to_string())
        .with_detail("maximum", AUTOMATION_MAX_REVIEWERS.to_string()));
    }
    Ok(())
}

fn validate_resolution_inputs(
    request: &DelegationValidationRequest<'_>,
) -> Result<(), MachineError> {
    let mut canonical = BTreeMap::<Vec<u8>, (usize, BTreeSet<Vec<u8>>)>::new();
    for scope in request.canonical_scope_state {
        let AutomationScope::Canonical {
            selector_type,
            identity,
            state_witness,
        } = scope
        else {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "invalid_canonical_scope_state",
                "canonical scope state may contain only canonical selectors",
            ));
        };
        let identity_key = canonical_json(&("canonical", selector_type, identity))?;
        let state_key = canonical_json(state_witness)?;
        let entry = canonical.entry(identity_key).or_default();
        entry.0 += 1;
        entry.1.insert(state_key);
    }
    for (count, witnesses) in canonical.values() {
        if witnesses.len() > 1 {
            return Err(delegation_error(
                ErrorKind::Conflict,
                "ambiguous_canonical_scope_state",
                "canonical scope state contains conflicting facts for one selector",
            ));
        }
        if *count > 1 {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "duplicate_canonical_scope_state",
                "canonical scope state contains a duplicate selector fact",
            ));
        }
    }

    let mut resolutions = BTreeMap::<Vec<u8>, (usize, BTreeSet<Vec<u8>>)>::new();
    for resolution in request.resolved_scope_projects {
        let identity_key = scope_resource_key(&resolution.scope)?;
        let fact_key = canonical_json(resolution)?;
        let entry = resolutions.entry(identity_key).or_default();
        entry.0 += 1;
        entry.1.insert(fact_key);
    }
    for (count, facts) in resolutions.values() {
        if facts.len() > 1 {
            return Err(delegation_error(
                ErrorKind::Conflict,
                "ambiguous_scope_project_resolution",
                "scope project resolution contains conflicting facts for one resource",
            ));
        }
        if *count > 1 {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "duplicate_scope_project_resolution",
                "scope project resolution contains a duplicate resource fact",
            ));
        }
    }
    Ok(())
}

fn scope_resource_key(scope: &AutomationScope) -> Result<Vec<u8>, MachineError> {
    match scope {
        AutomationScope::Project { project_id } => canonical_json(&("project", project_id)),
        AutomationScope::Path { pattern } => canonical_json(&("path", pattern)),
        AutomationScope::PlannedElement { planned_element_id } => {
            canonical_json(&("planned_element", planned_element_id))
        }
        AutomationScope::Relationship {
            relationship_type_id,
        } => canonical_json(&("relationship", relationship_type_id)),
        AutomationScope::Ownership { owner_id } => canonical_json(&("ownership", owner_id)),
        AutomationScope::Canonical {
            selector_type,
            identity,
            ..
        } => canonical_json(&("canonical", selector_type, identity)),
    }
}

fn canonical_json(value: &impl Serialize) -> Result<Vec<u8>, MachineError> {
    serde_json::to_vec(value).map_err(|error| {
        delegation_error(
            ErrorKind::Internal,
            "canonicalization_failed",
            format!("serialize canonical delegation input: {error}"),
        )
    })
}

fn validate_delegation_record(
    request: &DelegationValidationRequest<'_>,
) -> Result<(), MachineError> {
    let record = AutomationGovernanceRecord::Delegation(request.delegation.clone());
    let validation = record.validate();
    if let Some(issue) = validation.issues.first() {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "invalid_delegation_record",
            "delegation revision failed governance validation",
        )
        .with_detail("validation_code", serialized_name(issue.code))
        .with_detail("field", &issue.field)
        .with_detail("issue_count", validation.issues.len().to_string()));
    }
    Ok(())
}

fn validate_exact_delegation(
    request: &DelegationValidationRequest<'_>,
) -> Result<(), MachineError> {
    let actual = delegation_witness(request.delegation);
    if request.expected_delegation != request.current_delegation_head {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "stale_delegation_head",
            "requested delegation revision is not the current authoritative head",
        )
        .with_detail(
            "requested_revision_id",
            request.expected_delegation.revision_id.to_string(),
        )
        .with_detail(
            "current_revision_id",
            request.current_delegation_head.revision_id.to_string(),
        ));
    }
    if actual != *request.expected_delegation {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "delegation_witness_mismatch",
            "delegation revision does not match the exact expected witness",
        )
        .with_detail(
            "expected_revision_id",
            request.expected_delegation.revision_id.to_string(),
        )
        .with_detail("actual_revision_id", actual.revision_id.to_string()));
    }
    Ok(())
}

fn validate_external_assertion(
    request: &DelegationValidationRequest<'_>,
) -> Result<(), MachineError> {
    if request.delegation.authority != *request.expected_authority {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "issuer_assertion_mismatch",
            "external issuer assertion does not match the exact expected assertion",
        ));
    }
    if request.delegation.authority.authority_kind != DelegationAuthorityKind::ExternallyAsserted {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "invalid_authority_boundary",
            "delegation authority must remain explicitly externally asserted",
        ));
    }
    if request.trusted_validation != &request.delegation.validation {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "trusted_validation_mismatch",
            "envelope validation does not match the independently trusted verifier result",
        ));
    }
    if request.trusted_validation.input_witness != request.delegation.authority.assertion_witness {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "assertion_witness_mismatch",
            "Elements validation is not bound to the exact external assertion witness",
        ));
    }
    match request.trusted_validation.outcome {
        DelegationValidationOutcome::Valid => Ok(()),
        DelegationValidationOutcome::Invalid => Err(delegation_error(
            ErrorKind::InvalidInput,
            "external_assertion_invalid",
            "retained Elements validation marked the external assertion invalid",
        )),
        DelegationValidationOutcome::Indeterminate => Err(delegation_error(
            ErrorKind::StaleState,
            "external_assertion_indeterminate",
            "retained Elements validation could not establish assertion validity",
        )),
    }
}

fn validate_time(request: &DelegationValidationRequest<'_>) -> Result<(), MachineError> {
    let evaluated_at = request.evaluated_at.as_str();
    for (field, value) in [
        ("evaluated_at", evaluated_at),
        (
            "authority.issued_at",
            request.delegation.authority.issued_at.as_str(),
        ),
        ("expires_at", request.delegation.expires_at.as_str()),
        (
            "validation.validated_at",
            request.delegation.validation.validated_at.as_str(),
        ),
    ] {
        if !is_canonical_automation_timestamp(value) {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "invalid_timestamp",
                "delegation time must be a canonical whole-second UTC timestamp",
            )
            .with_detail("field", field)
            .with_detail("value", value));
        }
    }
    if request.delegation.authority.issued_at > request.delegation.expires_at {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "invalid_delegation_interval",
            "delegation expiry precedes its external issue time",
        ));
    }
    if request.delegation.validation.validated_at > *request.evaluated_at {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "validation_from_future",
            "delegation validation is later than the evaluation time",
        ));
    }
    if request.delegation.revision.recorded_at > *request.evaluated_at {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "delegation_revision_from_future",
            "delegation revision was recorded after the evaluation time",
        ));
    }
    if *request.evaluated_at < request.delegation.authority.issued_at {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "delegation_not_yet_effective",
            "delegation was issued after the evaluation time",
        ));
    }
    if *request.evaluated_at >= request.delegation.expires_at {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "delegation_expired",
            "delegation expired before the requested use",
        ));
    }
    if let Some(revoked_at) = &request.delegation.revoked_at {
        if !is_canonical_automation_timestamp(revoked_at.as_str()) {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "invalid_timestamp",
                "delegation revocation must be a canonical whole-second UTC timestamp",
            )
            .with_detail("field", "revoked_at")
            .with_detail("value", revoked_at.to_string()));
        }
        if revoked_at < &request.delegation.authority.issued_at {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "invalid_revocation_time",
                "delegation revocation precedes its issue time",
            ));
        }
        if request.evaluated_at >= revoked_at {
            return Err(delegation_error(
                ErrorKind::StaleState,
                "delegation_revoked",
                "delegation was revoked before the requested use",
            )
            .with_detail("revoked_at", revoked_at.to_string()));
        }
    }
    Ok(())
}

fn validate_subject_and_project(
    request: &DelegationValidationRequest<'_>,
) -> Result<(), MachineError> {
    if request.delegation.project_id != *request.project_id {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "project_mismatch",
            "delegation does not belong to the requested project",
        ));
    }
    if request.delegation.subject != *request.expected_subject {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "subject_mismatch",
            "delegation subject does not match the exact expected actor",
        ));
    }
    let subject_id = request.delegation.subject.actor_id.as_str();
    let uses_subject = match request.delegated_role {
        DelegatedRole::Proposer => request.proposer.actor_id.as_str() == subject_id,
        DelegatedRole::Reviewer => request
            .reviewers
            .iter()
            .any(|review| review.reviewer.actor_id.as_str() == subject_id),
        DelegatedRole::Applier => request
            .applier
            .is_some_and(|actor| actor.actor_id.as_str() == subject_id),
    };
    if !uses_subject {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "delegated_role_mismatch",
            "delegation subject is not the actor using the delegated role",
        )
        .with_detail("delegated_role", serialized_name(request.delegated_role)));
    }
    Ok(())
}

fn validate_policy(
    request: &DelegationValidationRequest<'_>,
) -> Result<AutomationPolicyWitness, MachineError> {
    let record = AutomationGovernanceRecord::Policy(request.policy.clone());
    let validation = record.validate();
    if let Some(issue) = validation.issues.first() {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "invalid_policy_record",
            "policy revision failed governance validation",
        )
        .with_detail("validation_code", serialized_name(issue.code))
        .with_detail("field", &issue.field));
    }
    if request.policy.revision.recorded_at > *request.evaluated_at {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "policy_revision_from_future",
            "policy revision was recorded after the evaluation time",
        ));
    }
    let actual = policy_witness(request.policy);
    if request.expected_policy != request.current_policy_head {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "stale_policy_head",
            "requested policy revision is not the current authoritative head",
        )
        .with_detail(
            "requested_revision_id",
            request.expected_policy.revision_id.to_string(),
        )
        .with_detail(
            "current_revision_id",
            request.current_policy_head.revision_id.to_string(),
        ));
    }
    if actual != *request.expected_policy {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "policy_witness_mismatch",
            "policy revision does not match the exact expected witness",
        ));
    }
    if request.policy.lifecycle != AutomationDefinitionLifecycle::Active {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "policy_not_active",
            "delegation cannot be used with a non-active policy revision",
        )
        .with_detail("lifecycle", serialized_name(request.policy.lifecycle)));
    }
    if request
        .policy
        .effective_from
        .as_ref()
        .is_some_and(|start| request.evaluated_at < start)
        || request
            .policy
            .expires_at
            .as_ref()
            .is_some_and(|end| request.evaluated_at >= end)
    {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "policy_outside_validity",
            "policy is not effective at the delegation evaluation time",
        ));
    }
    if request
        .policy
        .effective_from
        .as_ref()
        .is_some_and(|start| &request.delegation.authority.issued_at < start)
    {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "delegation_predates_policy",
            "delegated authority begins before the selected policy is effective",
        ));
    }
    if request
        .policy
        .expires_at
        .as_ref()
        .is_some_and(|end| &request.delegation.expires_at > end)
    {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "delegation_outlives_policy",
            "delegated authority expires after the selected policy",
        ));
    }
    if !request.delegation.policy_constraints.is_empty()
        && !request.delegation.policy_constraints.contains(&actual)
    {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "policy_constraint_mismatch",
            "delegation does not constrain the exact selected policy revision",
        ));
    }
    Ok(actual)
}

fn policy_rule<'a>(
    request: &'a DelegationValidationRequest<'_>,
) -> Result<&'a AutomationPolicyRule, MachineError> {
    request
        .policy
        .rules
        .iter()
        .find(|rule| rule.rule_id == *request.policy_rule_id)
        .ok_or_else(|| {
            delegation_error(
                ErrorKind::NotFound,
                "policy_rule_missing",
                "exact policy rule is absent from the selected policy revision",
            )
            .with_detail("rule_id", request.policy_rule_id.to_string())
        })
}

fn validate_action_and_limits(
    request: &DelegationValidationRequest<'_>,
    rule: &AutomationPolicyRule,
) -> Result<(), MachineError> {
    if !request
        .delegation
        .permitted_actions
        .contains(&request.action_class)
    {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "action_not_delegated",
            "delegation does not permit the requested action class",
        )
        .with_detail("action_class", serialized_name(request.action_class)));
    }
    if !rule.action_classes.contains(&request.action_class) {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "action_not_permitted_by_policy",
            "selected policy rule does not permit the requested action class",
        )
        .with_detail("action_class", serialized_name(request.action_class)));
    }
    if rule.handling == AutomationHandling::Blocked {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "policy_blocked",
            "selected policy rule blocks the delegated action",
        ));
    }
    if request.risk > request.delegation.maximum_risk {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "delegation_risk_exceeded",
            "requested risk exceeds delegated authority",
        ));
    }
    if !rule.exception_rule && request.risk > rule.maximum_risk {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "policy_risk_exceeded",
            "requested risk exceeds the selected policy rule",
        ));
    }
    if request.impact > request.delegation.maximum_impact {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "delegation_impact_exceeded",
            "requested impact exceeds delegated authority",
        ));
    }
    if !rule.exception_rule && request.impact > rule.maximum_impact {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "policy_impact_exceeded",
            "requested impact exceeds the selected policy rule",
        ));
    }
    if !rule.exception_rule && rule.maximum_delegation_lifetime_seconds != 0 {
        let issued = timestamp_seconds(request.delegation.authority.issued_at.as_str())?;
        let expires = timestamp_seconds(request.delegation.expires_at.as_str())?;
        let lifetime = expires.checked_sub(issued).ok_or_else(|| {
            delegation_error(
                ErrorKind::InvalidInput,
                "invalid_delegation_interval",
                "delegation expiry precedes its issue time",
            )
        })?;
        if lifetime > rule.maximum_delegation_lifetime_seconds {
            return Err(delegation_error(
                ErrorKind::Conflict,
                "delegation_lifetime_exceeded",
                "delegation lifetime exceeds the selected policy rule",
            )
            .with_detail("delegation_lifetime_seconds", lifetime.to_string())
            .with_detail(
                "maximum_lifetime_seconds",
                rule.maximum_delegation_lifetime_seconds.to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_scopes(
    request: &DelegationValidationRequest<'_>,
    rule: &AutomationPolicyRule,
) -> Result<(), MachineError> {
    let mut unique_scopes = BTreeSet::new();
    for requested in request.scopes {
        if !unique_scopes.insert(canonical_json(requested)?) {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "duplicate_requested_scope",
                "requested delegated scopes must be unique",
            )
            .with_detail("scope", serialized_name(requested)));
        }
        validate_requested_scope(request, requested)?;
        require_scope_coverage(
            request,
            "delegation_scope_mismatch",
            &request.delegation.scopes,
            requested,
            false,
        )?;
        require_scope_coverage(
            request,
            "policy_applicability_mismatch",
            &request.policy.applicability,
            requested,
            true,
        )?;
        require_scope_coverage(
            request,
            "policy_rule_scope_mismatch",
            &rule.scopes,
            requested,
            true,
        )?;
    }
    Ok(())
}

fn validate_requested_scope(
    request: &DelegationValidationRequest<'_>,
    requested: &AutomationScope,
) -> Result<(), MachineError> {
    match requested {
        AutomationScope::Project { project_id } => {
            if project_id != request.project_id {
                return Err(delegation_error(
                    ErrorKind::Conflict,
                    "scope_project_mismatch",
                    "requested project scope differs from the evaluation project",
                ));
            }
        }
        AutomationScope::Path { pattern } => {
            validate_concrete_path(pattern.as_str())?;
            require_resolved_scope_project(request, requested)?;
        }
        AutomationScope::PlannedElement { .. }
        | AutomationScope::Relationship { .. }
        | AutomationScope::Ownership { .. } => {
            require_resolved_scope_project(request, requested)?;
        }
        AutomationScope::Canonical {
            selector_type,
            identity,
            state_witness,
        } => {
            if identity.as_str() == "*" || selector_type.as_str() == "elements.scope/any" {
                return Err(delegation_error(
                    ErrorKind::InvalidInput,
                    "partial_canonical_selector",
                    "requested canonical scope must identify one fully resolved resource",
                ));
            }
            let same_identity = request.canonical_scope_state.iter().find(|state| {
                matches!(
                    state,
                    AutomationScope::Canonical {
                        selector_type: current_type,
                        identity: current_identity,
                        ..
                    } if current_type == selector_type && current_identity == identity
                )
            });
            match same_identity {
                Some(AutomationScope::Canonical {
                    state_witness: current,
                    ..
                }) if current == state_witness => {}
                Some(_) => {
                    return Err(delegation_error(
                        ErrorKind::StaleState,
                        "stale_canonical_selector",
                        "canonical scope state witness is stale",
                    ));
                }
                None => {
                    let known_type = request.canonical_scope_state.iter().any(|state| {
                        matches!(
                            state,
                            AutomationScope::Canonical {
                                selector_type: current_type,
                                ..
                            } if current_type == selector_type
                        )
                    });
                    return Err(delegation_error(
                        if known_type {
                            ErrorKind::StaleState
                        } else {
                            ErrorKind::Unsupported
                        },
                        if known_type {
                            "unresolved_canonical_selector"
                        } else {
                            "unsupported_canonical_selector"
                        },
                        "canonical scope is unknown or not fully resolved",
                    ));
                }
            }
            require_resolved_scope_project(request, requested)?;
        }
    }
    Ok(())
}

fn require_resolved_scope_project(
    request: &DelegationValidationRequest<'_>,
    scope: &AutomationScope,
) -> Result<(), MachineError> {
    let Some(resolution) = request
        .resolved_scope_projects
        .iter()
        .find(|resolution| resolution.scope == *scope)
    else {
        return Err(delegation_error(
            ErrorKind::StaleState,
            "unresolved_typed_selector",
            "typed resource scope lacks an exact current resolver fact",
        ));
    };
    validate_scope_resolution_status(resolution, "typed_selector")?;
    if resolution.project_id != *request.project_id {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "scope_project_mismatch",
            "typed resource resolves to a different project",
        ));
    }
    Ok(())
}

fn validate_scope_resolution_status(
    resolution: &ResolvedScopeProject,
    context: &'static str,
) -> Result<(), MachineError> {
    let (kind, suffix) = match resolution.status {
        ScopeResolutionStatus::Current => return Ok(()),
        ScopeResolutionStatus::Stale => (ErrorKind::StaleState, "stale"),
        ScopeResolutionStatus::Ambiguous => (ErrorKind::Conflict, "ambiguous"),
        ScopeResolutionStatus::Partial => (ErrorKind::StaleState, "partial"),
        ScopeResolutionStatus::Missing => (ErrorKind::NotFound, "missing"),
        ScopeResolutionStatus::Unsupported => (ErrorKind::Unsupported, "unsupported"),
    };
    Err(delegation_error(
        kind,
        match (context, suffix) {
            ("typed_selector", "stale") => "stale_typed_selector",
            ("typed_selector", "ambiguous") => "ambiguous_typed_selector",
            ("typed_selector", "partial") => "partial_typed_selector",
            ("typed_selector", "missing") => "missing_typed_selector",
            ("typed_selector", "unsupported") => "unsupported_typed_selector",
            ("scope_project", "stale") => "stale_scope_project",
            ("scope_project", "ambiguous") => "ambiguous_scope_project",
            ("scope_project", "partial") => "partial_scope_project",
            ("scope_project", "missing") => "missing_scope_project",
            ("scope_project", "unsupported") => "unsupported_scope_project",
            _ => "invalid_scope_resolution",
        },
        "scope resolution is not exact and current",
    )
    .with_detail("resolution_status", serialized_name(resolution.status))
    .with_detail(
        "resolution_witness",
        resolution.resolution_witness.to_string(),
    ))
}

fn require_scope_coverage(
    request: &DelegationValidationRequest<'_>,
    code: &'static str,
    configured: &[AutomationScope],
    requested: &AutomationScope,
    allow_policy_any: bool,
) -> Result<(), MachineError> {
    let mut covered = false;
    for scope in configured {
        if scope_matches(request, scope, requested, allow_policy_any)? {
            covered = true;
            break;
        }
    }
    if covered {
        Ok(())
    } else {
        Err(delegation_error(
            ErrorKind::Conflict,
            code,
            "requested resource is outside configured authority",
        )
        .with_detail("scope", serialized_name(requested)))
    }
}

#[allow(clippy::match_same_arms)]
fn scope_matches(
    request: &DelegationValidationRequest<'_>,
    configured: &AutomationScope,
    requested: &AutomationScope,
    allow_policy_any: bool,
) -> Result<bool, MachineError> {
    if allow_policy_any && is_any_scope(configured) {
        return Ok(true);
    }
    match (configured, requested) {
        (
            AutomationScope::Project {
                project_id: configured,
            },
            AutomationScope::Project {
                project_id: requested,
            },
        ) => Ok(configured == request.project_id && requested == request.project_id),
        (
            AutomationScope::Project {
                project_id: configured,
            },
            requested,
        ) => {
            if configured != request.project_id {
                return Ok(false);
            }
            let Some(resolution) = request
                .resolved_scope_projects
                .iter()
                .find(|resolution| resolution.scope == *requested)
            else {
                return Err(delegation_error(
                    ErrorKind::StaleState,
                    "unresolved_scope_project",
                    "project scope cannot cover a subordinate resource without exact project resolution",
                ));
            };
            validate_scope_resolution_status(resolution, "scope_project")?;
            if resolution.project_id != *request.project_id {
                return Err(delegation_error(
                    ErrorKind::Conflict,
                    "scope_project_mismatch",
                    "subordinate resource resolves to a different project",
                ));
            }
            Ok(true)
        }
        (
            AutomationScope::Path {
                pattern: configured,
            },
            AutomationScope::Path { pattern: requested },
        ) => path_scope_matches(configured.as_str(), requested.as_str()),
        (
            AutomationScope::PlannedElement {
                planned_element_id: configured,
            },
            AutomationScope::PlannedElement {
                planned_element_id: requested,
            },
        ) => Ok(configured == requested),
        (
            AutomationScope::Relationship {
                relationship_type_id: configured,
            },
            AutomationScope::Relationship {
                relationship_type_id: requested,
            },
        ) => Ok(configured == requested),
        (
            AutomationScope::Ownership {
                owner_id: configured,
            },
            AutomationScope::Ownership {
                owner_id: requested,
            },
        ) => Ok(configured == requested),
        (
            AutomationScope::Canonical {
                selector_type: configured_type,
                identity: configured_identity,
                state_witness: configured_witness,
            },
            AutomationScope::Canonical {
                selector_type: requested_type,
                identity: requested_identity,
                state_witness: requested_witness,
            },
        ) => {
            if configured_identity.as_str() == "*" || is_any_scope(configured) {
                return Err(delegation_error(
                    ErrorKind::InvalidInput,
                    "partial_canonical_delegation_scope",
                    "delegation canonical scope may not contain a wildcard identity",
                ));
            }
            Ok(configured_type == requested_type
                && configured_identity == requested_identity
                && configured_witness == requested_witness)
        }
        _ => Ok(false),
    }
}

fn validate_concrete_path(path: &str) -> Result<(), MachineError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains('*')
        || path.contains('?')
        || path
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "non_canonical_path_scope",
            "requested path must be normalized, repository-relative, and concrete",
        )
        .with_detail("path", path));
    }
    Ok(())
}

fn path_scope_matches(configured: &str, requested: &str) -> Result<bool, MachineError> {
    validate_concrete_path(requested)?;
    if configured == "**" {
        return Ok(true);
    }
    if let Some(prefix) = configured.strip_suffix("/**") {
        validate_concrete_path(prefix)?;
        return Ok(requested == prefix
            || requested
                .strip_prefix(prefix)
                .is_some_and(|suffix| suffix.starts_with('/')));
    }
    validate_concrete_path(configured)?;
    Ok(configured == requested)
}

fn is_any_scope(scope: &AutomationScope) -> bool {
    matches!(
        scope,
        AutomationScope::Canonical {
            selector_type,
            identity,
            ..
        } if selector_type.as_str() == "elements.scope/any" && identity.as_str() == "*"
    )
}

fn validate_roles_and_reviews(
    request: &DelegationValidationRequest<'_>,
    rule: &AutomationPolicyRule,
) -> Result<EffectiveReviewRequirement, MachineError> {
    validate_review_integrity(request)?;
    let proposer = request.proposer.actor_id.as_str();
    let applier = request.applier.map(|actor| actor.actor_id.as_str());
    let mut approved = BTreeSet::new();
    let mut reviewer_actors = BTreeSet::new();
    let mut denied_review = None;
    for review in request.reviewers {
        if review.decision == AutomationReviewDecision::Denied {
            denied_review.get_or_insert(review);
        }
        reviewer_actors.insert(review.reviewer.actor_id.as_str());
        if review.decision == AutomationReviewDecision::Approved
            && !approved.insert(review.reviewer.actor_id.as_str())
        {
            return Err(delegation_error(
                ErrorKind::Conflict,
                "duplicate_reviewer",
                "one actor cannot satisfy more than one review slot",
            )
            .with_detail("reviewer", review.reviewer.actor_id.to_string()));
        }
    }

    let proposer_reviews = approved.contains(proposer);
    let proposer_applies = applier == Some(proposer);
    let delegation_same_actor = request.delegation.self_approval
        && request.delegation.review_mode == AutomationReviewMode::SameActor;
    if proposer_reviews && !(rule.self_approval && delegation_same_actor) {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "self_approval_not_permitted",
            "same-actor approval requires both policy and delegation permission",
        ));
    }
    if proposer_applies && !(rule.self_application && delegation_same_actor) {
        return Err(delegation_error(
            ErrorKind::Conflict,
            "self_application_not_permitted",
            "same-actor application requires both policy and delegation permission",
        ));
    }

    validate_policy_separation(rule.role_separation, proposer, applier, &reviewer_actors)?;

    let reviews_required = rule.review_mode != AutomationReviewMode::None
        || request.delegation.review_mode != AutomationReviewMode::None;
    if reviews_required && rule.review_timing == AutomationReviewTiming::None {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "invalid_review_timing",
            "required reviews must have an explicit before-apply or after-apply timing",
        ));
    }
    let completion_required_before_apply = reviews_required
        && matches!(
            rule.review_timing,
            AutomationReviewTiming::BeforeApply | AutomationReviewTiming::BeforeAndAfter
        );
    let completion_required_after_apply = reviews_required
        && matches!(
            rule.review_timing,
            AutomationReviewTiming::AfterApply | AutomationReviewTiming::BeforeAndAfter
        );

    if request.delegated_role == DelegatedRole::Applier && completion_required_before_apply {
        if let Some(review) = denied_review {
            return Err(delegation_error(
                ErrorKind::Conflict,
                "review_denied",
                "an attributable review denied application of the delegated operation",
            )
            .with_detail("review_id", review.review_id.to_string()));
        }
        validate_review_mode(
            "policy",
            rule.review_mode,
            rule.quorum,
            proposer,
            applier,
            &approved,
        )?;
        validate_review_mode(
            "delegation",
            request.delegation.review_mode,
            request.delegation.quorum,
            proposer,
            applier,
            &approved,
        )?;
    }

    Ok(EffectiveReviewRequirement {
        authorized_proposer: request.proposer.clone(),
        authorized_applier: request.applier.cloned(),
        same_actor_approval_allowed: rule.self_approval && delegation_same_actor,
        same_actor_application_allowed: rule.self_application && delegation_same_actor,
        policy_review_mode: rule.review_mode,
        policy_quorum: rule.quorum,
        delegation_review_mode: request.delegation.review_mode,
        delegation_quorum: request.delegation.quorum,
        review_timing: rule.review_timing,
        role_separation: rule.role_separation,
        completion_required_before_apply,
        completion_required_after_apply,
    })
}

fn validate_review_integrity(
    request: &DelegationValidationRequest<'_>,
) -> Result<(), MachineError> {
    let mut review_ids = BTreeSet::new();
    for review in request.reviewers {
        if !review_ids.insert(review.review_id.as_str()) {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "duplicate_review_id",
                "review identities must be unique",
            )
            .with_detail("review_id", review.review_id.to_string()));
        }
        if review.review_id.as_str().len() > AUTOMATION_MAX_ID_BYTES
            || review.reviewer.actor_id.as_str().len() > AUTOMATION_MAX_ID_BYTES
            || review.reviewer.display_name.as_ref().is_some_and(|name| {
                name.trim().is_empty() || name.len() > AUTOMATION_MAX_TEXT_BYTES
            })
        {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "invalid_review_actor",
                "review identity or actor fields exceed governance record bounds",
            )
            .with_detail("review_id", review.review_id.to_string()));
        }
        if review.rationale.trim().is_empty() || review.rationale.len() > AUTOMATION_MAX_TEXT_BYTES
        {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "invalid_review_rationale",
                "review rationale must be non-blank and within governance record bounds",
            )
            .with_detail("review_id", review.review_id.to_string()));
        }
        if review.decision_witness != *request.risk_preflight_witness {
            return Err(delegation_error(
                ErrorKind::Conflict,
                "review_witness_mismatch",
                "review decision is not bound to the exact risk preflight witness",
            )
            .with_detail("review_id", review.review_id.to_string()));
        }
        if !is_canonical_automation_timestamp(review.reviewed_at.as_str()) {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "invalid_review_timestamp",
                "review time must be a canonical whole-second UTC timestamp",
            )
            .with_detail("review_id", review.review_id.to_string()));
        }
        if review.reviewed_at < request.delegation.authority.issued_at {
            return Err(delegation_error(
                ErrorKind::InvalidInput,
                "review_before_delegation",
                "review predates issuance of the delegated authority",
            )
            .with_detail("review_id", review.review_id.to_string()));
        }
        if review.reviewed_at > *request.evaluated_at {
            return Err(delegation_error(
                ErrorKind::StaleState,
                "review_from_future",
                "review time is later than the delegation evaluation time",
            )
            .with_detail("review_id", review.review_id.to_string()));
        }
    }
    Ok(())
}

fn validate_review_mode(
    source: &'static str,
    mode: AutomationReviewMode,
    quorum: u16,
    proposer: &str,
    applier: Option<&str>,
    approved: &BTreeSet<&str>,
) -> Result<(), MachineError> {
    let satisfied = match mode {
        AutomationReviewMode::None => true,
        AutomationReviewMode::SameActor => approved.contains(proposer),
        AutomationReviewMode::AnyReviewer => !approved.is_empty(),
        AutomationReviewMode::SeparateReviewer => {
            approved.iter().any(|reviewer| *reviewer != proposer)
        }
        AutomationReviewMode::SeparateReviewerAndApplier => approved
            .iter()
            .any(|reviewer| applier.is_some_and(|applier| *reviewer != applier)),
        AutomationReviewMode::Quorum => approved.len() >= usize::from(quorum),
    };
    if !satisfied {
        return Err(delegation_error(
            ErrorKind::Conflict,
            if source == "policy" {
                "policy_review_unsatisfied"
            } else {
                "delegation_review_unsatisfied"
            },
            "approved reviews do not satisfy the required review mode or quorum",
        )
        .with_detail("review_source", source)
        .with_detail("review_mode", serialized_name(mode))
        .with_detail("approved_count", approved.len().to_string())
        .with_detail("quorum", quorum.to_string()));
    }
    Ok(())
}

fn validate_policy_separation(
    separation: AutomationRoleSeparation,
    proposer: &str,
    applier: Option<&str>,
    approved: &BTreeSet<&str>,
) -> Result<(), MachineError> {
    let reviewer_distinct = approved.iter().all(|reviewer| *reviewer != proposer);
    let applier_distinct = applier.is_none_or(|applier| applier != proposer);
    let reviewer_applier_distinct =
        applier.is_none_or(|applier| approved.iter().all(|reviewer| *reviewer != applier));
    let valid = match separation {
        AutomationRoleSeparation::None => true,
        AutomationRoleSeparation::ReviewerDistinctFromProposer => reviewer_distinct,
        AutomationRoleSeparation::ApplierDistinctFromProposer => applier_distinct,
        AutomationRoleSeparation::AllRolesDistinct => {
            reviewer_distinct && applier_distinct && reviewer_applier_distinct
        }
    };
    if valid {
        Ok(())
    } else {
        Err(delegation_error(
            ErrorKind::Conflict,
            "role_separation_violated",
            "proposer, reviewer, and applier identities violate policy separation",
        )
        .with_detail("role_separation", serialized_name(separation)))
    }
}

fn timestamp_seconds(value: &str) -> Result<u64, MachineError> {
    if !is_canonical_automation_timestamp(value) {
        return Err(delegation_error(
            ErrorKind::InvalidInput,
            "invalid_timestamp",
            "delegation time must be a canonical whole-second UTC timestamp",
        ));
    }
    let year = parse_time_component(value, 0, 4)?;
    let month = parse_time_component(value, 5, 7)?;
    let day = parse_time_component(value, 8, 10)?;
    let hour = parse_time_component(value, 11, 13)?;
    let minute = parse_time_component(value, 14, 16)?;
    let second = parse_time_component(value, 17, 19)?;
    let mut days = 0_u64;
    for prior_year in 1..year {
        days += if is_leap_year(prior_year) { 366 } else { 365 };
    }
    for prior_month in 1..month {
        days += u64::from(days_in_month(year, prior_month));
    }
    days += day - 1;
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn parse_time_component(value: &str, start: usize, end: usize) -> Result<u64, MachineError> {
    value[start..end].parse().map_err(|error| {
        delegation_error(
            ErrorKind::Internal,
            "timestamp_conversion_failed",
            format!("convert validated timestamp component: {error}"),
        )
    })
}

const fn is_leap_year(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

const fn days_in_month(year: u64, month: u64) -> u16 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn validated_context(
    request: &DelegationValidationRequest<'_>,
) -> Result<ValidatedDelegationContext, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        project_id: &'a V6Identity,
        action_class: AutomationActionClass,
        scopes: &'a [AutomationScope],
        risk: AutomationRiskSeverity,
        impact: u64,
        operation_witness: &'a ContentWitness,
        risk_preflight_witness: &'a ContentWitness,
        delegated_role: DelegatedRole,
        evaluated_at: &'a V6Identity,
    }
    let mut scopes = request.scopes.to_vec();
    scopes.sort_by(|left, right| {
        canonical_json(left)
            .expect("validated scope always serializes")
            .cmp(&canonical_json(right).expect("validated scope always serializes"))
    });
    let bytes = serde_json::to_vec(&Input {
        project_id: request.project_id,
        action_class: request.action_class,
        scopes: &scopes,
        risk: request.risk,
        impact: request.impact,
        operation_witness: request.operation_witness,
        risk_preflight_witness: request.risk_preflight_witness,
        delegated_role: request.delegated_role,
        evaluated_at: request.evaluated_at,
    })
    .map_err(|error| {
        delegation_error(
            ErrorKind::Internal,
            "validated_context_witness_failed",
            format!("serialize validated delegation context: {error}"),
        )
    })?;
    Ok(ValidatedDelegationContext {
        project_id: request.project_id.clone(),
        action_class: request.action_class,
        scopes,
        risk: request.risk,
        impact: request.impact,
        operation_witness: request.operation_witness.clone(),
        risk_preflight_witness: request.risk_preflight_witness.clone(),
        delegated_role: request.delegated_role,
        evaluated_at: request.evaluated_at.clone(),
        context_witness: domain_witness(
            b"elements.automation-delegation.validated-context/1\0",
            &bytes,
        ),
    })
}

fn compute_replay_witness(
    request: &DelegationValidationRequest<'_>,
    rule: &AutomationPolicyRule,
    validated_context: &ValidatedDelegationContext,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct ReplayInput<'a> {
        delegation: AutomationDelegationWitness,
        policy: AutomationPolicyWitness,
        rule_id: &'a V6Identity,
        action_class: AutomationActionClass,
        scopes: Vec<&'a AutomationScope>,
        delegated_role: DelegatedRole,
        operation_witness: &'a ContentWitness,
        validated_context_witness: &'a ContentWitness,
    }
    let mut canonical_scopes = request
        .scopes
        .iter()
        .map(|scope| Ok((canonical_json(scope)?, scope)))
        .collect::<Result<Vec<_>, MachineError>>()?;
    canonical_scopes.sort_by(|left, right| left.0.cmp(&right.0));
    let input = ReplayInput {
        delegation: delegation_witness(request.delegation),
        policy: policy_witness(request.policy),
        rule_id: &rule.rule_id,
        action_class: request.action_class,
        scopes: canonical_scopes
            .into_iter()
            .map(|(_, scope)| scope)
            .collect(),
        delegated_role: request.delegated_role,
        operation_witness: request.operation_witness,
        validated_context_witness: &validated_context.context_witness,
    };
    let bytes = serde_json::to_vec(&input).map_err(|error| {
        delegation_error(
            ErrorKind::Internal,
            "replay_witness_failed",
            format!("serialize delegation replay input: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-delegation.replay/1\0",
        &bytes,
    ))
}

fn delegation_witness(delegation: &AutomationDelegationRevision) -> AutomationDelegationWitness {
    AutomationDelegationWitness {
        delegation_id: delegation.revision.stable_id.clone(),
        revision_id: delegation.revision.revision_id.clone(),
        assertion_witness: delegation.authority.assertion_witness.clone(),
        content_witness: delegation.revision.content_witness.clone(),
    }
}

fn policy_witness(policy: &AutomationPolicyRevision) -> AutomationPolicyWitness {
    AutomationPolicyWitness {
        policy_id: policy.policy_id.clone(),
        revision_id: policy.revision.revision_id.clone(),
        content_witness: policy.revision.content_witness.clone(),
    }
}

fn domain_witness(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatter always produces a valid content witness")
}

fn serialized_name(value: impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

fn delegation_error(
    kind: ErrorKind,
    code: &'static str,
    message: impl Into<String>,
) -> MachineError {
    MachineError::new(
        kind,
        message,
        matches!(kind, ErrorKind::StaleState | ErrorKind::Internal),
    )
    .with_detail("delegation_code", code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use crate::{
        policy_catalog::{AutomationPolicyCatalog, AutomationProfile},
        profile_selection::{
            ProfileSelectionMutation, apply_profile_selection_preview, preview_set_profile,
            resolve_effective_profile, target_for_profile,
        },
        risk_classification::{
            ActionRiskFacts, ArchitectureEffect, FactStatus, ImpactFacts, MutationKind,
            PublicSurface, ReversalSupport, RiskPreflightRequest, ScopeEffect, finalize_preflight,
            preflight_action,
        },
    };
    use elements_schema::{
        AUTOMATION_DELEGATION_SCHEMA_VERSION, AUTOMATION_POLICY_SCHEMA_VERSION,
        AutomationActorKind, AutomationEvidence, AutomationEvidenceFreshness,
        AutomationEvidenceKind, AutomationHandling, AutomationImpactMetric, AutomationOperation,
        AutomationProducer, AutomationRelationshipVocabularyAuthority, AutomationReviewTiming,
        AutomationRevision, ElementsDelegationValidation, compute_automation_content_witness,
    };

    const DELEGATION_RECORD_TYPE: &str = "automation_delegation_revision";
    const POLICY_RECORD_TYPE: &str = "automation_policy_revision";

    fn id(value: impl Into<String>) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn witness(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }

    fn actor(value: &str) -> AutomationActor {
        AutomationActor {
            actor_id: id(value),
            kind: if value.starts_with("human:") {
                AutomationActorKind::Human
            } else {
                AutomationActorKind::Agent
            },
            display_name: None,
        }
    }

    fn producer() -> AutomationProducer {
        AutomationProducer {
            tool_id: id("elements-rust"),
            tool_version: id("delegation-validation-test/1.0"),
            model_id: None,
            session_id: Some(id("session:test")),
        }
    }

    fn project_scope() -> AutomationScope {
        AutomationScope::Project {
            project_id: id("project:test"),
        }
    }

    fn path(value: &str) -> AutomationScope {
        AutomationScope::Path { pattern: id(value) }
    }

    fn owner(value: &str) -> AutomationScope {
        AutomationScope::Ownership {
            owner_id: id(value),
        }
    }

    fn policy(
        review_mode: AutomationReviewMode,
        separation: AutomationRoleSeparation,
        self_approval: bool,
        self_application: bool,
        quorum: u16,
        scope: AutomationScope,
    ) -> AutomationPolicyRevision {
        let policy_id = id("policy:test");
        let mut policy = AutomationPolicyRevision {
            schema_version: AUTOMATION_POLICY_SCHEMA_VERSION.into(),
            record_type: POLICY_RECORD_TYPE.into(),
            revision: AutomationRevision {
                stable_id: policy_id.clone(),
                revision_id: id("policy-revision:test:1"),
                revision: 1,
                previous_revision_id: None,
                previous_content_witness: None,
                recorded_at: id("2026-07-28T20:00:00Z"),
                recorded_by: actor("human:policy-author"),
                producer: producer(),
                content_witness: witness('0'),
            },
            policy_id,
            name: "Test policy".into(),
            lifecycle: AutomationDefinitionLifecycle::Active,
            applicability: vec![scope.clone()],
            precedence: 100,
            rules: vec![AutomationPolicyRule {
                rule_id: id("policy-rule:test"),
                action_classes: vec![AutomationActionClass::ArchitectureMutation],
                scopes: vec![scope],
                handling: AutomationHandling::AutomaticAction,
                exception_rule: false,
                self_approval,
                review_mode,
                review_timing: AutomationReviewTiming::BeforeApply,
                role_separation: separation,
                self_application,
                quorum,
                maximum_risk: AutomationRiskSeverity::Medium,
                impact_metric: AutomationImpactMetric::AffectedElements,
                maximum_impact: 32,
                evidence_max_age_seconds: 3_600,
                required_evidence: Vec::new(),
                mandatory_exception_codes: Vec::new(),
                reversal_required: true,
                relationship_vocabulary_authority:
                    AutomationRelationshipVocabularyAuthority::NotApplicable,
                maximum_delegation_lifetime_seconds: 86_400,
            }],
            effective_from: Some(id("2026-07-28T00:00:00Z")),
            expires_at: None,
            supersedes: None,
            rationale: "Test policy".into(),
        };
        stamp_policy(&mut policy);
        policy
    }

    fn delegation(
        subject: AutomationActor,
        review_mode: AutomationReviewMode,
        self_approval: bool,
        quorum: u16,
        scope: AutomationScope,
        policy: &AutomationPolicyRevision,
    ) -> AutomationDelegationRevision {
        let assertion_witness = witness('a');
        let delegation_id = id("delegation:test");
        let mut delegation = AutomationDelegationRevision {
            schema_version: AUTOMATION_DELEGATION_SCHEMA_VERSION.into(),
            record_type: DELEGATION_RECORD_TYPE.into(),
            revision: AutomationRevision {
                stable_id: delegation_id,
                revision_id: id("delegation-revision:test:1"),
                revision: 1,
                previous_revision_id: None,
                previous_content_witness: None,
                recorded_at: id("2026-07-28T21:02:00Z"),
                recorded_by: actor("human:issuer"),
                producer: producer(),
                content_witness: witness('0'),
            },
            project_id: id("project:test"),
            subject,
            authority: ExternalDelegationAssertion {
                authority_kind: DelegationAuthorityKind::ExternallyAsserted,
                issuer: actor("human:issuer"),
                issued_at: id("2026-07-28T21:00:00Z"),
                assertion_witness: assertion_witness.clone(),
            },
            permitted_actions: vec![AutomationActionClass::ArchitectureMutation],
            scopes: vec![scope],
            maximum_risk: AutomationRiskSeverity::Medium,
            maximum_impact: 32,
            self_approval,
            review_mode,
            quorum,
            policy_constraints: vec![policy_witness(policy)],
            expires_at: id("2026-07-29T21:00:00Z"),
            revoked_at: None,
            validation: ElementsDelegationValidation {
                validator: producer(),
                validated_at: id("2026-07-28T21:01:00Z"),
                outcome: DelegationValidationOutcome::Valid,
                validation_codes: vec![id("delegation:external-assertion-validated")],
                input_witness: assertion_witness,
            },
        };
        stamp_delegation(&mut delegation);
        delegation
    }

    fn review(reviewer: &str, suffix: &str) -> AutomationReview {
        review_with_decision(reviewer, suffix, AutomationReviewDecision::Approved)
    }

    fn review_with_decision(
        reviewer: &str,
        suffix: &str,
        decision: AutomationReviewDecision,
    ) -> AutomationReview {
        AutomationReview {
            review_id: id(format!("review:{suffix}")),
            reviewer: actor(reviewer),
            decision,
            reviewed_at: id("2026-07-29T00:00:00Z"),
            rationale: "Reviewed".into(),
            decision_witness: witness('e'),
        }
    }

    fn stamp_policy(policy: &mut AutomationPolicyRevision) {
        policy.revision.content_witness = witness('0');
        policy.revision.content_witness =
            compute_automation_content_witness(&AutomationGovernanceRecord::Policy(policy.clone()))
                .unwrap();
    }

    fn stamp_delegation(delegation: &mut AutomationDelegationRevision) {
        delegation.revision.content_witness = witness('0');
        delegation.revision.content_witness = compute_automation_content_witness(
            &AutomationGovernanceRecord::Delegation(delegation.clone()),
        )
        .unwrap();
    }

    struct Scenario {
        delegation: AutomationDelegationRevision,
        policy: AutomationPolicyRevision,
        scopes: Vec<AutomationScope>,
        proposer: AutomationActor,
        reviews: Vec<AutomationReview>,
        applier: Option<AutomationActor>,
        delegated_role: DelegatedRole,
        canonical_state: Vec<AutomationScope>,
        resolved_scope_projects: Vec<ResolvedScopeProject>,
        consumed: BTreeSet<ContentWitness>,
        evaluated_at: V6Identity,
        risk: AutomationRiskSeverity,
        impact: u64,
    }

    impl Scenario {
        fn request(&self) -> DelegationValidationRequest<'_> {
            let current_delegation: &'static AutomationDelegationWitness =
                Box::leak(Box::new(delegation_witness(&self.delegation)));
            let current_policy: &'static AutomationPolicyWitness =
                Box::leak(Box::new(policy_witness(&self.policy)));
            DelegationValidationRequest {
                delegation: &self.delegation,
                current_delegation_head: current_delegation,
                expected_delegation: current_delegation,
                expected_authority: &self.delegation.authority,
                trusted_validation: &self.delegation.validation,
                expected_subject: &self.delegation.subject,
                project_id: &self.delegation.project_id,
                policy: &self.policy,
                current_policy_head: current_policy,
                expected_policy: current_policy,
                policy_rule_id: &self.policy.rules[0].rule_id,
                action_class: AutomationActionClass::ArchitectureMutation,
                scopes: &self.scopes,
                risk: self.risk,
                impact: self.impact,
                proposer: &self.proposer,
                reviewers: &self.reviews,
                applier: self.applier.as_ref(),
                delegated_role: self.delegated_role,
                canonical_scope_state: &self.canonical_state,
                resolved_scope_projects: &self.resolved_scope_projects,
                evaluated_at: &self.evaluated_at,
                operation_witness: Box::leak(Box::new(witness('e'))),
                risk_preflight_witness: Box::leak(Box::new(witness('e'))),
                consumed_replay_witnesses: &self.consumed,
            }
        }
    }

    fn solo() -> Scenario {
        let agent = actor("agent:solo");
        let policy = policy(
            AutomationReviewMode::SameActor,
            AutomationRoleSeparation::None,
            true,
            true,
            0,
            path("**"),
        );
        let delegation = delegation(
            agent.clone(),
            AutomationReviewMode::SameActor,
            true,
            0,
            path("**"),
            &policy,
        );
        Scenario {
            delegation,
            policy,
            scopes: vec![path("src/lib.rs")],
            proposer: agent.clone(),
            reviews: vec![review("agent:solo", "solo")],
            applier: Some(agent),
            delegated_role: DelegatedRole::Proposer,
            canonical_state: Vec::new(),
            resolved_scope_projects: vec![ResolvedScopeProject {
                scope: path("src/lib.rs"),
                project_id: id("project:test"),
                status: ScopeResolutionStatus::Current,
                resolution_witness: witness('b'),
            }],
            consumed: BTreeSet::new(),
            evaluated_at: id("2026-07-29T00:00:00Z"),
            risk: AutomationRiskSeverity::Low,
            impact: 1,
        }
    }

    #[test]
    fn solo_self_approval_and_replay_are_exact() {
        let scenario = solo();
        let validated = validate_delegation(&scenario.request()).unwrap();
        assert_eq!(validated.status, "authorized");
        assert_eq!(
            validated.authority_boundary,
            DelegationAuthorityBoundary::ExternallyAssertedNotElementsAuthority
        );

        let mut replayed = solo();
        replayed.consumed.insert(validated.replay_witness);
        let error = validate_delegation(&replayed.request()).unwrap_err();
        assert_eq!(error.details["delegation_code"], "replay_detected");
    }

    #[test]
    fn replay_scope_set_is_order_independent_and_rejects_duplicates() {
        let mut first = solo();
        first.scopes = vec![path("src/lib.rs"), path("src/main.rs")];
        first.resolved_scope_projects = first
            .scopes
            .iter()
            .cloned()
            .map(|scope| ResolvedScopeProject {
                scope,
                project_id: id("project:test"),
                status: ScopeResolutionStatus::Current,
                resolution_witness: witness('b'),
            })
            .collect();
        let first_witness = validate_delegation(&first.request())
            .unwrap()
            .replay_witness;

        first.scopes.reverse();
        let reversed_witness = validate_delegation(&first.request())
            .unwrap()
            .replay_witness;
        assert_eq!(first_witness, reversed_witness);

        first.scopes.push(path("src/main.rs"));
        let error = validate_delegation(&first.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "duplicate_requested_scope"
        );
    }

    #[test]
    fn review_evidence_is_structurally_bound_and_time_bounded() {
        struct Case {
            name: &'static str,
            mutate: fn(&mut Scenario),
            expected_code: &'static str,
        }
        let cases = [
            Case {
                name: "operation witness mismatch",
                mutate: |scenario| scenario.reviews[0].decision_witness = witness('f'),
                expected_code: "review_witness_mismatch",
            },
            Case {
                name: "duplicate review identity",
                mutate: |scenario| scenario.reviews.push(scenario.reviews[0].clone()),
                expected_code: "duplicate_review_id",
            },
            Case {
                name: "noncanonical review time",
                mutate: |scenario| {
                    scenario.reviews[0].reviewed_at = id("2026-07-29T00:00:00.000Z");
                },
                expected_code: "invalid_review_timestamp",
            },
            Case {
                name: "review before delegation",
                mutate: |scenario| {
                    scenario.reviews[0].reviewed_at = id("2026-07-28T20:59:59Z");
                },
                expected_code: "review_before_delegation",
            },
            Case {
                name: "review from future",
                mutate: |scenario| {
                    scenario.reviews[0].reviewed_at = id("2026-07-29T00:00:01Z");
                },
                expected_code: "review_from_future",
            },
            Case {
                name: "blank rationale",
                mutate: |scenario| scenario.reviews[0].rationale = " ".into(),
                expected_code: "invalid_review_rationale",
            },
            Case {
                name: "oversized actor display",
                mutate: |scenario| {
                    scenario.reviews[0].reviewer.display_name =
                        Some("x".repeat(AUTOMATION_MAX_TEXT_BYTES + 1));
                },
                expected_code: "invalid_review_actor",
            },
        ];
        for case in cases {
            let mut scenario = solo();
            (case.mutate)(&mut scenario);
            let error = validate_delegation(&scenario.request()).unwrap_err();
            assert_eq!(
                error.details["delegation_code"], case.expected_code,
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn reviews_bind_preflight_facts_not_only_the_operation_payload() {
        let scenario = solo();
        let operation = witness('f');
        let preflight = witness('e');
        let mut request = scenario.request();
        request.operation_witness = &operation;
        request.risk_preflight_witness = &preflight;
        validate_delegation(&request).unwrap();

        let mut wrong = solo();
        wrong.reviews[0].decision_witness = operation.clone();
        let mut request = wrong.request();
        request.operation_witness = &operation;
        request.risk_preflight_witness = &preflight;
        let error = validate_delegation(&request).unwrap_err();
        assert_eq!(error.details["delegation_code"], "review_witness_mismatch");
    }

    #[test]
    fn trusted_verifier_current_heads_and_same_actor_gates_are_independent() {
        let scenario = solo();
        let mut stale_head = delegation_witness(&scenario.delegation);
        stale_head.revision_id = id("delegation-revision:test:stale");
        let mut stale_request = scenario.request();
        stale_request.current_delegation_head = &stale_head;
        let error = validate_delegation(&stale_request).unwrap_err();
        assert_eq!(error.details["delegation_code"], "stale_delegation_head");

        let mut untrusted = scenario.delegation.validation.clone();
        untrusted.validator.tool_id = id("tool:untrusted");
        let mut untrusted_request = scenario.request();
        untrusted_request.trusted_validation = &untrusted;
        let error = validate_delegation(&untrusted_request).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "trusted_validation_mismatch"
        );

        let mut stale_policy_head = policy_witness(&scenario.policy);
        stale_policy_head.revision_id = id("policy-revision:test:newer");
        let mut stale_policy_request = scenario.request();
        stale_policy_request.current_policy_head = &stale_policy_head;
        let error = validate_delegation(&stale_policy_request).unwrap_err();
        assert_eq!(error.details["delegation_code"], "stale_policy_head");

        let mut weak_same_actor = solo();
        weak_same_actor.delegation.review_mode = AutomationReviewMode::AnyReviewer;
        stamp_delegation(&mut weak_same_actor.delegation);
        let error = validate_delegation(&weak_same_actor.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "self_approval_not_permitted"
        );
    }

    #[test]
    fn ownership_and_cross_scope_cases_are_table_driven() {
        struct Case {
            name: &'static str,
            delegated_scope: AutomationScope,
            requested_scope: AutomationScope,
            expected_code: Option<&'static str>,
        }
        let cases = [
            Case {
                name: "team ownership",
                delegated_scope: owner("team:architecture"),
                requested_scope: owner("team:architecture"),
                expected_code: None,
            },
            Case {
                name: "cross ownership",
                delegated_scope: owner("team:architecture"),
                requested_scope: owner("team:release"),
                expected_code: Some("delegation_scope_mismatch"),
            },
            Case {
                name: "normalized child path",
                delegated_scope: path("src/**"),
                requested_scope: path("src/lib.rs"),
                expected_code: None,
            },
            Case {
                name: "path traversal",
                delegated_scope: path("src/**"),
                requested_scope: path("src/../Cargo.toml"),
                expected_code: Some("non_canonical_path_scope"),
            },
        ];
        for case in cases {
            let proposer = actor("agent:team");
            let policy = policy(
                AutomationReviewMode::AnyReviewer,
                AutomationRoleSeparation::None,
                false,
                true,
                0,
                case.delegated_scope.clone(),
            );
            let delegation = delegation(
                proposer.clone(),
                AutomationReviewMode::AnyReviewer,
                false,
                0,
                case.delegated_scope,
                &policy,
            );
            let scenario = Scenario {
                delegation,
                policy,
                resolved_scope_projects: match &case.requested_scope {
                    AutomationScope::Path { .. }
                    | AutomationScope::PlannedElement { .. }
                    | AutomationScope::Relationship { .. }
                    | AutomationScope::Ownership { .. } => vec![ResolvedScopeProject {
                        scope: case.requested_scope.clone(),
                        project_id: id("project:test"),
                        status: ScopeResolutionStatus::Current,
                        resolution_witness: witness('b'),
                    }],
                    _ => Vec::new(),
                },
                scopes: vec![case.requested_scope],
                proposer,
                reviews: vec![review("human:reviewer", case.name)],
                applier: Some(actor("agent:applier")),
                delegated_role: DelegatedRole::Proposer,
                canonical_state: Vec::new(),
                consumed: BTreeSet::new(),
                evaluated_at: id("2026-07-29T00:00:00Z"),
                risk: AutomationRiskSeverity::Low,
                impact: 1,
            };
            let result = validate_delegation(&scenario.request());
            match case.expected_code {
                None => assert!(result.is_ok(), "{}: {result:?}", case.name),
                Some(code) => {
                    assert_eq!(
                        result.unwrap_err().details["delegation_code"],
                        code,
                        "{}",
                        case.name
                    );
                }
            }
        }
    }

    #[test]
    fn typed_scope_resolution_statuses_fail_closed() {
        let cases = [
            (ScopeResolutionStatus::Stale, "stale_typed_selector"),
            (ScopeResolutionStatus::Ambiguous, "ambiguous_typed_selector"),
            (ScopeResolutionStatus::Partial, "partial_typed_selector"),
            (ScopeResolutionStatus::Missing, "missing_typed_selector"),
            (
                ScopeResolutionStatus::Unsupported,
                "unsupported_typed_selector",
            ),
        ];
        for (status, expected_code) in cases {
            let proposer = actor("agent:owner");
            let requested = owner("team:architecture");
            let policy = policy(
                AutomationReviewMode::AnyReviewer,
                AutomationRoleSeparation::None,
                false,
                true,
                0,
                requested.clone(),
            );
            let delegation = delegation(
                proposer.clone(),
                AutomationReviewMode::AnyReviewer,
                false,
                0,
                requested.clone(),
                &policy,
            );
            let scenario = Scenario {
                delegation,
                policy,
                scopes: vec![requested.clone()],
                proposer,
                reviews: vec![review("human:reviewer", "typed-status")],
                applier: Some(actor("agent:owner")),
                delegated_role: DelegatedRole::Proposer,
                canonical_state: Vec::new(),
                resolved_scope_projects: vec![ResolvedScopeProject {
                    scope: requested,
                    project_id: id("project:test"),
                    status,
                    resolution_witness: witness('b'),
                }],
                consumed: BTreeSet::new(),
                evaluated_at: id("2026-07-29T00:00:00Z"),
                risk: AutomationRiskSeverity::Low,
                impact: 1,
            };
            let error = validate_delegation(&scenario.request()).unwrap_err();
            assert_eq!(error.details["delegation_code"], expected_code);
        }
    }

    #[test]
    fn path_resolution_requires_current_same_project_evidence() {
        struct Case {
            name: &'static str,
            status: ScopeResolutionStatus,
            project_id: &'static str,
            expected_code: &'static str,
        }
        let cases = [
            Case {
                name: "stale path resolution",
                status: ScopeResolutionStatus::Stale,
                project_id: "project:test",
                expected_code: "stale_typed_selector",
            },
            Case {
                name: "cross-project path resolution",
                status: ScopeResolutionStatus::Current,
                project_id: "project:other",
                expected_code: "scope_project_mismatch",
            },
        ];
        for case in cases {
            let mut scenario = solo();
            scenario.resolved_scope_projects[0].status = case.status;
            scenario.resolved_scope_projects[0].project_id = id(case.project_id);

            let error = validate_delegation(&scenario.request()).unwrap_err();
            assert_eq!(
                error.details["delegation_code"], case.expected_code,
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn controlled_proposer_is_authorized_with_pending_review_requirement() {
        let proposer = actor("agent:proposer");
        let policy = policy(
            AutomationReviewMode::SeparateReviewer,
            AutomationRoleSeparation::ReviewerDistinctFromProposer,
            false,
            false,
            0,
            project_scope(),
        );
        let delegation = delegation(
            proposer.clone(),
            AutomationReviewMode::SeparateReviewer,
            false,
            0,
            project_scope(),
            &policy,
        );
        let scenario = Scenario {
            delegation,
            policy,
            scopes: vec![project_scope()],
            proposer,
            reviews: Vec::new(),
            applier: Some(actor("agent:applier")),
            delegated_role: DelegatedRole::Proposer,
            canonical_state: Vec::new(),
            resolved_scope_projects: Vec::new(),
            consumed: BTreeSet::new(),
            evaluated_at: id("2026-07-29T00:00:00Z"),
            risk: AutomationRiskSeverity::Low,
            impact: 1,
        };

        let validated = validate_delegation(&scenario.request()).unwrap();
        assert_eq!(
            validated.review_requirement.policy_review_mode,
            AutomationReviewMode::SeparateReviewer
        );
        assert_eq!(
            validated.review_requirement.delegation_review_mode,
            AutomationReviewMode::SeparateReviewer
        );
        assert!(
            validated
                .review_requirement
                .completion_required_before_apply
        );
    }

    #[test]
    fn delegated_reviewer_is_authorized_to_deny() {
        let proposer = actor("agent:proposer");
        let reviewer = actor("human:reviewer");
        let policy = policy(
            AutomationReviewMode::SeparateReviewer,
            AutomationRoleSeparation::ReviewerDistinctFromProposer,
            false,
            false,
            0,
            project_scope(),
        );
        let delegation = delegation(
            reviewer.clone(),
            AutomationReviewMode::SeparateReviewer,
            false,
            0,
            project_scope(),
            &policy,
        );
        let scenario = Scenario {
            delegation,
            policy,
            scopes: vec![project_scope()],
            proposer,
            reviews: vec![review_with_decision(
                reviewer.actor_id.as_str(),
                "denied",
                AutomationReviewDecision::Denied,
            )],
            applier: Some(actor("agent:applier")),
            delegated_role: DelegatedRole::Reviewer,
            canonical_state: Vec::new(),
            resolved_scope_projects: Vec::new(),
            consumed: BTreeSet::new(),
            evaluated_at: id("2026-07-29T00:00:00Z"),
            risk: AutomationRiskSeverity::Low,
            impact: 1,
        };

        assert!(validate_delegation(&scenario.request()).is_ok());
    }

    #[test]
    fn review_timing_distinguishes_before_and_after_apply_controls() {
        fn applier_scenario(timing: AutomationReviewTiming) -> Scenario {
            let proposer = actor("agent:proposer");
            let applier = actor("agent:applier");
            let mut policy = policy(
                AutomationReviewMode::AnyReviewer,
                AutomationRoleSeparation::None,
                false,
                false,
                0,
                project_scope(),
            );
            policy.rules[0].review_timing = timing;
            stamp_policy(&mut policy);
            let delegation = delegation(
                applier.clone(),
                AutomationReviewMode::AnyReviewer,
                false,
                0,
                project_scope(),
                &policy,
            );
            Scenario {
                delegation,
                policy,
                scopes: vec![project_scope()],
                proposer,
                reviews: Vec::new(),
                applier: Some(applier),
                delegated_role: DelegatedRole::Applier,
                canonical_state: Vec::new(),
                resolved_scope_projects: Vec::new(),
                consumed: BTreeSet::new(),
                evaluated_at: id("2026-07-29T00:00:00Z"),
                risk: AutomationRiskSeverity::Low,
                impact: 1,
            }
        }

        let after_apply = applier_scenario(AutomationReviewTiming::AfterApply);
        let validated = validate_delegation(&after_apply.request()).unwrap();
        assert!(
            !validated
                .review_requirement
                .completion_required_before_apply
        );
        assert!(validated.review_requirement.completion_required_after_apply);

        let mut before_and_after = applier_scenario(AutomationReviewTiming::BeforeAndAfter);
        let error = validate_delegation(&before_and_after.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "policy_review_unsatisfied"
        );
        before_and_after.reviews = vec![review("human:reviewer", "before-and-after")];
        let validated = validate_delegation(&before_and_after.request()).unwrap();
        assert!(
            validated
                .review_requirement
                .completion_required_before_apply
        );
        assert!(validated.review_requirement.completion_required_after_apply);
    }

    #[test]
    fn segregated_duties_and_quorum_are_enforced() {
        struct Case {
            name: &'static str,
            reviews: Vec<AutomationReview>,
            applier: AutomationActor,
            expected_code: Option<&'static str>,
        }
        let cases = [
            Case {
                name: "three distinct actors and quorum",
                reviews: vec![
                    review("human:reviewer-a", "a"),
                    review("human:reviewer-b", "b"),
                ],
                applier: actor("agent:applier"),
                expected_code: None,
            },
            Case {
                name: "quorum shortfall",
                reviews: vec![review("human:reviewer-a", "a")],
                applier: actor("agent:applier"),
                expected_code: Some("policy_review_unsatisfied"),
            },
            Case {
                name: "denied before application",
                reviews: vec![
                    review("human:reviewer-a", "a"),
                    review_with_decision("human:reviewer-b", "b", AutomationReviewDecision::Denied),
                ],
                applier: actor("agent:applier"),
                expected_code: Some("review_denied"),
            },
            Case {
                name: "reviewer applies",
                reviews: vec![
                    review("human:reviewer-a", "a"),
                    review("agent:applier", "b"),
                ],
                applier: actor("agent:applier"),
                expected_code: Some("role_separation_violated"),
            },
        ];
        for case in cases {
            let proposer = actor("agent:proposer");
            let applier = case.applier;
            let policy = policy(
                AutomationReviewMode::Quorum,
                AutomationRoleSeparation::AllRolesDistinct,
                false,
                false,
                2,
                project_scope(),
            );
            let delegation = delegation(
                applier.clone(),
                AutomationReviewMode::Quorum,
                false,
                2,
                project_scope(),
                &policy,
            );
            let scenario = Scenario {
                delegation,
                policy,
                scopes: vec![project_scope()],
                proposer,
                reviews: case.reviews,
                applier: Some(applier),
                delegated_role: DelegatedRole::Applier,
                canonical_state: Vec::new(),
                resolved_scope_projects: Vec::new(),
                consumed: BTreeSet::new(),
                evaluated_at: id("2026-07-29T00:00:00Z"),
                risk: AutomationRiskSeverity::Low,
                impact: 1,
            };
            let result = validate_delegation(&scenario.request());
            match case.expected_code {
                None => assert!(result.is_ok(), "{}: {result:?}", case.name),
                Some(code) => assert_eq!(
                    result.unwrap_err().details["delegation_code"],
                    code,
                    "{}",
                    case.name
                ),
            }
        }
    }

    #[test]
    fn expiry_revocation_mismatch_underscope_and_limits_fail_stably() {
        struct Case {
            name: &'static str,
            mutate: fn(&mut Scenario),
            expected_code: &'static str,
        }
        let cases = [
            Case {
                name: "expired",
                mutate: |scenario| scenario.evaluated_at = id("2026-08-28T21:00:00Z"),
                expected_code: "delegation_expired",
            },
            Case {
                name: "revoked",
                mutate: |scenario| {
                    scenario.delegation.revoked_at = Some(id("2026-07-28T22:00:00Z"));
                    scenario.delegation.revision.recorded_at = id("2026-07-28T23:00:00Z");
                    stamp_delegation(&mut scenario.delegation);
                },
                expected_code: "delegation_revoked",
            },
            Case {
                name: "delegation revision from future",
                mutate: |scenario| {
                    scenario.delegation.revision.recorded_at = id("2026-07-29T00:00:01Z");
                    stamp_delegation(&mut scenario.delegation);
                },
                expected_code: "delegation_revision_from_future",
            },
            Case {
                name: "policy revision from future",
                mutate: |scenario| {
                    scenario.policy.revision.recorded_at = id("2026-07-29T00:00:01Z");
                    stamp_policy(&mut scenario.policy);
                    scenario.delegation.policy_constraints = vec![policy_witness(&scenario.policy)];
                    stamp_delegation(&mut scenario.delegation);
                },
                expected_code: "policy_revision_from_future",
            },
            Case {
                name: "subject mismatch",
                mutate: |scenario| scenario.proposer = actor("agent:other"),
                expected_code: "delegated_role_mismatch",
            },
            Case {
                name: "underscoped",
                mutate: |scenario| {
                    let requested = path("docs/guide.md");
                    scenario.scopes = vec![requested.clone()];
                    scenario.resolved_scope_projects = vec![ResolvedScopeProject {
                        scope: requested,
                        project_id: id("project:test"),
                        status: ScopeResolutionStatus::Current,
                        resolution_witness: witness('b'),
                    }];
                },
                expected_code: "delegation_scope_mismatch",
            },
            Case {
                name: "over risk",
                mutate: |scenario| scenario.risk = AutomationRiskSeverity::High,
                expected_code: "delegation_risk_exceeded",
            },
            Case {
                name: "over impact",
                mutate: |scenario| scenario.impact = 33,
                expected_code: "delegation_impact_exceeded",
            },
        ];
        for case in cases {
            let mut scenario = solo();
            scenario.delegation.scopes = vec![path("src/**")];
            stamp_delegation(&mut scenario.delegation);
            (case.mutate)(&mut scenario);
            let error = validate_delegation(&scenario.request()).unwrap_err();
            assert_eq!(
                error.details["delegation_code"], case.expected_code,
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn blocked_policy_is_terminal() {
        let mut scenario = solo();
        scenario.policy.rules[0].handling = AutomationHandling::Blocked;
        stamp_policy(&mut scenario.policy);
        scenario.delegation.policy_constraints = vec![policy_witness(&scenario.policy)];
        stamp_delegation(&mut scenario.delegation);

        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(error.details["delegation_code"], "policy_blocked");
    }

    #[test]
    fn exception_rule_limits_route_review_without_overriding_delegated_caps() {
        let mut scenario = solo();
        scenario.policy.rules[0].exception_rule = true;
        scenario.policy.rules[0].handling = AutomationHandling::HumanDecision;
        scenario.policy.rules[0].maximum_risk = AutomationRiskSeverity::Low;
        scenario.policy.rules[0].maximum_impact = 1;
        scenario.policy.rules[0].maximum_delegation_lifetime_seconds = 1;
        scenario.policy.rules[0].mandatory_exception_codes = vec![id("risk:destructive")];
        stamp_policy(&mut scenario.policy);
        scenario.delegation.maximum_risk = AutomationRiskSeverity::High;
        scenario.delegation.maximum_impact = 8;
        scenario.delegation.policy_constraints = vec![policy_witness(&scenario.policy)];
        stamp_delegation(&mut scenario.delegation);
        scenario.risk = AutomationRiskSeverity::Medium;
        scenario.impact = 2;

        let validated = validate_delegation(&scenario.request()).unwrap();
        assert_eq!(
            validated.review_requirement.policy_review_mode,
            AutomationReviewMode::SameActor
        );

        scenario.delegation.maximum_risk = AutomationRiskSeverity::Low;
        stamp_delegation(&mut scenario.delegation);
        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(error.details["delegation_code"], "delegation_risk_exceeded");

        let mut routine = solo();
        routine.policy.rules[0].maximum_delegation_lifetime_seconds = 1;
        stamp_policy(&mut routine.policy);
        routine.delegation.policy_constraints = vec![policy_witness(&routine.policy)];
        stamp_delegation(&mut routine.delegation);
        let error = validate_delegation(&routine.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "delegation_lifetime_exceeded"
        );
    }

    fn integration_evidence(name: &str, evaluated_at: &V6Identity) -> Vec<AutomationEvidence> {
        [
            AutomationEvidenceKind::Architecture,
            AutomationEvidenceKind::ChangeContract,
            AutomationEvidenceKind::Policy,
            AutomationEvidenceKind::Delegation,
            AutomationEvidenceKind::Review,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| AutomationEvidence {
            evidence_id: id(format!("evidence:{name}:{index}")),
            kind,
            source: id("source:integration-test"),
            content_witness: witness(
                char::from_digit(u32::try_from(index + 1).unwrap(), 10).unwrap(),
            ),
            observed_at: evaluated_at.clone(),
            freshness: AutomationEvidenceFreshness::Current,
        })
        .collect()
    }

    fn integration_facts(name: &str, ambiguity: FactStatus, impact: usize) -> ActionRiskFacts {
        ActionRiskFacts {
            mutation: MutationKind::Modify,
            record_status: FactStatus::Current,
            relationship_vocabulary: crate::risk_classification::RelationshipVocabularyEffect::None,
            relationship_type_id: None,
            relationship_vocabulary_authority:
                AutomationRelationshipVocabularyAuthority::NotApplicable,
            architecture: ArchitectureEffect::None,
            architecture_status: FactStatus::Current,
            scope_effect: ScopeEffect::SameScope,
            public_surface: PublicSurface::Internal,
            sensitive_boundaries: Vec::new(),
            ambiguity_status: ambiguity,
            impact: ImpactFacts {
                metric: AutomationImpactMetric::AffectedElements,
                affected_count: u64::try_from(impact).unwrap(),
                affected_element_ids: (0..impact)
                    .map(|index| id(format!("element:{name}:{index}")))
                    .collect(),
                status: FactStatus::Current,
                content_witness: witness('6'),
            },
            reversal: ReversalSupport::Available,
            explicit_exception_codes: Vec::new(),
        }
    }

    fn validated_selected_preflight(
        catalog: &AutomationPolicyCatalog,
        selection: &crate::profile_selection::EffectiveProfileSelection,
        selection_store_path: &Path,
        invocation_override: Option<&crate::profile_selection::ProfileSelectionTarget>,
        name: &str,
        ambiguity: FactStatus,
        impact: usize,
    ) -> (
        crate::risk_classification::RiskPreflight,
        ValidatedDelegation,
        Vec<AutomationEvidence>,
    ) {
        let project_id = selection.project_id.clone();
        let evaluated_at = id("2026-07-29T00:00:00Z");
        let expanded = catalog.expand_profile(selection.profile).unwrap();
        let scope = path("src/lib.rs");
        let evidence = integration_evidence(name, &evaluated_at);
        let operation = AutomationOperation {
            action_id: id(format!("action:{name}")),
            action_class: AutomationActionClass::ArchitectureMutation,
            scopes: vec![scope.clone()],
            payload_witness: witness('7'),
            before_witness: Some(witness('8')),
            after_witness: Some(witness('9')),
        };
        let facts = integration_facts(name, ambiguity, impact);
        let evidence_ids = evidence
            .iter()
            .map(|item| item.evidence_id.clone())
            .collect::<Vec<_>>();
        let preflight = preflight_action(
            catalog,
            &RiskPreflightRequest {
                project_id: &project_id,
                evaluated_at: &evaluated_at,
                effective_selection: selection,
                selection_store_path,
                invocation_override,
                delegation_lifetime_seconds: 86_400,
                evidence: &evidence,
                operation: &operation,
                facts: &facts,
                evidence_ids: &evidence_ids,
                delegated_role: DelegatedRole::Proposer,
            },
        )
        .unwrap();
        assert!(
            preflight
                .effective_rule
                .as_ref()
                .is_some_and(|winner| winner.rule.exception_rule)
        );

        let mut scenario = solo();
        scenario.policy = expanded.policy;
        scenario.scopes = vec![scope];
        scenario.reviews.clear();
        scenario.applier = None;
        scenario.risk = preflight.risk;
        scenario.impact = preflight.impact;
        scenario.delegation.maximum_risk = AutomationRiskSeverity::Critical;
        scenario.delegation.maximum_impact = 512;
        scenario.delegation.policy_constraints = vec![policy_witness(&scenario.policy)];
        stamp_delegation(&mut scenario.delegation);
        let mut request = scenario.request();
        request.operation_witness = &preflight.operation_witness;
        request.risk_preflight_witness = &preflight.preflight_witness;
        let validated = validate_delegation(&request).unwrap();
        (preflight, validated, evidence)
    }

    fn run_risk_delegation_integration(name: &str, ambiguity: FactStatus, impact: usize) {
        let project_id = id("project:test");
        let evaluated_at = id("2026-07-29T00:00:00Z");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let target = target_for_profile(&catalog, AutomationProfile::Solo).unwrap();
        let store_path = Path::new("unused-selection-store");
        let selection = resolve_effective_profile(
            store_path,
            &catalog,
            &project_id,
            Some(&target),
            &evaluated_at,
        )
        .unwrap();
        let (preflight, validated, evidence) = validated_selected_preflight(
            &catalog,
            &selection,
            store_path,
            Some(&target),
            name,
            ambiguity,
            impact,
        );
        let decision =
            finalize_preflight(&catalog, store_path, Some(&target), &preflight, &validated)
                .unwrap();
        assert_eq!(decision.handling, AutomationHandling::HumanDecision);
        assert_eq!(decision.risk_preflight_witness, preflight.preflight_witness);
        assert_eq!(decision.facts_witness, preflight.facts_witness);
        assert_eq!(decision.evidence, evidence);

        let mut tampered = validated.clone();
        tampered.validated_context.impact += 1;
        let error = finalize_preflight(
            &catalog,
            Path::new("unused-selection-store"),
            Some(&target),
            &preflight,
            &tampered,
        )
        .unwrap_err();
        assert_eq!(
            error.details.get("delegation_code").map(String::as_str),
            Some("invalid_validated_delegation")
        );
    }

    #[test]
    fn real_risk_preflight_delegation_and_finalization_cover_exception_routes() {
        for (name, ambiguity, impact) in [
            ("ambiguity", FactStatus::Indeterminate, 1_usize),
            ("large-impact", FactStatus::Current, 257_usize),
        ] {
            run_risk_delegation_integration(name, ambiguity, impact);
        }
    }

    #[test]
    fn repository_selection_head_change_rejects_an_old_preflight_token() {
        let directory = tempfile::tempdir().unwrap();
        let store = directory.path().join("selection.jsonl");
        let project_id = id("project:test");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let solo_target = target_for_profile(&catalog, AutomationProfile::Solo).unwrap();
        let solo_preview = preview_set_profile(
            &store,
            &catalog,
            &project_id,
            solo_target,
            ProfileSelectionMutation {
                revision_id: id("selection-revision:solo:1"),
                expected_current: None,
                recorded_at: id("2026-07-28T22:00:00Z"),
                actor: actor("human:selection-admin"),
                producer: producer(),
                reason: "Select Solo".into(),
            },
        )
        .unwrap();
        apply_profile_selection_preview(&store, &catalog, &solo_preview, false).unwrap();
        let evaluated_at = id("2026-07-29T00:00:00Z");
        let solo_selection =
            resolve_effective_profile(&store, &catalog, &project_id, None, &evaluated_at).unwrap();
        let (preflight, validated, _) = validated_selected_preflight(
            &catalog,
            &solo_selection,
            &store,
            None,
            "stale-selection",
            FactStatus::Indeterminate,
            1,
        );

        let segregated_target =
            target_for_profile(&catalog, AutomationProfile::Segregated).unwrap();
        let segregated_preview = preview_set_profile(
            &store,
            &catalog,
            &project_id,
            segregated_target,
            ProfileSelectionMutation {
                revision_id: id("selection-revision:segregated:2"),
                expected_current: Some(solo_preview.after),
                recorded_at: id("2026-07-29T00:01:00Z"),
                actor: actor("human:selection-admin"),
                producer: producer(),
                reason: "Tighten controls".into(),
            },
        )
        .unwrap();
        apply_profile_selection_preview(&store, &catalog, &segregated_preview, false).unwrap();

        let error = finalize_preflight(&catalog, &store, None, &preflight, &validated).unwrap_err();
        assert_eq!(
            error
                .details
                .get("risk_classifier_code")
                .map(String::as_str),
            Some("stale_preflight_selection")
        );
    }

    fn canonical_scenario() -> Scenario {
        let selector = AutomationScope::Canonical {
            selector_type: id("provider.example/component"),
            identity: id("component:one"),
            state_witness: witness('c'),
        };
        let proposer = actor("agent:canonical");
        let policy = policy(
            AutomationReviewMode::AnyReviewer,
            AutomationRoleSeparation::None,
            false,
            true,
            0,
            selector.clone(),
        );
        let delegation = delegation(
            proposer.clone(),
            AutomationReviewMode::AnyReviewer,
            false,
            0,
            selector.clone(),
            &policy,
        );
        Scenario {
            delegation,
            policy,
            scopes: vec![selector.clone()],
            proposer,
            reviews: vec![review("human:reviewer", "canonical")],
            applier: Some(actor("agent:canonical-applier")),
            delegated_role: DelegatedRole::Proposer,
            canonical_state: vec![selector.clone()],
            resolved_scope_projects: vec![ResolvedScopeProject {
                scope: selector,
                project_id: id("project:test"),
                status: ScopeResolutionStatus::Current,
                resolution_witness: witness('b'),
            }],
            consumed: BTreeSet::new(),
            evaluated_at: id("2026-07-29T00:00:00Z"),
            risk: AutomationRiskSeverity::Low,
            impact: 1,
        }
    }

    #[test]
    fn canonical_selectors_require_exact_current_state() {
        let mut scenario = canonical_scenario();
        assert!(validate_delegation(&scenario.request()).is_ok());

        scenario.canonical_state[0] = AutomationScope::Canonical {
            selector_type: id("provider.example/component"),
            identity: id("component:one"),
            state_witness: witness('f'),
        };
        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(error.details["delegation_code"], "stale_canonical_selector");
    }

    #[test]
    fn duplicate_and_conflicting_canonical_facts_fail_deterministically() {
        let mut scenario = canonical_scenario();
        scenario
            .canonical_state
            .push(scenario.canonical_state[0].clone());
        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "duplicate_canonical_scope_state"
        );
        scenario.canonical_state.pop();

        let mut conflicting_canonical = scenario.canonical_state[0].clone();
        let AutomationScope::Canonical { state_witness, .. } = &mut conflicting_canonical else {
            unreachable!("test selector is canonical");
        };
        *state_witness = witness('f');
        scenario.canonical_state.push(conflicting_canonical);
        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "ambiguous_canonical_scope_state"
        );
        scenario.canonical_state.reverse();
        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "ambiguous_canonical_scope_state"
        );
    }

    #[test]
    fn duplicate_and_conflicting_scope_project_facts_fail_deterministically() {
        let mut scenario = canonical_scenario();
        scenario
            .resolved_scope_projects
            .push(scenario.resolved_scope_projects[0].clone());
        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "duplicate_scope_project_resolution"
        );
        scenario.resolved_scope_projects.pop();

        let mut conflicting_resolution = scenario.resolved_scope_projects[0].clone();
        conflicting_resolution.project_id = id("project:other");
        scenario
            .resolved_scope_projects
            .push(conflicting_resolution);
        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "ambiguous_scope_project_resolution"
        );
        scenario.resolved_scope_projects.reverse();
        let error = validate_delegation(&scenario.request()).unwrap_err();
        assert_eq!(
            error.details["delegation_code"],
            "ambiguous_scope_project_resolution"
        );
    }
}
