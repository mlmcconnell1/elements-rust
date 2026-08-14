//! Retained Specification 6 planned-assertion histories and authoring transitions.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    ApplicabilityContext, AssertionLifecycle, AssertionLifecycleDecision,
    AssertionLifecycleDecisionKind, ContentWitness, PlannedArchitectureAssertion,
    PlannedAssertionTarget, ProjectId, V6_PLANNED_ASSERTION_SCHEMA_VERSION, V6Identity,
    V6Provenance, V6ProvenanceKind, V6RealizationWorkReference, V6Record,
    compute_v6_content_witness, validate_v6_records,
};
use serde::Serialize;

use crate::{DomainError, DomainErrorKind};

/// Authored content for the first revision of a stable assertion.
#[derive(Clone, Debug)]
pub struct AssertionProposal {
    pub assertion_id: V6Identity,
    pub project_id: ProjectId,
    pub applicability: ApplicabilityContext,
    pub rationale: String,
    pub target: PlannedAssertionTarget,
    pub realization_work_refs: Vec<V6RealizationWorkReference>,
}

/// Replacement content requested during review of a proposed or deferred assertion.
#[derive(Clone, Debug)]
pub struct AssertionRevision {
    pub applicability: ApplicabilityContext,
    pub rationale: String,
    pub target: PlannedAssertionTarget,
    pub realization_work_refs: Vec<V6RealizationWorkReference>,
}

/// Exact authoring metadata for one immutable revision.
#[derive(Clone, Debug)]
pub struct RevisionAttribution {
    pub revision_id: V6Identity,
    pub recorded_at: V6Identity,
    pub provenance: V6Provenance,
}

/// Attributable review or terminal decision.
#[derive(Clone, Debug)]
pub struct ReviewAttribution {
    pub actor: V6Identity,
    pub authority_witness: ContentWitness,
    pub rationale: V6Identity,
}

/// Supported retained lifecycle and review mutations after initial proposal.
#[derive(Clone, Debug)]
pub enum AssertionTransition {
    /// Retain review feedback as a new proposed revision with replacement content.
    Revise(Box<AssertionRevision>),
    Accept(ReviewAttribution),
    /// Defer review; attribution and the supplied reason are retained on the new revision.
    Defer {
        rationale: String,
    },
    /// Reject a proposal while retaining the reviewed revision and decision.
    Reject(ReviewAttribution),
    /// Withdraw a previously accepted assertion.
    Withdraw(ReviewAttribution),
    NotApplicable(ReviewAttribution),
    Replace {
        decision: ReviewAttribution,
        replacement_assertion_id: V6Identity,
    },
    Supersede {
        decision: ReviewAttribution,
        replacement_assertion_id: V6Identity,
    },
}

/// Typed commands understood by the planned-assertion lifecycle policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionLifecycleCommand {
    Revise,
    Accept,
    Defer,
    Reject,
    Withdraw,
    NotApplicable,
    Replace,
    Supersede,
}

/// Every lifecycle represented by the planned-assertion state machine.
pub const ASSERTION_LIFECYCLES: [AssertionLifecycle; 6] = [
    AssertionLifecycle::Proposed,
    AssertionLifecycle::Accepted,
    AssertionLifecycle::Deferred,
    AssertionLifecycle::Withdrawn,
    AssertionLifecycle::NotApplicable,
    AssertionLifecycle::Superseded,
];

/// Every typed command represented by the planned-assertion state machine.
pub const ASSERTION_LIFECYCLE_COMMANDS: [AssertionLifecycleCommand; 8] = [
    AssertionLifecycleCommand::Revise,
    AssertionLifecycleCommand::Accept,
    AssertionLifecycleCommand::Defer,
    AssertionLifecycleCommand::Reject,
    AssertionLifecycleCommand::Withdraw,
    AssertionLifecycleCommand::NotApplicable,
    AssertionLifecycleCommand::Replace,
    AssertionLifecycleCommand::Supersede,
];

/// Versioned machine-readable projection of the canonical lifecycle policy.
pub const ASSERTION_LIFECYCLE_POLICY_SCHEMA_VERSION: &str =
    "elements.planned_assertion.lifecycle-policy/1.0";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AssertionLifecyclePolicyCapability {
    pub schema_version: &'static str,
    pub state_count: usize,
    pub command_count: usize,
    pub entries: Vec<AssertionLifecyclePolicyEntry>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AssertionLifecyclePolicyEntry {
    pub current_state: AssertionLifecycle,
    pub command: AssertionLifecycleCommand,
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_state: Option<AssertionLifecycle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_kind: Option<AssertionLifecycleDecisionKind>,
    pub terminal: bool,
    pub requires_replacement_assertion_id: bool,
}

/// Returns the complete 6-state by 8-command policy matrix.
#[must_use]
pub fn assertion_lifecycle_policy_capability() -> AssertionLifecyclePolicyCapability {
    let entries = ASSERTION_LIFECYCLES
        .into_iter()
        .flat_map(|current_state| {
            ASSERTION_LIFECYCLE_COMMANDS
                .into_iter()
                .map(
                    move |command| match assertion_lifecycle_policy(current_state, command) {
                        Ok(policy) => AssertionLifecyclePolicyEntry {
                            current_state,
                            command,
                            valid: true,
                            result_state: Some(policy.next_lifecycle),
                            decision_kind: policy.decision_kind,
                            terminal: policy.terminal,
                            requires_replacement_assertion_id: policy
                                .requires_replacement_assertion_id,
                        },
                        Err(_) => AssertionLifecyclePolicyEntry {
                            current_state,
                            command,
                            valid: false,
                            result_state: None,
                            decision_kind: None,
                            terminal: false,
                            requires_replacement_assertion_id: false,
                        },
                    },
                )
        })
        .collect();
    AssertionLifecyclePolicyCapability {
        schema_version: ASSERTION_LIFECYCLE_POLICY_SCHEMA_VERSION,
        state_count: ASSERTION_LIFECYCLES.len(),
        command_count: ASSERTION_LIFECYCLE_COMMANDS.len(),
        entries,
    }
}

#[allow(clippy::unnecessary_wraps)]
const fn allowed_policy(
    next_lifecycle: AssertionLifecycle,
    decision_kind: Option<AssertionLifecycleDecisionKind>,
    requires_replacement_assertion_id: bool,
) -> Result<AssertionLifecyclePolicy, InvalidAssertionLifecycleTransition> {
    Ok(AssertionLifecyclePolicy {
        next_lifecycle,
        decision_kind,
        terminal: is_terminal(next_lifecycle),
        requires_replacement_assertion_id,
    })
}

const fn invalid_policy(
    current_lifecycle: AssertionLifecycle,
    command: AssertionLifecycleCommand,
) -> Result<AssertionLifecyclePolicy, InvalidAssertionLifecycleTransition> {
    Err(InvalidAssertionLifecycleTransition {
        current_lifecycle,
        command,
    })
}

/// The exact result and decision requirements of an allowed lifecycle command.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AssertionLifecyclePolicy {
    pub next_lifecycle: AssertionLifecycle,
    pub decision_kind: Option<AssertionLifecycleDecisionKind>,
    pub terminal: bool,
    pub requires_replacement_assertion_id: bool,
}

/// Typed explanation for a command rejected by the lifecycle policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct InvalidAssertionLifecycleTransition {
    pub current_lifecycle: AssertionLifecycle,
    pub command: AssertionLifecycleCommand,
}

/// Returns the canonical result for one planned-assertion lifecycle command.
///
/// This is the only transition matrix for planned assertions. Authoring and
/// retained-history validation both consume this policy.
///
/// # Errors
/// Returns [`InvalidAssertionLifecycleTransition`] when the command is not
/// allowed from the supplied current lifecycle.
pub const fn assertion_lifecycle_policy(
    current_lifecycle: AssertionLifecycle,
    command: AssertionLifecycleCommand,
) -> Result<AssertionLifecyclePolicy, InvalidAssertionLifecycleTransition> {
    match command {
        AssertionLifecycleCommand::Revise => match current_lifecycle {
            AssertionLifecycle::Proposed | AssertionLifecycle::Deferred => {
                allowed_policy(AssertionLifecycle::Proposed, None, false)
            }
            _ => invalid_policy(current_lifecycle, command),
        },
        AssertionLifecycleCommand::Accept => match current_lifecycle {
            AssertionLifecycle::Proposed | AssertionLifecycle::Deferred => allowed_policy(
                AssertionLifecycle::Accepted,
                Some(AssertionLifecycleDecisionKind::Acceptance),
                false,
            ),
            _ => invalid_policy(current_lifecycle, command),
        },
        AssertionLifecycleCommand::Defer => match current_lifecycle {
            AssertionLifecycle::Proposed => {
                allowed_policy(AssertionLifecycle::Deferred, None, false)
            }
            _ => invalid_policy(current_lifecycle, command),
        },
        AssertionLifecycleCommand::Reject => match current_lifecycle {
            AssertionLifecycle::Proposed | AssertionLifecycle::Deferred => allowed_policy(
                AssertionLifecycle::Withdrawn,
                Some(AssertionLifecycleDecisionKind::Withdrawal),
                false,
            ),
            _ => invalid_policy(current_lifecycle, command),
        },
        AssertionLifecycleCommand::Withdraw => match current_lifecycle {
            AssertionLifecycle::Accepted => allowed_policy(
                AssertionLifecycle::Withdrawn,
                Some(AssertionLifecycleDecisionKind::Withdrawal),
                false,
            ),
            _ => invalid_policy(current_lifecycle, command),
        },
        AssertionLifecycleCommand::NotApplicable => match current_lifecycle {
            AssertionLifecycle::Proposed
            | AssertionLifecycle::Deferred
            | AssertionLifecycle::Accepted => allowed_policy(
                AssertionLifecycle::NotApplicable,
                Some(AssertionLifecycleDecisionKind::NotApplicable),
                false,
            ),
            _ => invalid_policy(current_lifecycle, command),
        },
        AssertionLifecycleCommand::Replace => match current_lifecycle {
            AssertionLifecycle::Proposed
            | AssertionLifecycle::Deferred
            | AssertionLifecycle::Accepted => allowed_policy(
                AssertionLifecycle::Withdrawn,
                Some(AssertionLifecycleDecisionKind::Replacement),
                true,
            ),
            _ => invalid_policy(current_lifecycle, command),
        },
        AssertionLifecycleCommand::Supersede => match current_lifecycle {
            AssertionLifecycle::Accepted => allowed_policy(
                AssertionLifecycle::Superseded,
                Some(AssertionLifecycleDecisionKind::Supersession),
                true,
            ),
            _ => invalid_policy(current_lifecycle, command),
        },
    }
}

impl AssertionTransition {
    /// Stable operation name used in previews and audit responses.
    #[must_use]
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Revise(_) => "revise",
            Self::Accept(_) => "accept",
            Self::Defer { .. } => "defer",
            Self::Reject(_) => "reject",
            Self::Withdraw(_) => "withdraw",
            Self::NotApplicable(_) => "not_applicable",
            Self::Replace { .. } => "replace",
            Self::Supersede { .. } => "supersede",
        }
    }

    /// Returns the canonical policy command represented by this domain value.
    #[must_use]
    pub const fn lifecycle_command(&self) -> AssertionLifecycleCommand {
        match self {
            Self::Revise(_) => AssertionLifecycleCommand::Revise,
            Self::Accept(_) => AssertionLifecycleCommand::Accept,
            Self::Defer { .. } => AssertionLifecycleCommand::Defer,
            Self::Reject(_) => AssertionLifecycleCommand::Reject,
            Self::Withdraw(_) => AssertionLifecycleCommand::Withdraw,
            Self::NotApplicable(_) => AssertionLifecycleCommand::NotApplicable,
            Self::Replace { .. } => AssertionLifecycleCommand::Replace,
            Self::Supersede { .. } => AssertionLifecycleCommand::Supersede,
        }
    }
}

/// Result of comparing assertion applicability to an evaluation context.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicabilityMatch {
    Applicable,
    Indeterminate,
    Incompatible,
}

/// Why a current assertion may or may not constrain reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NormativeEligibility {
    Normative,
    Proposed,
    Deferred,
    Terminal,
    UnattributedAcceptance,
    DerivedOrObserved,
    ApplicabilityIndeterminate,
    ApplicabilityIncompatible,
}

/// Validated retained assertion histories indexed by living identity.
#[derive(Clone, Debug, Default)]
pub struct RetainedAssertions {
    histories: BTreeMap<String, Vec<PlannedArchitectureAssertion>>,
    revision_ids: BTreeSet<String>,
}

impl RetainedAssertions {
    /// Builds retained histories after complete v6 validation.
    ///
    /// # Errors
    /// Returns a typed invalid-input error for malformed, conflicting, or gapped histories.
    pub fn try_from_records(
        records: impl IntoIterator<Item = PlannedArchitectureAssertion>,
    ) -> Result<Self, DomainError> {
        let records = records.into_iter().collect::<Vec<_>>();
        let wrapped = records
            .iter()
            .cloned()
            .map(V6Record::PlannedAssertion)
            .collect::<Vec<_>>();
        let validation = validate_v6_records(&wrapped);
        if let Some(issue) = validation.issues.first() {
            return Err(invalid(format!(
                "{} {}: {}",
                issue.record_id, issue.field, issue.message
            )));
        }
        let mut histories = BTreeMap::<String, Vec<PlannedArchitectureAssertion>>::new();
        let mut revision_ids = BTreeSet::new();
        for record in records {
            if !revision_ids.insert(record.id.to_string()) {
                return Err(conflict(format!(
                    "assertion revision identity {:?} is already retained",
                    record.id.as_str()
                )));
            }
            histories
                .entry(record.assertion_id.to_string())
                .or_default()
                .push(record);
        }
        for history in histories.values_mut() {
            history.sort_by_key(|record| record.revision);
            validate_history(history)?;
        }
        Ok(Self {
            histories,
            revision_ids,
        })
    }

    /// Returns the immutable history for one living assertion identity.
    #[must_use]
    pub fn history(&self, assertion_id: &str) -> &[PlannedArchitectureAssertion] {
        self.histories.get(assertion_id).map_or(&[], Vec::as_slice)
    }

    /// Returns the current revision for one living assertion identity.
    #[must_use]
    pub fn current(&self, assertion_id: &str) -> Option<&PlannedArchitectureAssertion> {
        self.history(assertion_id).last()
    }

    /// Returns every current revision in stable living-identity order.
    pub fn current_revisions(&self) -> impl Iterator<Item = &PlannedArchitectureAssertion> {
        self.histories.values().filter_map(|history| history.last())
    }

    /// Selects only attributable, accepted, applicable, non-derived assertions.
    pub fn normative<'a>(
        &'a self,
        context: &'a ApplicabilityContext,
    ) -> impl Iterator<Item = &'a PlannedArchitectureAssertion> + 'a {
        self.current_revisions()
            .filter(|record| eligibility(record, context) == NormativeEligibility::Normative)
    }

    /// Creates and validates the first immutable revision without mutating this history.
    ///
    /// # Errors
    /// Rejects living or exact identity collisions and invalid records.
    pub fn preview_proposal(
        &self,
        attribution: RevisionAttribution,
        proposal: AssertionProposal,
    ) -> Result<PlannedArchitectureAssertion, DomainError> {
        if self.histories.contains_key(proposal.assertion_id.as_str()) {
            return Err(conflict(format!(
                "planned assertion {:?} already exists",
                proposal.assertion_id.as_str()
            )));
        }
        self.reject_revision_collision(&attribution.revision_id)?;
        finalize(PlannedArchitectureAssertion {
            schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
            record_type: "planned_architecture_assertion".into(),
            id: attribution.revision_id,
            assertion_id: proposal.assertion_id,
            revision: 1,
            content_witness: zero_witness(),
            recorded_at: attribution.recorded_at,
            project_id: proposal.project_id,
            lifecycle: AssertionLifecycle::Proposed,
            applicability: proposal.applicability,
            provenance: attribution.provenance,
            rationale: proposal.rationale,
            target: proposal.target,
            realization_work_refs: proposal.realization_work_refs,
            lifecycle_decision: None,
        })
    }

    /// Creates and validates the next immutable revision without mutating this history.
    ///
    /// # Errors
    /// Rejects unknown assertions, invalid transitions, identity collisions, and invalid records.
    pub fn preview_transition(
        &self,
        assertion_id: &str,
        attribution: RevisionAttribution,
        transition: AssertionTransition,
    ) -> Result<PlannedArchitectureAssertion, DomainError> {
        let previous = self.current(assertion_id).ok_or_else(|| {
            DomainError::new(
                DomainErrorKind::NotFound,
                format!("unknown planned assertion {assertion_id:?}"),
                false,
            )
        })?;
        self.reject_revision_collision(&attribution.revision_id)?;
        let policy = assertion_lifecycle_policy(previous.lifecycle, transition.lifecycle_command())
            .map_err(|error| {
                invalid(format!(
                    "operation {} is invalid from lifecycle {:?}",
                    transition.operation(),
                    error.current_lifecycle
                ))
            })?;
        let mut candidate = previous.clone();
        candidate.id = attribution.revision_id;
        candidate.revision = candidate
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("planned assertion revision cannot be incremented"))?;
        candidate.content_witness = zero_witness();
        candidate.recorded_at = attribution.recorded_at.clone();
        candidate.provenance = attribution.provenance;
        candidate.lifecycle_decision = None;
        match transition {
            AssertionTransition::Revise(revision) => {
                candidate.lifecycle = policy.next_lifecycle;
                candidate.applicability = revision.applicability;
                candidate.rationale = revision.rationale;
                candidate.target = revision.target;
                candidate.realization_work_refs = revision.realization_work_refs;
            }
            AssertionTransition::Defer { rationale } => {
                candidate.lifecycle = policy.next_lifecycle;
                candidate.rationale = rationale;
            }
            AssertionTransition::Accept(decision)
            | AssertionTransition::Reject(decision)
            | AssertionTransition::Withdraw(decision)
            | AssertionTransition::NotApplicable(decision) => {
                apply_policy_decision(
                    &mut candidate,
                    policy,
                    decision,
                    &attribution.recorded_at,
                    None,
                )?;
            }
            AssertionTransition::Replace {
                decision,
                replacement_assertion_id,
            }
            | AssertionTransition::Supersede {
                decision,
                replacement_assertion_id,
            } => {
                apply_policy_decision(
                    &mut candidate,
                    policy,
                    decision,
                    &attribution.recorded_at,
                    Some(replacement_assertion_id),
                )?;
            }
        }
        finalize(candidate)
    }

    fn reject_revision_collision(&self, revision_id: &V6Identity) -> Result<(), DomainError> {
        if self.revision_ids.contains(revision_id.as_str()) {
            Err(conflict(format!(
                "assertion revision identity {:?} is already retained",
                revision_id.as_str()
            )))
        } else {
            Ok(())
        }
    }
}

/// Determines whether one current assertion can constrain an evaluation context.
#[must_use]
pub fn eligibility(
    record: &PlannedArchitectureAssertion,
    context: &ApplicabilityContext,
) -> NormativeEligibility {
    match record.lifecycle {
        AssertionLifecycle::Proposed => return NormativeEligibility::Proposed,
        AssertionLifecycle::Deferred => return NormativeEligibility::Deferred,
        AssertionLifecycle::Withdrawn
        | AssertionLifecycle::NotApplicable
        | AssertionLifecycle::Superseded => return NormativeEligibility::Terminal,
        AssertionLifecycle::Accepted => {}
    }
    if !matches!(
        record
            .lifecycle_decision
            .as_ref()
            .map(|decision| decision.kind),
        Some(AssertionLifecycleDecisionKind::Acceptance)
    ) {
        return NormativeEligibility::UnattributedAcceptance;
    }
    if matches!(
        record.provenance.kind,
        V6ProvenanceKind::Derived | V6ProvenanceKind::Observed
    ) {
        return NormativeEligibility::DerivedOrObserved;
    }
    match match_applicability(&record.applicability, context) {
        ApplicabilityMatch::Applicable => NormativeEligibility::Normative,
        ApplicabilityMatch::Indeterminate => NormativeEligibility::ApplicabilityIndeterminate,
        ApplicabilityMatch::Incompatible => NormativeEligibility::ApplicabilityIncompatible,
    }
}

/// Compares every dimension constrained by an assertion to an evaluation context.
#[must_use]
pub fn match_applicability(
    required: &ApplicabilityContext,
    actual: &ApplicabilityContext,
) -> ApplicabilityMatch {
    if required.project_id != actual.project_id {
        return ApplicabilityMatch::Incompatible;
    }
    let mut outcome = ApplicabilityMatch::Applicable;
    macro_rules! compare_optional {
        ($field:ident) => {
            match (&required.$field, &actual.$field) {
                (Some(left), Some(right)) if left != right => {
                    return ApplicabilityMatch::Incompatible;
                }
                (Some(_), None) => outcome = ApplicabilityMatch::Indeterminate,
                _ => {}
            }
        };
    }
    macro_rules! compare_collection {
        ($field:ident) => {
            if !required.$field.is_empty() {
                if actual.$field.is_empty() {
                    outcome = ApplicabilityMatch::Indeterminate;
                } else if required.$field != actual.$field {
                    return ApplicabilityMatch::Incompatible;
                }
            }
        };
    }
    compare_optional!(semantic_plane);
    compare_optional!(repository);
    compare_optional!(revision);
    compare_optional!(branch);
    compare_collection!(scope_element_ids);
    compare_collection!(scope_path_patterns);
    compare_optional!(language);
    compare_optional!(analyzer_id);
    compare_optional!(analyzer_version);
    compare_optional!(build_profile);
    compare_collection!(build_features);
    compare_optional!(build_target);
    compare_optional!(dependency_resolution_witness);
    compare_optional!(environment);
    compare_optional!(configuration_witness);
    compare_optional!(deployment_target);
    compare_optional!(runtime_interval);
    for (key, value) in &required.extensions {
        match actual.extensions.get(key) {
            Some(actual) if actual != value => return ApplicabilityMatch::Incompatible,
            None => outcome = ApplicabilityMatch::Indeterminate,
            Some(_) => {}
        }
    }
    outcome
}

fn validate_history(history: &[PlannedArchitectureAssertion]) -> Result<(), DomainError> {
    let Some(first) = history.first() else {
        return Ok(());
    };
    for pair in history.windows(2) {
        let previous = &pair[0];
        let current = &pair[1];
        if current.project_id != first.project_id {
            return Err(conflict(format!(
                "planned assertion {:?} changes project identity at revision {}",
                first.assertion_id.as_str(),
                current.revision
            )));
        }
        if target_kind(&current.target) != target_kind(&first.target) {
            return Err(conflict(format!(
                "planned assertion {:?} changes target kind at revision {}",
                first.assertion_id.as_str(),
                current.revision
            )));
        }
        let legal = ASSERTION_LIFECYCLE_COMMANDS.iter().any(|command| {
            assertion_lifecycle_policy(previous.lifecycle, *command)
                .is_ok_and(|policy| policy.next_lifecycle == current.lifecycle)
        });
        if !legal {
            return Err(conflict(format!(
                "planned assertion {:?} has illegal lifecycle transition {:?} -> {:?}",
                first.assertion_id.as_str(),
                previous.lifecycle,
                current.lifecycle
            )));
        }
    }
    Ok(())
}

const fn target_kind(target: &PlannedAssertionTarget) -> &'static str {
    match target {
        PlannedAssertionTarget::Node { .. } => "node",
        PlannedAssertionTarget::Relationship { .. } => "relationship",
        PlannedAssertionTarget::Placement { .. } => "placement",
        PlannedAssertionTarget::Cardinality { .. } => "cardinality",
    }
}

fn finalize(
    mut candidate: PlannedArchitectureAssertion,
) -> Result<PlannedArchitectureAssertion, DomainError> {
    let wrapped = V6Record::PlannedAssertion(candidate.clone());
    candidate.content_witness = compute_v6_content_witness(&wrapped).map_err(|error| {
        DomainError::new(
            DomainErrorKind::Internal,
            format!("compute planned assertion content witness: {error}"),
            true,
        )
    })?;
    let wrapped = V6Record::PlannedAssertion(candidate.clone());
    let validation = wrapped.validate();
    if let Some(issue) = validation.issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    Ok(candidate)
}

fn lifecycle_decision(
    decision: ReviewAttribution,
    kind: AssertionLifecycleDecisionKind,
    decided_at: &V6Identity,
    replacement_assertion_id: Option<V6Identity>,
) -> AssertionLifecycleDecision {
    AssertionLifecycleDecision {
        kind,
        actor: decision.actor,
        authority_witness: decision.authority_witness,
        decided_at: decided_at.clone(),
        rationale: decision.rationale,
        replacement_assertion_id,
    }
}

fn apply_policy_decision(
    candidate: &mut PlannedArchitectureAssertion,
    policy: AssertionLifecyclePolicy,
    decision: ReviewAttribution,
    decided_at: &V6Identity,
    replacement_assertion_id: Option<V6Identity>,
) -> Result<(), DomainError> {
    if policy.requires_replacement_assertion_id != replacement_assertion_id.is_some() {
        return Err(invalid(
            "lifecycle policy replacement identity requirement was not satisfied",
        ));
    }
    let Some(decision_kind) = policy.decision_kind else {
        return Err(invalid(
            "lifecycle policy does not require a decision attribution",
        ));
    };
    candidate.lifecycle = policy.next_lifecycle;
    candidate.lifecycle_decision = Some(lifecycle_decision(
        decision,
        decision_kind,
        decided_at,
        replacement_assertion_id,
    ));
    Ok(())
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("fixed zero SHA-256 witness is valid")
}

const fn is_terminal(lifecycle: AssertionLifecycle) -> bool {
    matches!(
        lifecycle,
        AssertionLifecycle::Withdrawn
            | AssertionLifecycle::NotApplicable
            | AssertionLifecycle::Superseded
    )
}

fn invalid(message: impl Into<String>) -> DomainError {
    DomainError::new(DomainErrorKind::InvalidInput, message, false)
}

fn conflict(message: impl Into<String>) -> DomainError {
    DomainError::new(DomainErrorKind::Conflict, message, false)
}

#[cfg(test)]
mod tests {
    use elements_schema::{
        ApplicabilityContext, AssertionLifecycle, ContentWitness, PlannedAssertionTarget,
        ProjectId, V6Identity, V6Provenance, V6ProvenanceKind,
    };

    use super::*;

    fn identity(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn attribution(id: &str, actor: &str) -> RevisionAttribution {
        RevisionAttribution {
            revision_id: identity(id),
            recorded_at: identity("2026-07-27T12:00:00Z"),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: identity(actor),
                authority_witness: None,
            },
        }
    }

    fn context(plane: Option<&str>) -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:test",
            "semantic_plane": plane,
        }))
        .unwrap()
    }

    fn proposal() -> AssertionProposal {
        AssertionProposal {
            assertion_id: identity("plan:api"),
            project_id: ProjectId::new("project:test").unwrap(),
            applicability: context(Some("semantic")),
            rationale: "The API has one direct counterpart while composition stays open".into(),
            target: serde_json::from_value(serde_json::json!({
                "kind": "node",
                "name": "API",
                "element_kind": "semantic/package",
                "direct_realization": "required"
            }))
            .unwrap(),
            realization_work_refs: Vec::new(),
        }
    }

    fn review() -> ReviewAttribution {
        ReviewAttribution {
            actor: identity("user:reviewer"),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            rationale: identity("Reviewed architecture decision"),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lifecycle_policy_covers_every_state_and_command_exactly() {
        type Expected = Option<(
            AssertionLifecycle,
            Option<AssertionLifecycleDecisionKind>,
            bool,
            bool,
        )>;

        let expected: [(AssertionLifecycle, [Expected; 8]); 6] = [
            (
                AssertionLifecycle::Proposed,
                [
                    Some((AssertionLifecycle::Proposed, None, false, false)),
                    Some((
                        AssertionLifecycle::Accepted,
                        Some(AssertionLifecycleDecisionKind::Acceptance),
                        false,
                        false,
                    )),
                    Some((AssertionLifecycle::Deferred, None, false, false)),
                    Some((
                        AssertionLifecycle::Withdrawn,
                        Some(AssertionLifecycleDecisionKind::Withdrawal),
                        true,
                        false,
                    )),
                    None,
                    Some((
                        AssertionLifecycle::NotApplicable,
                        Some(AssertionLifecycleDecisionKind::NotApplicable),
                        true,
                        false,
                    )),
                    Some((
                        AssertionLifecycle::Withdrawn,
                        Some(AssertionLifecycleDecisionKind::Replacement),
                        true,
                        true,
                    )),
                    None,
                ],
            ),
            (
                AssertionLifecycle::Accepted,
                [
                    None,
                    None,
                    None,
                    None,
                    Some((
                        AssertionLifecycle::Withdrawn,
                        Some(AssertionLifecycleDecisionKind::Withdrawal),
                        true,
                        false,
                    )),
                    Some((
                        AssertionLifecycle::NotApplicable,
                        Some(AssertionLifecycleDecisionKind::NotApplicable),
                        true,
                        false,
                    )),
                    Some((
                        AssertionLifecycle::Withdrawn,
                        Some(AssertionLifecycleDecisionKind::Replacement),
                        true,
                        true,
                    )),
                    Some((
                        AssertionLifecycle::Superseded,
                        Some(AssertionLifecycleDecisionKind::Supersession),
                        true,
                        true,
                    )),
                ],
            ),
            (
                AssertionLifecycle::Deferred,
                [
                    Some((AssertionLifecycle::Proposed, None, false, false)),
                    Some((
                        AssertionLifecycle::Accepted,
                        Some(AssertionLifecycleDecisionKind::Acceptance),
                        false,
                        false,
                    )),
                    None,
                    Some((
                        AssertionLifecycle::Withdrawn,
                        Some(AssertionLifecycleDecisionKind::Withdrawal),
                        true,
                        false,
                    )),
                    None,
                    Some((
                        AssertionLifecycle::NotApplicable,
                        Some(AssertionLifecycleDecisionKind::NotApplicable),
                        true,
                        false,
                    )),
                    Some((
                        AssertionLifecycle::Withdrawn,
                        Some(AssertionLifecycleDecisionKind::Replacement),
                        true,
                        true,
                    )),
                    None,
                ],
            ),
            (
                AssertionLifecycle::Withdrawn,
                [None, None, None, None, None, None, None, None],
            ),
            (
                AssertionLifecycle::NotApplicable,
                [None, None, None, None, None, None, None, None],
            ),
            (
                AssertionLifecycle::Superseded,
                [None, None, None, None, None, None, None, None],
            ),
        ];

        let mut combinations = 0;
        for (current_lifecycle, expected_commands) in expected {
            for (command, expected) in ASSERTION_LIFECYCLE_COMMANDS
                .into_iter()
                .zip(expected_commands)
            {
                combinations += 1;
                let actual = assertion_lifecycle_policy(current_lifecycle, command);
                match expected {
                    Some((next_lifecycle, decision_kind, terminal, replacement)) => {
                        assert_eq!(
                            actual,
                            Ok(AssertionLifecyclePolicy {
                                next_lifecycle,
                                decision_kind,
                                terminal,
                                requires_replacement_assertion_id: replacement,
                            }),
                            "unexpected policy for {current_lifecycle:?} + {command:?}"
                        );
                    }
                    None => assert_eq!(
                        actual,
                        Err(InvalidAssertionLifecycleTransition {
                            current_lifecycle,
                            command,
                        }),
                        "unexpectedly allowed {current_lifecycle:?} + {command:?}"
                    ),
                }
            }
        }
        assert_eq!(combinations, 6 * 8);
    }

    #[test]
    fn lifecycle_policy_capability_is_a_complete_generated_matrix() {
        let capability = assertion_lifecycle_policy_capability();
        assert_eq!(
            capability.schema_version,
            ASSERTION_LIFECYCLE_POLICY_SCHEMA_VERSION
        );
        assert_eq!(capability.state_count, 6);
        assert_eq!(capability.command_count, 8);
        assert_eq!(capability.entries.len(), 48);
        for state in ASSERTION_LIFECYCLES {
            for command in ASSERTION_LIFECYCLE_COMMANDS {
                assert_eq!(
                    capability
                        .entries
                        .iter()
                        .filter(|entry| {
                            entry.current_state == state && entry.command == command
                        })
                        .count(),
                    1
                );
            }
        }
        for entry in &capability.entries {
            let policy = assertion_lifecycle_policy(entry.current_state, entry.command);
            assert_eq!(entry.valid, policy.is_ok());
            if let Ok(policy) = policy {
                assert_eq!(entry.result_state, Some(policy.next_lifecycle));
                assert_eq!(entry.decision_kind, policy.decision_kind);
                assert_eq!(entry.terminal, policy.terminal);
                assert_eq!(
                    entry.requires_replacement_assertion_id,
                    policy.requires_replacement_assertion_id
                );
            }
        }
    }

    #[test]
    fn imported_history_edges_agree_with_the_canonical_policy() {
        let base = RetainedAssertions::default()
            .preview_proposal(
                attribution("assertion-revision:edge:1", "user:author"),
                proposal(),
            )
            .unwrap();
        for previous_lifecycle in ASSERTION_LIFECYCLES {
            for next_lifecycle in ASSERTION_LIFECYCLES {
                let policy_allows_edge = ASSERTION_LIFECYCLE_COMMANDS.iter().any(|command| {
                    assertion_lifecycle_policy(previous_lifecycle, *command)
                        .is_ok_and(|policy| policy.next_lifecycle == next_lifecycle)
                });

                let mut previous = base.clone();
                previous.lifecycle = previous_lifecycle;
                previous.revision = 1;
                let mut current = base.clone();
                current.lifecycle = next_lifecycle;
                current.revision = 2;

                assert_eq!(
                    validate_history(&[previous, current]).is_ok(),
                    policy_allows_edge,
                    "history validation disagrees for {previous_lifecycle:?} -> {next_lifecycle:?}"
                );
            }
        }
    }

    fn work_refs() -> Vec<V6RealizationWorkReference> {
        serde_json::from_value(serde_json::json!([{
            "bead_ref": {
                "reference_version": "4.0",
                "provider": "beads",
                "record_kind": "issue",
                "native_id": "work:assertion"
            },
            "role": "verify",
            "rationale": "Advisory work reference",
            "provenance": {
                "kind": "declared",
                "actor": "user:author"
            },
            "recorded_at": "2026-07-27T12:00:00Z"
        }]))
        .unwrap()
    }

    #[test]
    fn only_attributable_accepted_and_applicable_current_revisions_are_normative() {
        let empty = RetainedAssertions::default();
        let proposed = empty
            .preview_proposal(
                attribution("assertion-revision:api:1", "user:author"),
                proposal(),
            )
            .unwrap();
        let proposed_store = RetainedAssertions::try_from_records([proposed.clone()]).unwrap();
        assert_eq!(
            eligibility(&proposed, &context(Some("semantic"))),
            NormativeEligibility::Proposed
        );
        assert_eq!(
            proposed_store.normative(&context(Some("semantic"))).count(),
            0
        );

        let accepted = proposed_store
            .preview_transition(
                "plan:api",
                attribution("assertion-revision:api:2", "user:reviewer"),
                AssertionTransition::Accept(review()),
            )
            .unwrap();
        let accepted_store =
            RetainedAssertions::try_from_records([proposed, accepted.clone()]).unwrap();
        assert_eq!(
            accepted_store.normative(&context(Some("semantic"))).count(),
            1
        );
        assert_eq!(
            eligibility(&accepted, &context(None)),
            NormativeEligibility::ApplicabilityIndeterminate
        );
        assert_eq!(
            accepted_store.normative(&context(Some("runtime"))).count(),
            0
        );

        let mut derived = accepted;
        derived.provenance.kind = V6ProvenanceKind::Derived;
        derived.content_witness = zero_witness();
        derived = finalize(derived).unwrap();
        assert_eq!(
            eligibility(&derived, &context(Some("semantic"))),
            NormativeEligibility::DerivedOrObserved
        );
    }

    #[test]
    fn node_realization_and_composition_closure_remain_independent_assertions() {
        let empty = RetainedAssertions::default();
        let node = empty
            .preview_proposal(
                attribution("assertion-revision:api:1", "user:author"),
                proposal(),
            )
            .unwrap();
        assert!(matches!(
            node.target,
            PlannedAssertionTarget::Node {
                direct_realization: elements_schema::DirectRealization::Required,
                ..
            }
        ));

        let cardinality = empty
            .preview_proposal(
                attribution("assertion-revision:members:1", "user:author"),
                AssertionProposal {
                    assertion_id: identity("assertion:members"),
                    project_id: ProjectId::new("project:test").unwrap(),
                    applicability: context(Some("semantic")),
                    rationale: "This scope explicitly closes semantic membership".into(),
                    target: serde_json::from_value(serde_json::json!({
                        "kind": "cardinality",
                        "subject": {"planned_element_id": "plan:api"},
                        "relationship_type_id": "elements.core/semantic_member_of",
                        "direction": "outgoing",
                        "minimum": 0,
                        "maximum": 3,
                        "membership": "exhaustive"
                    }))
                    .unwrap(),
                    realization_work_refs: work_refs(),
                },
            )
            .unwrap();
        let store = RetainedAssertions::try_from_records([node, cardinality]).unwrap();
        assert_eq!(store.current_revisions().count(), 2);
        assert_eq!(
            store
                .current("assertion:members")
                .unwrap()
                .realization_work_refs,
            work_refs()
        );
    }

    #[test]
    fn imported_histories_reject_illegal_post_acceptance_and_terminal_transitions() {
        let proposed = RetainedAssertions::default()
            .preview_proposal(
                attribution("assertion-revision:api:1", "user:author"),
                proposal(),
            )
            .unwrap();
        let store = RetainedAssertions::try_from_records([proposed.clone()]).unwrap();
        let accepted = store
            .preview_transition(
                "plan:api",
                attribution("assertion-revision:api:2", "user:reviewer"),
                AssertionTransition::Accept(review()),
            )
            .unwrap();
        let mut reopened = accepted.clone();
        reopened.id = identity("assertion-revision:api:3");
        reopened.revision = 3;
        reopened.lifecycle = AssertionLifecycle::Proposed;
        reopened.lifecycle_decision = None;
        reopened.content_witness = zero_witness();
        reopened = finalize(reopened).unwrap();
        let error =
            RetainedAssertions::try_from_records([proposed, accepted, reopened]).unwrap_err();
        assert_eq!(error.kind, DomainErrorKind::Conflict);
        assert!(error.message.contains("illegal lifecycle transition"));
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One retained sequence proves every review transition.
    fn review_and_terminal_workflows_retain_every_revision() {
        let proposed = RetainedAssertions::default()
            .preview_proposal(
                attribution("assertion-revision:api:1", "user:author"),
                proposal(),
            )
            .unwrap();
        let store = RetainedAssertions::try_from_records([proposed.clone()]).unwrap();
        let deferred = store
            .preview_transition(
                "plan:api",
                attribution("assertion-revision:api:2", "user:reviewer"),
                AssertionTransition::Defer {
                    rationale: "Await dependency review".into(),
                },
            )
            .unwrap();
        let store =
            RetainedAssertions::try_from_records([proposed.clone(), deferred.clone()]).unwrap();
        let revised = store
            .preview_transition(
                "plan:api",
                attribution("assertion-revision:api:3", "user:author"),
                AssertionTransition::Revise(Box::new(AssertionRevision {
                    applicability: context(Some("semantic")),
                    rationale: "Revised after dependency review".into(),
                    target: proposal().target,
                    realization_work_refs: Vec::new(),
                })),
            )
            .unwrap();
        let store =
            RetainedAssertions::try_from_records([proposed.clone(), deferred, revised.clone()])
                .unwrap();
        let accepted = store
            .preview_transition(
                "plan:api",
                attribution("assertion-revision:api:4", "user:reviewer"),
                AssertionTransition::Accept(review()),
            )
            .unwrap();
        let store = RetainedAssertions::try_from_records([
            proposed.clone(),
            store.history("plan:api")[1].clone(),
            revised,
            accepted.clone(),
        ])
        .unwrap();
        let superseded = store
            .preview_transition(
                "plan:api",
                attribution("assertion-revision:api:5", "user:reviewer"),
                AssertionTransition::Supersede {
                    decision: review(),
                    replacement_assertion_id: identity("plan:api-v2"),
                },
            )
            .unwrap();
        assert_eq!(
            superseded.lifecycle_decision.as_ref().unwrap().kind,
            AssertionLifecycleDecisionKind::Supersession
        );
        let withdrawn = store
            .preview_transition(
                "plan:api",
                attribution("assertion-revision:api:withdrawn", "user:reviewer"),
                AssertionTransition::Withdraw(review()),
            )
            .unwrap();
        assert_eq!(
            withdrawn.lifecycle_decision.as_ref().unwrap().kind,
            AssertionLifecycleDecisionKind::Withdrawal
        );

        for (transition, expected_kind) in [
            (
                AssertionTransition::Reject(review()),
                AssertionLifecycleDecisionKind::Withdrawal,
            ),
            (
                AssertionTransition::NotApplicable(review()),
                AssertionLifecycleDecisionKind::NotApplicable,
            ),
            (
                AssertionTransition::Replace {
                    decision: review(),
                    replacement_assertion_id: identity("plan:replacement"),
                },
                AssertionLifecycleDecisionKind::Replacement,
            ),
        ] {
            let revision_id = format!("assertion-revision:api:{}", transition.operation());
            let terminal = RetainedAssertions::try_from_records([proposed.clone()])
                .unwrap()
                .preview_transition(
                    "plan:api",
                    attribution(&revision_id, "user:reviewer"),
                    transition,
                )
                .unwrap();
            assert_eq!(
                terminal.lifecycle_decision.as_ref().unwrap().kind,
                expected_kind
            );
            assert!(RetainedAssertions::try_from_records([proposed.clone(), terminal]).is_ok());
        }
    }

    #[test]
    fn relationship_and_level_skipping_targets_retain_typed_constraints_and_work_refs() {
        let cases = [
            (
                "assertion:required-path",
                serde_json::json!({
                    "kind": "relationship",
                    "source": {"selector": {"element_kinds": ["semantic/package"]}},
                    "target": {"planned_element_id": "plan:storage"},
                    "relationship_type_id": "elements.core/depends_on",
                    "strength": "required",
                    "match": {
                        "kind": "path",
                        "minimum_hops": 1,
                        "maximum_hops": 3,
                        "relationship_type_ids": ["elements.core/depends_on"],
                        "allowed_intermediate_kinds": ["semantic/interface"]
                    }
                }),
                "relationship",
            ),
            (
                "assertion:prohibited-direct",
                serde_json::json!({
                    "kind": "relationship",
                    "source": {"planned_element_id": "plan:api"},
                    "target": {"selector": {"tags": ["storage"]}},
                    "relationship_type_id": "elements.core/depends_on",
                    "strength": "prohibited",
                    "match": {"kind": "direct"}
                }),
                "relationship",
            ),
            (
                "assertion:level-skipping",
                serde_json::json!({
                    "kind": "placement",
                    "ancestor": {"planned_element_id": "plan:system"},
                    "descendant": {"selector": {"path_patterns": ["src/**"]}},
                    "match": "descendant_path",
                    "composition_type_ids": ["elements.core/semantic_member_of"],
                    "allowed_intermediate_kinds": ["semantic/package"],
                    "prohibited_intermediate_kinds": ["semantic/runtime"]
                }),
                "placement",
            ),
        ];
        for (index, (assertion_id, target, expected_kind)) in cases.into_iter().enumerate() {
            let record = RetainedAssertions::default()
                .preview_proposal(
                    attribution(&format!("assertion-revision:target:{index}"), "user:author"),
                    AssertionProposal {
                        assertion_id: identity(assertion_id),
                        project_id: ProjectId::new("project:test").unwrap(),
                        applicability: context(Some("semantic")),
                        rationale: "Retain the exact sparse constraint".into(),
                        target: serde_json::from_value(target).unwrap(),
                        realization_work_refs: serde_json::from_value(serde_json::json!([{
                            "bead_ref": {
                                "reference_version": "4.0",
                                "provider": "beads",
                                "record_kind": "issue",
                                "native_id": format!("work:{index}")
                            },
                            "role": "verify",
                            "rationale": "Advisory implementation breadcrumb",
                            "provenance": {
                                "kind": "declared",
                                "actor": "user:author"
                            },
                            "recorded_at": "2026-07-27T12:00:00Z"
                        }]))
                        .unwrap(),
                    },
                )
                .unwrap();
            assert_eq!(target_kind(&record.target), expected_kind);
            assert_eq!(record.realization_work_refs.len(), 1);
            if let PlannedAssertionTarget::Placement {
                match_semantics,
                allowed_intermediate_kinds,
                ..
            } = &record.target
            {
                assert_eq!(
                    *match_semantics,
                    elements_schema::PlacementMatch::DescendantPath
                );
                assert_eq!(allowed_intermediate_kinds.len(), 1);
            }
        }
    }
}
