//! Deterministic risk classification and bounded exception/checkpoint queues.
//!
//! The classifier consumes typed, witnessed facts. It never parses task prose,
//! paths, payloads, or human confidence to invent a risk conclusion. Expected
//! policy or authority failures become explicit blocked leaf decisions; only
//! malformed requests and stale page continuations are returned as errors.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use elements_schema::{
    AUTOMATION_MAX_COLLECTION_ITEMS, AUTOMATION_MAX_ID_BYTES, AutomationActionClass,
    AutomationDelegationWitness, AutomationEvidence, AutomationEvidenceFreshness,
    AutomationEvidenceKind, AutomationHandling, AutomationImpactMetric, AutomationOperation,
    AutomationPolicyWitness, AutomationRelationshipVocabularyAuthority, AutomationRiskSeverity,
    ContentWitness, V6Identity, is_canonical_automation_timestamp,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    delegation_validation::{
        DelegatedRole, EffectiveReviewRequirement, ValidatedDelegation, ValidatedDelegationContext,
        verify_validated_delegation,
    },
    policy_catalog::{
        AutomationPolicyCatalog, PolicyResolutionCandidate, PolicyResolutionOutcome,
        PolicyResolutionQuery,
    },
    profile_selection::{
        EffectiveProfileSelection, ProfileSelectionTarget, resolve_effective_profile,
        verify_effective_profile_selection,
    },
};

pub const RISK_CLASSIFICATION_VERSION: &str = "elements.automation_risk_classification/1.0";
pub const RISK_VOCABULARY_VERSION: &str = "elements.automation_risk_vocabulary/1.0";
pub const DEFAULT_QUEUE_PAGE_LIMIT: usize = 50;
pub const MAX_QUEUE_PAGE_LIMIT: usize = 128;
pub const DEFAULT_QUEUE_PAGE_BYTES: usize = 64 * 1024;
pub const MAX_QUEUE_PAGE_BYTES: usize = 256 * 1024;
pub const MAX_AFFECTED_ELEMENT_IDS: usize = 512;
pub const MAX_RISK_CLASSIFICATION_BYTES: usize = 4 * 1024 * 1024;

/// Complete built-in mandatory trigger vocabulary, in canonical order.
pub const MANDATORY_RISK_CODES: &[&str] = &[
    "risk:ambiguity",
    "risk:architecture-constraint",
    "risk:cross-scope",
    "risk:destructive",
    "risk:foreign-authority",
    "risk:incomplete-evidence",
    "risk:large-impact",
    "risk:missing-reversal",
    "risk:policy-exception",
    "risk:prohibited-edge",
    "risk:public-api",
    "risk:public-schema",
    "risk:relationship-vocabulary",
    "risk:security-privacy-data",
    "risk:stale-evidence",
    "risk:unsupported-record",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RiskCodeDefinition {
    pub code: &'static str,
    pub severity: AutomationRiskSeverity,
}

/// Exhaustive severity map for the versioned built-in trigger vocabulary.
pub const BUILTIN_RISK_CODE_DEFINITIONS: &[RiskCodeDefinition] = &[
    RiskCodeDefinition {
        code: "risk:ambiguity",
        severity: AutomationRiskSeverity::Medium,
    },
    RiskCodeDefinition {
        code: "risk:architecture-constraint",
        severity: AutomationRiskSeverity::High,
    },
    RiskCodeDefinition {
        code: "risk:cross-scope",
        severity: AutomationRiskSeverity::High,
    },
    RiskCodeDefinition {
        code: "risk:destructive",
        severity: AutomationRiskSeverity::High,
    },
    RiskCodeDefinition {
        code: "risk:foreign-authority",
        severity: AutomationRiskSeverity::Critical,
    },
    RiskCodeDefinition {
        code: "risk:incomplete-evidence",
        severity: AutomationRiskSeverity::Medium,
    },
    RiskCodeDefinition {
        code: "risk:large-impact",
        severity: AutomationRiskSeverity::High,
    },
    RiskCodeDefinition {
        code: "risk:missing-reversal",
        severity: AutomationRiskSeverity::High,
    },
    RiskCodeDefinition {
        code: "risk:policy-exception",
        severity: AutomationRiskSeverity::Medium,
    },
    RiskCodeDefinition {
        code: "risk:prohibited-edge",
        severity: AutomationRiskSeverity::Critical,
    },
    RiskCodeDefinition {
        code: "risk:public-api",
        severity: AutomationRiskSeverity::High,
    },
    RiskCodeDefinition {
        code: "risk:public-schema",
        severity: AutomationRiskSeverity::High,
    },
    RiskCodeDefinition {
        code: "risk:relationship-vocabulary",
        severity: AutomationRiskSeverity::High,
    },
    RiskCodeDefinition {
        code: "risk:security-privacy-data",
        severity: AutomationRiskSeverity::Critical,
    },
    RiskCodeDefinition {
        code: "risk:stale-evidence",
        severity: AutomationRiskSeverity::Medium,
    },
    RiskCodeDefinition {
        code: "risk:unsupported-record",
        severity: AutomationRiskSeverity::Critical,
    },
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationKind {
    Create,
    Extend,
    Modify,
    Delete,
    Revert,
    Supersede,
    LifecycleWithdrawal,
    Replace,
}

impl MutationKind {
    const fn destructive(self) -> bool {
        matches!(
            self,
            Self::Delete
                | Self::Revert
                | Self::Supersede
                | Self::LifecycleWithdrawal
                | Self::Replace
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FactStatus {
    Current,
    Stale,
    Indeterminate,
    Missing,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipVocabularyEffect {
    None,
    ExistingType,
    Define,
    ModifyDefinition,
    RemoveDefinition,
    UnresolvedExtension,
}

impl RelationshipVocabularyEffect {
    const fn changes_vocabulary(self) -> bool {
        matches!(
            self,
            Self::Define
                | Self::ModifyDefinition
                | Self::RemoveDefinition
                | Self::UnresolvedExtension
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureEffect {
    None,
    RequiredConstraintAffected,
    PlacementOrCardinalityViolation,
    ProhibitedRelationship,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeEffect {
    SameScope,
    CrossScope,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicSurface {
    Internal,
    PublicApi,
    PublicSchema,
    ApiAndSchema,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveBoundary {
    Security,
    Privacy,
    Data,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReversalSupport {
    Available,
    Missing,
    Indeterminate,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImpactFacts {
    pub metric: AutomationImpactMetric,
    pub affected_element_ids: Vec<V6Identity>,
    pub affected_count: u64,
    pub status: FactStatus,
    pub content_witness: ContentWitness,
}

/// Exact typed facts for one concrete operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRiskFacts {
    pub mutation: MutationKind,
    pub record_status: FactStatus,
    pub relationship_vocabulary: RelationshipVocabularyEffect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_type_id: Option<V6Identity>,
    pub relationship_vocabulary_authority: AutomationRelationshipVocabularyAuthority,
    pub architecture: ArchitectureEffect,
    pub architecture_status: FactStatus,
    pub scope_effect: ScopeEffect,
    pub public_surface: PublicSurface,
    pub sensitive_boundaries: Vec<SensitiveBoundary>,
    pub ambiguity_status: FactStatus,
    pub impact: ImpactFacts,
    pub reversal: ReversalSupport,
    pub explicit_exception_codes: Vec<V6Identity>,
}

/// Stable delegation failures retained as decision facts rather than prose.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationFailure {
    Missing,
    InvalidExternalAuthority,
    IndeterminateExternalAuthority,
    Stale,
    Expired,
    Revoked,
    OutOfScope,
    RiskExceeded,
    ImpactExceeded,
    Replay,
    Unsupported,
}

/// Exact successful delegation fields needed by classification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DelegationAuthorization {
    delegation: AutomationDelegationWitness,
    policy: AutomationPolicyWitness,
    policy_rule_id: V6Identity,
    review_requirement: EffectiveReviewRequirement,
    validated_context: ValidatedDelegationContext,
    replay_witness: ContentWitness,
}

impl DelegationAuthorization {
    fn from_validated(value: &ValidatedDelegation) -> Result<Self, MachineError> {
        verify_validated_delegation(value)?;
        Ok(Self {
            delegation: value.delegation.clone(),
            policy: value.policy.clone(),
            policy_rule_id: value.policy_rule_id.clone(),
            review_requirement: value.review_requirement.clone(),
            validated_context: value.validated_context.clone(),
            replay_witness: value.replay_witness.clone(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DelegationAssessment {
    Authorized {
        authorization: Box<DelegationAuthorization>,
    },
    Rejected {
        failure: DelegationFailure,
    },
}

impl DelegationAssessment {
    /// Converts only an intact delegation-validator result into successful
    /// classifier authority.
    ///
    /// # Errors
    ///
    /// Rejects a mutated or caller-fabricated validation result.
    pub fn authorized(value: &ValidatedDelegation) -> Result<Self, MachineError> {
        Ok(Self::Authorized {
            authorization: Box::new(DelegationAuthorization::from_validated(value)?),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActionRiskInput {
    pub operation: AutomationOperation,
    pub facts: ActionRiskFacts,
    pub evidence_ids: Vec<V6Identity>,
    pub delegated_role: DelegatedRole,
    pub delegation: DelegationAssessment,
}

/// Inputs for the authorization-independent risk and policy preflight.
pub struct RiskPreflightRequest<'a> {
    pub project_id: &'a V6Identity,
    pub evaluated_at: &'a V6Identity,
    pub effective_selection: &'a EffectiveProfileSelection,
    pub selection_store_path: &'a Path,
    pub invocation_override: Option<&'a ProfileSelectionTarget>,
    pub delegation_lifetime_seconds: u64,
    pub evidence: &'a [AutomationEvidence],
    pub operation: &'a AutomationOperation,
    pub facts: &'a ActionRiskFacts,
    pub evidence_ids: &'a [V6Identity],
    pub delegated_role: DelegatedRole,
}

/// Exact classification context that must be validated by the delegation
/// service before finalization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RiskPreflight {
    pub schema_version: &'static str,
    pub project_id: V6Identity,
    pub evaluated_at: V6Identity,
    pub effective_selection: EffectiveProfileSelection,
    pub delegation_lifetime_seconds: u64,
    pub operation: AutomationOperation,
    pub operation_witness: ContentWitness,
    pub facts: ActionRiskFacts,
    pub facts_witness: ContentWitness,
    pub evidence_ids: Vec<V6Identity>,
    pub evidence: Vec<AutomationEvidence>,
    pub delegated_role: DelegatedRole,
    pub risk: AutomationRiskSeverity,
    pub impact: u64,
    pub risk_codes: Vec<V6Identity>,
    pub supporting_facts: Vec<RiskSupportingFact>,
    pub policy_outcome: PolicyResolutionOutcome,
    pub policy_rationale_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_rule: Option<PolicyResolutionCandidate>,
    pub preflight_witness: ContentWitness,
    hard_block: bool,
    evidence_kinds: Vec<AutomationEvidenceKind>,
    evidence_age_seconds: u64,
}

/// Complete deterministic request. Presentation pagination is deliberately
/// absent so it cannot affect classification.
pub struct RiskClassificationRequest<'a> {
    pub project_id: &'a V6Identity,
    pub evaluated_at: &'a V6Identity,
    /// Typed current selection returned by the profile-selection service.
    pub effective_selection: &'a EffectiveProfileSelection,
    pub selection_store_path: &'a Path,
    pub invocation_override: Option<&'a ProfileSelectionTarget>,
    pub delegation_lifetime_seconds: u64,
    pub evidence: &'a [AutomationEvidence],
    pub actions: &'a [ActionRiskInput],
}

/// Typed leaf fact retained to explain one stable risk code.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RiskSupportingFact {
    Mutation {
        mutation: MutationKind,
    },
    RelationshipVocabulary {
        effect: RelationshipVocabularyEffect,
        #[serde(skip_serializing_if = "Option::is_none")]
        relationship_type_id: Option<V6Identity>,
    },
    Architecture {
        effect: ArchitectureEffect,
        status: FactStatus,
    },
    Scope {
        effect: ScopeEffect,
    },
    PublicSurface {
        surface: PublicSurface,
    },
    SensitiveBoundary {
        boundary: SensitiveBoundary,
    },
    Evidence {
        evidence_kind: AutomationEvidenceKind,
        status: FactStatus,
        #[serde(skip_serializing_if = "Option::is_none")]
        evidence_id: Option<V6Identity>,
        #[serde(skip_serializing_if = "Option::is_none")]
        age_seconds: Option<u64>,
    },
    Ambiguity {
        status: FactStatus,
    },
    Impact {
        metric: AutomationImpactMetric,
        affected_count: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        maximum: Option<u64>,
        status: FactStatus,
        content_witness: ContentWitness,
    },
    UnsupportedRecord {
        status: FactStatus,
    },
    ForeignAuthority {
        failure: DelegationFailure,
    },
    Reversal {
        support: ReversalSupport,
    },
    PolicyException {
        code: V6Identity,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActionRiskDecision {
    pub action_id: V6Identity,
    pub operation: AutomationOperation,
    pub operation_witness: ContentWitness,
    pub facts: ActionRiskFacts,
    pub facts_witness: ContentWitness,
    pub evidence: Vec<AutomationEvidence>,
    pub risk_preflight_witness: ContentWitness,
    pub severity: AutomationRiskSeverity,
    pub risk_codes: Vec<V6Identity>,
    pub supporting_facts: Vec<RiskSupportingFact>,
    pub policy_outcome: PolicyResolutionOutcome,
    pub policy_rationale_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_rule: Option<PolicyResolutionCandidate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation: Option<AutomationDelegationWitness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_review: Option<EffectiveReviewRequirement>,
    pub handling: AutomationHandling,
    pub decision_codes: Vec<V6Identity>,
    pub decision_witness: ContentWitness,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RiskClassification {
    pub schema_version: &'static str,
    pub project_id: V6Identity,
    pub evaluated_at: V6Identity,
    pub effective_selection: EffectiveProfileSelection,
    pub input_witness: ContentWitness,
    pub catalog_witness: ContentWitness,
    pub decisions: Vec<ActionRiskDecision>,
    pub classification_witness: ContentWitness,
    #[serde(skip)]
    classification_seal: ContentWitness,
}

#[derive(Default)]
struct DerivedRisk {
    codes: BTreeSet<String>,
    facts: Vec<RiskSupportingFact>,
    hard_block: bool,
    evidence_kinds: Vec<AutomationEvidenceKind>,
    evidence_age_seconds: u64,
}

/// Derives the exact facts, risk, impact, and all-scope policy winner that a
/// caller must present to delegation validation.
///
/// # Errors
///
/// Rejects stale selection state, malformed facts, duplicate references, and
/// policy-resolution failures exactly as batch classification does.
pub fn preflight_action(
    catalog: &AutomationPolicyCatalog,
    request: &RiskPreflightRequest<'_>,
) -> Result<RiskPreflight, MachineError> {
    let action = ActionRiskInput {
        operation: request.operation.clone(),
        facts: request.facts.clone(),
        evidence_ids: request.evidence_ids.to_vec(),
        delegated_role: request.delegated_role,
        delegation: DelegationAssessment::Rejected {
            failure: DelegationFailure::Missing,
        },
    };
    let actions = [action];
    let classification_request = RiskClassificationRequest {
        project_id: request.project_id,
        evaluated_at: request.evaluated_at,
        effective_selection: request.effective_selection,
        selection_store_path: request.selection_store_path,
        invocation_override: request.invocation_override,
        delegation_lifetime_seconds: request.delegation_lifetime_seconds,
        evidence: request.evidence,
        actions: &actions,
    };
    validate_request(catalog, &classification_request)?;
    let evidence = evidence_by_id(request.evidence)?;
    let (preflight, _, _) =
        build_preflight(catalog, &classification_request, &actions[0], &evidence)?;
    Ok(preflight)
}

/// Finalizes one exact preflight using only a successful result returned by
/// delegation validation.
///
/// # Errors
///
/// Fails closed if either witness was altered, the selected policy is not
/// resolved, or any validated project/action/scope/risk/impact/role binding
/// differs from the preflight.
pub fn finalize_preflight(
    catalog: &AutomationPolicyCatalog,
    selection_store_path: &Path,
    invocation_override: Option<&ProfileSelectionTarget>,
    preflight: &RiskPreflight,
    validated: &ValidatedDelegation,
) -> Result<ActionRiskDecision, MachineError> {
    let current_selection = resolve_effective_profile(
        selection_store_path,
        catalog,
        &preflight.project_id,
        invocation_override,
        &preflight.evaluated_at,
    )?;
    if current_selection != preflight.effective_selection {
        return Err(classification_error(
            ErrorKind::StaleState,
            "stale_preflight_selection",
            "risk preflight profile selection is no longer authoritative",
        ));
    }
    if compute_preflight_witness(preflight)? != preflight.preflight_witness {
        return Err(classification_error(
            ErrorKind::StaleState,
            "stale_risk_preflight",
            "risk preflight fields do not match its witness",
        ));
    }
    let winner = preflight.effective_rule.as_ref().ok_or_else(|| {
        classification_error(
            ErrorKind::Conflict,
            "preflight_policy_unresolved",
            "risk preflight has no compatible all-scope policy winner",
        )
    })?;
    if preflight.hard_block || winner.handling == AutomationHandling::Blocked {
        return Err(classification_error(
            ErrorKind::Conflict,
            "preflight_blocked",
            "risk preflight is terminally blocked",
        ));
    }
    let authorization = DelegationAuthorization::from_validated(validated)?;
    if !authorization_matches_preflight(&authorization, preflight, winner)
        || authorization.review_requirement.policy_review_mode != winner.rule.review_mode
        || authorization.review_requirement.policy_quorum != winner.rule.quorum
        || authorization.review_requirement.review_timing != winner.rule.review_timing
        || authorization.review_requirement.role_separation != winner.rule.role_separation
    {
        return Err(classification_error(
            ErrorKind::StaleState,
            "delegation_preflight_mismatch",
            "validated delegation does not authorize this exact risk preflight",
        ));
    }
    let handling = handling_floor(winner.handling, !preflight.risk_codes.is_empty());
    let decision_codes = Vec::new();
    let decision_witness = decision_witness(
        &preflight.operation,
        &preflight.operation_witness,
        &preflight.facts,
        &preflight.facts_witness,
        &preflight.evidence,
        &preflight.preflight_witness,
        preflight.risk,
        &preflight.risk_codes,
        &preflight.supporting_facts,
        preflight.policy_outcome,
        &preflight.policy_rationale_code,
        Some(winner),
        Some(&authorization.delegation),
        Some(&authorization.review_requirement),
        handling,
        &decision_codes,
    )?;
    let decision = ActionRiskDecision {
        action_id: preflight.operation.action_id.clone(),
        operation: preflight.operation.clone(),
        operation_witness: preflight.operation_witness.clone(),
        facts: preflight.facts.clone(),
        facts_witness: preflight.facts_witness.clone(),
        evidence: preflight.evidence.clone(),
        risk_preflight_witness: preflight.preflight_witness.clone(),
        severity: preflight.risk,
        risk_codes: preflight.risk_codes.clone(),
        supporting_facts: preflight.supporting_facts.clone(),
        policy_outcome: preflight.policy_outcome,
        policy_rationale_code: preflight.policy_rationale_code.clone(),
        effective_rule: Some(winner.clone()),
        delegation: Some(authorization.delegation),
        required_review: Some(authorization.review_requirement),
        handling,
        decision_codes,
        decision_witness,
    };
    ensure_pageable(&decision, "decision_too_large")?;
    Ok(decision)
}

/// Classifies every action and binds it to exact current policy and delegation
/// witnesses.
///
/// # Errors
///
/// Rejects malformed bounds, duplicate action/evidence identities, invalid
/// timestamps, malformed impact facts, and serialization failures.
pub fn classify(
    catalog: &AutomationPolicyCatalog,
    request: &RiskClassificationRequest<'_>,
) -> Result<RiskClassification, MachineError> {
    validate_request(catalog, request)?;
    let evidence = evidence_by_id(request.evidence)?;
    let input_witness = classification_input_witness(request)?;
    let mut actions = request.actions.iter().collect::<Vec<_>>();
    actions.sort_by(|left, right| {
        left.operation
            .action_id
            .cmp(&right.operation.action_id)
            .then_with(|| {
                operation_witness(&left.operation).cmp(&operation_witness(&right.operation))
            })
    });

    let mut decisions = Vec::with_capacity(actions.len());
    for action in actions {
        decisions.push(classify_action(catalog, request, action, &evidence)?);
    }
    let catalog_witness = catalog.catalog_witness().clone();
    let classification_witness = classification_witness(
        request.project_id,
        request.evaluated_at,
        request.effective_selection,
        &input_witness,
        &catalog_witness,
        &decisions,
    )?;
    let classification_seal = classification_seal(&classification_witness);
    Ok(RiskClassification {
        schema_version: RISK_CLASSIFICATION_VERSION,
        project_id: request.project_id.clone(),
        evaluated_at: request.evaluated_at.clone(),
        effective_selection: request.effective_selection.clone(),
        input_witness,
        catalog_witness,
        decisions,
        classification_witness,
        classification_seal,
    })
}

pub(crate) fn verify_risk_classification(
    classification: &RiskClassification,
) -> Result<(), MachineError> {
    if classification.schema_version != RISK_CLASSIFICATION_VERSION
        || classification_seal(&classification.classification_witness)
            != classification.classification_seal
    {
        return Err(classification_error(
            ErrorKind::StaleState,
            "invalid_risk_classification",
            "risk classification was not produced by the classifier service",
        ));
    }
    verify_effective_profile_selection(
        &classification.effective_selection,
        &classification.project_id,
        &classification.catalog_witness,
    )?;
    let expected = classification_witness(
        &classification.project_id,
        &classification.evaluated_at,
        &classification.effective_selection,
        &classification.input_witness,
        &classification.catalog_witness,
        &classification.decisions,
    )?;
    if expected != classification.classification_witness {
        return Err(classification_error(
            ErrorKind::StaleState,
            "invalid_risk_classification",
            "risk classification fields do not match their service witness",
        ));
    }
    for decision in &classification.decisions {
        verify_action_risk_decision(decision)?;
    }
    Ok(())
}

pub(crate) fn verify_action_risk_decision(
    decision: &ActionRiskDecision,
) -> Result<(), MachineError> {
    let expected = decision_witness(
        &decision.operation,
        &decision.operation_witness,
        &decision.facts,
        &decision.facts_witness,
        &decision.evidence,
        &decision.risk_preflight_witness,
        decision.severity,
        &decision.risk_codes,
        &decision.supporting_facts,
        decision.policy_outcome,
        &decision.policy_rationale_code,
        decision.effective_rule.as_ref(),
        decision.delegation.as_ref(),
        decision.required_review.as_ref(),
        decision.handling,
        &decision.decision_codes,
    )?;
    if expected != decision.decision_witness {
        return Err(classification_error(
            ErrorKind::StaleState,
            "invalid_risk_decision",
            "risk decision fields do not match their classifier witness",
        ));
    }
    Ok(())
}

fn classification_seal(classification_witness: &ContentWitness) -> ContentWitness {
    domain_witness(
        b"elements.automation-risk.classification-seal/1\0",
        classification_witness.as_str().as_bytes(),
    )
}

#[allow(clippy::too_many_lines)]
fn validate_request(
    catalog: &AutomationPolicyCatalog,
    request: &RiskClassificationRequest<'_>,
) -> Result<(), MachineError> {
    if !is_canonical_automation_timestamp(request.evaluated_at.as_str()) {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            "invalid_evaluation_time",
            "risk evaluation time must be a canonical whole-second UTC timestamp",
        ));
    }
    validate_identity_bound("project_id", request.project_id)?;
    for (field, length, allow_empty) in [
        (
            "selected_policy_witnesses",
            request.effective_selection.policy_revisions.len(),
            false,
        ),
        ("evidence", request.evidence.len(), true),
        ("actions", request.actions.len(), false),
    ] {
        if (!allow_empty && length == 0) || length > AUTOMATION_MAX_COLLECTION_ITEMS {
            return Err(classification_error(
                ErrorKind::InvalidInput,
                "invalid_request_bounds",
                "risk classification collection is empty or exceeds its bound",
            )
            .with_detail("field", field)
            .with_detail("count", length.to_string()));
        }
    }
    if catalog.project_id() != request.project_id
        || &request.effective_selection.catalog_witness != catalog.catalog_witness()
    {
        return Err(classification_error(
            ErrorKind::StaleState,
            "stale_effective_selection",
            "effective profile selection does not match the current project catalog",
        ));
    }
    verify_effective_profile_selection(
        request.effective_selection,
        request.project_id,
        catalog.catalog_witness(),
    )?;
    let current_selection = resolve_effective_profile(
        request.selection_store_path,
        catalog,
        request.project_id,
        request.invocation_override,
        request.evaluated_at,
    )?;
    if &current_selection != request.effective_selection {
        return Err(classification_error(
            ErrorKind::StaleState,
            "stale_effective_selection",
            "effective profile selection is not the current authoritative resolution",
        ));
    }
    if !request
        .effective_selection
        .policy_revisions
        .contains(&request.effective_selection.profile_definition.policy)
    {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            "invalid_effective_selection",
            "effective selection does not contain its profile policy witness",
        ));
    }
    let expected_profile = catalog.expand_profile(request.effective_selection.profile)?;
    if request.effective_selection.profile_definition != expected_profile.definition
        || request.effective_selection.profile_id
            != request.effective_selection.profile_definition.profile_id
    {
        return Err(classification_error(
            ErrorKind::StaleState,
            "stale_profile_definition",
            "effective selection profile definition is not the current catalog definition",
        ));
    }
    if request
        .effective_selection
        .policy_revisions
        .iter()
        .collect::<BTreeSet<_>>()
        .len()
        != request.effective_selection.policy_revisions.len()
    {
        return Err(classification_error(
            ErrorKind::Conflict,
            "duplicate_policy_selection",
            "selected policy witnesses must be unique",
        ));
    }
    let mut action_ids = BTreeSet::new();
    for action in request.actions {
        validate_identity_bound("action_id", &action.operation.action_id)?;
        if !action_ids.insert(action.operation.action_id.as_str()) {
            return Err(classification_error(
                ErrorKind::Conflict,
                "duplicate_action_id",
                "one classification request cannot repeat an action identity",
            )
            .with_detail("action_id", action.operation.action_id.to_string()));
        }
        if action.operation.scopes.is_empty()
            || action.operation.scopes.len() > AUTOMATION_MAX_COLLECTION_ITEMS
            || action.evidence_ids.len() > AUTOMATION_MAX_COLLECTION_ITEMS
            || action.facts.impact.affected_element_ids.len() > MAX_AFFECTED_ELEMENT_IDS
            || action.facts.sensitive_boundaries.len() > AUTOMATION_MAX_COLLECTION_ITEMS
            || action.facts.explicit_exception_codes.len() > AUTOMATION_MAX_COLLECTION_ITEMS
        {
            return Err(classification_error(
                ErrorKind::InvalidInput,
                "invalid_action_bounds",
                "action facts, scopes, or evidence references exceed their bounds",
            )
            .with_detail("action_id", action.operation.action_id.to_string()));
        }
        let mut scope_keys = BTreeSet::new();
        for scope in &action.operation.scopes {
            validate_scope_identities(scope)?;
            let key = serde_json::to_vec(scope).map_err(|error| {
                classification_error(
                    ErrorKind::Internal,
                    "scope_serialization_failed",
                    format!("serialize action scope: {error}"),
                )
            })?;
            if !scope_keys.insert(key) {
                return Err(classification_error(
                    ErrorKind::Conflict,
                    "duplicate_action_scope",
                    "one action cannot repeat an operation scope",
                )
                .with_detail("action_id", action.operation.action_id.to_string()));
            }
        }
        let unique_affected = action
            .facts
            .impact
            .affected_element_ids
            .iter()
            .collect::<BTreeSet<_>>();
        if unique_affected.len() != action.facts.impact.affected_element_ids.len()
            || action.facts.impact.affected_count
                != u64::try_from(unique_affected.len()).unwrap_or(u64::MAX)
        {
            return Err(classification_error(
                ErrorKind::InvalidInput,
                "invalid_impact_facts",
                "impact facts require distinct retained IDs and an exact affected count",
            )
            .with_detail("action_id", action.operation.action_id.to_string()));
        }
        if action
            .facts
            .sensitive_boundaries
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != action.facts.sensitive_boundaries.len()
            || action
                .facts
                .explicit_exception_codes
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != action.facts.explicit_exception_codes.len()
        {
            return Err(classification_error(
                ErrorKind::Conflict,
                "duplicate_action_fact",
                "sensitive boundaries and explicit exception codes must be unique",
            )
            .with_detail("action_id", action.operation.action_id.to_string()));
        }
        if let Some(relationship_type_id) = &action.facts.relationship_type_id {
            validate_identity_bound("relationship_type_id", relationship_type_id)?;
        }
        for identity in action
            .facts
            .impact
            .affected_element_ids
            .iter()
            .chain(&action.facts.explicit_exception_codes)
            .chain(&action.evidence_ids)
        {
            validate_identity_bound("action_fact_identity", identity)?;
        }
        let action_bytes = serde_json::to_vec(&(
            &action.operation,
            &action.facts,
            &action.evidence_ids,
            action.delegated_role,
        ))
        .map_err(|error| {
            classification_error(
                ErrorKind::Internal,
                "action_size_serialization_failed",
                format!("serialize action for size validation: {error}"),
            )
        })?;
        if action_bytes.len() > MAX_QUEUE_PAGE_BYTES {
            return Err(classification_error(
                ErrorKind::InvalidInput,
                "action_input_too_large",
                "risk action input exceeds the maximum queue leaf size",
            )
            .with_detail("action_id", action.operation.action_id.to_string())
            .with_detail("bytes", action_bytes.len().to_string()));
        }
    }
    Ok(())
}

fn evidence_by_id(
    evidence: &[AutomationEvidence],
) -> Result<BTreeMap<&str, &AutomationEvidence>, MachineError> {
    let mut result = BTreeMap::new();
    for item in evidence {
        validate_identity_bound("evidence_id", &item.evidence_id)?;
        validate_identity_bound("evidence_source", &item.source)?;
        if !is_canonical_automation_timestamp(item.observed_at.as_str()) {
            return Err(classification_error(
                ErrorKind::InvalidInput,
                "invalid_evidence_time",
                "every evidence observation time must be canonical",
            )
            .with_detail("evidence_id", item.evidence_id.to_string()));
        }
        if result.insert(item.evidence_id.as_str(), item).is_some() {
            return Err(classification_error(
                ErrorKind::Conflict,
                "duplicate_evidence_id",
                "risk evidence identity appears more than once",
            )
            .with_detail("evidence_id", item.evidence_id.to_string()));
        }
    }
    Ok(result)
}

fn validate_identity_bound(field: &'static str, value: &V6Identity) -> Result<(), MachineError> {
    if value.as_str().len() > AUTOMATION_MAX_ID_BYTES {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            "identity_too_large",
            "risk classification identity exceeds the governance bound",
        )
        .with_detail("field", field)
        .with_detail("bytes", value.as_str().len().to_string()));
    }
    Ok(())
}

fn validate_scope_identities(scope: &elements_schema::AutomationScope) -> Result<(), MachineError> {
    use elements_schema::AutomationScope;

    match scope {
        AutomationScope::Project { project_id } => {
            validate_identity_bound("scope.project_id", project_id)
        }
        AutomationScope::Path { pattern } => validate_identity_bound("scope.pattern", pattern),
        AutomationScope::PlannedElement { planned_element_id } => {
            validate_identity_bound("scope.planned_element_id", planned_element_id)
        }
        AutomationScope::Relationship {
            relationship_type_id,
        } => validate_identity_bound("scope.relationship_type_id", relationship_type_id),
        AutomationScope::Ownership { owner_id } => {
            validate_identity_bound("scope.owner_id", owner_id)
        }
        AutomationScope::Canonical {
            selector_type,
            identity,
            ..
        } => {
            validate_identity_bound("scope.selector_type", selector_type)?;
            validate_identity_bound("scope.identity", identity)
        }
    }
}

fn build_preflight(
    catalog: &AutomationPolicyCatalog,
    request: &RiskClassificationRequest<'_>,
    action: &ActionRiskInput,
    evidence: &BTreeMap<&str, &AutomationEvidence>,
) -> Result<(RiskPreflight, DerivedRisk, CommonResolution), MachineError> {
    let mut derived = derive_risk(action, request.evaluated_at, evidence)?;
    let resolution = resolve_stable_policy(catalog, request, action, &mut derived)?;
    if resolution.rationale_code == "cross_scope_policy_rule_conflict" {
        add_code(&mut derived, "risk:cross-scope");
        derived.facts.push(RiskSupportingFact::Scope {
            effect: ScopeEffect::CrossScope,
        });
    }
    canonicalize_facts(&mut derived.facts)?;
    let facts = canonical_facts(&action.facts);
    let mut evidence_ids = action.evidence_ids.clone();
    evidence_ids.sort();
    let mut preflight = RiskPreflight {
        schema_version: RISK_CLASSIFICATION_VERSION,
        project_id: request.project_id.clone(),
        evaluated_at: request.evaluated_at.clone(),
        effective_selection: request.effective_selection.clone(),
        delegation_lifetime_seconds: request.delegation_lifetime_seconds,
        operation: canonical_operation(&action.operation),
        operation_witness: operation_witness(&action.operation),
        facts_witness: facts_witness(&facts),
        facts,
        evidence_ids,
        evidence: referenced_evidence(action, evidence),
        delegated_role: action.delegated_role,
        risk: severity_for_codes(&derived.codes),
        impact: action.facts.impact.affected_count,
        risk_codes: identities(derived.codes.iter().map(String::as_str))?,
        supporting_facts: derived.facts.clone(),
        policy_outcome: resolution.outcome,
        policy_rationale_code: resolution.rationale_code.clone(),
        effective_rule: resolution.winner.clone(),
        preflight_witness: domain_witness(
            b"elements.automation-risk.preflight-placeholder/1\0",
            b"",
        ),
        hard_block: derived.hard_block,
        evidence_kinds: derived.evidence_kinds.clone(),
        evidence_age_seconds: derived.evidence_age_seconds,
    };
    preflight.preflight_witness = compute_preflight_witness(&preflight)?;
    ensure_pageable(&preflight, "preflight_too_large")?;
    Ok((preflight, derived, resolution))
}

fn ensure_pageable(value: &impl Serialize, code: &'static str) -> Result<(), MachineError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        classification_error(
            ErrorKind::Internal,
            "pageability_serialization_failed",
            format!("serialize risk item for pageability: {error}"),
        )
    })?;
    if bytes.len() > MAX_QUEUE_PAGE_BYTES {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            code,
            "risk item cannot fit within the maximum queue page",
        )
        .with_detail("bytes", bytes.len().to_string())
        .with_detail("maximum_bytes", MAX_QUEUE_PAGE_BYTES.to_string()));
    }
    Ok(())
}

fn compute_preflight_witness(preflight: &RiskPreflight) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        schema_version: &'static str,
        project_id: &'a V6Identity,
        evaluated_at: &'a V6Identity,
        selection_resolution_witness: &'a ContentWitness,
        delegation_lifetime_seconds: u64,
        operation: &'a AutomationOperation,
        operation_witness: &'a ContentWitness,
        facts: &'a ActionRiskFacts,
        facts_witness: &'a ContentWitness,
        evidence_ids: &'a [V6Identity],
        evidence: &'a [AutomationEvidence],
        delegated_role: DelegatedRole,
        risk: AutomationRiskSeverity,
        impact: u64,
        risk_codes: &'a [V6Identity],
        supporting_facts: &'a [RiskSupportingFact],
        policy_outcome: PolicyResolutionOutcome,
        policy_rationale_code: &'a str,
        effective_rule: Option<&'a PolicyResolutionCandidate>,
        hard_block: bool,
        evidence_kinds: &'a [AutomationEvidenceKind],
        evidence_age_seconds: u64,
    }
    let bytes = serde_json::to_vec(&Input {
        schema_version: preflight.schema_version,
        project_id: &preflight.project_id,
        evaluated_at: &preflight.evaluated_at,
        selection_resolution_witness: preflight.effective_selection.resolution_witness(),
        delegation_lifetime_seconds: preflight.delegation_lifetime_seconds,
        operation: &preflight.operation,
        operation_witness: &preflight.operation_witness,
        facts: &preflight.facts,
        facts_witness: &preflight.facts_witness,
        evidence_ids: &preflight.evidence_ids,
        evidence: &preflight.evidence,
        delegated_role: preflight.delegated_role,
        risk: preflight.risk,
        impact: preflight.impact,
        risk_codes: &preflight.risk_codes,
        supporting_facts: &preflight.supporting_facts,
        policy_outcome: preflight.policy_outcome,
        policy_rationale_code: &preflight.policy_rationale_code,
        effective_rule: preflight.effective_rule.as_ref(),
        hard_block: preflight.hard_block,
        evidence_kinds: &preflight.evidence_kinds,
        evidence_age_seconds: preflight.evidence_age_seconds,
    })
    .map_err(|error| {
        classification_error(
            ErrorKind::Internal,
            "preflight_witness_failed",
            format!("serialize risk preflight: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-risk.preflight/1\0",
        &bytes,
    ))
}

fn authorization_matches_preflight(
    authorization: &DelegationAuthorization,
    preflight: &RiskPreflight,
    winner: &PolicyResolutionCandidate,
) -> bool {
    let context = &authorization.validated_context;
    context.project_id == preflight.project_id
        && context.action_class == preflight.operation.action_class
        && context.scopes == preflight.operation.scopes
        && context.risk == preflight.risk
        && context.impact == preflight.impact
        && context.operation_witness == preflight.operation_witness
        && context.risk_preflight_witness == preflight.preflight_witness
        && context.delegated_role == preflight.delegated_role
        && context.evaluated_at == preflight.evaluated_at
        && authorization.policy == winner.policy
        && authorization.policy_rule_id == winner.rule_id
}

#[allow(clippy::too_many_lines)]
fn classify_action(
    catalog: &AutomationPolicyCatalog,
    request: &RiskClassificationRequest<'_>,
    action: &ActionRiskInput,
    evidence: &BTreeMap<&str, &AutomationEvidence>,
) -> Result<ActionRiskDecision, MachineError> {
    let (preflight, mut derived, resolution) = build_preflight(catalog, request, action, evidence)?;
    let mut decision_codes = BTreeSet::new();
    let mut handling = AutomationHandling::Blocked;
    let mut delegation = None;
    let mut required_review = None;
    let effective_rule = resolution.winner.clone();
    if resolution.outcome == PolicyResolutionOutcome::Resolved && !derived.hard_block {
        let winner = effective_rule
            .as_ref()
            .expect("resolved policy always retains a winner");
        match &action.delegation {
            DelegationAssessment::Authorized { authorization }
                if authorization_matches_preflight(authorization, &preflight, winner)
                    && authorization.policy == winner.policy
                    && authorization.policy_rule_id == winner.rule_id
                    && authorization.review_requirement.policy_review_mode
                        == winner.rule.review_mode
                    && authorization.review_requirement.policy_quorum == winner.rule.quorum
                    && authorization.review_requirement.review_timing
                        == winner.rule.review_timing
                    && authorization.review_requirement.role_separation
                        == winner.rule.role_separation =>
            {
                handling = handling_floor(winner.handling, !derived.codes.is_empty());
                delegation = Some(authorization.delegation.clone());
                required_review = Some(authorization.review_requirement.clone());
            }
            DelegationAssessment::Authorized { .. } => {
                decision_codes.insert("authorization:policy-binding-mismatch".to_owned());
            }
            DelegationAssessment::Rejected { failure } => {
                decision_codes.insert(format!("authorization:{}", serialized_name(*failure)));
            }
        }
    } else if resolution.outcome != PolicyResolutionOutcome::Resolved {
        decision_codes.insert(format!("policy:{}", resolution.rationale_code));
    } else {
        decision_codes.insert("classification:unsupported-facts".to_owned());
    }

    canonicalize_facts(&mut derived.facts)?;
    let risk_codes = identities(derived.codes.iter().map(String::as_str))?;
    let severity = severity_for_codes(&derived.codes);
    let decision_codes = identities(decision_codes.iter().map(String::as_str))?;
    let operation_witness = operation_witness(&action.operation);
    let facts = preflight.facts.clone();
    let facts_witness = preflight.facts_witness.clone();
    let referenced_evidence = preflight.evidence.clone();
    let decision_witness = decision_witness(
        &action.operation,
        &operation_witness,
        &facts,
        &facts_witness,
        &referenced_evidence,
        &preflight.preflight_witness,
        severity,
        &risk_codes,
        &derived.facts,
        resolution.outcome,
        &resolution.rationale_code,
        effective_rule.as_ref(),
        delegation.as_ref(),
        required_review.as_ref(),
        handling,
        &decision_codes,
    )?;
    let decision = ActionRiskDecision {
        action_id: action.operation.action_id.clone(),
        operation: canonical_operation(&action.operation),
        operation_witness,
        facts,
        facts_witness,
        evidence: referenced_evidence,
        risk_preflight_witness: preflight.preflight_witness,
        severity,
        risk_codes,
        supporting_facts: derived.facts,
        policy_outcome: resolution.outcome,
        policy_rationale_code: resolution.rationale_code,
        effective_rule,
        delegation,
        required_review,
        handling,
        decision_codes,
        decision_witness,
    };
    ensure_pageable(&decision, "decision_too_large")?;
    Ok(decision)
}

#[allow(clippy::too_many_lines)]
fn derive_risk(
    action: &ActionRiskInput,
    evaluated_at: &V6Identity,
    evidence: &BTreeMap<&str, &AutomationEvidence>,
) -> Result<DerivedRisk, MachineError> {
    let mut derived = DerivedRisk::default();
    match &action.delegation {
        DelegationAssessment::Rejected {
            failure:
                failure @ (DelegationFailure::InvalidExternalAuthority
                | DelegationFailure::IndeterminateExternalAuthority),
        } => {
            add_code(&mut derived, "risk:foreign-authority");
            derived
                .facts
                .push(RiskSupportingFact::ForeignAuthority { failure: *failure });
        }
        DelegationAssessment::Rejected {
            failure: DelegationFailure::OutOfScope,
        } => {
            add_code(&mut derived, "risk:cross-scope");
            derived.facts.push(RiskSupportingFact::Scope {
                effect: ScopeEffect::CrossScope,
            });
        }
        _ => {}
    }
    if action.facts.mutation.destructive() {
        add_code(&mut derived, "risk:destructive");
        derived.facts.push(RiskSupportingFact::Mutation {
            mutation: action.facts.mutation,
        });
    }
    add_status_risk(
        &mut derived,
        action.facts.record_status,
        RiskSupportingFact::UnsupportedRecord {
            status: action.facts.record_status,
        },
    );
    if action.facts.relationship_vocabulary.changes_vocabulary() {
        add_code(&mut derived, "risk:relationship-vocabulary");
        derived
            .facts
            .push(RiskSupportingFact::RelationshipVocabulary {
                effect: action.facts.relationship_vocabulary,
                relationship_type_id: action.facts.relationship_type_id.clone(),
            });
    }
    match action.facts.architecture {
        ArchitectureEffect::None => {}
        ArchitectureEffect::RequiredConstraintAffected
        | ArchitectureEffect::PlacementOrCardinalityViolation => {
            add_code(&mut derived, "risk:architecture-constraint");
            derived.facts.push(RiskSupportingFact::Architecture {
                effect: action.facts.architecture,
                status: action.facts.architecture_status,
            });
        }
        ArchitectureEffect::ProhibitedRelationship => {
            add_code(&mut derived, "risk:prohibited-edge");
            derived.hard_block = true;
            derived.facts.push(RiskSupportingFact::Architecture {
                effect: action.facts.architecture,
                status: action.facts.architecture_status,
            });
        }
    }
    add_status_risk(
        &mut derived,
        action.facts.architecture_status,
        RiskSupportingFact::Architecture {
            effect: action.facts.architecture,
            status: action.facts.architecture_status,
        },
    );
    match action.facts.scope_effect {
        ScopeEffect::SameScope => {}
        ScopeEffect::CrossScope => {
            add_code(&mut derived, "risk:cross-scope");
            derived.facts.push(RiskSupportingFact::Scope {
                effect: action.facts.scope_effect,
            });
        }
        ScopeEffect::Indeterminate => {
            add_code(&mut derived, "risk:stale-evidence");
            derived.facts.push(RiskSupportingFact::Scope {
                effect: action.facts.scope_effect,
            });
        }
    }
    match action.facts.public_surface {
        PublicSurface::Internal => {}
        PublicSurface::PublicApi => {
            add_code(&mut derived, "risk:public-api");
            derived.facts.push(RiskSupportingFact::PublicSurface {
                surface: action.facts.public_surface,
            });
        }
        PublicSurface::PublicSchema => {
            add_code(&mut derived, "risk:public-schema");
            derived.facts.push(RiskSupportingFact::PublicSurface {
                surface: action.facts.public_surface,
            });
        }
        PublicSurface::ApiAndSchema => {
            add_code(&mut derived, "risk:public-api");
            add_code(&mut derived, "risk:public-schema");
            derived.facts.push(RiskSupportingFact::PublicSurface {
                surface: action.facts.public_surface,
            });
        }
        PublicSurface::Indeterminate => {
            add_code(&mut derived, "risk:stale-evidence");
            derived.facts.push(RiskSupportingFact::PublicSurface {
                surface: action.facts.public_surface,
            });
        }
    }
    for boundary in action
        .facts
        .sensitive_boundaries
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
    {
        add_code(&mut derived, "risk:security-privacy-data");
        derived
            .facts
            .push(RiskSupportingFact::SensitiveBoundary { boundary });
    }
    match action.facts.ambiguity_status {
        FactStatus::Current => {}
        FactStatus::Unsupported => {
            add_code(&mut derived, "risk:unsupported-record");
            derived.hard_block = true;
            derived.facts.push(RiskSupportingFact::Ambiguity {
                status: action.facts.ambiguity_status,
            });
        }
        status => {
            add_code(&mut derived, "risk:ambiguity");
            derived.facts.push(RiskSupportingFact::Ambiguity { status });
        }
    }
    add_status_risk(
        &mut derived,
        action.facts.impact.status,
        RiskSupportingFact::Impact {
            metric: action.facts.impact.metric,
            affected_count: action.facts.impact.affected_count,
            maximum: None,
            status: action.facts.impact.status,
            content_witness: action.facts.impact.content_witness.clone(),
        },
    );
    match action.facts.reversal {
        ReversalSupport::Available => {}
        ReversalSupport::Missing => {
            add_code(&mut derived, "risk:missing-reversal");
            derived.facts.push(RiskSupportingFact::Reversal {
                support: action.facts.reversal,
            });
        }
        ReversalSupport::Indeterminate => {
            add_code(&mut derived, "risk:missing-reversal");
            add_code(&mut derived, "risk:stale-evidence");
            derived.facts.push(RiskSupportingFact::Reversal {
                support: action.facts.reversal,
            });
        }
    }
    if is_governance_action(action.operation.action_class)
        || !action.facts.explicit_exception_codes.is_empty()
    {
        add_code(&mut derived, "risk:policy-exception");
        derived.facts.push(RiskSupportingFact::PolicyException {
            code: identity("risk:policy-exception")?,
        });
    }
    for code in &action.facts.explicit_exception_codes {
        derived.codes.insert(code.to_string());
        derived
            .facts
            .push(RiskSupportingFact::PolicyException { code: code.clone() });
    }
    derive_evidence(&mut derived, action, evaluated_at, evidence)?;
    Ok(derived)
}

fn add_status_risk(derived: &mut DerivedRisk, status: FactStatus, fact: RiskSupportingFact) {
    match status {
        FactStatus::Current => {}
        FactStatus::Stale | FactStatus::Indeterminate => {
            add_code(derived, "risk:stale-evidence");
            derived.facts.push(fact);
        }
        FactStatus::Missing => {
            add_code(derived, "risk:incomplete-evidence");
            derived.facts.push(fact);
        }
        FactStatus::Unsupported => {
            add_code(derived, "risk:unsupported-record");
            derived.hard_block = true;
            derived.facts.push(fact);
        }
    }
}

fn derive_evidence(
    derived: &mut DerivedRisk,
    action: &ActionRiskInput,
    evaluated_at: &V6Identity,
    evidence: &BTreeMap<&str, &AutomationEvidence>,
) -> Result<(), MachineError> {
    let evaluated_seconds = timestamp_seconds(evaluated_at.as_str())?;
    let mut kinds = BTreeMap::<String, AutomationEvidenceKind>::new();
    let mut maximum_age = 0_u64;
    let mut referenced = BTreeSet::new();
    for evidence_id in &action.evidence_ids {
        if !referenced.insert(evidence_id.as_str()) {
            return Err(classification_error(
                ErrorKind::Conflict,
                "duplicate_action_evidence",
                "one action repeats an evidence identity",
            )
            .with_detail("action_id", action.operation.action_id.to_string())
            .with_detail("evidence_id", evidence_id.to_string()));
        }
        let Some(item) = evidence.get(evidence_id.as_str()).copied() else {
            add_code(derived, "risk:incomplete-evidence");
            derived.facts.push(RiskSupportingFact::Evidence {
                evidence_kind: AutomationEvidenceKind::External,
                status: FactStatus::Missing,
                evidence_id: Some(evidence_id.clone()),
                age_seconds: None,
            });
            continue;
        };
        let observed = timestamp_seconds(item.observed_at.as_str())?;
        let age = evaluated_seconds.checked_sub(observed);
        let status = match (item.freshness, age) {
            (AutomationEvidenceFreshness::Current, Some(_)) => FactStatus::Current,
            (AutomationEvidenceFreshness::Stale, _) => FactStatus::Stale,
            (AutomationEvidenceFreshness::Indeterminate, _) | (_, None) => {
                FactStatus::Indeterminate
            }
        };
        if status == FactStatus::Current {
            kinds.insert(serialized_name(item.kind), item.kind);
            maximum_age = maximum_age.max(age.unwrap_or_default());
        } else {
            add_code(derived, "risk:stale-evidence");
            derived.facts.push(RiskSupportingFact::Evidence {
                evidence_kind: item.kind,
                status,
                evidence_id: Some(item.evidence_id.clone()),
                age_seconds: age,
            });
        }
    }
    for required in [
        AutomationEvidenceKind::Architecture,
        AutomationEvidenceKind::ChangeContract,
        AutomationEvidenceKind::Delegation,
    ] {
        if !kinds.contains_key(&serialized_name(required)) {
            add_code(derived, "risk:incomplete-evidence");
            derived.facts.push(RiskSupportingFact::Evidence {
                evidence_kind: required,
                status: FactStatus::Missing,
                evidence_id: None,
                age_seconds: None,
            });
        }
    }
    derived.evidence_kinds = kinds.into_values().collect();
    derived.evidence_age_seconds = maximum_age;
    Ok(())
}

#[derive(Clone)]
struct CommonResolution {
    outcome: PolicyResolutionOutcome,
    rationale_code: String,
    winner: Option<PolicyResolutionCandidate>,
}

fn resolve_stable_policy(
    catalog: &AutomationPolicyCatalog,
    request: &RiskClassificationRequest<'_>,
    action: &ActionRiskInput,
    derived: &mut DerivedRisk,
) -> Result<CommonResolution, MachineError> {
    for _ in 0..=MANDATORY_RISK_CODES.len() {
        let resolution = resolve_common_policy(catalog, request, action, derived)?;
        let Some(winner) = resolution.winner.as_ref() else {
            return Ok(resolution);
        };
        let mut changed = false;
        if action.facts.impact.affected_count > winner.rule.maximum_impact {
            changed |= add_code_if_new(derived, "risk:large-impact");
            derived.facts.push(RiskSupportingFact::Impact {
                metric: action.facts.impact.metric,
                affected_count: action.facts.impact.affected_count,
                maximum: Some(winner.rule.maximum_impact),
                status: action.facts.impact.status,
                content_witness: action.facts.impact.content_witness.clone(),
            });
        }
        if winner.rule.evidence_max_age_seconds != 0
            && derived.evidence_age_seconds > winner.rule.evidence_max_age_seconds
        {
            changed |= add_code_if_new(derived, "risk:stale-evidence");
            derived.facts.push(RiskSupportingFact::Evidence {
                evidence_kind: AutomationEvidenceKind::External,
                status: FactStatus::Stale,
                evidence_id: None,
                age_seconds: Some(derived.evidence_age_seconds),
            });
        }
        for required in &winner.routed_missing_evidence {
            changed |= add_code_if_new(derived, "risk:incomplete-evidence");
            derived.facts.push(RiskSupportingFact::Evidence {
                evidence_kind: *required,
                status: FactStatus::Missing,
                evidence_id: None,
                age_seconds: None,
            });
        }
        for required in &winner.rule.required_evidence {
            if !derived.evidence_kinds.contains(required) {
                changed |= add_code_if_new(derived, "risk:incomplete-evidence");
                derived.facts.push(RiskSupportingFact::Evidence {
                    evidence_kind: *required,
                    status: FactStatus::Missing,
                    evidence_id: None,
                    age_seconds: None,
                });
            }
        }
        if !changed {
            return Ok(resolution);
        }
    }
    Err(classification_error(
        ErrorKind::Internal,
        "policy_resolution_not_stable",
        "risk and policy resolution did not reach a stable fixed point",
    ))
}

fn resolve_common_policy(
    catalog: &AutomationPolicyCatalog,
    request: &RiskClassificationRequest<'_>,
    action: &ActionRiskInput,
    derived: &DerivedRisk,
) -> Result<CommonResolution, MachineError> {
    let risk_codes = identities(derived.codes.iter().map(String::as_str))?;
    let risk = severity_for_codes(&derived.codes);
    let mut scopes = action.operation.scopes.iter().collect::<Vec<_>>();
    scopes.sort_by(|left, right| {
        serde_json::to_vec(left)
            .expect("typed scope always serializes")
            .cmp(&serde_json::to_vec(right).expect("typed scope always serializes"))
    });
    let mut resolutions = Vec::with_capacity(scopes.len());
    for scope in scopes {
        resolutions.push(
            catalog.resolve(&PolicyResolutionQuery {
                project_id: request.project_id.clone(),
                policy_ids: request
                    .effective_selection
                    .policy_revisions
                    .iter()
                    .map(|witness| witness.policy_id.clone())
                    .collect(),
                expected_revisions: request.effective_selection.policy_revisions.clone(),
                action_class: action.operation.action_class,
                scope: scope.clone(),
                risk,
                risk_codes: risk_codes.clone(),
                impact: action.facts.impact.affected_count,
                evidence_age_seconds: derived.evidence_age_seconds,
                evidence_kinds: derived.evidence_kinds.clone(),
                delegation_lifetime_seconds: request.delegation_lifetime_seconds,
                relationship_vocabulary_authority: action.facts.relationship_vocabulary_authority,
                reversal_available: action.facts.reversal == ReversalSupport::Available,
                evaluated_at: Some(request.evaluated_at.clone()),
            }),
        );
    }
    let first = resolutions
        .first()
        .expect("request validation requires an operation scope");
    if first.outcome != PolicyResolutionOutcome::Resolved {
        return Ok(CommonResolution {
            outcome: first.outcome,
            rationale_code: first.rationale_code.clone(),
            winner: None,
        });
    }
    if let Some(other) = resolutions
        .iter()
        .skip(1)
        .find(|resolution| resolution.outcome != PolicyResolutionOutcome::Resolved)
    {
        return Ok(CommonResolution {
            outcome: other.outcome,
            rationale_code: other.rationale_code.clone(),
            winner: None,
        });
    }
    let winner = first
        .winner
        .as_ref()
        .expect("resolved policy always retains a winner");
    let common = resolutions.iter().all(|resolution| {
        resolution.winner.as_ref().is_some_and(|candidate| {
            candidate.policy == winner.policy
                && candidate.rule_id == winner.rule_id
                && candidate.handling == winner.handling
        })
    });
    if common {
        Ok(CommonResolution {
            outcome: PolicyResolutionOutcome::Resolved,
            rationale_code: first.rationale_code.clone(),
            winner: Some(winner.clone()),
        })
    } else {
        Ok(CommonResolution {
            outcome: PolicyResolutionOutcome::Conflict,
            rationale_code: "cross_scope_policy_rule_conflict".into(),
            winner: None,
        })
    }
}

fn add_code(derived: &mut DerivedRisk, code: &str) {
    derived.codes.insert(code.to_owned());
}

fn add_code_if_new(derived: &mut DerivedRisk, code: &str) -> bool {
    derived.codes.insert(code.to_owned())
}

fn canonicalize_facts(facts: &mut Vec<RiskSupportingFact>) -> Result<(), MachineError> {
    let mut keyed = Vec::with_capacity(facts.len());
    for fact in facts.drain(..) {
        let key = serde_json::to_string(&fact).map_err(|error| {
            classification_error(
                ErrorKind::Internal,
                "fact_serialization_failed",
                format!("serialize supporting fact: {error}"),
            )
        })?;
        keyed.push((key, fact));
    }
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    keyed.dedup_by(|left, right| left.0 == right.0);
    facts.extend(keyed.into_iter().map(|(_, fact)| fact));
    Ok(())
}

fn severity_for_codes(codes: &BTreeSet<String>) -> AutomationRiskSeverity {
    codes
        .iter()
        .fold(AutomationRiskSeverity::Routine, |severity, code| {
            severity.max(builtin_risk_code_severity(code).unwrap_or(AutomationRiskSeverity::Medium))
        })
}

#[must_use]
pub fn builtin_risk_code_severity(code: &str) -> Option<AutomationRiskSeverity> {
    BUILTIN_RISK_CODE_DEFINITIONS
        .iter()
        .find(|definition| definition.code == code)
        .map(|definition| definition.severity)
}

fn handling_floor(policy_handling: AutomationHandling, has_risk: bool) -> AutomationHandling {
    match (policy_handling, has_risk) {
        (AutomationHandling::Blocked, _) => AutomationHandling::Blocked,
        (AutomationHandling::AutomaticAction, true) => AutomationHandling::Checkpoint,
        (handling, _) => handling,
    }
}

const fn is_governance_action(action: AutomationActionClass) -> bool {
    matches!(
        action,
        AutomationActionClass::ProfileSelection
            | AutomationActionClass::PolicyCatalog
            | AutomationActionClass::Reversal
    )
}

fn operation_witness(operation: &AutomationOperation) -> ContentWitness {
    let operation = canonical_operation(operation);
    let bytes = serde_json::to_vec(&operation).expect("typed operation always serializes");
    domain_witness(b"elements.automation-risk.operation/1\0", &bytes)
}

fn canonical_operation(operation: &AutomationOperation) -> AutomationOperation {
    let mut operation = operation.clone();
    operation.scopes.sort_by(|left, right| {
        serde_json::to_vec(left)
            .expect("typed scope always serializes")
            .cmp(&serde_json::to_vec(right).expect("typed scope always serializes"))
    });
    operation
}

fn canonical_action(action: &ActionRiskInput) -> ActionRiskInput {
    let mut action = action.clone();
    action.operation = canonical_operation(&action.operation);
    action.evidence_ids.sort();
    action.facts = canonical_facts(&action.facts);
    action
}

fn canonical_facts(facts: &ActionRiskFacts) -> ActionRiskFacts {
    let mut facts = facts.clone();
    facts.impact.affected_element_ids.sort();
    facts.sensitive_boundaries.sort();
    facts.explicit_exception_codes.sort();
    facts
}

fn facts_witness(facts: &ActionRiskFacts) -> ContentWitness {
    let bytes = serde_json::to_vec(facts).expect("typed risk facts always serialize");
    domain_witness(b"elements.automation-risk.facts/1\0", &bytes)
}

fn referenced_evidence(
    action: &ActionRiskInput,
    evidence: &BTreeMap<&str, &AutomationEvidence>,
) -> Vec<AutomationEvidence> {
    let mut retained = action
        .evidence_ids
        .iter()
        .filter_map(|evidence_id| evidence.get(evidence_id.as_str()).copied().cloned())
        .collect::<Vec<_>>();
    retained.sort_by(|left, right| {
        left.evidence_id
            .cmp(&right.evidence_id)
            .then_with(|| left.content_witness.cmp(&right.content_witness))
    });
    retained
}

fn classification_input_witness(
    request: &RiskClassificationRequest<'_>,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        schema_version: &'static str,
        vocabulary_version: &'static str,
        project_id: &'a V6Identity,
        evaluated_at: &'a V6Identity,
        effective_selection: &'a EffectiveProfileSelection,
        delegation_lifetime_seconds: u64,
        evidence: Vec<AutomationEvidence>,
        actions: Vec<ActionRiskInput>,
    }
    let mut evidence = request.evidence.to_vec();
    evidence.sort_by(|left, right| {
        left.evidence_id
            .cmp(&right.evidence_id)
            .then_with(|| left.content_witness.cmp(&right.content_witness))
    });
    let mut actions = request
        .actions
        .iter()
        .map(canonical_action)
        .collect::<Vec<_>>();
    actions.sort_by(|left, right| {
        left.operation
            .action_id
            .cmp(&right.operation.action_id)
            .then_with(|| {
                operation_witness(&left.operation).cmp(&operation_witness(&right.operation))
            })
    });
    let bytes = serde_json::to_vec(&Input {
        schema_version: RISK_CLASSIFICATION_VERSION,
        vocabulary_version: RISK_VOCABULARY_VERSION,
        project_id: request.project_id,
        evaluated_at: request.evaluated_at,
        effective_selection: request.effective_selection,
        delegation_lifetime_seconds: request.delegation_lifetime_seconds,
        evidence,
        actions,
    })
    .map_err(|error| {
        classification_error(
            ErrorKind::Internal,
            "input_witness_failed",
            format!("serialize classification input witness: {error}"),
        )
    })?;
    if bytes.len() > MAX_RISK_CLASSIFICATION_BYTES {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            "classification_input_too_large",
            "aggregate risk classification input exceeds its bound",
        )
        .with_detail("bytes", bytes.len().to_string())
        .with_detail("maximum_bytes", MAX_RISK_CLASSIFICATION_BYTES.to_string()));
    }
    Ok(domain_witness(
        b"elements.automation-risk.classification-input/1\0",
        &bytes,
    ))
}

#[allow(clippy::too_many_arguments)]
fn decision_witness(
    operation: &AutomationOperation,
    operation_witness: &ContentWitness,
    action_facts: &ActionRiskFacts,
    facts_witness: &ContentWitness,
    evidence: &[AutomationEvidence],
    risk_preflight_witness: &ContentWitness,
    severity: AutomationRiskSeverity,
    risk_codes: &[V6Identity],
    facts: &[RiskSupportingFact],
    policy_outcome: PolicyResolutionOutcome,
    policy_rationale_code: &str,
    effective_rule: Option<&PolicyResolutionCandidate>,
    delegation: Option<&AutomationDelegationWitness>,
    review: Option<&EffectiveReviewRequirement>,
    handling: AutomationHandling,
    decision_codes: &[V6Identity],
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        operation: &'a AutomationOperation,
        operation_witness: &'a ContentWitness,
        action_facts: &'a ActionRiskFacts,
        facts_witness: &'a ContentWitness,
        evidence: &'a [AutomationEvidence],
        risk_preflight_witness: &'a ContentWitness,
        severity: AutomationRiskSeverity,
        risk_codes: &'a [V6Identity],
        facts: &'a [RiskSupportingFact],
        policy_outcome: PolicyResolutionOutcome,
        policy_rationale_code: &'a str,
        effective_rule: Option<&'a PolicyResolutionCandidate>,
        delegation: Option<&'a AutomationDelegationWitness>,
        review: Option<&'a EffectiveReviewRequirement>,
        handling: AutomationHandling,
        decision_codes: &'a [V6Identity],
    }
    let operation = canonical_operation(operation);
    let bytes = serde_json::to_vec(&Input {
        operation: &operation,
        operation_witness,
        action_facts,
        facts_witness,
        evidence,
        risk_preflight_witness,
        severity,
        risk_codes,
        facts,
        policy_outcome,
        policy_rationale_code,
        effective_rule,
        delegation,
        review,
        handling,
        decision_codes,
    })
    .map_err(|error| {
        classification_error(
            ErrorKind::Internal,
            "decision_witness_failed",
            format!("serialize risk decision witness: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-risk.decision/1\0",
        &bytes,
    ))
}

fn classification_witness(
    project_id: &V6Identity,
    evaluated_at: &V6Identity,
    effective_selection: &EffectiveProfileSelection,
    input_witness: &ContentWitness,
    catalog_witness: &ContentWitness,
    decisions: &[ActionRiskDecision],
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        schema_version: &'static str,
        project_id: &'a V6Identity,
        evaluated_at: &'a V6Identity,
        effective_selection: &'a EffectiveProfileSelection,
        request_witness: &'a ContentWitness,
        catalog_witness: &'a ContentWitness,
        decisions: &'a [ActionRiskDecision],
    }
    serde_json::to_vec(&Input {
        schema_version: RISK_CLASSIFICATION_VERSION,
        project_id,
        evaluated_at,
        effective_selection,
        request_witness: input_witness,
        catalog_witness,
        decisions,
    })
    .map(|bytes| domain_witness(b"elements.automation-risk.classification/1\0", &bytes))
    .map_err(|error| {
        classification_error(
            ErrorKind::Internal,
            "classification_witness_failed",
            format!("serialize classification witness: {error}"),
        )
    })
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueKind {
    Blocked,
    HumanDecision,
    Checkpoint,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct QueueGroupSummary {
    pub group_id: String,
    pub group_witness: ContentWitness,
    pub queue_kind: QueueKind,
    pub approvable: bool,
    pub handling: AutomationHandling,
    pub severity: AutomationRiskSeverity,
    pub risk_codes: Vec<V6Identity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<AutomationPolicyWitness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<V6Identity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation: Option<AutomationDelegationWitness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_review: Option<EffectiveReviewRequirement>,
    pub action_count: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueuePageRequest {
    #[serde(default)]
    pub continuation: Option<String>,
    pub limit: usize,
    pub max_bytes: usize,
}

impl Default for QueuePageRequest {
    fn default() -> Self {
        Self {
            continuation: None,
            limit: DEFAULT_QUEUE_PAGE_LIMIT,
            max_bytes: DEFAULT_QUEUE_PAGE_BYTES,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct QueuePage<T> {
    pub classification_witness: ContentWitness,
    pub offset: usize,
    pub returned: usize,
    pub total: usize,
    pub returned_bytes: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    pub items: Vec<T>,
}

struct QueueGroup {
    summary: QueueGroupSummary,
    actions: Vec<ActionRiskDecision>,
}

/// Lists stable exception/checkpoint/blocked group summaries.
///
/// # Errors
///
/// Rejects invalid bounds and stale or malformed continuations.
pub fn list_queue_groups(
    classification: &RiskClassification,
    page: &QueuePageRequest,
) -> Result<QueuePage<QueueGroupSummary>, MachineError> {
    let groups = build_groups(classification)?;
    let items = groups
        .into_iter()
        .map(|group| group.summary)
        .collect::<Vec<_>>();
    page_items(classification, "groups", &items, page)
}

/// Lists every concrete leaf action in one stable group.
///
/// # Errors
///
/// Rejects an unknown group, invalid bounds, and stale or malformed
/// continuations.
pub fn list_queue_actions(
    classification: &RiskClassification,
    group_id: &str,
    page: &QueuePageRequest,
) -> Result<QueuePage<ActionRiskDecision>, MachineError> {
    let group = build_groups(classification)?
        .into_iter()
        .find(|group| group.summary.group_id == group_id)
        .ok_or_else(|| {
            classification_error(
                ErrorKind::NotFound,
                "queue_group_missing",
                "risk queue group does not exist",
            )
            .with_detail("group_id", group_id)
        })?;
    page_items(
        classification,
        &format!("actions:{group_id}"),
        &group.actions,
        page,
    )
}

#[allow(clippy::too_many_lines)]
fn build_groups(classification: &RiskClassification) -> Result<Vec<QueueGroup>, MachineError> {
    #[derive(Serialize)]
    struct Header<'a> {
        queue_kind: QueueKind,
        handling: AutomationHandling,
        risk_codes: &'a [V6Identity],
        policy: Option<&'a AutomationPolicyWitness>,
        rule_id: Option<&'a V6Identity>,
        delegation: Option<&'a AutomationDelegationWitness>,
        required_review: Option<&'a EffectiveReviewRequirement>,
    }
    let mut grouped = BTreeMap::<String, Vec<ActionRiskDecision>>::new();
    let mut headers = BTreeMap::<String, QueueGroupSummary>::new();
    for decision in &classification.decisions {
        let Some(queue_kind) = queue_kind(decision.handling) else {
            continue;
        };
        let policy = decision.effective_rule.as_ref().map(|rule| &rule.policy);
        let rule_id = decision.effective_rule.as_ref().map(|rule| &rule.rule_id);
        let header = Header {
            queue_kind,
            handling: decision.handling,
            risk_codes: &decision.risk_codes,
            policy,
            rule_id,
            delegation: decision.delegation.as_ref(),
            required_review: decision.required_review.as_ref(),
        };
        let bytes = serde_json::to_vec(&header).map_err(|error| {
            classification_error(
                ErrorKind::Internal,
                "queue_group_failed",
                format!("serialize queue group header: {error}"),
            )
        })?;
        let key = domain_witness(b"elements.automation-risk.queue-header/1\0", &bytes);
        let group_id = format!(
            "risk-group:{}",
            key.as_str()
                .trim_start_matches("sha256:")
                .get(..24)
                .unwrap_or_default()
        );
        grouped
            .entry(group_id.clone())
            .or_default()
            .push(decision.clone());
        headers
            .entry(group_id.clone())
            .or_insert_with(|| QueueGroupSummary {
                group_id,
                group_witness: key,
                queue_kind,
                approvable: queue_kind != QueueKind::Blocked,
                handling: decision.handling,
                severity: decision.severity,
                risk_codes: decision.risk_codes.clone(),
                policy: policy.cloned(),
                rule_id: rule_id.cloned(),
                delegation: decision.delegation.clone(),
                required_review: decision.required_review.clone(),
                action_count: 0,
            });
    }
    let mut result = Vec::with_capacity(grouped.len());
    for (group_id, mut actions) in grouped {
        actions.sort_by(|left, right| {
            left.action_id
                .cmp(&right.action_id)
                .then_with(|| left.operation_witness.cmp(&right.operation_witness))
        });
        let summary = headers
            .get_mut(&group_id)
            .expect("group header and leaves are inserted together");
        summary.action_count = actions.len();
        summary.severity = actions
            .iter()
            .map(|action| action.severity)
            .max()
            .unwrap_or(AutomationRiskSeverity::Routine);
        let bytes = serde_json::to_vec(&(
            &summary.group_witness,
            actions
                .iter()
                .map(|action| &action.decision_witness)
                .collect::<Vec<_>>(),
        ))
        .map_err(|error| {
            classification_error(
                ErrorKind::Internal,
                "queue_group_failed",
                format!("serialize queue group witness: {error}"),
            )
        })?;
        summary.group_witness = domain_witness(b"elements.automation-risk.queue-group/1\0", &bytes);
        result.push(QueueGroup {
            summary: summary.clone(),
            actions,
        });
    }
    result.sort_by(|left, right| {
        queue_kind_rank(left.summary.queue_kind)
            .cmp(&queue_kind_rank(right.summary.queue_kind))
            .then_with(|| right.summary.severity.cmp(&left.summary.severity))
            .then_with(|| left.summary.group_id.cmp(&right.summary.group_id))
    });
    Ok(result)
}

const fn queue_kind(handling: AutomationHandling) -> Option<QueueKind> {
    match handling {
        AutomationHandling::AutomaticAction => None,
        AutomationHandling::Checkpoint => Some(QueueKind::Checkpoint),
        AutomationHandling::HumanDecision => Some(QueueKind::HumanDecision),
        AutomationHandling::Blocked => Some(QueueKind::Blocked),
    }
}

const fn queue_kind_rank(kind: QueueKind) -> u8 {
    match kind {
        QueueKind::Blocked => 0,
        QueueKind::HumanDecision => 1,
        QueueKind::Checkpoint => 2,
    }
}

fn page_items<T: Clone + Serialize>(
    classification: &RiskClassification,
    scope: &str,
    items: &[T],
    page: &QueuePageRequest,
) -> Result<QueuePage<T>, MachineError> {
    validate_page(page)?;
    let offset = decode_continuation(
        page.continuation.as_deref(),
        &classification.classification_witness,
        scope,
        page.limit,
        page.max_bytes,
    )?;
    if offset > items.len() {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            "continuation_out_of_range",
            "risk queue continuation is beyond the result collection",
        ));
    }
    let mut selected = Vec::new();
    let mut returned_bytes = 0_usize;
    for item in items.iter().skip(offset).take(page.limit) {
        let bytes = serde_json::to_vec(item).map_err(|error| {
            classification_error(
                ErrorKind::Internal,
                "queue_serialization_failed",
                format!("serialize queue item: {error}"),
            )
        })?;
        if returned_bytes.saturating_add(bytes.len()) > page.max_bytes {
            if selected.is_empty() {
                return Err(classification_error(
                    ErrorKind::InvalidInput,
                    "queue_budget_too_small",
                    "risk queue byte budget cannot contain one item",
                )
                .with_detail("required_bytes", bytes.len().to_string()));
            }
            break;
        }
        returned_bytes += bytes.len();
        selected.push(item.clone());
    }
    let next = offset + selected.len();
    let has_more = next < items.len();
    Ok(QueuePage {
        classification_witness: classification.classification_witness.clone(),
        offset,
        returned: selected.len(),
        total: items.len(),
        returned_bytes,
        has_more,
        continuation: has_more.then(|| {
            encode_continuation(
                &classification.classification_witness,
                scope,
                page.limit,
                page.max_bytes,
                next,
            )
        }),
        items: selected,
    })
}

fn validate_page(page: &QueuePageRequest) -> Result<(), MachineError> {
    if page.limit == 0 || page.limit > MAX_QUEUE_PAGE_LIMIT {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            "invalid_queue_page_limit",
            format!("risk queue page limit must be 1..={MAX_QUEUE_PAGE_LIMIT}"),
        ));
    }
    if page.max_bytes == 0 || page.max_bytes > MAX_QUEUE_PAGE_BYTES {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            "invalid_queue_page_bytes",
            format!("risk queue byte budget must be 1..={MAX_QUEUE_PAGE_BYTES}"),
        ));
    }
    Ok(())
}

fn encode_continuation(
    classification_witness: &ContentWitness,
    scope: &str,
    limit: usize,
    max_bytes: usize,
    offset: usize,
) -> String {
    let request_bytes = serde_json::to_vec(&(RISK_CLASSIFICATION_VERSION, scope, limit, max_bytes))
        .expect("queue request tuple always serializes");
    let request_witness = domain_witness(
        b"elements.automation-risk.queue-request/1\0",
        &request_bytes,
    );
    format!(
        "rq1.{}.{}.{}",
        classification_witness
            .as_str()
            .trim_start_matches("sha256:"),
        request_witness.as_str().trim_start_matches("sha256:"),
        offset
    )
}

fn decode_continuation(
    continuation: Option<&str>,
    classification_witness: &ContentWitness,
    scope: &str,
    limit: usize,
    max_bytes: usize,
) -> Result<usize, MachineError> {
    let Some(continuation) = continuation else {
        return Ok(0);
    };
    let request_bytes = serde_json::to_vec(&(RISK_CLASSIFICATION_VERSION, scope, limit, max_bytes))
        .expect("queue request tuple always serializes");
    let expected_request = domain_witness(
        b"elements.automation-risk.queue-request/1\0",
        &request_bytes,
    );
    let parts = continuation.split('.').collect::<Vec<_>>();
    if parts.len() != 4
        || parts[0] != "rq1"
        || parts[1]
            != classification_witness
                .as_str()
                .trim_start_matches("sha256:")
        || parts[2] != expected_request.as_str().trim_start_matches("sha256:")
    {
        return Err(classification_error(
            ErrorKind::StaleState,
            "stale_queue_continuation",
            "risk queue continuation does not match the classification or queue",
        ));
    }
    parts[3].parse().map_err(|_| {
        classification_error(
            ErrorKind::InvalidInput,
            "invalid_queue_continuation",
            "risk queue continuation offset is malformed",
        )
    })
}

fn timestamp_seconds(value: &str) -> Result<u64, MachineError> {
    if !is_canonical_automation_timestamp(value) {
        return Err(classification_error(
            ErrorKind::InvalidInput,
            "invalid_evidence_time",
            "evidence time must be a canonical whole-second UTC timestamp",
        )
        .with_detail("value", value));
    }
    let year = time_component(value, 0, 4)?;
    let month = time_component(value, 5, 7)?;
    let day = time_component(value, 8, 10)?;
    let hour = time_component(value, 11, 13)?;
    let minute = time_component(value, 14, 16)?;
    let second = time_component(value, 17, 19)?;
    let mut days = 0_u64;
    for prior_year in 1..year {
        days += if leap_year(prior_year) { 366 } else { 365 };
    }
    for prior_month in 1..month {
        days += u64::from(days_in_month(year, prior_month));
    }
    Ok((days + day - 1) * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn time_component(value: &str, start: usize, end: usize) -> Result<u64, MachineError> {
    value[start..end].parse().map_err(|error| {
        classification_error(
            ErrorKind::Internal,
            "timestamp_conversion_failed",
            format!("convert validated timestamp: {error}"),
        )
    })
}

const fn leap_year(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

const fn days_in_month(year: u64, month: u64) -> u16 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn identities<'a>(
    values: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<V6Identity>, MachineError> {
    values.into_iter().map(identity).collect()
}

fn identity(value: &str) -> Result<V6Identity, MachineError> {
    V6Identity::new(value).map_err(|error| {
        classification_error(
            ErrorKind::Internal,
            "invalid_stable_code",
            format!("invalid classifier identity {value:?}: {error}"),
        )
    })
}

fn serialized_name(value: impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

fn domain_witness(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatter always produces a content witness")
}

fn classification_error(
    kind: ErrorKind,
    code: &'static str,
    message: impl Into<String>,
) -> MachineError {
    MachineError::new(kind, message, kind == ErrorKind::StaleState)
        .with_detail("risk_classifier_code", code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        AutomationActor, AutomationActorKind, AutomationEvidenceFreshness,
        AutomationPolicyRevision, AutomationPolicyRule, AutomationProducer, AutomationReviewMode,
        AutomationReviewTiming, AutomationRoleSeparation, AutomationScope,
        AutomationSelectionSource,
    };
    use std::path::Path;

    use crate::{
        policy_catalog::{AutomationProfile, ExpandedAutomationProfile},
        profile_selection::{
            ProfileSelectionMutation, apply_profile_selection_preview, preview_set_profile,
            resolve_effective_profile, target_for_profile,
        },
    };

    const EVALUATED_AT: &str = "2026-07-29T00:00:00Z";

    fn id(value: impl Into<String>) -> V6Identity {
        V6Identity::new(value).expect("test identity must be valid")
    }

    fn witness(value: &str) -> ContentWitness {
        domain_witness(b"elements.automation-risk.test/1\0", value.as_bytes())
    }

    fn project_id() -> V6Identity {
        id("project:risk-classifier-test")
    }

    fn fixture() -> (
        AutomationPolicyCatalog,
        ExpandedAutomationProfile,
        EffectiveProfileSelection,
    ) {
        fixture_for(AutomationProfile::Solo)
    }

    fn fixture_for(
        profile: AutomationProfile,
    ) -> (
        AutomationPolicyCatalog,
        ExpandedAutomationProfile,
        EffectiveProfileSelection,
    ) {
        let catalog = AutomationPolicyCatalog::shipped(&project_id()).unwrap();
        let expanded = catalog.expand_profile(profile).unwrap();
        let target = target_for_profile(&catalog, profile).unwrap();
        let selection = resolve_effective_profile(
            Path::new("unused-selection-store"),
            &catalog,
            &project_id(),
            Some(&target),
            &id(EVALUATED_AT),
        )
        .unwrap();
        (catalog, expanded, selection)
    }

    fn persisted_fixture_for(
        profile: AutomationProfile,
        selection_store: &Path,
    ) -> (
        AutomationPolicyCatalog,
        ExpandedAutomationProfile,
        EffectiveProfileSelection,
    ) {
        let catalog = AutomationPolicyCatalog::shipped(&project_id()).unwrap();
        let expanded = catalog.expand_profile(profile).unwrap();
        let preview = preview_set_profile(
            selection_store,
            &catalog,
            &project_id(),
            target_for_profile(&catalog, profile).unwrap(),
            ProfileSelectionMutation {
                revision_id: id(format!("profile-selection-revision:{}:1", profile.as_str())),
                expected_current: None,
                recorded_at: id("2026-07-28T23:00:00Z"),
                actor: AutomationActor {
                    actor_id: id("human:profile-admin"),
                    kind: AutomationActorKind::Human,
                    display_name: None,
                },
                producer: AutomationProducer {
                    tool_id: id("tool:risk-conformance"),
                    tool_version: id("version:1"),
                    model_id: None,
                    session_id: None,
                },
                reason: format!("Persist {} profile for conformance", profile.as_str()),
            },
        )
        .unwrap();
        apply_profile_selection_preview(selection_store, &catalog, &preview, false).unwrap();
        let selection = resolve_effective_profile(
            selection_store,
            &catalog,
            &project_id(),
            None,
            &id(EVALUATED_AT),
        )
        .unwrap();
        assert_eq!(selection.profile, profile);
        assert_eq!(
            selection.source,
            AutomationSelectionSource::RepositorySelection
        );
        assert_eq!(
            selection.repository_selection.as_ref(),
            Some(&preview.after)
        );
        (catalog, expanded, selection)
    }

    fn rule(policy: &AutomationPolicyRevision, exception: bool) -> &AutomationPolicyRule {
        policy
            .rules
            .iter()
            .find(|rule| rule.exception_rule == exception)
            .expect("built-in policy exposes routine and exception rules")
    }

    fn evidence() -> Vec<AutomationEvidence> {
        [
            AutomationEvidenceKind::Architecture,
            AutomationEvidenceKind::ChangeContract,
            AutomationEvidenceKind::Delegation,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| AutomationEvidence {
            evidence_id: id(format!("evidence:{index}")),
            kind,
            source: id("source:test"),
            content_witness: witness(&format!("evidence:{index}")),
            observed_at: id(EVALUATED_AT),
            freshness: AutomationEvidenceFreshness::Current,
        })
        .collect()
    }

    fn facts(action_id: &str) -> ActionRiskFacts {
        ActionRiskFacts {
            mutation: MutationKind::Modify,
            record_status: FactStatus::Current,
            relationship_vocabulary: RelationshipVocabularyEffect::None,
            relationship_type_id: None,
            relationship_vocabulary_authority:
                AutomationRelationshipVocabularyAuthority::NotApplicable,
            architecture: ArchitectureEffect::None,
            architecture_status: FactStatus::Current,
            scope_effect: ScopeEffect::SameScope,
            public_surface: PublicSurface::Internal,
            sensitive_boundaries: Vec::new(),
            ambiguity_status: FactStatus::Current,
            impact: ImpactFacts {
                metric: AutomationImpactMetric::AffectedElements,
                affected_element_ids: vec![id(format!("element:{action_id}"))],
                affected_count: 1,
                status: FactStatus::Current,
                content_witness: witness(&format!("impact:{action_id}")),
            },
            reversal: ReversalSupport::Available,
            explicit_exception_codes: Vec::new(),
        }
    }

    fn authorization(
        expanded: &ExpandedAutomationProfile,
        selected_rule: &AutomationPolicyRule,
    ) -> DelegationAssessment {
        DelegationAssessment::Authorized {
            authorization: Box::new(DelegationAuthorization {
                delegation: AutomationDelegationWitness {
                    delegation_id: id("delegation:test"),
                    revision_id: id("delegation-revision:test:1"),
                    assertion_witness: witness("delegation-assertion"),
                    content_witness: witness("delegation"),
                },
                policy: expanded.definition.policy.clone(),
                policy_rule_id: selected_rule.rule_id.clone(),
                review_requirement: EffectiveReviewRequirement {
                    authorized_proposer: elements_schema::AutomationActor {
                        actor_id: id("actor:test-proposer"),
                        kind: elements_schema::AutomationActorKind::Agent,
                        display_name: None,
                    },
                    authorized_applier: None,
                    same_actor_approval_allowed: selected_rule.self_approval,
                    same_actor_application_allowed: false,
                    policy_review_mode: selected_rule.review_mode,
                    policy_quorum: selected_rule.quorum,
                    delegation_review_mode: selected_rule.review_mode,
                    delegation_quorum: selected_rule.quorum,
                    review_timing: selected_rule.review_timing,
                    role_separation: selected_rule.role_separation,
                    completion_required_before_apply: matches!(
                        selected_rule.review_timing,
                        AutomationReviewTiming::BeforeApply
                    ),
                    completion_required_after_apply: matches!(
                        selected_rule.review_timing,
                        AutomationReviewTiming::AfterApply
                    ),
                },
                validated_context: ValidatedDelegationContext {
                    project_id: project_id(),
                    action_class: AutomationActionClass::ArchitectureMutation,
                    scopes: Vec::new(),
                    risk: AutomationRiskSeverity::Routine,
                    impact: 0,
                    operation_witness: witness("pending-operation"),
                    risk_preflight_witness: witness("pending-preflight"),
                    delegated_role: DelegatedRole::Proposer,
                    evaluated_at: id(EVALUATED_AT),
                    context_witness: witness("pending-context"),
                },
                replay_witness: witness("replay"),
            }),
        }
    }

    fn action(
        action_id: &str,
        scope: AutomationScope,
        facts: ActionRiskFacts,
        evidence: &[AutomationEvidence],
        delegation: DelegationAssessment,
    ) -> ActionRiskInput {
        ActionRiskInput {
            operation: AutomationOperation {
                action_id: id(action_id),
                action_class: AutomationActionClass::ArchitectureMutation,
                scopes: vec![scope],
                payload_witness: witness(&format!("payload:{action_id}")),
                before_witness: Some(witness(&format!("before:{action_id}"))),
                after_witness: Some(witness(&format!("after:{action_id}"))),
            },
            facts,
            evidence_ids: evidence
                .iter()
                .map(|item| item.evidence_id.clone())
                .collect(),
            delegated_role: DelegatedRole::Proposer,
            delegation,
        }
    }

    fn classify_fixture(
        catalog: &AutomationPolicyCatalog,
        selection: &EffectiveProfileSelection,
        evidence: &[AutomationEvidence],
        actions: &[ActionRiskInput],
    ) -> Result<RiskClassification, MachineError> {
        let target = ProfileSelectionTarget {
            profile_id: selection.profile_id.clone(),
            policy_revisions: selection.policy_revisions.clone(),
        };
        classify_with_selection(
            catalog,
            selection,
            Path::new("unused-selection-store"),
            Some(&target),
            evidence,
            actions,
        )
    }

    fn classify_with_selection(
        catalog: &AutomationPolicyCatalog,
        selection: &EffectiveProfileSelection,
        selection_store_path: &Path,
        invocation_override: Option<&ProfileSelectionTarget>,
        evidence: &[AutomationEvidence],
        actions: &[ActionRiskInput],
    ) -> Result<RiskClassification, MachineError> {
        let mut actions = actions.to_vec();
        for action in &mut actions {
            let preflight = preflight_action(
                catalog,
                &RiskPreflightRequest {
                    project_id: &project_id(),
                    evaluated_at: &id(EVALUATED_AT),
                    effective_selection: selection,
                    selection_store_path,
                    invocation_override,
                    delegation_lifetime_seconds: 60,
                    evidence,
                    operation: &action.operation,
                    facts: &action.facts,
                    evidence_ids: &action.evidence_ids,
                    delegated_role: action.delegated_role,
                },
            )?;
            if let DelegationAssessment::Authorized { authorization } = &mut action.delegation {
                authorization.validated_context = ValidatedDelegationContext {
                    project_id: project_id(),
                    action_class: preflight.operation.action_class,
                    scopes: preflight.operation.scopes.clone(),
                    risk: preflight.risk,
                    impact: preflight.impact,
                    operation_witness: preflight.operation_witness.clone(),
                    risk_preflight_witness: preflight.preflight_witness,
                    delegated_role: preflight.delegated_role,
                    evaluated_at: preflight.evaluated_at,
                    context_witness: witness("test-context"),
                };
            }
        }
        classify(
            catalog,
            &RiskClassificationRequest {
                project_id: &project_id(),
                evaluated_at: &id(EVALUATED_AT),
                effective_selection: selection,
                selection_store_path,
                invocation_override,
                delegation_lifetime_seconds: 60,
                evidence,
                actions: &actions,
            },
        )
    }

    #[test]
    fn mandatory_vocabulary_and_severity_map_are_exhaustive_and_stable() {
        assert_eq!(MANDATORY_RISK_CODES.len(), 16);
        assert_eq!(BUILTIN_RISK_CODE_DEFINITIONS.len(), 16);
        assert_eq!(
            MANDATORY_RISK_CODES,
            BUILTIN_RISK_CODE_DEFINITIONS
                .iter()
                .map(|definition| definition.code)
                .collect::<Vec<_>>()
        );
        assert!(
            BUILTIN_RISK_CODE_DEFINITIONS
                .windows(2)
                .all(|pair| pair[0].code < pair[1].code)
        );
        for definition in BUILTIN_RISK_CODE_DEFINITIONS {
            assert_eq!(
                builtin_risk_code_severity(definition.code),
                Some(definition.severity)
            );
        }
        assert_eq!(builtin_risk_code_severity("risk:custom"), None);
    }

    #[test]
    fn every_mandatory_trigger_is_classified_from_typed_facts() {
        for expected in MANDATORY_RISK_CODES {
            let (catalog, expanded, selection) = fixture();
            let mut retained_evidence = evidence();
            let mut action_facts = facts(expected);
            let mut delegation = authorization(&expanded, rule(&expanded.policy, true));
            match *expected {
                "risk:ambiguity" => action_facts.ambiguity_status = FactStatus::Indeterminate,
                "risk:architecture-constraint" => {
                    action_facts.architecture = ArchitectureEffect::RequiredConstraintAffected;
                }
                "risk:cross-scope" => action_facts.scope_effect = ScopeEffect::CrossScope,
                "risk:destructive" => action_facts.mutation = MutationKind::Delete,
                "risk:foreign-authority" => {
                    delegation = DelegationAssessment::Rejected {
                        failure: DelegationFailure::InvalidExternalAuthority,
                    };
                }
                "risk:incomplete-evidence" => retained_evidence.clear(),
                "risk:large-impact" => {
                    action_facts.impact.affected_element_ids = (0..257)
                        .map(|index| id(format!("element:{index}")))
                        .collect();
                    action_facts.impact.affected_count = 257;
                }
                "risk:missing-reversal" => action_facts.reversal = ReversalSupport::Missing,
                "risk:policy-exception" => {
                    action_facts
                        .explicit_exception_codes
                        .push(id("risk:policy-exception"));
                }
                "risk:prohibited-edge" => {
                    action_facts.architecture = ArchitectureEffect::ProhibitedRelationship;
                }
                "risk:public-api" => action_facts.public_surface = PublicSurface::PublicApi,
                "risk:public-schema" => {
                    action_facts.public_surface = PublicSurface::PublicSchema;
                }
                "risk:relationship-vocabulary" => {
                    action_facts.relationship_vocabulary = RelationshipVocabularyEffect::Define;
                    action_facts.relationship_vocabulary_authority =
                        AutomationRelationshipVocabularyAuthority::ScopedExtensionNamespaces;
                }
                "risk:security-privacy-data" => {
                    action_facts
                        .sensitive_boundaries
                        .push(SensitiveBoundary::Security);
                }
                "risk:stale-evidence" => {
                    retained_evidence[0].freshness = AutomationEvidenceFreshness::Stale;
                }
                "risk:unsupported-record" => {
                    action_facts.record_status = FactStatus::Unsupported;
                }
                other => panic!("uncovered mandatory trigger {other}"),
            }
            let mut input = action(
                &format!("action:{}", expected.trim_start_matches("risk:")),
                expanded.policy.applicability[0].clone(),
                action_facts,
                &retained_evidence,
                delegation,
            );
            if *expected == "risk:incomplete-evidence" {
                input.evidence_ids.clear();
            }
            let classified =
                classify_fixture(&catalog, &selection, &retained_evidence, &[input]).unwrap();
            let decision = &classified.decisions[0];
            assert!(
                decision
                    .risk_codes
                    .iter()
                    .any(|code| code.as_str() == *expected),
                "{expected}: {decision:#?}"
            );
            assert!(
                decision
                    .effective_rule
                    .as_ref()
                    .is_some_and(|candidate| candidate.rule.exception_rule),
                "{expected} must route through the mandatory exception rule"
            );
            assert!(
                decision.handling != AutomationHandling::AutomaticAction,
                "{expected} must never remain automatic"
            );
            if matches!(
                *expected,
                "risk:foreign-authority" | "risk:prohibited-edge" | "risk:unsupported-record"
            ) {
                assert_eq!(decision.handling, AutomationHandling::Blocked);
            }
        }
    }

    #[test]
    fn routine_is_automatic_but_unknown_and_unsupported_facts_fail_closed() {
        let (catalog, expanded, selection) = fixture();
        let evidence = evidence();
        let routine = rule(&expanded.policy, false);
        let routine_action = action(
            "action:routine",
            expanded.policy.applicability[0].clone(),
            facts("routine"),
            &evidence,
            authorization(&expanded, routine),
        );
        let routine_classification =
            classify_fixture(&catalog, &selection, &evidence, &[routine_action]).unwrap();
        assert_eq!(
            routine_classification.decisions[0].handling,
            AutomationHandling::AutomaticAction
        );

        for status in [
            FactStatus::Stale,
            FactStatus::Indeterminate,
            FactStatus::Missing,
        ] {
            let mut uncertain = facts(&format!("{status:?}"));
            uncertain.architecture_status = status;
            let input = action(
                &format!("action:{status:?}"),
                expanded.policy.applicability[0].clone(),
                uncertain,
                &evidence,
                authorization(&expanded, rule(&expanded.policy, true)),
            );
            let classified = classify_fixture(&catalog, &selection, &evidence, &[input]).unwrap();
            assert_eq!(
                classified.decisions[0].handling,
                AutomationHandling::HumanDecision
            );
        }

        let mut unsupported = facts("unsupported");
        unsupported.impact.status = FactStatus::Unsupported;
        let input = action(
            "action:unsupported",
            expanded.policy.applicability[0].clone(),
            unsupported,
            &evidence,
            authorization(&expanded, rule(&expanded.policy, true)),
        );
        let classified = classify_fixture(&catalog, &selection, &evidence, &[input]).unwrap();
        assert_eq!(
            classified.decisions[0].handling,
            AutomationHandling::Blocked
        );
    }

    #[test]
    fn persisted_profiles_preserve_routine_controls_and_route_exceptions_to_humans() {
        let cases = [
            (
                AutomationProfile::Solo,
                AutomationScope::Project {
                    project_id: project_id(),
                },
                AutomationHandling::AutomaticAction,
            ),
            (
                AutomationProfile::Collaborative,
                AutomationScope::Path {
                    pattern: id("docs/readme.md"),
                },
                AutomationHandling::Checkpoint,
            ),
            (
                AutomationProfile::Controlled,
                AutomationScope::Path {
                    pattern: id("src/lib.rs"),
                },
                AutomationHandling::HumanDecision,
            ),
            (
                AutomationProfile::Segregated,
                AutomationScope::Ownership {
                    owner_id: id("owner:architecture-governance"),
                },
                AutomationHandling::HumanDecision,
            ),
        ];
        for (profile, scope, expected_routine) in cases {
            let directory = tempfile::tempdir().unwrap();
            let selection_store = directory.path().join("profile-selection.jsonl");
            let (catalog, expanded, selection) = persisted_fixture_for(profile, &selection_store);
            let evidence = evidence();
            let routine_action = action(
                &format!("action:{}:routine", profile.as_str()),
                scope.clone(),
                facts(&format!("{}-routine", profile.as_str())),
                &evidence,
                authorization(&expanded, rule(&expanded.policy, false)),
            );
            let mut exception_facts = facts(&format!("{}-exception", profile.as_str()));
            exception_facts.ambiguity_status = FactStatus::Indeterminate;
            let exception_action = action(
                &format!("action:{}:exception", profile.as_str()),
                scope,
                exception_facts,
                &evidence,
                authorization(&expanded, rule(&expanded.policy, true)),
            );
            let classification = classify_with_selection(
                &catalog,
                &selection,
                &selection_store,
                None,
                &evidence,
                &[routine_action, exception_action],
            )
            .unwrap();
            assert_eq!(
                classification.effective_selection.source,
                AutomationSelectionSource::RepositorySelection
            );
            assert_eq!(classification.effective_selection.profile, profile);
            let by_id = classification
                .decisions
                .iter()
                .map(|decision| (decision.action_id.as_str(), decision.handling))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(
                by_id[format!("action:{}:routine", profile.as_str()).as_str()],
                expected_routine
            );
            assert_eq!(
                by_id[format!("action:{}:exception", profile.as_str()).as_str()],
                AutomationHandling::HumanDecision
            );
        }
    }

    #[test]
    fn permutation_is_stable_and_duplicate_scopes_are_rejected() {
        let (catalog, expanded, selection) = fixture();
        let evidence = evidence();
        let routine = rule(&expanded.policy, false);
        let scope_a = AutomationScope::Path {
            pattern: id("src/a.rs"),
        };
        let scope_b = AutomationScope::Ownership {
            owner_id: id("owner:test"),
        };
        let mut first = action(
            "action:a",
            scope_a.clone(),
            facts("a"),
            &evidence,
            authorization(&expanded, routine),
        );
        first.operation.scopes.push(scope_b.clone());
        let second = action(
            "action:b",
            scope_b.clone(),
            facts("b"),
            &evidence,
            authorization(&expanded, routine),
        );
        let forward = classify_fixture(
            &catalog,
            &selection,
            &evidence,
            &[first.clone(), second.clone()],
        )
        .unwrap();
        first.operation.scopes.reverse();
        let mut reversed_evidence = evidence.clone();
        reversed_evidence.reverse();
        let reverse =
            classify_fixture(&catalog, &selection, &reversed_evidence, &[second, first]).unwrap();
        assert_eq!(forward.input_witness, reverse.input_witness);
        assert_eq!(
            forward.classification_witness,
            reverse.classification_witness
        );
        assert_eq!(forward.decisions, reverse.decisions);

        let mut duplicate = action(
            "action:duplicate",
            scope_a.clone(),
            facts("duplicate"),
            &evidence,
            authorization(&expanded, routine),
        );
        duplicate.operation.scopes.push(scope_a);
        let error = classify_fixture(&catalog, &selection, &evidence, &[duplicate]).unwrap_err();
        assert_eq!(
            error
                .details
                .get("risk_classifier_code")
                .map(String::as_str),
            Some("duplicate_action_scope")
        );
    }

    #[test]
    fn queue_pagination_reconstructs_every_leaf_and_binds_request_and_snapshot() {
        let (catalog, expanded, selection) = fixture();
        let evidence = evidence();
        let exception = rule(&expanded.policy, true);
        let actions = (0..3)
            .map(|index| {
                let mut action_facts = facts(&format!("queue-{index}"));
                action_facts.ambiguity_status = FactStatus::Indeterminate;
                action(
                    &format!("action:queue-{index}"),
                    expanded.policy.applicability[0].clone(),
                    action_facts,
                    &evidence,
                    authorization(&expanded, exception),
                )
            })
            .collect::<Vec<_>>();
        let classification = classify_fixture(&catalog, &selection, &evidence, &actions).unwrap();
        let groups = list_queue_groups(&classification, &QueuePageRequest::default()).unwrap();
        assert_eq!(groups.items.len(), 1);
        assert_eq!(groups.items[0].action_count, 3);

        let group_id = groups.items[0].group_id.clone();
        let mut request = QueuePageRequest {
            continuation: None,
            limit: 1,
            max_bytes: MAX_QUEUE_PAGE_BYTES,
        };
        let mut reconstructed = Vec::new();
        loop {
            let page = list_queue_actions(&classification, &group_id, &request).unwrap();
            reconstructed.extend(page.items.into_iter().map(|item| item.action_id));
            let Some(continuation) = page.continuation else {
                break;
            };
            request.continuation = Some(continuation);
        }
        assert_eq!(
            reconstructed,
            vec![
                id("action:queue-0"),
                id("action:queue-1"),
                id("action:queue-2")
            ]
        );

        let first = list_queue_actions(
            &classification,
            &group_id,
            &QueuePageRequest {
                continuation: None,
                limit: 1,
                max_bytes: MAX_QUEUE_PAGE_BYTES,
            },
        )
        .unwrap();
        let stale = list_queue_actions(
            &classification,
            &group_id,
            &QueuePageRequest {
                continuation: first.continuation,
                limit: 2,
                max_bytes: MAX_QUEUE_PAGE_BYTES,
            },
        )
        .unwrap_err();
        assert_eq!(
            stale
                .details
                .get("risk_classifier_code")
                .map(String::as_str),
            Some("stale_queue_continuation")
        );
    }

    #[test]
    fn authorized_binding_mismatch_is_blocked_and_not_an_authorization_oracle() {
        let (catalog, expanded, selection) = fixture();
        let evidence = evidence();
        let input = action(
            "action:mismatch",
            expanded.policy.applicability[0].clone(),
            facts("mismatch"),
            &evidence,
            authorization(&expanded, rule(&expanded.policy, true)),
        );
        let classification = classify_fixture(&catalog, &selection, &evidence, &[input]).unwrap();
        assert_eq!(
            classification.decisions[0].handling,
            AutomationHandling::Blocked
        );
        assert!(classification.decisions[0].delegation.is_none());
    }

    #[test]
    fn review_requirement_is_bound_to_the_winning_policy_rule() {
        let (catalog, expanded, selection) = fixture();
        let evidence = evidence();
        let routine = rule(&expanded.policy, false);
        let mut forged = match authorization(&expanded, routine) {
            DelegationAssessment::Authorized { authorization } => authorization,
            DelegationAssessment::Rejected { .. } => unreachable!(),
        };
        forged.review_requirement.policy_review_mode = AutomationReviewMode::Quorum;
        forged.review_requirement.policy_quorum = 99;
        forged.review_requirement.role_separation = AutomationRoleSeparation::AllRolesDistinct;
        let input = action(
            "action:forged-review",
            expanded.policy.applicability[0].clone(),
            facts("forged-review"),
            &evidence,
            DelegationAssessment::Authorized {
                authorization: forged,
            },
        );
        let classification = classify_fixture(&catalog, &selection, &evidence, &[input]).unwrap();
        assert_eq!(
            classification.decisions[0].handling,
            AutomationHandling::Blocked
        );
    }

    #[test]
    fn action_fact_bounds_accept_maximum_and_reject_overflow_and_duplicates() {
        let (catalog, expanded, selection) = fixture();
        let evidence = evidence();
        let mut maximum = facts("maximum");
        maximum.impact.affected_element_ids = (0..MAX_AFFECTED_ELEMENT_IDS)
            .map(|index| id(format!("element:maximum:{index}")))
            .collect();
        maximum.impact.affected_count = MAX_AFFECTED_ELEMENT_IDS as u64;
        let maximum_action = action(
            "action:maximum",
            expanded.policy.applicability[0].clone(),
            maximum.clone(),
            &evidence,
            authorization(&expanded, rule(&expanded.policy, true)),
        );
        let maximum_classification =
            classify_fixture(&catalog, &selection, &evidence, &[maximum_action]).unwrap();
        let groups =
            list_queue_groups(&maximum_classification, &QueuePageRequest::default()).unwrap();
        let page = list_queue_actions(
            &maximum_classification,
            &groups.items[0].group_id,
            &QueuePageRequest {
                continuation: None,
                limit: 1,
                max_bytes: MAX_QUEUE_PAGE_BYTES,
            },
        )
        .unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.returned_bytes <= MAX_QUEUE_PAGE_BYTES);

        maximum
            .impact
            .affected_element_ids
            .push(id("element:overflow"));
        maximum.impact.affected_count += 1;
        let overflow = action(
            "action:overflow",
            expanded.policy.applicability[0].clone(),
            maximum,
            &evidence,
            authorization(&expanded, rule(&expanded.policy, true)),
        );
        let error = classify_fixture(&catalog, &selection, &evidence, &[overflow]).unwrap_err();
        assert_eq!(
            error
                .details
                .get("risk_classifier_code")
                .map(String::as_str),
            Some("invalid_action_bounds")
        );

        let mut duplicate = facts("duplicate-facts");
        duplicate.sensitive_boundaries =
            vec![SensitiveBoundary::Privacy, SensitiveBoundary::Privacy];
        duplicate.explicit_exception_codes = vec![id("risk:custom"), id("risk:custom")];
        let duplicate = action(
            "action:duplicate-facts",
            expanded.policy.applicability[0].clone(),
            duplicate,
            &evidence,
            authorization(&expanded, rule(&expanded.policy, true)),
        );
        let error = classify_fixture(&catalog, &selection, &evidence, &[duplicate]).unwrap_err();
        assert_eq!(
            error
                .details
                .get("risk_classifier_code")
                .map(String::as_str),
            Some("duplicate_action_fact")
        );

        let oversized_id = id("x".repeat(AUTOMATION_MAX_ID_BYTES + 1));
        let mut oversized = action(
            "action:oversized-id",
            expanded.policy.applicability[0].clone(),
            facts("oversized-id"),
            &evidence,
            authorization(&expanded, rule(&expanded.policy, false)),
        );
        oversized.operation.action_id = oversized_id;
        let error = classify_fixture(&catalog, &selection, &evidence, &[oversized]).unwrap_err();
        assert_eq!(
            error
                .details
                .get("risk_classifier_code")
                .map(String::as_str),
            Some("identity_too_large")
        );
    }

    #[test]
    fn winner_required_evidence_is_added_before_preflight_stabilizes() {
        let (catalog, expanded, selection) = fixture();
        let evidence = evidence();
        let mut ambiguous = facts("required-evidence");
        ambiguous.ambiguity_status = FactStatus::Indeterminate;
        let input = action(
            "action:required-evidence",
            expanded.policy.applicability[0].clone(),
            ambiguous,
            &evidence,
            authorization(&expanded, rule(&expanded.policy, true)),
        );
        let classified = classify_fixture(&catalog, &selection, &evidence, &[input]).unwrap();
        let decision = &classified.decisions[0];
        assert!(
            decision
                .risk_codes
                .iter()
                .any(|code| code.as_str() == "risk:incomplete-evidence")
        );
        for required in [
            AutomationEvidenceKind::Policy,
            AutomationEvidenceKind::Review,
        ] {
            assert!(decision.supporting_facts.iter().any(|fact| matches!(
                fact,
                RiskSupportingFact::Evidence {
                    evidence_kind,
                    status: FactStatus::Missing,
                    ..
                } if *evidence_kind == required
            )));
        }
    }

    #[test]
    fn mutating_a_resolved_selection_breaks_its_private_resolution_seal() {
        let (catalog, expanded, mut selection) = fixture();
        let evidence = evidence();
        selection.profile_id = id("profile:forged");
        let input = action(
            "action:forged-selection",
            expanded.policy.applicability[0].clone(),
            facts("forged-selection"),
            &evidence,
            authorization(&expanded, rule(&expanded.policy, false)),
        );
        assert!(classify_fixture(&catalog, &selection, &evidence, &[input]).is_err());
    }

    #[test]
    fn mutating_a_classification_breaks_its_private_service_seal() {
        let (catalog, expanded, selection) = fixture();
        let evidence = evidence();
        let input = action(
            "action:forged-classification",
            expanded.policy.applicability[0].clone(),
            facts("forged-classification"),
            &evidence,
            authorization(&expanded, rule(&expanded.policy, false)),
        );
        let mut classification =
            classify_fixture(&catalog, &selection, &evidence, &[input]).unwrap();
        verify_risk_classification(&classification).unwrap();
        classification.project_id = id("project:forged");
        assert!(verify_risk_classification(&classification).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn serialized_classification_and_queue_golden_is_stable() {
        #[derive(Serialize)]
        struct GoldenQueue {
            group_id: String,
            group_witness: ContentWitness,
            queue_kind: QueueKind,
            approvable: bool,
            handling: AutomationHandling,
            severity: AutomationRiskSeverity,
            risk_codes: Vec<V6Identity>,
            action_count: usize,
        }

        #[derive(Serialize)]
        struct GoldenCase {
            profile: AutomationProfile,
            scope: AutomationScope,
            classification_witness: ContentWitness,
            input_witness: ContentWitness,
            action_id: V6Identity,
            handling: AutomationHandling,
            severity: AutomationRiskSeverity,
            risk_codes: Vec<V6Identity>,
            mutation: MutationKind,
            architecture: ArchitectureEffect,
            ambiguity_status: FactStatus,
            affected_count: u64,
            facts_witness: ContentWitness,
            supporting_facts: Vec<RiskSupportingFact>,
            operation_witness: ContentWitness,
            decision_witness: ContentWitness,
            queue_groups: Vec<GoldenQueue>,
        }

        fn golden_case(
            profile: AutomationProfile,
            scope: AutomationScope,
            action_id: &str,
            mut action_facts: ActionRiskFacts,
            exception: bool,
        ) -> GoldenCase {
            let (catalog, expanded, selection) = fixture_for(profile);
            let evidence = evidence();
            if action_id == "action:golden-human" {
                action_facts.ambiguity_status = FactStatus::Indeterminate;
            } else if action_id == "action:golden-blocked" {
                action_facts.architecture = ArchitectureEffect::ProhibitedRelationship;
            }
            let input = action(
                action_id,
                scope.clone(),
                action_facts,
                &evidence,
                authorization(&expanded, rule(&expanded.policy, exception)),
            );
            let classification =
                classify_fixture(&catalog, &selection, &evidence, &[input]).unwrap();
            let decision = classification.decisions[0].clone();
            let queue_groups = list_queue_groups(&classification, &QueuePageRequest::default())
                .unwrap()
                .items
                .into_iter()
                .map(|group| GoldenQueue {
                    group_id: group.group_id,
                    group_witness: group.group_witness,
                    queue_kind: group.queue_kind,
                    approvable: group.approvable,
                    handling: group.handling,
                    severity: group.severity,
                    risk_codes: group.risk_codes,
                    action_count: group.action_count,
                })
                .collect();
            GoldenCase {
                profile,
                scope,
                classification_witness: classification.classification_witness,
                input_witness: classification.input_witness,
                action_id: decision.action_id,
                handling: decision.handling,
                severity: decision.severity,
                risk_codes: decision.risk_codes,
                mutation: decision.facts.mutation,
                architecture: decision.facts.architecture,
                ambiguity_status: decision.facts.ambiguity_status,
                affected_count: decision.facts.impact.affected_count,
                facts_witness: decision.facts_witness,
                supporting_facts: decision.supporting_facts,
                operation_witness: decision.operation_witness,
                decision_witness: decision.decision_witness,
                queue_groups,
            }
        }

        let cases = vec![
            golden_case(
                AutomationProfile::Solo,
                AutomationScope::Project {
                    project_id: project_id(),
                },
                "action:golden-routine",
                facts("golden-routine"),
                false,
            ),
            golden_case(
                AutomationProfile::Collaborative,
                AutomationScope::Path {
                    pattern: id("docs/golden.md"),
                },
                "action:golden-human",
                facts("golden-human"),
                true,
            ),
            golden_case(
                AutomationProfile::Segregated,
                AutomationScope::Ownership {
                    owner_id: id("owner:architecture-governance"),
                },
                "action:golden-blocked",
                facts("golden-blocked"),
                true,
            ),
        ];
        let actual = serde_json::to_string_pretty(&cases).unwrap();
        let expected = r#"[
  {
    "profile": "solo",
    "scope": {
      "kind": "project",
      "project_id": "project:risk-classifier-test"
    },
    "classification_witness": "sha256:08baeada1c5c29ec8cec9af820841951bc68a435578b9b6dfafbcdaf3ebd05df",
    "input_witness": "sha256:17182ea474f1152a82fe0e875f066034480e48df8f79f46cff1dab5a0fe39022",
    "action_id": "action:golden-routine",
    "handling": "automatic_action",
    "severity": "routine",
    "risk_codes": [],
    "mutation": "modify",
    "architecture": "none",
    "ambiguity_status": "current",
    "affected_count": 1,
    "facts_witness": "sha256:a43b7d3e5be6a306660496fbd3cd23aa5f8e97e36531973fc24394bca189b506",
    "supporting_facts": [],
    "operation_witness": "sha256:b184a213d55227376d7deaeddac92b623ea8edca258890577f447320e1e6ce52",
    "decision_witness": "sha256:c4826d32247b4ea4dbc6d170888e789f235c513956cfa5666ad62c1c5d6e8e60",
    "queue_groups": []
  },
  {
    "profile": "collaborative",
    "scope": {
      "kind": "path",
      "pattern": "docs/golden.md"
    },
    "classification_witness": "sha256:d68a8ed766f2cdf5aedbf9fbf107c5de7a44a738520b78fa17d135aa3425893c",
    "input_witness": "sha256:e4bb442ae83117c5aff8332b32eb85bf77baf81de3a803154ba3796885249359",
    "action_id": "action:golden-human",
    "handling": "human_decision",
    "severity": "medium",
    "risk_codes": [
      "risk:ambiguity",
      "risk:incomplete-evidence"
    ],
    "mutation": "modify",
    "architecture": "none",
    "ambiguity_status": "indeterminate",
    "affected_count": 1,
    "facts_witness": "sha256:eb56da9262f08a1e66a427e4fe57e7e2bc5b49a3c73cf6e381a9e371149d6102",
    "supporting_facts": [
      {
        "kind": "ambiguity",
        "status": "indeterminate"
      },
      {
        "kind": "evidence",
        "evidence_kind": "policy",
        "status": "missing"
      },
      {
        "kind": "evidence",
        "evidence_kind": "review",
        "status": "missing"
      }
    ],
    "operation_witness": "sha256:d3563e96722b909470f26008cc325e7c1ee37979b6ba94a475fd2aaf67de2913",
    "decision_witness": "sha256:1870aad200108fb039b53f01d5e029216fac414cb13cc97b870e35d29514c8f8",
    "queue_groups": [
      {
        "group_id": "risk-group:8207e92165b59afa8bf76de0",
        "group_witness": "sha256:4eeecec5433ebedfe43ef58e7b7fa11b0f8af2ae7d5058bbd883a8f17cb46cac",
        "queue_kind": "human_decision",
        "approvable": true,
        "handling": "human_decision",
        "severity": "medium",
        "risk_codes": [
          "risk:ambiguity",
          "risk:incomplete-evidence"
        ],
        "action_count": 1
      }
    ]
  },
  {
    "profile": "segregated",
    "scope": {
      "kind": "ownership",
      "owner_id": "owner:architecture-governance"
    },
    "classification_witness": "sha256:31a2cf90fb81bb2d7ef14617083f56ac67864a572bcd8759cc990ca1e2883640",
    "input_witness": "sha256:b59e7260bf0316b9dc642e5c206d7de5df4567db228977ab766d1e7d02c4b8e1",
    "action_id": "action:golden-blocked",
    "handling": "blocked",
    "severity": "critical",
    "risk_codes": [
      "risk:incomplete-evidence",
      "risk:prohibited-edge"
    ],
    "mutation": "modify",
    "architecture": "prohibited_relationship",
    "ambiguity_status": "current",
    "affected_count": 1,
    "facts_witness": "sha256:04b75e41626510cb4c2001c09843f5ae9f77934057d2e68be236ede7779097b3",
    "supporting_facts": [
      {
        "kind": "architecture",
        "effect": "prohibited_relationship",
        "status": "current"
      },
      {
        "kind": "evidence",
        "evidence_kind": "policy",
        "status": "missing"
      },
      {
        "kind": "evidence",
        "evidence_kind": "review",
        "status": "missing"
      }
    ],
    "operation_witness": "sha256:ad22a8d0ddf0d3b91b724a0b0fa98d8e383f48c963076ad2304eb827ec3cbeae",
    "decision_witness": "sha256:fc4daadfa15ad9fc4be3dd41f8f1815f260841a2c2343456b3340ec94b8eff2f",
    "queue_groups": [
      {
        "group_id": "risk-group:b0e9e4d1fab6a487363f55d3",
        "group_witness": "sha256:a6e40b902560281f6f94c45563e825c2c0024ebd51971a187f363776301eed83",
        "queue_kind": "blocked",
        "approvable": false,
        "handling": "blocked",
        "severity": "critical",
        "risk_codes": [
          "risk:incomplete-evidence",
          "risk:prohibited-edge"
        ],
        "action_count": 1
      }
    ]
  }
]"#;
        assert_eq!(actual, expected);
    }
}
