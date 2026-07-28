//! Strict, versioned contracts for policy-governed agent automation.
//!
//! These types describe asserted authority and Elements-derived validation as
//! separate facts. Elements can validate and retain a caller-supplied
//! delegation, but these contracts never represent Elements as its issuer.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ContentWitness, V6Identity};

/// Maximum UTF-8 byte length of an identity retained by these contracts.
pub const AUTOMATION_MAX_ID_BYTES: usize = 256;
/// Maximum encoded size accepted for one governance record.
pub const AUTOMATION_MAX_RECORD_BYTES: usize = 256 * 1024;
/// Maximum UTF-8 byte length of explanatory text.
pub const AUTOMATION_MAX_TEXT_BYTES: usize = 4096;
/// Maximum number of entries in any general-purpose contract collection.
pub const AUTOMATION_MAX_COLLECTION_ITEMS: usize = 128;
/// Maximum number of reviewers retained for one decision.
pub const AUTOMATION_MAX_REVIEWERS: usize = 32;

/// Repository automation-profile selection schema.
pub const AUTOMATION_PROFILE_SELECTION_SCHEMA_VERSION: &str =
    "elements.automation_profile_selection/1.0";
/// Automation-policy definition schema.
pub const AUTOMATION_POLICY_SCHEMA_VERSION: &str = "elements.automation_policy/1.0";
/// Externally asserted delegation-envelope schema.
pub const AUTOMATION_DELEGATION_SCHEMA_VERSION: &str = "elements.automation_delegation/1.0";
/// Reviewable decision-bundle schema.
pub const AUTOMATION_DECISION_BUNDLE_SCHEMA_VERSION: &str =
    "elements.automation_decision_bundle/1.0";
/// Deterministic exception schema.
pub const AUTOMATION_EXCEPTION_SCHEMA_VERSION: &str = "elements.automation_exception/1.0";
/// Execution-receipt schema.
pub const AUTOMATION_RECEIPT_SCHEMA_VERSION: &str = "elements.automation_receipt/1.0";
/// Append-only reversal-bundle schema.
pub const AUTOMATION_REVERSAL_SCHEMA_VERSION: &str = "elements.automation_reversal/1.0";

/// Reports whether text is a canonical whole-second UTC timestamp.
///
/// This intentionally accepts only `YYYY-MM-DDTHH:MM:SSZ`, keeping lexical
/// ordering identical to chronological ordering within the supported range.
#[must_use]
pub fn is_canonical_automation_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
        || !bytes.iter().enumerate().all(|(index, byte)| {
            matches!(index, 4 | 7 | 10 | 13 | 16 | 19) || byte.is_ascii_digit()
        })
    {
        return false;
    }
    let Some(year) = numeric_component(bytes, 0, 4) else {
        return false;
    };
    let Some(month) = numeric_component(bytes, 5, 7) else {
        return false;
    };
    let Some(day) = numeric_component(bytes, 8, 10) else {
        return false;
    };
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return false,
    };
    year != 0
        && (1..=days_in_month).contains(&day)
        && numeric_component(bytes, 11, 13).is_some_and(|hour| hour <= 23)
        && numeric_component(bytes, 14, 16).is_some_and(|minute| minute <= 59)
        && numeric_component(bytes, 17, 19).is_some_and(|second| second <= 59)
}

const fn is_leap_year(year: u16) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn numeric_component(bytes: &[u8], start: usize, end: usize) -> Option<u16> {
    std::str::from_utf8(&bytes[start..end]).ok()?.parse().ok()
}

const PROFILE_SELECTION_RECORD_TYPE: &str = "automation_profile_selection_revision";
const POLICY_RECORD_TYPE: &str = "automation_policy_revision";
const DELEGATION_RECORD_TYPE: &str = "automation_delegation_revision";
const DECISION_BUNDLE_RECORD_TYPE: &str = "automation_decision_bundle_revision";
const EXCEPTION_RECORD_TYPE: &str = "automation_exception_revision";
const RECEIPT_RECORD_TYPE: &str = "automation_execution_receipt_revision";
const REVERSAL_RECORD_TYPE: &str = "automation_reversal_bundle_revision";

/// Immutable revision metadata shared by every mutable automation concept.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationRevision {
    /// Stable identity shared by every revision in the logical history.
    pub stable_id: V6Identity,
    /// Immutable identity of exactly this revision.
    pub revision_id: V6Identity,
    /// One-based monotonic revision number.
    pub revision: u64,
    /// Exact predecessor revision for revisions after the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<V6Identity>,
    /// Exact predecessor content witness for revisions after the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<ContentWitness>,
    /// Time asserted by the producer for this immutable revision.
    pub recorded_at: V6Identity,
    /// Actor accountable for recording this revision.
    pub recorded_by: AutomationActor,
    /// Exact tool, model, and session identity used to produce it.
    pub producer: AutomationProducer,
    /// Canonical witness over the complete record except this field.
    pub content_witness: ContentWitness,
}

/// Actor identity retained independently for proposal, review, and application.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationActor {
    pub actor_id: V6Identity,
    pub kind: AutomationActorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Actor classes used by governance records.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationActorKind {
    Human,
    Agent,
    Service,
}

/// Tool and optional model identity that produced a record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationProducer {
    pub tool_id: V6Identity,
    pub tool_version: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<V6Identity>,
}

/// Action classes that policy and delegation may govern.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationActionClass {
    ProfileSelection,
    PolicyCatalog,
    PlannedArchitecture,
    Correspondence,
    Annotation,
    RelationshipVocabulary,
    ArchitectureMutation,
    DecisionReview,
    ReceiptRecording,
    Reversal,
}

/// Canonical scope selectors. Matching semantics are supplied by application
/// services; contracts do not infer scope from actor or organization names.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AutomationScope {
    Project {
        project_id: V6Identity,
    },
    Path {
        pattern: V6Identity,
    },
    PlannedElement {
        planned_element_id: V6Identity,
    },
    Relationship {
        relationship_type_id: V6Identity,
    },
    Ownership {
        owner_id: V6Identity,
    },
    Canonical {
        selector_type: V6Identity,
        identity: V6Identity,
        state_witness: ContentWitness,
    },
}

/// Evidence supplied to policy evaluation or retained in audit history.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationEvidence {
    pub evidence_id: V6Identity,
    pub kind: AutomationEvidenceKind,
    pub source: V6Identity,
    pub content_witness: ContentWitness,
    pub observed_at: V6Identity,
    pub freshness: AutomationEvidenceFreshness,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationEvidenceKind {
    Architecture,
    ChangeContract,
    Policy,
    Delegation,
    Validation,
    Review,
    External,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationEvidenceFreshness {
    Current,
    Stale,
    Indeterminate,
}

/// Exact immutable policy revision used by a decision.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationPolicyWitness {
    pub policy_id: V6Identity,
    pub revision_id: V6Identity,
    pub content_witness: ContentWitness,
}

/// Exact immutable delegation revision used by a decision.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationDelegationWitness {
    pub delegation_id: V6Identity,
    pub revision_id: V6Identity,
    pub assertion_witness: ContentWitness,
    pub content_witness: ContentWitness,
}

/// Reference to another exact automation record revision.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationRecordWitness {
    pub stable_id: V6Identity,
    pub revision_id: V6Identity,
    pub content_witness: ContentWitness,
}

/// Policy handling outcome for one concrete action.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationHandling {
    AutomaticAction,
    Checkpoint,
    HumanDecision,
    Blocked,
}

/// Required review arrangement.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationReviewMode {
    None,
    SameActor,
    AnyReviewer,
    SeparateReviewer,
    SeparateReviewerAndApplier,
    Quorum,
}

/// When a policy requires review relative to application.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationReviewTiming {
    #[default]
    None,
    BeforeApply,
    AfterApply,
    BeforeAndAfter,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_review_timing(value: &AutomationReviewTiming) -> bool {
    matches!(value, AutomationReviewTiming::None)
}

/// Separation constraints orthogonal to review mode and quorum.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationRoleSeparation {
    #[default]
    None,
    ReviewerDistinctFromProposer,
    ApplierDistinctFromProposer,
    AllRolesDistinct,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_role_separation(value: &AutomationRoleSeparation) -> bool {
    matches!(value, AutomationRoleSeparation::None)
}

/// Authority a rule can exercise over relationship vocabulary.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationRelationshipVocabularyAuthority {
    #[default]
    NotApplicable,
    ExistingTypesOnly,
    ScopedExtensionNamespaces,
    ElementsCoreRegistry,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_vocabulary_authority(
    value: &AutomationRelationshipVocabularyAuthority,
) -> bool {
    matches!(
        value,
        AutomationRelationshipVocabularyAuthority::NotApplicable
    )
}

/// Metric used by `maximum_impact`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationImpactMetric {
    #[default]
    AffectedElements,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_impact_metric(value: &AutomationImpactMetric) -> bool {
    matches!(value, AutomationImpactMetric::AffectedElements)
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Lifecycle for policy and profile revisions.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationDefinitionLifecycle {
    Proposed,
    Active,
    Deprecated,
    Withdrawn,
    Superseded,
}

/// Provenance of the effective profile selection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationSelectionSource {
    InvocationOverride,
    RepositorySelection,
    BootstrapDefault,
}

/// One immutable revision selecting a repository automation profile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationProfileSelectionRevision {
    pub schema_version: String,
    pub record_type: String,
    pub revision: AutomationRevision,
    pub project_id: V6Identity,
    pub profile_id: V6Identity,
    pub policy_revisions: Vec<AutomationPolicyWitness>,
    pub lifecycle: AutomationDefinitionLifecycle,
    pub source: AutomationSelectionSource,
    pub rationale: String,
}

/// One explicit policy rule. Preset expansion and precedence are application
/// concerns, while the complete resolved rule remains language-neutral here.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationPolicyRule {
    pub rule_id: V6Identity,
    pub action_classes: Vec<AutomationActionClass>,
    pub scopes: Vec<AutomationScope>,
    pub handling: AutomationHandling,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exception_rule: bool,
    pub self_approval: bool,
    pub review_mode: AutomationReviewMode,
    #[serde(default, skip_serializing_if = "is_default_review_timing")]
    pub review_timing: AutomationReviewTiming,
    #[serde(default, skip_serializing_if = "is_default_role_separation")]
    pub role_separation: AutomationRoleSeparation,
    #[serde(default, skip_serializing_if = "is_false")]
    pub self_application: bool,
    pub quorum: u16,
    pub maximum_risk: AutomationRiskSeverity,
    #[serde(default, skip_serializing_if = "is_default_impact_metric")]
    pub impact_metric: AutomationImpactMetric,
    pub maximum_impact: u64,
    pub evidence_max_age_seconds: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_evidence: Vec<AutomationEvidenceKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mandatory_exception_codes: Vec<V6Identity>,
    pub reversal_required: bool,
    #[serde(default, skip_serializing_if = "is_default_vocabulary_authority")]
    pub relationship_vocabulary_authority: AutomationRelationshipVocabularyAuthority,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub maximum_delegation_lifetime_seconds: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationRiskSeverity {
    Routine,
    Low,
    Medium,
    High,
    Critical,
}

/// One immutable policy definition revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationPolicyRevision {
    pub schema_version: String,
    pub record_type: String,
    pub revision: AutomationRevision,
    pub policy_id: V6Identity,
    pub name: String,
    pub lifecycle: AutomationDefinitionLifecycle,
    pub applicability: Vec<AutomationScope>,
    pub precedence: i32,
    pub rules: Vec<AutomationPolicyRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_from: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<AutomationPolicyWitness>,
    pub rationale: String,
}

/// This label is intentionally one-valued: authority is always asserted by an
/// external issuer and never issued by Elements.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationAuthorityKind {
    ExternallyAsserted,
}

/// Caller-supplied authority assertion retained byte-for-byte through its
/// witness. Elements does not attest that the issuer has organizational power.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalDelegationAssertion {
    pub authority_kind: DelegationAuthorityKind,
    pub issuer: AutomationActor,
    pub issued_at: V6Identity,
    pub assertion_witness: ContentWitness,
}

/// Elements-derived result of validating an external assertion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ElementsDelegationValidation {
    pub validator: AutomationProducer,
    pub validated_at: V6Identity,
    pub outcome: DelegationValidationOutcome,
    pub validation_codes: Vec<V6Identity>,
    pub input_witness: ContentWitness,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationValidationOutcome {
    Valid,
    Invalid,
    Indeterminate,
}

/// One immutable revision of caller-supplied delegated authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationDelegationRevision {
    pub schema_version: String,
    pub record_type: String,
    pub revision: AutomationRevision,
    pub project_id: V6Identity,
    pub subject: AutomationActor,
    pub authority: ExternalDelegationAssertion,
    pub permitted_actions: Vec<AutomationActionClass>,
    pub scopes: Vec<AutomationScope>,
    pub maximum_risk: AutomationRiskSeverity,
    pub maximum_impact: u64,
    pub self_approval: bool,
    pub review_mode: AutomationReviewMode,
    pub quorum: u16,
    pub policy_constraints: Vec<AutomationPolicyWitness>,
    pub expires_at: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<V6Identity>,
    pub validation: ElementsDelegationValidation,
}

/// One concrete proposed or applied operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationOperation {
    pub action_id: V6Identity,
    pub action_class: AutomationActionClass,
    pub scopes: Vec<AutomationScope>,
    pub payload_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_witness: Option<ContentWitness>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationReviewDecision {
    Approved,
    Denied,
    Abstained,
}

/// One attributable review, separate from proposal and application.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationReview {
    pub review_id: V6Identity,
    pub reviewer: AutomationActor,
    pub decision: AutomationReviewDecision,
    pub reviewed_at: V6Identity,
    pub rationale: String,
    pub decision_witness: ContentWitness,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationDecisionLifecycle {
    Proposed,
    AwaitingReview,
    Approved,
    Denied,
    Applied,
    Failed,
    PartiallyApplied,
    Superseded,
    Reversed,
}

/// Compact review bundle retaining every concrete leaf decision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationDecisionBundleRevision {
    pub schema_version: String,
    pub record_type: String,
    pub revision: AutomationRevision,
    pub project_id: V6Identity,
    pub proposer: AutomationActor,
    pub reviews: Vec<AutomationReview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applier: Option<AutomationActor>,
    pub policy: AutomationPolicyWitness,
    pub delegation: AutomationDelegationWitness,
    pub evidence: Vec<AutomationEvidence>,
    pub risk_codes: Vec<V6Identity>,
    pub actions: Vec<AutomationOperation>,
    pub lifecycle: AutomationDecisionLifecycle,
    pub rationale: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationExceptionStatus {
    Open,
    Approved,
    Denied,
    Expired,
    Superseded,
    Resolved,
}

/// One append-only exception or checkpoint decision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationExceptionRevision {
    pub schema_version: String,
    pub record_type: String,
    pub revision: AutomationRevision,
    pub project_id: V6Identity,
    pub decision_bundle: AutomationRecordWitness,
    pub action_ids: Vec<V6Identity>,
    pub risk_codes: Vec<V6Identity>,
    pub handling: AutomationHandling,
    pub status: AutomationExceptionStatus,
    pub policy: AutomationPolicyWitness,
    pub delegation: AutomationDelegationWitness,
    pub evidence: Vec<AutomationEvidence>,
    pub reviews: Vec<AutomationReview>,
    pub rationale: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationExecutionOutcome {
    Denied,
    NoOp,
    Complete,
    Failed,
    PartiallyApplied,
    Recoverable,
    Superseded,
    Reversed,
}

/// Immutable execution receipt with exact before and after witnesses.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationExecutionReceiptRevision {
    pub schema_version: String,
    pub record_type: String,
    pub revision: AutomationRevision,
    pub project_id: V6Identity,
    pub decision_bundle: AutomationRecordWitness,
    pub proposer: AutomationActor,
    pub reviewers: Vec<AutomationActor>,
    pub applier: AutomationActor,
    pub policy: AutomationPolicyWitness,
    pub delegation: AutomationDelegationWitness,
    pub evidence: Vec<AutomationEvidence>,
    pub risk_codes: Vec<V6Identity>,
    pub operations: Vec<AutomationOperation>,
    pub outcome: AutomationExecutionOutcome,
    pub validation_witnesses: Vec<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reversal_handle: Option<AutomationRecordWitness>,
    pub rationale: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationReversalLifecycle {
    Proposed,
    AwaitingReview,
    Approved,
    Applied,
    Failed,
    PartiallyApplied,
    Superseded,
}

/// Reviewed compensating operations for one prior decision bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationReversalBundleRevision {
    pub schema_version: String,
    pub record_type: String,
    pub revision: AutomationRevision,
    pub project_id: V6Identity,
    pub original_decision_bundle: AutomationRecordWitness,
    pub original_receipt: AutomationRecordWitness,
    pub proposer: AutomationActor,
    pub reviews: Vec<AutomationReview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applier: Option<AutomationActor>,
    pub policy: AutomationPolicyWitness,
    pub delegation: AutomationDelegationWitness,
    pub evidence: Vec<AutomationEvidence>,
    pub operations: Vec<AutomationOperation>,
    pub before_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_witness: Option<ContentWitness>,
    pub lifecycle: AutomationReversalLifecycle,
    pub rationale: String,
}

/// Every governance record in the version 1 contract family.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum AutomationGovernanceRecord {
    ProfileSelection(AutomationProfileSelectionRevision),
    Policy(AutomationPolicyRevision),
    Delegation(AutomationDelegationRevision),
    DecisionBundle(AutomationDecisionBundleRevision),
    Exception(AutomationExceptionRevision),
    Receipt(AutomationExecutionReceiptRevision),
    Reversal(AutomationReversalBundleRevision),
}

#[derive(Deserialize)]
struct AutomationEnvelope {
    schema_version: String,
    record_type: String,
}

impl<'de> Deserialize<'de> for AutomationGovernanceRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let value = Value::deserialize(deserializer)?;
        let envelope: AutomationEnvelope =
            serde_json::from_value(value.clone()).map_err(D::Error::custom)?;
        macro_rules! decode {
            ($variant:ident, $ty:ty) => {
                Self::$variant(serde_json::from_value::<$ty>(value).map_err(D::Error::custom)?)
            };
        }
        Ok(match envelope.record_type.as_str() {
            PROFILE_SELECTION_RECORD_TYPE => {
                decode!(ProfileSelection, AutomationProfileSelectionRevision)
            }
            POLICY_RECORD_TYPE => decode!(Policy, AutomationPolicyRevision),
            DELEGATION_RECORD_TYPE => decode!(Delegation, AutomationDelegationRevision),
            DECISION_BUNDLE_RECORD_TYPE => {
                decode!(DecisionBundle, AutomationDecisionBundleRevision)
            }
            EXCEPTION_RECORD_TYPE => decode!(Exception, AutomationExceptionRevision),
            RECEIPT_RECORD_TYPE => decode!(Receipt, AutomationExecutionReceiptRevision),
            REVERSAL_RECORD_TYPE => decode!(Reversal, AutomationReversalBundleRevision),
            _ => {
                return Err(D::Error::custom(format!(
                    "unsupported automation record type {:?} for schema {:?}",
                    envelope.record_type, envelope.schema_version
                )));
            }
        })
    }
}

impl Serialize for AutomationGovernanceRecord {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::ProfileSelection(value) => value.serialize(serializer),
            Self::Policy(value) => value.serialize(serializer),
            Self::Delegation(value) => value.serialize(serializer),
            Self::DecisionBundle(value) => value.serialize(serializer),
            Self::Exception(value) => value.serialize(serializer),
            Self::Receipt(value) => value.serialize(serializer),
            Self::Reversal(value) => value.serialize(serializer),
        }
    }
}

/// Stable validation codes independent of serde's human-readable diagnostics.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationValidationCode {
    UnsupportedSchemaVersion,
    WrongRecordType,
    InvalidRevision,
    StaleRevision,
    DuplicateIdentity,
    BlankRequiredField,
    OversizedIdentity,
    OversizedText,
    OversizedCollection,
    InvalidReference,
    InvalidLifecycle,
    InvalidQuorum,
    InvalidReviewRequirement,
    WitnessMismatch,
    ExternalAuthorityBoundary,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationValidationIssue {
    pub code: AutomationValidationCode,
    pub record_id: String,
    pub revision_id: String,
    pub field: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationValidationResult {
    pub issues: Vec<AutomationValidationIssue>,
}

impl AutomationValidationResult {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.issues.is_empty()
    }

    fn error(
        &mut self,
        record: &AutomationGovernanceRecord,
        code: AutomationValidationCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.issues.push(AutomationValidationIssue {
            code,
            record_id: record.stable_id().to_owned(),
            revision_id: record.revision().revision_id.to_string(),
            field: field.into(),
            message: message.into(),
        });
    }

    fn sort(&mut self) {
        self.issues.sort_by(|left, right| {
            (
                &left.record_id,
                &left.revision_id,
                &left.field,
                left.code,
                &left.message,
            )
                .cmp(&(
                    &right.record_id,
                    &right.revision_id,
                    &right.field,
                    right.code,
                    &right.message,
                ))
        });
    }
}

impl AutomationGovernanceRecord {
    #[must_use]
    pub fn stable_id(&self) -> &str {
        self.revision().stable_id.as_str()
    }

    #[must_use]
    pub const fn revision(&self) -> &AutomationRevision {
        match self {
            Self::ProfileSelection(value) => &value.revision,
            Self::Policy(value) => &value.revision,
            Self::Delegation(value) => &value.revision,
            Self::DecisionBundle(value) => &value.revision,
            Self::Exception(value) => &value.revision,
            Self::Receipt(value) => &value.revision,
            Self::Reversal(value) => &value.revision,
        }
    }

    #[must_use]
    pub fn schema_version(&self) -> &str {
        match self {
            Self::ProfileSelection(value) => &value.schema_version,
            Self::Policy(value) => &value.schema_version,
            Self::Delegation(value) => &value.schema_version,
            Self::DecisionBundle(value) => &value.schema_version,
            Self::Exception(value) => &value.schema_version,
            Self::Receipt(value) => &value.schema_version,
            Self::Reversal(value) => &value.schema_version,
        }
    }

    #[must_use]
    pub fn record_type(&self) -> &str {
        match self {
            Self::ProfileSelection(value) => &value.record_type,
            Self::Policy(value) => &value.record_type,
            Self::Delegation(value) => &value.record_type,
            Self::DecisionBundle(value) => &value.record_type,
            Self::Exception(value) => &value.record_type,
            Self::Receipt(value) => &value.record_type,
            Self::Reversal(value) => &value.record_type,
        }
    }

    #[must_use]
    pub fn validate(&self) -> AutomationValidationResult {
        let mut result = AutomationValidationResult::default();
        validate_discriminators(&mut result, self);
        validate_revision(&mut result, self);
        validate_record_fields(&mut result, self);
        validate_content_witness(&mut result, self);
        result.sort();
        result
    }
}

fn expected_discriminators(record: &AutomationGovernanceRecord) -> (&'static str, &'static str) {
    match record {
        AutomationGovernanceRecord::ProfileSelection(_) => (
            AUTOMATION_PROFILE_SELECTION_SCHEMA_VERSION,
            PROFILE_SELECTION_RECORD_TYPE,
        ),
        AutomationGovernanceRecord::Policy(_) => {
            (AUTOMATION_POLICY_SCHEMA_VERSION, POLICY_RECORD_TYPE)
        }
        AutomationGovernanceRecord::Delegation(_) => {
            (AUTOMATION_DELEGATION_SCHEMA_VERSION, DELEGATION_RECORD_TYPE)
        }
        AutomationGovernanceRecord::DecisionBundle(_) => (
            AUTOMATION_DECISION_BUNDLE_SCHEMA_VERSION,
            DECISION_BUNDLE_RECORD_TYPE,
        ),
        AutomationGovernanceRecord::Exception(_) => {
            (AUTOMATION_EXCEPTION_SCHEMA_VERSION, EXCEPTION_RECORD_TYPE)
        }
        AutomationGovernanceRecord::Receipt(_) => {
            (AUTOMATION_RECEIPT_SCHEMA_VERSION, RECEIPT_RECORD_TYPE)
        }
        AutomationGovernanceRecord::Reversal(_) => {
            (AUTOMATION_REVERSAL_SCHEMA_VERSION, REVERSAL_RECORD_TYPE)
        }
    }
}

fn validate_discriminators(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
) {
    let (schema, record_type) = expected_discriminators(record);
    if record.schema_version() != schema {
        result.error(
            record,
            AutomationValidationCode::UnsupportedSchemaVersion,
            "schema_version",
            format!("expected {schema:?}"),
        );
    }
    if record.record_type() != record_type {
        result.error(
            record,
            AutomationValidationCode::WrongRecordType,
            "record_type",
            format!("expected {record_type:?}"),
        );
    }
}

fn validate_revision(result: &mut AutomationValidationResult, record: &AutomationGovernanceRecord) {
    let revision = record.revision();
    validate_id(result, record, "revision.stable_id", &revision.stable_id);
    validate_id(
        result,
        record,
        "revision.revision_id",
        &revision.revision_id,
    );
    validate_id(
        result,
        record,
        "revision.recorded_at",
        &revision.recorded_at,
    );
    if !is_canonical_automation_timestamp(revision.recorded_at.as_str()) {
        result.error(
            record,
            AutomationValidationCode::InvalidRevision,
            "revision.recorded_at",
            "revision time must be YYYY-MM-DDTHH:MM:SSZ",
        );
    }
    validate_actor(
        result,
        record,
        "revision.recorded_by",
        &revision.recorded_by,
    );
    validate_producer(result, record, "revision.producer", &revision.producer);
    if revision.revision == 0 {
        result.error(
            record,
            AutomationValidationCode::InvalidRevision,
            "revision.revision",
            "revision must be one-based",
        );
    }
    let has_predecessor =
        revision.previous_revision_id.is_some() && revision.previous_content_witness.is_some();
    if revision.previous_revision_id.is_some() != revision.previous_content_witness.is_some()
        || (revision.revision == 1 && has_predecessor)
        || (revision.revision > 1 && !has_predecessor)
    {
        result.error(
            record,
            AutomationValidationCode::InvalidRevision,
            "revision.previous_revision_id",
            "revision 1 has no predecessor; later revisions require predecessor ID and witness",
        );
    }
}

#[allow(clippy::too_many_lines)]
fn validate_record_fields(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
) {
    match record {
        AutomationGovernanceRecord::ProfileSelection(value) => {
            validate_id(result, record, "project_id", &value.project_id);
            validate_id(result, record, "profile_id", &value.profile_id);
            validate_nonempty_collection(
                result,
                record,
                "policy_revisions",
                value.policy_revisions.len(),
            );
            for (index, policy) in value.policy_revisions.iter().enumerate() {
                validate_policy_witness(
                    result,
                    record,
                    &format!("policy_revisions[{index}]"),
                    policy,
                );
            }
            validate_text(result, record, "rationale", &value.rationale);
        }
        AutomationGovernanceRecord::Policy(value) => {
            validate_id(result, record, "policy_id", &value.policy_id);
            if value.policy_id != value.revision.stable_id {
                result.error(
                    record,
                    AutomationValidationCode::InvalidReference,
                    "policy_id",
                    "policy_id must equal revision.stable_id",
                );
            }
            validate_text(result, record, "name", &value.name);
            validate_nonempty_collection(
                result,
                record,
                "applicability",
                value.applicability.len(),
            );
            validate_nonempty_collection(result, record, "rules", value.rules.len());
            validate_text(result, record, "rationale", &value.rationale);
            validate_scopes(result, record, "applicability", &value.applicability);
            validate_policy_rules(result, record, &value.rules);
            if let Some(effective_from) = &value.effective_from {
                validate_id(result, record, "effective_from", effective_from);
                if !is_canonical_automation_timestamp(effective_from.as_str()) {
                    result.error(
                        record,
                        AutomationValidationCode::InvalidLifecycle,
                        "effective_from",
                        "policy effective time must be YYYY-MM-DDTHH:MM:SSZ",
                    );
                }
            }
            if let Some(expires_at) = &value.expires_at {
                validate_id(result, record, "expires_at", expires_at);
                if !is_canonical_automation_timestamp(expires_at.as_str()) {
                    result.error(
                        record,
                        AutomationValidationCode::InvalidLifecycle,
                        "expires_at",
                        "policy expiry must be YYYY-MM-DDTHH:MM:SSZ",
                    );
                }
            }
            if value
                .effective_from
                .as_ref()
                .zip(value.expires_at.as_ref())
                .is_some_and(|(start, end)| start >= end)
            {
                result.error(
                    record,
                    AutomationValidationCode::InvalidLifecycle,
                    "expires_at",
                    "policy expiry must sort after its canonical effective time",
                );
            }
            if let Some(supersedes) = &value.supersedes {
                validate_policy_witness(result, record, "supersedes", supersedes);
            }
            if value.lifecycle == AutomationDefinitionLifecycle::Superseded
                && value.supersedes.is_none()
            {
                result.error(
                    record,
                    AutomationValidationCode::InvalidLifecycle,
                    "supersedes",
                    "superseded policy requires an exact predecessor policy witness",
                );
            }
        }
        AutomationGovernanceRecord::Delegation(value) => {
            validate_id(result, record, "project_id", &value.project_id);
            validate_actor(result, record, "subject", &value.subject);
            validate_actor(result, record, "authority.issuer", &value.authority.issuer);
            validate_id(
                result,
                record,
                "authority.issued_at",
                &value.authority.issued_at,
            );
            validate_automation_timestamp(
                result,
                record,
                "authority.issued_at",
                &value.authority.issued_at,
            );
            validate_nonempty_collection(
                result,
                record,
                "permitted_actions",
                value.permitted_actions.len(),
            );
            validate_nonempty_collection(result, record, "scopes", value.scopes.len());
            validate_scopes(result, record, "scopes", &value.scopes);
            validate_collection(
                result,
                record,
                "policy_constraints",
                value.policy_constraints.len(),
            );
            for (index, policy) in value.policy_constraints.iter().enumerate() {
                validate_policy_witness(
                    result,
                    record,
                    &format!("policy_constraints[{index}]"),
                    policy,
                );
            }
            validate_id(result, record, "expires_at", &value.expires_at);
            validate_automation_timestamp(result, record, "expires_at", &value.expires_at);
            if let Some(revoked_at) = &value.revoked_at {
                validate_id(result, record, "revoked_at", revoked_at);
                validate_automation_timestamp(result, record, "revoked_at", revoked_at);
            }
            validate_producer(
                result,
                record,
                "validation.validator",
                &value.validation.validator,
            );
            validate_id(
                result,
                record,
                "validation.validated_at",
                &value.validation.validated_at,
            );
            validate_automation_timestamp(
                result,
                record,
                "validation.validated_at",
                &value.validation.validated_at,
            );
            validate_collection(
                result,
                record,
                "validation.validation_codes",
                value.validation.validation_codes.len(),
            );
            for (index, code) in value.validation.validation_codes.iter().enumerate() {
                validate_id(
                    result,
                    record,
                    &format!("validation.validation_codes[{index}]"),
                    code,
                );
            }
            if value.validation.input_witness != value.authority.assertion_witness {
                result.error(
                    record,
                    AutomationValidationCode::WitnessMismatch,
                    "validation.input_witness",
                    "delegation validation must bind the exact external assertion witness",
                );
            }
            validate_review_requirements(
                result,
                record,
                "review_mode",
                value.review_mode,
                value.quorum,
            );
            if value.expires_at <= value.authority.issued_at {
                result.error(
                    record,
                    AutomationValidationCode::InvalidLifecycle,
                    "expires_at",
                    "delegation expiry must be later than issuance",
                );
            }
            if value.validation.validated_at < value.authority.issued_at
                || value.validation.validated_at > value.revision.recorded_at
            {
                result.error(
                    record,
                    AutomationValidationCode::InvalidLifecycle,
                    "validation.validated_at",
                    "delegation validation must occur after issuance and no later than recording",
                );
            }
            if value.authority.issued_at > value.revision.recorded_at {
                result.error(
                    record,
                    AutomationValidationCode::InvalidLifecycle,
                    "authority.issued_at",
                    "delegation assertion cannot be issued after its record",
                );
            }
            if value.revoked_at.as_ref().is_some_and(|revoked_at| {
                revoked_at < &value.authority.issued_at || revoked_at > &value.revision.recorded_at
            }) {
                result.error(
                    record,
                    AutomationValidationCode::InvalidLifecycle,
                    "revoked_at",
                    "delegation revocation must be between issuance and recording",
                );
            }
        }
        AutomationGovernanceRecord::DecisionBundle(value) => {
            validate_id(result, record, "project_id", &value.project_id);
            validate_actor(result, record, "proposer", &value.proposer);
            validate_reviews(result, record, &value.reviews);
            if let Some(applier) = &value.applier {
                validate_actor(result, record, "applier", applier);
            }
            validate_policy_witness(result, record, "policy", &value.policy);
            validate_delegation_witness(result, record, "delegation", &value.delegation);
            validate_collection(result, record, "evidence", value.evidence.len());
            validate_evidence(result, record, "evidence", &value.evidence);
            validate_collection(result, record, "risk_codes", value.risk_codes.len());
            validate_ids(result, record, "risk_codes", &value.risk_codes);
            validate_nonempty_collection(result, record, "actions", value.actions.len());
            validate_operations(result, record, &value.actions);
            validate_text(result, record, "rationale", &value.rationale);
        }
        AutomationGovernanceRecord::Exception(value) => {
            validate_id(result, record, "project_id", &value.project_id);
            validate_record_witness(result, record, "decision_bundle", &value.decision_bundle);
            validate_nonempty_collection(result, record, "action_ids", value.action_ids.len());
            validate_ids(result, record, "action_ids", &value.action_ids);
            validate_nonempty_collection(result, record, "risk_codes", value.risk_codes.len());
            validate_ids(result, record, "risk_codes", &value.risk_codes);
            validate_policy_witness(result, record, "policy", &value.policy);
            validate_delegation_witness(result, record, "delegation", &value.delegation);
            validate_collection(result, record, "evidence", value.evidence.len());
            validate_evidence(result, record, "evidence", &value.evidence);
            validate_reviews(result, record, &value.reviews);
            validate_text(result, record, "rationale", &value.rationale);
        }
        AutomationGovernanceRecord::Receipt(value) => {
            validate_id(result, record, "project_id", &value.project_id);
            validate_record_witness(result, record, "decision_bundle", &value.decision_bundle);
            validate_actor(result, record, "proposer", &value.proposer);
            validate_actor(result, record, "applier", &value.applier);
            validate_policy_witness(result, record, "policy", &value.policy);
            validate_delegation_witness(result, record, "delegation", &value.delegation);
            validate_collection(result, record, "reviewers", value.reviewers.len());
            for (index, actor) in value.reviewers.iter().enumerate() {
                validate_actor(result, record, &format!("reviewers[{index}]"), actor);
            }
            validate_collection(result, record, "evidence", value.evidence.len());
            validate_evidence(result, record, "evidence", &value.evidence);
            validate_collection(result, record, "risk_codes", value.risk_codes.len());
            validate_ids(result, record, "risk_codes", &value.risk_codes);
            validate_nonempty_collection(result, record, "operations", value.operations.len());
            validate_operations(result, record, &value.operations);
            validate_collection(
                result,
                record,
                "validation_witnesses",
                value.validation_witnesses.len(),
            );
            if let Some(reversal_handle) = &value.reversal_handle {
                validate_record_witness(result, record, "reversal_handle", reversal_handle);
            }
            validate_text(result, record, "rationale", &value.rationale);
        }
        AutomationGovernanceRecord::Reversal(value) => {
            validate_id(result, record, "project_id", &value.project_id);
            validate_record_witness(
                result,
                record,
                "original_decision_bundle",
                &value.original_decision_bundle,
            );
            validate_record_witness(result, record, "original_receipt", &value.original_receipt);
            validate_actor(result, record, "proposer", &value.proposer);
            validate_reviews(result, record, &value.reviews);
            if let Some(applier) = &value.applier {
                validate_actor(result, record, "applier", applier);
            }
            validate_policy_witness(result, record, "policy", &value.policy);
            validate_delegation_witness(result, record, "delegation", &value.delegation);
            validate_collection(result, record, "evidence", value.evidence.len());
            validate_evidence(result, record, "evidence", &value.evidence);
            validate_nonempty_collection(result, record, "operations", value.operations.len());
            validate_operations(result, record, &value.operations);
            validate_text(result, record, "rationale", &value.rationale);
            if value.lifecycle == AutomationReversalLifecycle::Applied
                && value.after_witness.is_none()
            {
                result.error(
                    record,
                    AutomationValidationCode::InvalidLifecycle,
                    "after_witness",
                    "applied reversal requires an after witness",
                );
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn validate_policy_rules(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    rules: &[AutomationPolicyRule],
) {
    let mut ids = BTreeSet::new();
    for (index, rule) in rules.iter().enumerate() {
        validate_id(
            result,
            record,
            &format!("rules[{index}].rule_id"),
            &rule.rule_id,
        );
        if !ids.insert(&rule.rule_id) {
            result.error(
                record,
                AutomationValidationCode::DuplicateIdentity,
                format!("rules[{index}].rule_id"),
                "rule IDs must be unique within a policy revision",
            );
        }
        validate_nonempty_collection(
            result,
            record,
            &format!("rules[{index}].action_classes"),
            rule.action_classes.len(),
        );
        validate_nonempty_collection(
            result,
            record,
            &format!("rules[{index}].scopes"),
            rule.scopes.len(),
        );
        validate_scopes(
            result,
            record,
            &format!("rules[{index}].scopes"),
            &rule.scopes,
        );
        validate_review_requirements(
            result,
            record,
            &format!("rules[{index}].review_mode"),
            rule.review_mode,
            rule.quorum,
        );
        let reviewer_must_differ = matches!(
            rule.role_separation,
            AutomationRoleSeparation::ReviewerDistinctFromProposer
                | AutomationRoleSeparation::AllRolesDistinct
        );
        let applier_must_differ = matches!(
            rule.role_separation,
            AutomationRoleSeparation::ApplierDistinctFromProposer
                | AutomationRoleSeparation::AllRolesDistinct
        );
        if reviewer_must_differ
            && matches!(
                rule.review_mode,
                AutomationReviewMode::None | AutomationReviewMode::SameActor
            )
        {
            result.error(
                record,
                AutomationValidationCode::InvalidReviewRequirement,
                format!("rules[{index}].role_separation"),
                "separate reviewer requires an external-review mode",
            );
        }
        if applier_must_differ
            && !matches!(
                rule.review_mode,
                AutomationReviewMode::SeparateReviewerAndApplier | AutomationReviewMode::Quorum
            )
        {
            result.error(
                record,
                AutomationValidationCode::InvalidReviewRequirement,
                format!("rules[{index}].role_separation"),
                "separate applier requires separate-reviewer-and-applier or quorum mode",
            );
        }
        if reviewer_must_differ && rule.self_approval {
            result.error(
                record,
                AutomationValidationCode::InvalidReviewRequirement,
                format!("rules[{index}].self_approval"),
                "self approval conflicts with reviewer/proposer separation",
            );
        }
        if applier_must_differ && rule.self_application {
            result.error(
                record,
                AutomationValidationCode::InvalidReviewRequirement,
                format!("rules[{index}].self_application"),
                "self application conflicts with applier/proposer separation",
            );
        }
        if (rule.review_mode == AutomationReviewMode::None)
            != (rule.review_timing == AutomationReviewTiming::None)
        {
            result.error(
                record,
                AutomationValidationCode::InvalidReviewRequirement,
                format!("rules[{index}].review_timing"),
                "review timing is none exactly when review mode is none",
            );
        }
        validate_collection(
            result,
            record,
            &format!("rules[{index}].required_evidence"),
            rule.required_evidence.len(),
        );
        validate_collection(
            result,
            record,
            &format!("rules[{index}].mandatory_exception_codes"),
            rule.mandatory_exception_codes.len(),
        );
        validate_ids(
            result,
            record,
            &format!("rules[{index}].mandatory_exception_codes"),
            &rule.mandatory_exception_codes,
        );
        if rule.relationship_vocabulary_authority
            != AutomationRelationshipVocabularyAuthority::NotApplicable
            && !rule
                .action_classes
                .contains(&AutomationActionClass::RelationshipVocabulary)
        {
            result.error(
                record,
                AutomationValidationCode::InvalidReference,
                format!("rules[{index}].relationship_vocabulary_authority"),
                "relationship vocabulary authority requires that action class",
            );
        }
        if rule.exception_rule && rule.mandatory_exception_codes.is_empty() {
            result.error(
                record,
                AutomationValidationCode::InvalidReference,
                format!("rules[{index}].mandatory_exception_codes"),
                "exception rules require at least one stable exception code",
            );
        }
    }
}

fn validate_review_requirements(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    mode: AutomationReviewMode,
    quorum: u16,
) {
    let expects_quorum = mode == AutomationReviewMode::Quorum;
    if (expects_quorum && quorum < 2) || (!expects_quorum && quorum != 0) {
        result.error(
            record,
            AutomationValidationCode::InvalidQuorum,
            field,
            "quorum mode requires quorum >= 2; other modes require quorum 0",
        );
    }
}

fn validate_operations(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    operations: &[AutomationOperation],
) {
    let mut ids = BTreeSet::new();
    for (index, operation) in operations.iter().enumerate() {
        validate_id(
            result,
            record,
            &format!("operations[{index}].action_id"),
            &operation.action_id,
        );
        if !ids.insert(&operation.action_id) {
            result.error(
                record,
                AutomationValidationCode::DuplicateIdentity,
                format!("operations[{index}].action_id"),
                "action IDs must be unique within a record",
            );
        }
        validate_nonempty_collection(
            result,
            record,
            &format!("operations[{index}].scopes"),
            operation.scopes.len(),
        );
        validate_scopes(
            result,
            record,
            &format!("operations[{index}].scopes"),
            &operation.scopes,
        );
    }
}

fn validate_scopes(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    scopes: &[AutomationScope],
) {
    validate_collection(result, record, field, scopes.len());
    for (index, scope) in scopes.iter().enumerate() {
        let field = format!("{field}[{index}]");
        match scope {
            AutomationScope::Project { project_id } => {
                validate_id(result, record, &format!("{field}.project_id"), project_id);
            }
            AutomationScope::Path { pattern } => {
                validate_id(result, record, &format!("{field}.pattern"), pattern);
            }
            AutomationScope::PlannedElement { planned_element_id } => {
                validate_id(
                    result,
                    record,
                    &format!("{field}.planned_element_id"),
                    planned_element_id,
                );
            }
            AutomationScope::Relationship {
                relationship_type_id,
            } => {
                validate_id(
                    result,
                    record,
                    &format!("{field}.relationship_type_id"),
                    relationship_type_id,
                );
            }
            AutomationScope::Ownership { owner_id } => {
                validate_id(result, record, &format!("{field}.owner_id"), owner_id);
            }
            AutomationScope::Canonical {
                selector_type,
                identity,
                ..
            } => {
                validate_id(
                    result,
                    record,
                    &format!("{field}.selector_type"),
                    selector_type,
                );
                validate_id(result, record, &format!("{field}.identity"), identity);
            }
        }
    }
}

fn validate_evidence(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    evidence: &[AutomationEvidence],
) {
    let mut ids = BTreeSet::new();
    for (index, item) in evidence.iter().enumerate() {
        let field = format!("{field}[{index}]");
        validate_id(
            result,
            record,
            &format!("{field}.evidence_id"),
            &item.evidence_id,
        );
        validate_id(result, record, &format!("{field}.source"), &item.source);
        validate_id(
            result,
            record,
            &format!("{field}.observed_at"),
            &item.observed_at,
        );
        if !ids.insert(&item.evidence_id) {
            result.error(
                record,
                AutomationValidationCode::DuplicateIdentity,
                format!("{field}.evidence_id"),
                "evidence IDs must be unique within a record",
            );
        }
    }
}

fn validate_policy_witness(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    witness: &AutomationPolicyWitness,
) {
    validate_id(
        result,
        record,
        &format!("{field}.policy_id"),
        &witness.policy_id,
    );
    validate_id(
        result,
        record,
        &format!("{field}.revision_id"),
        &witness.revision_id,
    );
}

fn validate_delegation_witness(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    witness: &AutomationDelegationWitness,
) {
    validate_id(
        result,
        record,
        &format!("{field}.delegation_id"),
        &witness.delegation_id,
    );
    validate_id(
        result,
        record,
        &format!("{field}.revision_id"),
        &witness.revision_id,
    );
}

fn validate_record_witness(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    witness: &AutomationRecordWitness,
) {
    validate_id(
        result,
        record,
        &format!("{field}.stable_id"),
        &witness.stable_id,
    );
    validate_id(
        result,
        record,
        &format!("{field}.revision_id"),
        &witness.revision_id,
    );
}

fn validate_ids(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    values: &[V6Identity],
) {
    let mut ids = BTreeSet::new();
    for (index, value) in values.iter().enumerate() {
        validate_id(result, record, &format!("{field}[{index}]"), value);
        if !ids.insert(value) {
            result.error(
                record,
                AutomationValidationCode::DuplicateIdentity,
                format!("{field}[{index}]"),
                "identities must be unique within a collection",
            );
        }
    }
}

fn validate_reviews(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    reviews: &[AutomationReview],
) {
    if reviews.len() > AUTOMATION_MAX_REVIEWERS {
        result.error(
            record,
            AutomationValidationCode::OversizedCollection,
            "reviews",
            format!("at most {AUTOMATION_MAX_REVIEWERS} reviewers are allowed"),
        );
    }
    let mut ids = BTreeSet::new();
    for (index, review) in reviews.iter().enumerate() {
        validate_id(
            result,
            record,
            &format!("reviews[{index}].review_id"),
            &review.review_id,
        );
        validate_actor(
            result,
            record,
            &format!("reviews[{index}].reviewer"),
            &review.reviewer,
        );
        validate_id(
            result,
            record,
            &format!("reviews[{index}].reviewed_at"),
            &review.reviewed_at,
        );
        validate_text(
            result,
            record,
            &format!("reviews[{index}].rationale"),
            &review.rationale,
        );
        if !ids.insert(&review.review_id) {
            result.error(
                record,
                AutomationValidationCode::DuplicateIdentity,
                format!("reviews[{index}].review_id"),
                "review IDs must be unique within a record",
            );
        }
    }
}

fn validate_actor(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    actor: &AutomationActor,
) {
    validate_id(
        result,
        record,
        &format!("{field}.actor_id"),
        &actor.actor_id,
    );
    if let Some(display_name) = &actor.display_name {
        validate_text(
            result,
            record,
            &format!("{field}.display_name"),
            display_name,
        );
    }
}

fn validate_producer(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    producer: &AutomationProducer,
) {
    validate_id(
        result,
        record,
        &format!("{field}.tool_id"),
        &producer.tool_id,
    );
    validate_id(
        result,
        record,
        &format!("{field}.tool_version"),
        &producer.tool_version,
    );
    if let Some(model_id) = &producer.model_id {
        validate_id(result, record, &format!("{field}.model_id"), model_id);
    }
    if let Some(session_id) = &producer.session_id {
        validate_id(result, record, &format!("{field}.session_id"), session_id);
    }
}

fn validate_id(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    value: &V6Identity,
) {
    if value.as_str().len() > AUTOMATION_MAX_ID_BYTES {
        result.error(
            record,
            AutomationValidationCode::OversizedIdentity,
            field,
            format!("identity exceeds {AUTOMATION_MAX_ID_BYTES} UTF-8 bytes"),
        );
    }
}

fn validate_text(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    value: &str,
) {
    if value.trim().is_empty() {
        result.error(
            record,
            AutomationValidationCode::BlankRequiredField,
            field,
            "text must not be blank",
        );
    } else if value.len() > AUTOMATION_MAX_TEXT_BYTES {
        result.error(
            record,
            AutomationValidationCode::OversizedText,
            field,
            format!("text exceeds {AUTOMATION_MAX_TEXT_BYTES} UTF-8 bytes"),
        );
    }
}

fn validate_collection(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    length: usize,
) {
    if length > AUTOMATION_MAX_COLLECTION_ITEMS {
        result.error(
            record,
            AutomationValidationCode::OversizedCollection,
            field,
            format!("collection exceeds {AUTOMATION_MAX_COLLECTION_ITEMS} items"),
        );
    }
}

fn validate_automation_timestamp(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    value: &V6Identity,
) {
    if !is_canonical_automation_timestamp(value.as_str()) {
        result.error(
            record,
            AutomationValidationCode::InvalidLifecycle,
            field,
            "time must be YYYY-MM-DDTHH:MM:SSZ",
        );
    }
}

fn validate_nonempty_collection(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
    field: &str,
    length: usize,
) {
    if length == 0 {
        result.error(
            record,
            AutomationValidationCode::InvalidReference,
            field,
            "collection must contain at least one item",
        );
    }
    validate_collection(result, record, field, length);
}

fn validate_content_witness(
    result: &mut AutomationValidationResult,
    record: &AutomationGovernanceRecord,
) {
    match compute_automation_content_witness(record) {
        Ok(expected) if expected != record.revision().content_witness => result.error(
            record,
            AutomationValidationCode::WitnessMismatch,
            "revision.content_witness",
            format!("expected {expected}"),
        ),
        Ok(_) => {}
        Err(error) => result.error(
            record,
            AutomationValidationCode::WitnessMismatch,
            "revision.content_witness",
            format!("could not compute canonical witness: {error}"),
        ),
    }
}

/// Computes the canonical witness of one automation record.
///
/// The canonical input is the lexicographically keyed JSON object with nested
/// `revision.content_witness` omitted and a versioned domain separator.
///
/// # Errors
///
/// Returns a JSON error if the typed record cannot be encoded.
///
/// # Panics
///
/// Cannot panic in practice: the lowercase SHA-256 formatter always satisfies
/// [`ContentWitness`] syntax.
pub fn compute_automation_content_witness(
    record: &AutomationGovernanceRecord,
) -> Result<ContentWitness, serde_json::Error> {
    let mut value = serde_json::to_value(record)?;
    if let Value::Object(object) = &mut value
        && let Some(Value::Object(revision)) = object.get_mut("revision")
    {
        revision.remove("content_witness");
    }
    let canonical = serde_json::to_vec(&value)?;
    let mut digest = Sha256::new();
    digest.update(b"elements.automation-governance.content-witness/1\0");
    digest.update(canonical);
    Ok(
        ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
            .expect("SHA-256 formatter always produces a valid content witness"),
    )
}

/// Encodes one governance record as compact canonical JSON with
/// lexicographically ordered object keys.
///
/// # Errors
///
/// Returns a JSON error if the typed record cannot be converted or encoded.
pub fn encode_automation_governance_record(
    record: &AutomationGovernanceRecord,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&serde_json::to_value(record)?)
}

/// Stable categories for malformed automation input.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationDecodeErrorCode {
    RecordTooLarge,
    MalformedJson,
    MalformedRecord,
    UnsupportedSchemaVersion,
    UnsupportedRecordType,
    ValidationFailed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationDecodeError {
    pub code: AutomationDecodeErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<AutomationValidationIssue>,
}

impl fmt::Display for AutomationDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for AutomationDecodeError {}

/// Strictly decodes and validates one governance record.
///
/// # Errors
///
/// Returns stable error codes for syntax, discriminator, shape, enum, bound,
/// revision, and witness failures.
pub fn decode_automation_governance_record(
    input: &str,
) -> Result<AutomationGovernanceRecord, AutomationDecodeError> {
    if input.len() > AUTOMATION_MAX_RECORD_BYTES {
        return Err(AutomationDecodeError {
            code: AutomationDecodeErrorCode::RecordTooLarge,
            message: format!(
                "automation governance record exceeds {AUTOMATION_MAX_RECORD_BYTES} UTF-8 bytes"
            ),
            record_type: None,
            schema_version: None,
            issues: Vec::new(),
        });
    }
    let value: Value = serde_json::from_str(input).map_err(|error| AutomationDecodeError {
        code: AutomationDecodeErrorCode::MalformedJson,
        message: error.to_string(),
        record_type: None,
        schema_version: None,
        issues: Vec::new(),
    })?;
    let envelope: AutomationEnvelope =
        serde_json::from_value(value.clone()).map_err(|error| AutomationDecodeError {
            code: AutomationDecodeErrorCode::MalformedRecord,
            message: error.to_string(),
            record_type: None,
            schema_version: None,
            issues: Vec::new(),
        })?;
    let expected = expected_schema_for_record_type(&envelope.record_type).ok_or_else(|| {
        AutomationDecodeError {
            code: AutomationDecodeErrorCode::UnsupportedRecordType,
            message: format!(
                "unsupported automation record type {:?}",
                envelope.record_type
            ),
            record_type: Some(envelope.record_type.clone()),
            schema_version: Some(envelope.schema_version.clone()),
            issues: Vec::new(),
        }
    })?;
    if envelope.schema_version != expected {
        return Err(AutomationDecodeError {
            code: AutomationDecodeErrorCode::UnsupportedSchemaVersion,
            message: format!(
                "record type {:?} requires schema {expected:?}",
                envelope.record_type
            ),
            record_type: Some(envelope.record_type),
            schema_version: Some(envelope.schema_version),
            issues: Vec::new(),
        });
    }
    let record: AutomationGovernanceRecord =
        serde_json::from_value(value).map_err(|error| AutomationDecodeError {
            code: AutomationDecodeErrorCode::MalformedRecord,
            message: error.to_string(),
            record_type: Some(envelope.record_type.clone()),
            schema_version: Some(envelope.schema_version.clone()),
            issues: Vec::new(),
        })?;
    let validation = record.validate();
    if validation.has_errors() {
        return Err(AutomationDecodeError {
            code: AutomationDecodeErrorCode::ValidationFailed,
            message: "automation governance record failed invariant validation".into(),
            record_type: Some(envelope.record_type),
            schema_version: Some(envelope.schema_version),
            issues: validation.issues,
        });
    }
    Ok(record)
}

fn expected_schema_for_record_type(record_type: &str) -> Option<&'static str> {
    match record_type {
        PROFILE_SELECTION_RECORD_TYPE => Some(AUTOMATION_PROFILE_SELECTION_SCHEMA_VERSION),
        POLICY_RECORD_TYPE => Some(AUTOMATION_POLICY_SCHEMA_VERSION),
        DELEGATION_RECORD_TYPE => Some(AUTOMATION_DELEGATION_SCHEMA_VERSION),
        DECISION_BUNDLE_RECORD_TYPE => Some(AUTOMATION_DECISION_BUNDLE_SCHEMA_VERSION),
        EXCEPTION_RECORD_TYPE => Some(AUTOMATION_EXCEPTION_SCHEMA_VERSION),
        RECEIPT_RECORD_TYPE => Some(AUTOMATION_RECEIPT_SCHEMA_VERSION),
        REVERSAL_RECORD_TYPE => Some(AUTOMATION_REVERSAL_SCHEMA_VERSION),
        _ => None,
    }
}

/// Validates immutable revision chains and record-local invariants.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn validate_automation_governance_records(
    records: &[AutomationGovernanceRecord],
) -> AutomationValidationResult {
    let mut result = AutomationValidationResult::default();
    let mut by_revision_id = BTreeMap::new();
    let mut by_stable_revision = BTreeMap::new();
    for record in records {
        result.issues.extend(record.validate().issues);
        let revision = record.revision();
        if by_revision_id
            .insert(revision.revision_id.as_str(), record)
            .is_some()
        {
            result.error(
                record,
                AutomationValidationCode::DuplicateIdentity,
                "revision.revision_id",
                "revision identity appears more than once",
            );
        }
        if by_stable_revision
            .insert((record.stable_id(), revision.revision), record)
            .is_some()
        {
            result.error(
                record,
                AutomationValidationCode::DuplicateIdentity,
                "revision.revision",
                "stable identity has duplicate revision number",
            );
        }
    }
    for record in records {
        let revision = record.revision();
        if revision.revision <= 1 {
            continue;
        }
        let Some(previous_id) = revision.previous_revision_id.as_ref() else {
            continue;
        };
        let Some(previous) = by_revision_id.get(previous_id.as_str()) else {
            result.error(
                record,
                AutomationValidationCode::StaleRevision,
                "revision.previous_revision_id",
                "predecessor revision is absent",
            );
            continue;
        };
        if previous.stable_id() != record.stable_id()
            || previous.revision().revision + 1 != revision.revision
            || previous.record_type() != record.record_type()
        {
            result.error(
                record,
                AutomationValidationCode::StaleRevision,
                "revision.previous_revision_id",
                "predecessor is not the immediately prior revision of this record family and stable identity",
            );
        }
        if revision.previous_content_witness.as_ref() != Some(&previous.revision().content_witness)
        {
            result.error(
                record,
                AutomationValidationCode::WitnessMismatch,
                "revision.previous_content_witness",
                "predecessor content witness does not match retained revision",
            );
        }
        if revision.recorded_at <= previous.revision().recorded_at {
            result.error(
                record,
                AutomationValidationCode::StaleRevision,
                "revision.recorded_at",
                "revision time must be later than its retained predecessor",
            );
        }
    }
    for record in records {
        match record {
            AutomationGovernanceRecord::ProfileSelection(value) => {
                for (index, reference) in value.policy_revisions.iter().enumerate() {
                    validate_resolved_policy_reference(
                        &mut result,
                        record,
                        &format!("policy_revisions[{index}]"),
                        reference,
                        &by_stable_revision,
                    );
                }
            }
            AutomationGovernanceRecord::Policy(value) => {
                if let Some(reference) = &value.supersedes {
                    validate_resolved_policy_reference(
                        &mut result,
                        record,
                        "supersedes",
                        reference,
                        &by_stable_revision,
                    );
                }
            }
            AutomationGovernanceRecord::Delegation(value) => {
                for (index, reference) in value.policy_constraints.iter().enumerate() {
                    validate_resolved_policy_reference(
                        &mut result,
                        record,
                        &format!("policy_constraints[{index}]"),
                        reference,
                        &by_stable_revision,
                    );
                }
            }
            AutomationGovernanceRecord::DecisionBundle(value) => {
                validate_resolved_policy_reference(
                    &mut result,
                    record,
                    "policy",
                    &value.policy,
                    &by_stable_revision,
                );
                validate_resolved_delegation_reference(
                    &mut result,
                    record,
                    "delegation",
                    &value.delegation,
                    &by_stable_revision,
                );
            }
            AutomationGovernanceRecord::Exception(value) => {
                validate_resolved_record_reference(
                    &mut result,
                    record,
                    "decision_bundle",
                    &value.decision_bundle,
                    AutomationReferencedFamily::DecisionBundle,
                    &by_stable_revision,
                );
                validate_resolved_policy_reference(
                    &mut result,
                    record,
                    "policy",
                    &value.policy,
                    &by_stable_revision,
                );
                validate_resolved_delegation_reference(
                    &mut result,
                    record,
                    "delegation",
                    &value.delegation,
                    &by_stable_revision,
                );
            }
            AutomationGovernanceRecord::Receipt(value) => {
                validate_resolved_record_reference(
                    &mut result,
                    record,
                    "decision_bundle",
                    &value.decision_bundle,
                    AutomationReferencedFamily::DecisionBundle,
                    &by_stable_revision,
                );
                validate_resolved_policy_reference(
                    &mut result,
                    record,
                    "policy",
                    &value.policy,
                    &by_stable_revision,
                );
                validate_resolved_delegation_reference(
                    &mut result,
                    record,
                    "delegation",
                    &value.delegation,
                    &by_stable_revision,
                );
                if let Some(reference) = &value.reversal_handle {
                    validate_resolved_record_reference(
                        &mut result,
                        record,
                        "reversal_handle",
                        reference,
                        AutomationReferencedFamily::Reversal,
                        &by_stable_revision,
                    );
                }
            }
            AutomationGovernanceRecord::Reversal(value) => {
                validate_resolved_record_reference(
                    &mut result,
                    record,
                    "original_decision_bundle",
                    &value.original_decision_bundle,
                    AutomationReferencedFamily::DecisionBundle,
                    &by_stable_revision,
                );
                validate_resolved_record_reference(
                    &mut result,
                    record,
                    "original_receipt",
                    &value.original_receipt,
                    AutomationReferencedFamily::Receipt,
                    &by_stable_revision,
                );
                validate_resolved_policy_reference(
                    &mut result,
                    record,
                    "policy",
                    &value.policy,
                    &by_stable_revision,
                );
                validate_resolved_delegation_reference(
                    &mut result,
                    record,
                    "delegation",
                    &value.delegation,
                    &by_stable_revision,
                );
            }
        }
    }
    result.sort();
    result
}

fn validate_resolved_policy_reference(
    result: &mut AutomationValidationResult,
    owner: &AutomationGovernanceRecord,
    field: &str,
    reference: &AutomationPolicyWitness,
    records: &BTreeMap<(&str, u64), &AutomationGovernanceRecord>,
) {
    let Some(revision) = find_referenced_revision(
        result,
        owner,
        field,
        reference.policy_id.as_str(),
        reference.revision_id.as_str(),
        records,
    ) else {
        return;
    };
    if !matches!(revision, AutomationGovernanceRecord::Policy(_)) {
        result.error(
            owner,
            AutomationValidationCode::InvalidReference,
            field,
            "policy witness resolves to a different record family",
        );
    } else if revision.revision().content_witness != reference.content_witness {
        result.error(
            owner,
            AutomationValidationCode::WitnessMismatch,
            format!("{field}.content_witness"),
            "policy witness does not match the retained revision",
        );
    }
}

fn validate_resolved_delegation_reference(
    result: &mut AutomationValidationResult,
    owner: &AutomationGovernanceRecord,
    field: &str,
    reference: &AutomationDelegationWitness,
    records: &BTreeMap<(&str, u64), &AutomationGovernanceRecord>,
) {
    let Some(revision) = find_referenced_revision(
        result,
        owner,
        field,
        reference.delegation_id.as_str(),
        reference.revision_id.as_str(),
        records,
    ) else {
        return;
    };
    let AutomationGovernanceRecord::Delegation(delegation) = revision else {
        result.error(
            owner,
            AutomationValidationCode::InvalidReference,
            field,
            "delegation witness resolves to a different record family",
        );
        return;
    };
    if revision.revision().content_witness != reference.content_witness {
        result.error(
            owner,
            AutomationValidationCode::WitnessMismatch,
            format!("{field}.content_witness"),
            "delegation record witness does not match the retained revision",
        );
    }
    if delegation.authority.assertion_witness != reference.assertion_witness {
        result.error(
            owner,
            AutomationValidationCode::WitnessMismatch,
            format!("{field}.assertion_witness"),
            "delegation assertion witness does not match the retained external assertion",
        );
    }
}

fn validate_resolved_record_reference(
    result: &mut AutomationValidationResult,
    owner: &AutomationGovernanceRecord,
    field: &str,
    reference: &AutomationRecordWitness,
    expected_family: AutomationReferencedFamily,
    records: &BTreeMap<(&str, u64), &AutomationGovernanceRecord>,
) {
    let Some(revision) = find_referenced_revision(
        result,
        owner,
        field,
        reference.stable_id.as_str(),
        reference.revision_id.as_str(),
        records,
    ) else {
        return;
    };
    if !expected_family.matches(revision) {
        result.error(
            owner,
            AutomationValidationCode::InvalidReference,
            field,
            format!(
                "record witness does not resolve to the expected {} family",
                expected_family.name()
            ),
        );
    }
    if revision.revision().content_witness != reference.content_witness {
        result.error(
            owner,
            AutomationValidationCode::WitnessMismatch,
            format!("{field}.content_witness"),
            "record witness does not match the retained revision",
        );
    }
}

#[derive(Clone, Copy)]
enum AutomationReferencedFamily {
    DecisionBundle,
    Receipt,
    Reversal,
}

impl AutomationReferencedFamily {
    const fn matches(self, record: &AutomationGovernanceRecord) -> bool {
        matches!(
            (self, record),
            (
                Self::DecisionBundle,
                AutomationGovernanceRecord::DecisionBundle(_)
            ) | (Self::Receipt, AutomationGovernanceRecord::Receipt(_))
                | (Self::Reversal, AutomationGovernanceRecord::Reversal(_))
        )
    }

    const fn name(self) -> &'static str {
        match self {
            Self::DecisionBundle => "decision_bundle",
            Self::Receipt => "receipt",
            Self::Reversal => "reversal",
        }
    }
}

fn find_referenced_revision<'a>(
    result: &mut AutomationValidationResult,
    owner: &AutomationGovernanceRecord,
    field: &str,
    stable_id: &str,
    revision_id: &str,
    records: &BTreeMap<(&str, u64), &'a AutomationGovernanceRecord>,
) -> Option<&'a AutomationGovernanceRecord> {
    let stable_records = records
        .iter()
        .filter_map(|((candidate_id, _), record)| (*candidate_id == stable_id).then_some(*record))
        .collect::<Vec<_>>();
    if stable_records.is_empty() {
        result.error(
            owner,
            AutomationValidationCode::InvalidReference,
            format!("{field}.stable_id"),
            "referenced stable identity is absent",
        );
        return None;
    }
    let exact = stable_records
        .into_iter()
        .find(|record| record.revision().revision_id.as_str() == revision_id);
    if exact.is_none() {
        result.error(
            owner,
            AutomationValidationCode::StaleRevision,
            format!("{field}.revision_id"),
            "stable identity is present but the exact referenced revision is absent",
        );
    }
    exact
}

/// Discoverable schema versions and normative bounds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationGovernanceSchemaManifest {
    pub schema_versions: BTreeMap<&'static str, &'static str>,
    pub maximum_record_bytes: usize,
    pub maximum_id_bytes: usize,
    pub maximum_text_bytes: usize,
    pub maximum_collection_items: usize,
    pub maximum_reviewers: usize,
    pub delegation_authority_owner: &'static str,
}

#[must_use]
pub fn automation_governance_schema_manifest() -> AutomationGovernanceSchemaManifest {
    AutomationGovernanceSchemaManifest {
        schema_versions: BTreeMap::from([
            (
                "profile_selection",
                AUTOMATION_PROFILE_SELECTION_SCHEMA_VERSION,
            ),
            ("policy", AUTOMATION_POLICY_SCHEMA_VERSION),
            ("delegation", AUTOMATION_DELEGATION_SCHEMA_VERSION),
            ("decision_bundle", AUTOMATION_DECISION_BUNDLE_SCHEMA_VERSION),
            ("exception", AUTOMATION_EXCEPTION_SCHEMA_VERSION),
            ("receipt", AUTOMATION_RECEIPT_SCHEMA_VERSION),
            ("reversal", AUTOMATION_REVERSAL_SCHEMA_VERSION),
        ]),
        maximum_record_bytes: AUTOMATION_MAX_RECORD_BYTES,
        maximum_id_bytes: AUTOMATION_MAX_ID_BYTES,
        maximum_text_bytes: AUTOMATION_MAX_TEXT_BYTES,
        maximum_collection_items: AUTOMATION_MAX_COLLECTION_ITEMS,
        maximum_reviewers: AUTOMATION_MAX_REVIEWERS,
        delegation_authority_owner: "external_assertion_validated_by_elements",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: &str =
        include_str!("../../../testdata/automation-governance/wire-contracts.jsonl");
    const NEGATIVE: &str =
        include_str!("../../../testdata/automation-governance/invalid-contracts.json");

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NegativeCase {
        id: String,
        base_record_index: usize,
        operation: String,
        pointer: String,
        value: Value,
        restamp: bool,
        scope: String,
        #[serde(default)]
        expected_decode_code: Option<String>,
        #[serde(default)]
        expected_validation_code: Option<String>,
        #[serde(default)]
        expected_field: Option<String>,
    }

    fn id(value: impl Into<String>) -> V6Identity {
        V6Identity::new(value).expect("test identity must be valid")
    }

    fn witness(digit: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", digit.to_string().repeat(64)))
            .expect("test witness must be valid")
    }

    #[test]
    fn automation_timestamps_are_real_whole_second_utc_values() {
        for valid in [
            "2024-02-29T23:59:59Z",
            "2026-07-28T00:00:00Z",
            "2000-02-29T12:34:56Z",
        ] {
            assert!(is_canonical_automation_timestamp(valid), "{valid}");
        }
        for invalid in [
            "0000-01-01T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00+00:00",
        ] {
            assert!(!is_canonical_automation_timestamp(invalid), "{invalid}");
        }
    }

    #[test]
    fn delegation_times_are_canonical_and_chronologically_consistent() {
        let mut records = representative_records();
        let AutomationGovernanceRecord::Delegation(delegation) = &mut records[2] else {
            unreachable!("representative record changed kind");
        };
        delegation.expires_at = id("2026-07-28T19:54:00Z");
        let invalid_order = finalize(records[2].clone()).validate();
        assert!(invalid_order.issues.iter().any(|issue| {
            issue.code == AutomationValidationCode::InvalidLifecycle && issue.field == "expires_at"
        }));

        let mut records = representative_records();
        let AutomationGovernanceRecord::Delegation(delegation) = &mut records[2] else {
            unreachable!("representative record changed kind");
        };
        delegation.validation.validated_at = id("not-a-time");
        let invalid_format = finalize(records[2].clone()).validate();
        assert!(invalid_format.issues.iter().any(|issue| {
            issue.code == AutomationValidationCode::InvalidLifecycle
                && issue.field == "validation.validated_at"
        }));
    }

    fn actor(actor_id: &str, kind: AutomationActorKind) -> AutomationActor {
        AutomationActor {
            actor_id: id(actor_id),
            kind,
            display_name: None,
        }
    }

    fn producer() -> AutomationProducer {
        AutomationProducer {
            tool_id: id("tool:elements-test"),
            tool_version: id("1.0.0"),
            model_id: Some(id("model:test")),
            session_id: Some(id("session:test")),
        }
    }

    fn revision(stable_id: &str, revision_id: &str) -> AutomationRevision {
        AutomationRevision {
            stable_id: id(stable_id),
            revision_id: id(revision_id),
            revision: 1,
            previous_revision_id: None,
            previous_content_witness: None,
            recorded_at: id("2026-07-28T20:00:00Z"),
            recorded_by: actor("agent:author", AutomationActorKind::Agent),
            producer: producer(),
            content_witness: witness('0'),
        }
    }

    fn scope() -> AutomationScope {
        AutomationScope::Project {
            project_id: id("project:elements-rust"),
        }
    }

    fn policy_witness() -> AutomationPolicyWitness {
        AutomationPolicyWitness {
            policy_id: id("policy:solo"),
            revision_id: id("policy-revision:solo:1"),
            content_witness: witness('1'),
        }
    }

    fn delegation_witness() -> AutomationDelegationWitness {
        AutomationDelegationWitness {
            delegation_id: id("delegation:agent"),
            revision_id: id("delegation-revision:agent:1"),
            assertion_witness: witness('2'),
            content_witness: witness('3'),
        }
    }

    fn record_witness(stable_id: &str, revision_id: &str) -> AutomationRecordWitness {
        AutomationRecordWitness {
            stable_id: id(stable_id),
            revision_id: id(revision_id),
            content_witness: witness('4'),
        }
    }

    fn evidence() -> AutomationEvidence {
        AutomationEvidence {
            evidence_id: id("evidence:architecture"),
            kind: AutomationEvidenceKind::Architecture,
            source: id("elements:scaffold"),
            content_witness: witness('5'),
            observed_at: id("2026-07-28T19:59:00Z"),
            freshness: AutomationEvidenceFreshness::Current,
        }
    }

    fn operation(action_id: impl Into<String>) -> AutomationOperation {
        AutomationOperation {
            action_id: id(action_id),
            action_class: AutomationActionClass::ArchitectureMutation,
            scopes: vec![scope()],
            payload_witness: witness('6'),
            before_witness: Some(witness('7')),
            after_witness: Some(witness('8')),
        }
    }

    fn review() -> AutomationReview {
        AutomationReview {
            review_id: id("review:one"),
            reviewer: actor("human:reviewer", AutomationActorKind::Human),
            decision: AutomationReviewDecision::Approved,
            reviewed_at: id("2026-07-28T20:01:00Z"),
            rationale: "Reviewed exact proposed operations".into(),
            decision_witness: witness('9'),
        }
    }

    fn policy_rule(rule_id: impl Into<String>) -> AutomationPolicyRule {
        AutomationPolicyRule {
            rule_id: id(rule_id),
            action_classes: vec![AutomationActionClass::ArchitectureMutation],
            scopes: vec![scope()],
            handling: AutomationHandling::AutomaticAction,
            exception_rule: false,
            self_approval: true,
            review_mode: AutomationReviewMode::None,
            review_timing: AutomationReviewTiming::None,
            role_separation: AutomationRoleSeparation::None,
            self_application: false,
            quorum: 0,
            maximum_risk: AutomationRiskSeverity::Low,
            impact_metric: AutomationImpactMetric::AffectedElements,
            maximum_impact: 16,
            evidence_max_age_seconds: 3600,
            required_evidence: Vec::new(),
            mandatory_exception_codes: Vec::new(),
            reversal_required: true,
            relationship_vocabulary_authority:
                AutomationRelationshipVocabularyAuthority::NotApplicable,
            maximum_delegation_lifetime_seconds: 0,
        }
    }

    fn policy_record() -> AutomationGovernanceRecord {
        AutomationGovernanceRecord::Policy(AutomationPolicyRevision {
            schema_version: AUTOMATION_POLICY_SCHEMA_VERSION.into(),
            record_type: POLICY_RECORD_TYPE.into(),
            revision: revision("policy:solo", "policy-revision:solo:1"),
            policy_id: id("policy:solo"),
            name: "Solo".into(),
            lifecycle: AutomationDefinitionLifecycle::Active,
            applicability: vec![scope()],
            precedence: 100,
            rules: vec![policy_rule("policy-rule:routine")],
            effective_from: None,
            expires_at: None,
            supersedes: None,
            rationale: "Allow delegated routine changes with exact audit evidence".into(),
        })
    }

    fn exact_policy_witness(record: &AutomationGovernanceRecord) -> AutomationPolicyWitness {
        let AutomationGovernanceRecord::Policy(policy) = record else {
            panic!("expected policy record");
        };
        AutomationPolicyWitness {
            policy_id: policy.policy_id.clone(),
            revision_id: policy.revision.revision_id.clone(),
            content_witness: policy.revision.content_witness.clone(),
        }
    }

    fn exact_delegation_witness(
        record: &AutomationGovernanceRecord,
    ) -> AutomationDelegationWitness {
        let AutomationGovernanceRecord::Delegation(delegation) = record else {
            panic!("expected delegation record");
        };
        AutomationDelegationWitness {
            delegation_id: delegation.revision.stable_id.clone(),
            revision_id: delegation.revision.revision_id.clone(),
            assertion_witness: delegation.authority.assertion_witness.clone(),
            content_witness: delegation.revision.content_witness.clone(),
        }
    }

    fn exact_record_witness(record: &AutomationGovernanceRecord) -> AutomationRecordWitness {
        AutomationRecordWitness {
            stable_id: record.revision().stable_id.clone(),
            revision_id: record.revision().revision_id.clone(),
            content_witness: record.revision().content_witness.clone(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn representative_records() -> Vec<AutomationGovernanceRecord> {
        let mut records = vec![
            AutomationGovernanceRecord::ProfileSelection(AutomationProfileSelectionRevision {
                schema_version: AUTOMATION_PROFILE_SELECTION_SCHEMA_VERSION.into(),
                record_type: PROFILE_SELECTION_RECORD_TYPE.into(),
                revision: revision(
                    "profile-selection:elements-rust",
                    "profile-selection-revision:elements-rust:1",
                ),
                project_id: id("project:elements-rust"),
                profile_id: id("profile:solo"),
                policy_revisions: vec![policy_witness()],
                lifecycle: AutomationDefinitionLifecycle::Active,
                source: AutomationSelectionSource::RepositorySelection,
                rationale: "Select the reviewed solo profile".into(),
            }),
            policy_record(),
            AutomationGovernanceRecord::Delegation(AutomationDelegationRevision {
                schema_version: AUTOMATION_DELEGATION_SCHEMA_VERSION.into(),
                record_type: DELEGATION_RECORD_TYPE.into(),
                revision: revision("delegation:agent", "delegation-revision:agent:1"),
                project_id: id("project:elements-rust"),
                subject: actor("agent:codex", AutomationActorKind::Agent),
                authority: ExternalDelegationAssertion {
                    authority_kind: DelegationAuthorityKind::ExternallyAsserted,
                    issuer: actor("human:owner", AutomationActorKind::Human),
                    issued_at: id("2026-07-28T19:55:00Z"),
                    assertion_witness: witness('2'),
                },
                permitted_actions: vec![AutomationActionClass::ArchitectureMutation],
                scopes: vec![scope()],
                maximum_risk: AutomationRiskSeverity::Low,
                maximum_impact: 16,
                self_approval: true,
                review_mode: AutomationReviewMode::SameActor,
                quorum: 0,
                policy_constraints: vec![policy_witness()],
                expires_at: id("2026-07-29T19:55:00Z"),
                revoked_at: None,
                validation: ElementsDelegationValidation {
                    validator: producer(),
                    validated_at: id("2026-07-28T19:56:00Z"),
                    outcome: DelegationValidationOutcome::Valid,
                    validation_codes: vec![id("delegation.valid")],
                    input_witness: witness('2'),
                },
            }),
            AutomationGovernanceRecord::DecisionBundle(AutomationDecisionBundleRevision {
                schema_version: AUTOMATION_DECISION_BUNDLE_SCHEMA_VERSION.into(),
                record_type: DECISION_BUNDLE_RECORD_TYPE.into(),
                revision: revision(
                    "decision-bundle:routine",
                    "decision-bundle-revision:routine:1",
                ),
                project_id: id("project:elements-rust"),
                proposer: actor("agent:codex", AutomationActorKind::Agent),
                reviews: vec![review()],
                applier: Some(actor("agent:codex", AutomationActorKind::Agent)),
                policy: policy_witness(),
                delegation: delegation_witness(),
                evidence: vec![evidence()],
                risk_codes: vec![id("risk:routine")],
                actions: vec![operation("action:modify-schema")],
                lifecycle: AutomationDecisionLifecycle::Applied,
                rationale: "Apply a delegated routine schema change".into(),
            }),
            AutomationGovernanceRecord::Exception(AutomationExceptionRevision {
                schema_version: AUTOMATION_EXCEPTION_SCHEMA_VERSION.into(),
                record_type: EXCEPTION_RECORD_TYPE.into(),
                revision: revision("exception:checkpoint", "exception-revision:checkpoint:1"),
                project_id: id("project:elements-rust"),
                decision_bundle: record_witness(
                    "decision-bundle:routine",
                    "decision-bundle-revision:routine:1",
                ),
                action_ids: vec![id("action:modify-schema")],
                risk_codes: vec![id("risk:public-schema")],
                handling: AutomationHandling::Checkpoint,
                status: AutomationExceptionStatus::Approved,
                policy: policy_witness(),
                delegation: delegation_witness(),
                evidence: vec![evidence()],
                reviews: vec![review()],
                rationale: "Public schema change received its checkpoint".into(),
            }),
            AutomationGovernanceRecord::Receipt(AutomationExecutionReceiptRevision {
                schema_version: AUTOMATION_RECEIPT_SCHEMA_VERSION.into(),
                record_type: RECEIPT_RECORD_TYPE.into(),
                revision: revision("receipt:routine", "receipt-revision:routine:1"),
                project_id: id("project:elements-rust"),
                decision_bundle: record_witness(
                    "decision-bundle:routine",
                    "decision-bundle-revision:routine:1",
                ),
                proposer: actor("agent:codex", AutomationActorKind::Agent),
                reviewers: vec![actor("human:reviewer", AutomationActorKind::Human)],
                applier: actor("agent:codex", AutomationActorKind::Agent),
                policy: policy_witness(),
                delegation: delegation_witness(),
                evidence: vec![evidence()],
                risk_codes: vec![id("risk:routine")],
                operations: vec![operation("action:modify-schema")],
                outcome: AutomationExecutionOutcome::Complete,
                validation_witnesses: vec![witness('a')],
                reversal_handle: Some(record_witness(
                    "reversal:routine",
                    "reversal-revision:routine:1",
                )),
                rationale: "All exact operations completed and validated".into(),
            }),
            AutomationGovernanceRecord::Reversal(AutomationReversalBundleRevision {
                schema_version: AUTOMATION_REVERSAL_SCHEMA_VERSION.into(),
                record_type: REVERSAL_RECORD_TYPE.into(),
                revision: revision("reversal:routine", "reversal-revision:routine:1"),
                project_id: id("project:elements-rust"),
                original_decision_bundle: record_witness(
                    "decision-bundle:routine",
                    "decision-bundle-revision:routine:1",
                ),
                original_receipt: record_witness("receipt:routine", "receipt-revision:routine:1"),
                proposer: actor("agent:codex", AutomationActorKind::Agent),
                reviews: vec![review()],
                applier: Some(actor("agent:codex", AutomationActorKind::Agent)),
                policy: policy_witness(),
                delegation: delegation_witness(),
                evidence: vec![evidence()],
                operations: vec![operation("action:reverse-schema")],
                before_witness: witness('8'),
                after_witness: Some(witness('7')),
                lifecycle: AutomationReversalLifecycle::Applied,
                rationale: "Apply exact compensating operations after review".into(),
            }),
        ]
        .into_iter()
        .map(finalize)
        .collect::<Vec<_>>();

        let policy = exact_policy_witness(&records[1]);
        let AutomationGovernanceRecord::ProfileSelection(selection) = &mut records[0] else {
            unreachable!("record zero is the profile selection");
        };
        selection.policy_revisions = vec![policy.clone()];
        records[0] = finalize(records[0].clone());

        let AutomationGovernanceRecord::Delegation(delegation) = &mut records[2] else {
            unreachable!("record two is the delegation");
        };
        delegation.policy_constraints = vec![policy.clone()];
        records[2] = finalize(records[2].clone());
        let delegation = exact_delegation_witness(&records[2]);

        let AutomationGovernanceRecord::DecisionBundle(decision) = &mut records[3] else {
            unreachable!("record three is the decision bundle");
        };
        decision.policy = policy.clone();
        decision.delegation = delegation.clone();
        records[3] = finalize(records[3].clone());
        let decision = exact_record_witness(&records[3]);

        let AutomationGovernanceRecord::Exception(exception) = &mut records[4] else {
            unreachable!("record four is the exception");
        };
        exception.decision_bundle = decision.clone();
        exception.policy = policy.clone();
        exception.delegation = delegation.clone();
        records[4] = finalize(records[4].clone());

        let AutomationGovernanceRecord::Receipt(receipt) = &mut records[5] else {
            unreachable!("record five is the receipt");
        };
        receipt.decision_bundle = decision.clone();
        receipt.policy = policy.clone();
        receipt.delegation = delegation.clone();
        // Avoid a content-addressing cycle: reversal points to this receipt.
        receipt.reversal_handle = None;
        records[5] = finalize(records[5].clone());
        let receipt = exact_record_witness(&records[5]);

        let AutomationGovernanceRecord::Reversal(reversal) = &mut records[6] else {
            unreachable!("record six is the reversal");
        };
        reversal.original_decision_bundle = decision;
        reversal.original_receipt = receipt;
        reversal.policy = policy;
        reversal.delegation = delegation;
        records[6] = finalize(records[6].clone());

        records
    }

    fn set_content_witness(
        record: &mut AutomationGovernanceRecord,
        content_witness: ContentWitness,
    ) {
        match record {
            AutomationGovernanceRecord::ProfileSelection(value) => {
                value.revision.content_witness = content_witness;
            }
            AutomationGovernanceRecord::Policy(value) => {
                value.revision.content_witness = content_witness;
            }
            AutomationGovernanceRecord::Delegation(value) => {
                value.revision.content_witness = content_witness;
            }
            AutomationGovernanceRecord::DecisionBundle(value) => {
                value.revision.content_witness = content_witness;
            }
            AutomationGovernanceRecord::Exception(value) => {
                value.revision.content_witness = content_witness;
            }
            AutomationGovernanceRecord::Receipt(value) => {
                value.revision.content_witness = content_witness;
            }
            AutomationGovernanceRecord::Reversal(value) => {
                value.revision.content_witness = content_witness;
            }
        }
    }

    fn finalize(mut record: AutomationGovernanceRecord) -> AutomationGovernanceRecord {
        set_content_witness(&mut record, witness('0'));
        let content_witness =
            compute_automation_content_witness(&record).expect("record must serialize");
        set_content_witness(&mut record, content_witness);
        record
    }

    #[test]
    fn every_record_variant_round_trips_with_its_canonical_witness() {
        let records = representative_records();
        assert_eq!(records.len(), 7);
        for record in &records {
            let validation = record.validate();
            assert!(!validation.has_errors(), "{validation:#?}");
            assert_eq!(
                compute_automation_content_witness(record).unwrap(),
                record.revision().content_witness
            );
            let encoded = serde_json::to_string(record).unwrap();
            let decoded = decode_automation_governance_record(&encoded).unwrap();
            assert_eq!(&decoded, record);
            assert_eq!(serde_json::to_string(&decoded).unwrap(), encoded);
        }
        assert!(
            !validate_automation_governance_records(&records).has_errors(),
            "{:#?}",
            validate_automation_governance_records(&records)
        );
    }

    #[test]
    fn unknown_fields_and_invalid_enums_have_stable_decode_categories() {
        let policy = representative_records().swap_remove(1);
        let mut unknown: Value = serde_json::to_value(&policy).unwrap();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("foreign_authority".into(), Value::Bool(true));
        assert_eq!(
            decode_automation_governance_record(&serde_json::to_string(&unknown).unwrap())
                .unwrap_err()
                .code,
            AutomationDecodeErrorCode::MalformedRecord
        );

        let mut invalid_enum: Value = serde_json::to_value(&policy).unwrap();
        invalid_enum["rules"][0]["handling"] = Value::String("invented".into());
        assert_eq!(
            decode_automation_governance_record(&serde_json::to_string(&invalid_enum).unwrap())
                .unwrap_err()
                .code,
            AutomationDecodeErrorCode::MalformedRecord
        );
    }

    #[test]
    fn oversized_collection_is_a_stable_validation_failure() {
        let mut policy = policy_record();
        let AutomationGovernanceRecord::Policy(value) = &mut policy else {
            unreachable!("policy helper returned another record kind");
        };
        value.rules = (0..=AUTOMATION_MAX_COLLECTION_ITEMS)
            .map(|index| policy_rule(format!("policy-rule:{index:03}")))
            .collect();
        let policy = finalize(policy);
        let error = decode_automation_governance_record(&serde_json::to_string(&policy).unwrap())
            .unwrap_err();
        assert_eq!(error.code, AutomationDecodeErrorCode::ValidationFailed);
        assert!(error.issues.iter().any(|issue| {
            issue.code == AutomationValidationCode::OversizedCollection && issue.field == "rules"
        }));
    }

    #[test]
    fn canonical_content_witness_tampering_is_rejected_stably() {
        let mut policy = representative_records().swap_remove(1);
        let AutomationGovernanceRecord::Policy(value) = &mut policy else {
            unreachable!("policy helper returned another record kind");
        };
        value.rationale.push_str(" after witness computation");
        let error = decode_automation_governance_record(&serde_json::to_string(&policy).unwrap())
            .unwrap_err();
        assert_eq!(error.code, AutomationDecodeErrorCode::ValidationFailed);
        assert!(error.issues.iter().any(|issue| {
            issue.code == AutomationValidationCode::WitnessMismatch
                && issue.field == "revision.content_witness"
        }));
    }

    #[test]
    fn history_rejects_absent_and_witness_mismatched_predecessors() {
        let first = finalize(policy_record());
        let AutomationGovernanceRecord::Policy(first_policy) = &first else {
            unreachable!("policy helper returned another record kind");
        };

        let mut absent = first_policy.clone();
        absent.revision.revision_id = id("policy-revision:solo:2");
        absent.revision.revision = 2;
        absent.revision.previous_revision_id = Some(id("policy-revision:missing"));
        absent.revision.previous_content_witness = Some(first.revision().content_witness.clone());
        let absent = finalize(AutomationGovernanceRecord::Policy(absent));
        let absent_validation =
            validate_automation_governance_records(std::slice::from_ref(&absent));
        assert!(absent_validation.issues.iter().any(|issue| {
            issue.code == AutomationValidationCode::StaleRevision
                && issue.field == "revision.previous_revision_id"
        }));

        let mut mismatched = first_policy.clone();
        mismatched.revision.revision_id = id("policy-revision:solo:2");
        mismatched.revision.revision = 2;
        mismatched.revision.previous_revision_id = Some(first.revision().revision_id.clone());
        mismatched.revision.previous_content_witness = Some(witness('f'));
        let mismatched = finalize(AutomationGovernanceRecord::Policy(mismatched));
        let mismatch_validation = validate_automation_governance_records(&[first, mismatched]);
        assert!(mismatch_validation.issues.iter().any(|issue| {
            issue.code == AutomationValidationCode::WitnessMismatch
                && issue.field == "revision.previous_content_witness"
        }));
    }

    #[test]
    fn valid_lifecycle_change_appends_without_rewriting_prior_revision() {
        let first = finalize(policy_record());
        let first_bytes = encode_automation_governance_record(&first).unwrap();
        let AutomationGovernanceRecord::Policy(first_policy) = &first else {
            unreachable!("policy helper returned another record kind");
        };

        let mut second = first_policy.clone();
        second.revision.revision_id = id("policy-revision:solo:2");
        second.revision.revision = 2;
        second.revision.previous_revision_id = Some(first.revision().revision_id.clone());
        second.revision.previous_content_witness = Some(first.revision().content_witness.clone());
        second.revision.recorded_at = id("2026-07-28T20:01:00Z");
        second.lifecycle = AutomationDefinitionLifecycle::Deprecated;
        second.rationale = "Retain revision one and append a deprecation decision".into();
        let second = finalize(AutomationGovernanceRecord::Policy(second));

        let validation = validate_automation_governance_records(&[first.clone(), second]);
        assert!(!validation.has_errors(), "{validation:#?}");
        assert_eq!(
            encode_automation_governance_record(&first).unwrap(),
            first_bytes
        );
    }

    #[test]
    fn text_and_nested_tool_model_identity_bounds_fail_stably() {
        let mut oversized_text = policy_record();
        let AutomationGovernanceRecord::Policy(policy) = &mut oversized_text else {
            unreachable!("policy helper returned another record kind");
        };
        policy.name = "x".repeat(AUTOMATION_MAX_TEXT_BYTES + 1);
        let validation = finalize(oversized_text).validate();
        assert!(validation.issues.iter().any(|issue| {
            issue.code == AutomationValidationCode::OversizedText && issue.field == "name"
        }));

        let mut oversized_model = policy_record();
        let AutomationGovernanceRecord::Policy(policy) = &mut oversized_model else {
            unreachable!("policy helper returned another record kind");
        };
        policy.revision.producer.model_id = Some(id("x".repeat(AUTOMATION_MAX_ID_BYTES + 1)));
        let validation = finalize(oversized_model).validate();
        assert!(validation.issues.iter().any(|issue| {
            issue.code == AutomationValidationCode::OversizedIdentity
                && issue.field == "revision.producer.model_id"
        }));
    }

    #[test]
    fn committed_corpus_decodes_validates_and_reencodes_canonically() {
        let records = GOLDEN
            .lines()
            .map(decode_automation_governance_record)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(records.len(), 7);
        let validation = validate_automation_governance_records(&records);
        assert!(!validation.has_errors(), "{validation:#?}");

        let encoded = records
            .iter()
            .map(encode_automation_governance_record)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join("\n");
        assert_eq!(format!("{encoded}\n"), GOLDEN);
    }

    #[test]
    fn committed_negative_corpus_fails_with_stable_machine_errors() {
        let cases: Vec<NegativeCase> = serde_json::from_str(NEGATIVE).unwrap();
        assert_eq!(cases.len(), 10);
        let base = GOLDEN
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();

        for case in cases {
            let mut values = base.clone();
            let value = &mut values[case.base_record_index];
            apply_negative_mutation(value, &case);
            if case.restamp {
                restamp_value(value);
            }
            match case.scope.as_str() {
                "record" => {
                    let error =
                        decode_automation_governance_record(&serde_json::to_string(value).unwrap())
                            .unwrap_err();
                    assert_eq!(
                        enum_name(error.code),
                        case.expected_decode_code.as_deref().unwrap(),
                        "{}",
                        case.id
                    );
                    assert_expected_issue(&case, &error.issues);
                }
                "single_record_history" => {
                    let record =
                        decode_automation_governance_record(&serde_json::to_string(value).unwrap())
                            .unwrap();
                    let validation =
                        validate_automation_governance_records(std::slice::from_ref(&record));
                    assert_expected_issue(&case, &validation.issues);
                }
                "full_history" => {
                    let records = values
                        .iter()
                        .map(|value| {
                            decode_automation_governance_record(
                                &serde_json::to_string(value).unwrap(),
                            )
                        })
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap();
                    let validation = validate_automation_governance_records(&records);
                    assert_expected_issue(&case, &validation.issues);
                }
                other => panic!("{} has unknown negative scope {other}", case.id),
            }
        }
    }

    fn apply_negative_mutation(value: &mut Value, case: &NegativeCase) {
        match case.operation.as_str() {
            "set" => set_json_pointer(value, &case.pointer, case.value.clone()),
            "repeat_first_array_item" => {
                let count = usize::try_from(case.value.as_u64().unwrap()).unwrap();
                let values = value
                    .pointer_mut(&case.pointer)
                    .and_then(Value::as_array_mut)
                    .unwrap();
                let first = values.first().unwrap().clone();
                *values = vec![first; count];
            }
            "make_stale_revision" => {
                let revision = value.pointer_mut(&case.pointer).unwrap();
                revision["revision"] = Value::from(2);
                revision["revision_id"] = Value::String("policy-revision:solo:2".into());
                revision["previous_revision_id"] = case.value.clone();
                revision["previous_content_witness"] = revision["content_witness"].clone();
            }
            other => panic!("{} has unknown negative operation {other}", case.id),
        }
    }

    fn set_json_pointer(root: &mut Value, pointer: &str, replacement: Value) {
        let mut segments = pointer
            .strip_prefix('/')
            .expect("fixture pointer starts with slash")
            .split('/')
            .peekable();
        let mut current = root;
        while let Some(segment) = segments.next() {
            if segments.peek().is_none() {
                match current {
                    Value::Object(object) => {
                        object.insert(segment.into(), replacement);
                    }
                    Value::Array(array) => {
                        array[segment.parse::<usize>().unwrap()] = replacement;
                    }
                    _ => panic!("fixture pointer traversed a scalar"),
                }
                return;
            }
            current = match current {
                Value::Object(object) => object.get_mut(segment).unwrap(),
                Value::Array(array) => &mut array[segment.parse::<usize>().unwrap()],
                _ => panic!("fixture pointer traversed a scalar"),
            };
        }
    }

    fn restamp_value(value: &mut Value) {
        let record: AutomationGovernanceRecord = serde_json::from_value(value.clone()).unwrap();
        value["revision"]["content_witness"] = Value::String(
            compute_automation_content_witness(&record)
                .unwrap()
                .to_string(),
        );
    }

    fn assert_expected_issue(case: &NegativeCase, issues: &[AutomationValidationIssue]) {
        if let Some(expected_code) = &case.expected_validation_code {
            assert!(
                issues.iter().any(|issue| {
                    enum_name(issue.code) == expected_code.as_str()
                        && case
                            .expected_field
                            .as_ref()
                            .is_none_or(|field| &issue.field == field)
                }),
                "{}: expected {expected_code:?}/{:?}, got {issues:#?}",
                case.id,
                case.expected_field
            );
        }
    }

    fn enum_name(value: impl Serialize) -> String {
        serde_json::to_value(value)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    }
}
