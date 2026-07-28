//! Append-only automation decision bundles and execution receipts.
//!
//! The ledger retains complete Elements-derived decision evidence while
//! keeping authority boundaries explicit. It never infers Bead work state,
//! Goal fulfillment, organizational authorization, or status from names,
//! paths, rationale text, or execution outcomes.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use elements_schema::{
    AUTOMATION_MAX_COLLECTION_ITEMS, AUTOMATION_MAX_ID_BYTES, AUTOMATION_MAX_RECORD_BYTES,
    AUTOMATION_MAX_TEXT_BYTES, AutomationActor, AutomationDecisionLifecycle,
    AutomationDelegationWitness, AutomationEvidence, AutomationEvidenceKind,
    AutomationExecutionOutcome, AutomationHandling, AutomationImpactMetric, AutomationOperation,
    AutomationPolicyWitness, AutomationProducer, AutomationReview, AutomationReviewDecision,
    AutomationReviewMode, AutomationReviewTiming, AutomationRiskSeverity, AutomationRoleSeparation,
    AutomationSelectionSource, ContentWitness, V6Identity, is_canonical_automation_timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    delegation_validation::EffectiveReviewRequirement,
    policy_catalog::{AutomationProfile, AutomationProfileDefinition, PolicyResolutionCandidate},
    profile_selection::{EffectiveProfileSelection, ProfileSelectionWitness},
    risk_classification::{
        ActionRiskDecision, ArchitectureEffect, DelegationFailure, FactStatus, MutationKind,
        PublicSurface, QueuePageRequest, RelationshipVocabularyEffect, ReversalSupport,
        RiskClassification, RiskSupportingFact, ScopeEffect, SensitiveBoundary, list_queue_actions,
        list_queue_groups, verify_action_risk_decision, verify_risk_classification,
    },
};

/// Default repository-local decision and receipt stream.
pub const DEFAULT_DECISION_LEDGER: &str = ".elements/elements.automation-decisions.jsonl";
/// Application-native ledger contract.
pub const DECISION_LEDGER_VERSION: &str = "elements.automation_decision_ledger/1.0";
/// Hard store size bound.
pub const MAX_DECISION_LEDGER_BYTES: usize = 64 * 1024 * 1024;
/// Hard immutable record count bound.
pub const MAX_DECISION_LEDGER_RECORDS: usize = 16_384;
/// Maximum records retained by one logical mutation.
pub const MAX_DECISION_LEDGER_BATCH_RECORDS: usize = 128;
/// Default bounded query page size.
pub const DEFAULT_DECISION_LEDGER_PAGE_LIMIT: usize = 50;
/// Maximum bounded query page size.
pub const MAX_DECISION_LEDGER_PAGE_LIMIT: usize = 128;
/// Default query byte budget.
pub const DEFAULT_DECISION_LEDGER_PAGE_BYTES: usize = 64 * 1024;
/// Maximum query byte budget.
pub const MAX_DECISION_LEDGER_PAGE_BYTES: usize = AUTOMATION_MAX_RECORD_BYTES;

const DECISION_BUNDLE_RECORD_TYPE: &str = "decision_bundle";
const EXECUTION_RECEIPT_RECORD_TYPE: &str = "execution_receipt";

/// Exact immutable revision metadata for one ledger record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionLedgerRevision {
    pub stable_id: V6Identity,
    pub revision_id: V6Identity,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<ContentWitness>,
    pub recorded_at: V6Identity,
    pub recorded_by: AutomationActor,
    pub producer: AutomationProducer,
    pub content_witness: ContentWitness,
}

/// Exact address of one immutable ledger revision.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionLedgerRecordWitness {
    pub stable_id: V6Identity,
    pub revision_id: V6Identity,
    pub content_witness: ContentWitness,
}

/// Caller-supplied immutable revision identity and head compare-and-set.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionLedgerMutation {
    pub stable_id: V6Identity,
    pub revision_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_current: Option<DecisionLedgerRecordWitness>,
    pub recorded_at: V6Identity,
    pub recorded_by: AutomationActor,
    pub producer: AutomationProducer,
}

/// One role attribution with its own producer and time.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedAttribution {
    pub actor: AutomationActor,
    pub producer: AutomationProducer,
    pub occurred_at: V6Identity,
}

/// One review plus the tool/model/session that produced it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedReview {
    pub review: AutomationReview,
    pub producer: AutomationProducer,
}

/// Exact profile-resolution provenance captured from the sealed selection
/// service result. Historical records do not re-resolve this as current.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedProfileResolution {
    pub project_id: V6Identity,
    pub source: AutomationSelectionSource,
    pub profile: AutomationProfile,
    pub profile_id: V6Identity,
    pub profile_definition: AutomationProfileDefinition,
    pub policy_revisions: Vec<AutomationPolicyWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_selection: Option<ProfileSelectionWitness>,
    pub catalog_witness: ContentWitness,
    pub resolution_witness: ContentWitness,
}

impl From<&EffectiveProfileSelection> for RecordedProfileResolution {
    fn from(value: &EffectiveProfileSelection) -> Self {
        Self {
            project_id: value.project_id.clone(),
            source: value.source,
            profile: value.profile,
            profile_id: value.profile_id.clone(),
            profile_definition: value.profile_definition.clone(),
            policy_revisions: value.policy_revisions.clone(),
            repository_selection: value.repository_selection.clone(),
            catalog_witness: value.catalog_witness.clone(),
            resolution_witness: value.resolution_witness().clone(),
        }
    }
}

/// Serializable review controls copied from one exact classifier result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct RecordedReviewRequirement {
    pub authorized_proposer: AutomationActor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_applier: Option<AutomationActor>,
    pub same_actor_approval_allowed: bool,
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

impl From<&EffectiveReviewRequirement> for RecordedReviewRequirement {
    fn from(value: &EffectiveReviewRequirement) -> Self {
        Self {
            authorized_proposer: value.authorized_proposer.clone(),
            authorized_applier: value.authorized_applier.clone(),
            same_actor_approval_allowed: value.same_actor_approval_allowed,
            same_actor_application_allowed: value.same_actor_application_allowed,
            policy_review_mode: value.policy_review_mode,
            policy_quorum: value.policy_quorum,
            delegation_review_mode: value.delegation_review_mode,
            delegation_quorum: value.delegation_quorum,
            review_timing: value.review_timing,
            role_separation: value.role_separation,
            completion_required_before_apply: value.completion_required_before_apply,
            completion_required_after_apply: value.completion_required_after_apply,
        }
    }
}

/// Durable, typed mirror of every classifier supporting-fact variant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecordedSupportingFact {
    Mutation {
        mutation: MutationKind,
    },
    RelationshipVocabulary {
        effect: RelationshipVocabularyEffect,
        #[serde(default, skip_serializing_if = "Option::is_none")]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence_id: Option<V6Identity>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        age_seconds: Option<u64>,
    },
    Ambiguity {
        status: FactStatus,
    },
    Impact {
        metric: AutomationImpactMetric,
        affected_count: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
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

impl From<&RiskSupportingFact> for RecordedSupportingFact {
    fn from(value: &RiskSupportingFact) -> Self {
        match value {
            RiskSupportingFact::Mutation { mutation } => Self::Mutation {
                mutation: *mutation,
            },
            RiskSupportingFact::RelationshipVocabulary {
                effect,
                relationship_type_id,
            } => Self::RelationshipVocabulary {
                effect: *effect,
                relationship_type_id: relationship_type_id.clone(),
            },
            RiskSupportingFact::Architecture { effect, status } => Self::Architecture {
                effect: *effect,
                status: *status,
            },
            RiskSupportingFact::Scope { effect } => Self::Scope { effect: *effect },
            RiskSupportingFact::PublicSurface { surface } => {
                Self::PublicSurface { surface: *surface }
            }
            RiskSupportingFact::SensitiveBoundary { boundary } => Self::SensitiveBoundary {
                boundary: *boundary,
            },
            RiskSupportingFact::Evidence {
                evidence_kind,
                status,
                evidence_id,
                age_seconds,
            } => Self::Evidence {
                evidence_kind: *evidence_kind,
                status: *status,
                evidence_id: evidence_id.clone(),
                age_seconds: *age_seconds,
            },
            RiskSupportingFact::Ambiguity { status } => Self::Ambiguity { status: *status },
            RiskSupportingFact::Impact {
                metric,
                affected_count,
                maximum,
                status,
                content_witness,
            } => Self::Impact {
                metric: *metric,
                affected_count: *affected_count,
                maximum: *maximum,
                status: *status,
                content_witness: content_witness.clone(),
            },
            RiskSupportingFact::UnsupportedRecord { status } => {
                Self::UnsupportedRecord { status: *status }
            }
            RiskSupportingFact::ForeignAuthority { failure } => {
                Self::ForeignAuthority { failure: *failure }
            }
            RiskSupportingFact::Reversal { support } => Self::Reversal { support: *support },
            RiskSupportingFact::PolicyException { code } => {
                Self::PolicyException { code: code.clone() }
            }
        }
    }
}

/// Complete immutable snapshot of one `.5` decision leaf.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedDecisionLeaf {
    pub action_id: V6Identity,
    pub operation: AutomationOperation,
    pub operation_witness: ContentWitness,
    pub facts: crate::risk_classification::ActionRiskFacts,
    pub facts_witness: ContentWitness,
    pub evidence: Vec<AutomationEvidence>,
    pub risk_preflight_witness: ContentWitness,
    pub severity: AutomationRiskSeverity,
    pub risk_codes: Vec<V6Identity>,
    pub supporting_facts: Vec<RecordedSupportingFact>,
    pub policy_outcome: crate::policy_catalog::PolicyResolutionOutcome,
    pub policy_rationale_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_rule: Option<PolicyResolutionCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<AutomationDelegationWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_review: Option<RecordedReviewRequirement>,
    pub handling: AutomationHandling,
    pub decision_codes: Vec<V6Identity>,
    pub decision_witness: ContentWitness,
}

impl RecordedDecisionLeaf {
    fn from_decision(value: &ActionRiskDecision) -> Self {
        Self {
            action_id: value.action_id.clone(),
            operation: value.operation.clone(),
            operation_witness: value.operation_witness.clone(),
            facts: value.facts.clone(),
            facts_witness: value.facts_witness.clone(),
            evidence: value.evidence.clone(),
            risk_preflight_witness: value.risk_preflight_witness.clone(),
            severity: value.severity,
            risk_codes: value.risk_codes.clone(),
            supporting_facts: value
                .supporting_facts
                .iter()
                .map(RecordedSupportingFact::from)
                .collect(),
            policy_outcome: value.policy_outcome,
            policy_rationale_code: value.policy_rationale_code.clone(),
            effective_rule: value.effective_rule.clone(),
            delegation: value.delegation.clone(),
            required_review: value
                .required_review
                .as_ref()
                .map(RecordedReviewRequirement::from),
            handling: value.handling,
            decision_codes: value.decision_codes.clone(),
            decision_witness: value.decision_witness.clone(),
        }
    }
}

/// Stable compact group that still names every authorized leaf.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedDecisionGroup {
    pub group_id: String,
    pub group_witness: ContentWitness,
    pub action_ids: Vec<V6Identity>,
    pub decision_witnesses: Vec<ContentWitness>,
}

/// Immutable records retained by the automation decision ledger.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "record_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DecisionLedgerRecord {
    DecisionBundle(DecisionBundleRevision),
    ExecutionReceipt(ExecutionReceiptRevision),
}

/// Exact leaf-level decision bundle. Reviews bind `proposal_witness`, which is
/// intentionally independent of review fields and later lifecycle revisions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionBundleRevision {
    pub schema_version: String,
    pub revision: DecisionLedgerRevision,
    pub project_id: V6Identity,
    pub profile: RecordedProfileResolution,
    pub evaluated_at: V6Identity,
    pub classification_input_witness: ContentWitness,
    pub classification_witness: ContentWitness,
    pub catalog_witness: ContentWitness,
    pub architecture_context_witness: ContentWitness,
    pub proposal_witness: ContentWitness,
    pub proposer: RecordedAttribution,
    pub reviews: Vec<RecordedReview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applier: Option<RecordedAttribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<RecordedDecisionGroup>,
    pub decisions: Vec<RecordedDecisionLeaf>,
    pub lifecycle: AutomationDecisionLifecycle,
    pub rationale_code: V6Identity,
    pub rationale: String,
}

/// Per-leaf execution states retained without collapsing partial results.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationResultOutcome {
    Denied,
    NoOp,
    Applied,
    AlreadyApplied,
    Failed,
    Recoverable,
    Reversed,
}

/// Exact result for one and only one bundle leaf.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedOperationResult {
    pub action_id: V6Identity,
    pub decision_witness: ContentWitness,
    pub operation_witness: ContentWitness,
    pub outcome: OperationResultOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_witness: Option<ContentWitness>,
    pub result_codes: Vec<V6Identity>,
    pub validation_witnesses: Vec<ContentWitness>,
}

/// Typed validation outcome associated with a receipt.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedValidationOutcome {
    Passed,
    Failed,
    Indeterminate,
}

/// Attributable validation observation instead of an unexplained digest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedValidationObservation {
    pub validation_id: V6Identity,
    pub kind: V6Identity,
    pub source: V6Identity,
    pub observed_at: V6Identity,
    pub producer: AutomationProducer,
    pub outcome: RecordedValidationOutcome,
    pub input_witness: ContentWitness,
    pub result_witness: ContentWitness,
    pub codes: Vec<V6Identity>,
}

/// Orthogonal append-only relationship for retries and amendments.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReceiptRelation {
    Initial,
    RetryOf {
        prior_receipt: DecisionLedgerRecordWitness,
        ordinal: u32,
    },
    CorrectionOf {
        prior_receipt: DecisionLedgerRecordWitness,
    },
    Supersedes {
        prior_receipt: DecisionLedgerRecordWitness,
    },
    ReversalOf {
        prior_receipt: DecisionLedgerRecordWitness,
    },
}

/// Immutable execution receipt with complete per-leaf outcomes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptRevision {
    pub schema_version: String,
    pub revision: DecisionLedgerRevision,
    pub project_id: V6Identity,
    pub decision_bundle: DecisionLedgerRecordWitness,
    pub profile: RecordedProfileResolution,
    pub classification_witness: ContentWitness,
    pub architecture_context_before: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture_context_after: Option<ContentWitness>,
    pub proposer: RecordedAttribution,
    pub reviewers: Vec<RecordedReview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applier: Option<RecordedAttribution>,
    pub relation: ReceiptRelation,
    pub idempotency_key: ContentWitness,
    pub results: Vec<RecordedOperationResult>,
    pub outcome: AutomationExecutionOutcome,
    pub validations: Vec<RecordedValidationObservation>,
    pub rationale_code: V6Identity,
    pub rationale: String,
}

/// Reviewable exact append to the decision ledger.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DecisionLedgerMutationPreview {
    pub operation: &'static str,
    pub project_id: V6Identity,
    pub source_content_witness: ContentWitness,
    pub primary: DecisionLedgerRecordWitness,
    pub proposal_digest: ContentWitness,
    pub record: DecisionLedgerRecord,
    /// Exact canonical bytes appended after the retained prefix.
    pub append_jsonl: String,
}

/// Result of a dry run, successful append, or exact immutable retry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DecisionLedgerApplyResponse {
    pub status: &'static str,
    pub dry_run: bool,
    pub record: DecisionLedgerRecordWitness,
    pub proposal_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub byte_count: usize,
}

/// Inputs for constructing one immutable decision-bundle revision.
pub struct DecisionBundlePreviewRequest<'a> {
    pub classification: &'a RiskClassification,
    pub action_ids: &'a [V6Identity],
    pub queue_group_id: Option<&'a str>,
    pub architecture_context_witness: &'a ContentWitness,
    pub mutation: &'a DecisionLedgerMutation,
    pub proposer: &'a RecordedAttribution,
    pub reviews: &'a [RecordedReview],
    pub applier: Option<&'a RecordedAttribution>,
    pub lifecycle: AutomationDecisionLifecycle,
    pub rationale_code: &'a V6Identity,
    pub rationale: &'a str,
}

/// Inputs for constructing one immutable execution receipt.
pub struct ExecutionReceiptPreviewRequest<'a> {
    pub decision_bundle: &'a DecisionLedgerRecordWitness,
    pub mutation: &'a DecisionLedgerMutation,
    pub proposer: &'a RecordedAttribution,
    pub reviewers: &'a [RecordedReview],
    pub applier: Option<&'a RecordedAttribution>,
    pub relation: &'a ReceiptRelation,
    pub idempotency_key: &'a ContentWitness,
    pub results: &'a [RecordedOperationResult],
    pub validations: &'a [RecordedValidationObservation],
    pub architecture_context_before: &'a ContentWitness,
    pub architecture_context_after: Option<&'a ContentWitness>,
    pub rationale_code: &'a V6Identity,
    pub rationale: &'a str,
}

impl DecisionLedgerRecord {
    const fn revision(&self) -> &DecisionLedgerRevision {
        match self {
            Self::DecisionBundle(value) => &value.revision,
            Self::ExecutionReceipt(value) => &value.revision,
        }
    }

    const fn project_id(&self) -> &V6Identity {
        match self {
            Self::DecisionBundle(value) => &value.project_id,
            Self::ExecutionReceipt(value) => &value.project_id,
        }
    }

    const fn family(&self) -> &'static str {
        match self {
            Self::DecisionBundle(_) => DECISION_BUNDLE_RECORD_TYPE,
            Self::ExecutionReceipt(_) => EXECUTION_RECEIPT_RECORD_TYPE,
        }
    }
}

struct LoadedLedger {
    bytes: Vec<u8>,
    records: Vec<DecisionLedgerRecord>,
}

impl LoadedLedger {
    fn read(path: &Path) -> Result<Self, MachineError> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => {
                return Err(ledger_error(
                    ErrorKind::Internal,
                    "store_read_failed",
                    format!("read decision ledger {}: {error}", path.display()),
                ));
            }
        };
        if bytes.len() > MAX_DECISION_LEDGER_BYTES {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "store_too_large",
                format!("decision ledger exceeds {MAX_DECISION_LEDGER_BYTES} bytes"),
            ));
        }
        if bytes.is_empty() {
            return Ok(Self {
                bytes,
                records: Vec::new(),
            });
        }
        if !bytes.ends_with(b"\n") {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "noncanonical_store",
                "decision ledger must end with one complete LF-terminated record",
            ));
        }
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            ledger_error(
                ErrorKind::InvalidInput,
                "invalid_store_utf8",
                format!("decision ledger is not UTF-8: {error}"),
            )
        })?;
        let mut records = Vec::new();
        for (index, line) in text.split_terminator('\n').enumerate() {
            if line.is_empty() || line.ends_with('\r') {
                return Err(ledger_error(
                    ErrorKind::InvalidInput,
                    "noncanonical_store",
                    "decision ledger forbids blank lines and CRLF",
                )
                .with_detail("line", (index + 1).to_string()));
            }
            if line.len() > AUTOMATION_MAX_RECORD_BYTES {
                return Err(ledger_error(
                    ErrorKind::InvalidInput,
                    "record_too_large",
                    format!("decision ledger record exceeds {AUTOMATION_MAX_RECORD_BYTES} bytes"),
                )
                .with_detail("line", (index + 1).to_string()));
            }
            let record: DecisionLedgerRecord = serde_json::from_str(line).map_err(|error| {
                ledger_error(
                    ErrorKind::InvalidInput,
                    "malformed_record",
                    format!("decode decision ledger line {}: {error}", index + 1),
                )
            })?;
            let canonical = encode_record(&record)?;
            if canonical != line {
                return Err(ledger_error(
                    ErrorKind::InvalidInput,
                    "noncanonical_record",
                    "decision ledger record is not canonical compact JSON",
                )
                .with_detail("line", (index + 1).to_string()));
            }
            records.push(record);
            if records.len() > MAX_DECISION_LEDGER_RECORDS {
                return Err(ledger_error(
                    ErrorKind::InvalidInput,
                    "too_many_records",
                    format!("decision ledger exceeds {MAX_DECISION_LEDGER_RECORDS} records"),
                ));
            }
        }
        validate_history(&records)?;
        Ok(Self { bytes, records })
    }

    fn current(&self, stable_id: &V6Identity) -> Option<&DecisionLedgerRecord> {
        self.records
            .iter()
            .filter(|record| record.revision().stable_id == *stable_id)
            .max_by_key(|record| record.revision().revision)
    }

    fn by_witness(&self, witness: &DecisionLedgerRecordWitness) -> Option<&DecisionLedgerRecord> {
        self.records.iter().find(|record| {
            record.revision().stable_id == witness.stable_id
                && record.revision().revision_id == witness.revision_id
                && record.revision().content_witness == witness.content_witness
        })
    }
}

/// Loads and validates the complete canonical decision ledger.
///
/// # Errors
///
/// Fails closed for unreadable, oversized, malformed, noncanonical, truncated,
/// or semantically invalid history.
pub fn load(path: &Path) -> Result<Vec<DecisionLedgerRecord>, MachineError> {
    Ok(LoadedLedger::read(path)?.records)
}

/// Constructs a reviewable exact decision-bundle append from one intact,
/// service-produced risk classification.
///
/// # Errors
///
/// Rejects altered classifier output, non-homogeneous leaves, incomplete queue
/// groups, invalid review bindings, stale heads, malformed attribution, and
/// any record that cannot fit the durable bounds.
pub fn preview_decision_bundle(
    path: &Path,
    request: &DecisionBundlePreviewRequest<'_>,
) -> Result<DecisionLedgerMutationPreview, MachineError> {
    verify_risk_classification(request.classification)?;
    validate_mutation(request.mutation)?;
    validate_attribution("proposer", request.proposer)?;
    if let Some(applier) = request.applier {
        validate_attribution("applier", applier)?;
    }
    validate_text("rationale", request.rationale)?;
    validate_identity("rationale_code", request.rationale_code)?;
    if request.classification.project_id != request.classification.effective_selection.project_id {
        return Err(ledger_error(
            ErrorKind::StaleState,
            "classification_project_mismatch",
            "classification and effective profile project differ",
        ));
    }
    let loaded = LoadedLedger::read(path)?;
    let revision = next_revision(&loaded, request.mutation, DECISION_BUNDLE_RECORD_TYPE)?;
    let decisions = selected_decisions(request.classification, request.action_ids)?;
    validate_homogeneous_decisions(&decisions)?;
    let group = selected_group(request.classification, request.queue_group_id, &decisions)?;
    let profile = RecordedProfileResolution::from(&request.classification.effective_selection);
    let recorded_decisions = decisions
        .iter()
        .map(|decision| RecordedDecisionLeaf::from_decision(decision))
        .collect::<Vec<_>>();
    let proposal_witness = proposal_witness(
        &request.classification.project_id,
        &profile,
        &request.classification.evaluated_at,
        &request.classification.input_witness,
        &request.classification.classification_witness,
        &request.classification.catalog_witness,
        request.architecture_context_witness,
        request.proposer,
        group.as_ref(),
        &recorded_decisions,
        request.rationale_code,
    )?;
    let mut reviews = request.reviews.to_vec();
    reviews.sort_by(|left, right| {
        left.review
            .reviewed_at
            .cmp(&right.review.reviewed_at)
            .then_with(|| left.review.review_id.cmp(&right.review.review_id))
    });
    validate_reviews(
        &recorded_decisions,
        request.proposer,
        &reviews,
        request.applier,
        request.lifecycle,
        &proposal_witness,
        &request.classification.evaluated_at,
        &request.mutation.recorded_at,
    )?;
    let mut record = DecisionLedgerRecord::DecisionBundle(DecisionBundleRevision {
        schema_version: DECISION_LEDGER_VERSION.into(),
        revision,
        project_id: request.classification.project_id.clone(),
        profile,
        evaluated_at: request.classification.evaluated_at.clone(),
        classification_input_witness: request.classification.input_witness.clone(),
        classification_witness: request.classification.classification_witness.clone(),
        catalog_witness: request.classification.catalog_witness.clone(),
        architecture_context_witness: request.architecture_context_witness.clone(),
        proposal_witness,
        proposer: request.proposer.clone(),
        reviews,
        applier: request.applier.cloned(),
        group,
        decisions: recorded_decisions,
        lifecycle: request.lifecycle,
        rationale_code: request.rationale_code.clone(),
        rationale: request.rationale.into(),
    });
    stamp_record(&mut record)?;
    validate_record(&record, &loaded.records)?;
    build_preview(
        "record_decision_bundle",
        &loaded.bytes,
        record,
        request.classification.project_id.clone(),
    )
}

fn selected_decisions<'a>(
    classification: &'a RiskClassification,
    action_ids: &[V6Identity],
) -> Result<Vec<&'a ActionRiskDecision>, MachineError> {
    if action_ids.is_empty() || action_ids.len() > AUTOMATION_MAX_COLLECTION_ITEMS {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_action_selection",
            "decision bundle action selection must be nonempty and bounded",
        ));
    }
    let requested = action_ids.iter().collect::<BTreeSet<_>>();
    if requested.len() != action_ids.len() {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "duplicate_action_selection",
            "decision bundle action identities must be unique",
        ));
    }
    let mut decisions = classification
        .decisions
        .iter()
        .filter(|decision| requested.contains(&decision.action_id))
        .collect::<Vec<_>>();
    if decisions.len() != action_ids.len() {
        return Err(ledger_error(
            ErrorKind::NotFound,
            "decision_leaf_missing",
            "one or more selected actions are absent from the classification",
        ));
    }
    decisions.sort_by(|left, right| {
        left.action_id
            .cmp(&right.action_id)
            .then_with(|| left.decision_witness.cmp(&right.decision_witness))
    });
    for decision in &decisions {
        verify_action_risk_decision(decision)?;
    }
    Ok(decisions)
}

fn validate_homogeneous_decisions(decisions: &[&ActionRiskDecision]) -> Result<(), MachineError> {
    let first = decisions
        .first()
        .expect("selected decision collection is nonempty");
    for decision in &decisions[1..] {
        if decision.handling != first.handling
            || decision.effective_rule.as_ref().map(|rule| {
                (
                    &rule.policy,
                    &rule.rule_id,
                    rule.handling,
                    &rule.routed_missing_evidence,
                )
            }) != first.effective_rule.as_ref().map(|rule| {
                (
                    &rule.policy,
                    &rule.rule_id,
                    rule.handling,
                    &rule.routed_missing_evidence,
                )
            })
            || decision.delegation != first.delegation
            || decision.required_review != first.required_review
        {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "heterogeneous_decision_bundle",
                "one compact bundle requires identical handling, policy/rule, delegation, and review controls",
            ));
        }
    }
    if first.handling != AutomationHandling::Blocked
        && (first.effective_rule.is_none() || first.delegation.is_none())
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "missing_bundle_authority",
            "non-blocked decision bundles require exact policy and delegation witnesses",
        ));
    }
    Ok(())
}

fn selected_group(
    classification: &RiskClassification,
    group_id: Option<&str>,
    decisions: &[&ActionRiskDecision],
) -> Result<Option<RecordedDecisionGroup>, MachineError> {
    let automatic = decisions
        .first()
        .is_some_and(|decision| decision.handling == AutomationHandling::AutomaticAction);
    if automatic {
        if group_id.is_some() {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "unexpected_queue_group",
                "automatic decisions are not retained in exception queues",
            ));
        }
        return Ok(None);
    }
    let group_id = group_id.ok_or_else(|| {
        ledger_error(
            ErrorKind::InvalidInput,
            "queue_group_required",
            "nonautomatic compact bundles require their exact queue group",
        )
    })?;
    let groups = list_queue_groups(
        classification,
        &QueuePageRequest {
            continuation: None,
            limit: MAX_DECISION_LEDGER_PAGE_LIMIT,
            max_bytes: MAX_DECISION_LEDGER_PAGE_BYTES,
        },
    )?;
    let summary = groups
        .items
        .iter()
        .find(|summary| summary.group_id == group_id)
        .ok_or_else(|| {
            ledger_error(
                ErrorKind::NotFound,
                "queue_group_missing",
                "selected risk queue group does not exist",
            )
        })?;
    let leaves = list_queue_actions(
        classification,
        group_id,
        &QueuePageRequest {
            continuation: None,
            limit: MAX_DECISION_LEDGER_PAGE_LIMIT,
            max_bytes: MAX_DECISION_LEDGER_PAGE_BYTES,
        },
    )?;
    if leaves.has_more {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "queue_group_too_large",
            "risk queue group exceeds the decision-ledger leaf bound",
        ));
    }
    let expected = leaves
        .items
        .iter()
        .map(|decision| (&decision.action_id, &decision.decision_witness))
        .collect::<Vec<_>>();
    let actual = decisions
        .iter()
        .map(|decision| (&decision.action_id, &decision.decision_witness))
        .collect::<Vec<_>>();
    if expected != actual {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "incomplete_queue_group",
            "compact review must retain every exact leaf in the selected queue group",
        ));
    }
    Ok(Some(RecordedDecisionGroup {
        group_id: summary.group_id.clone(),
        group_witness: summary.group_witness.clone(),
        action_ids: decisions
            .iter()
            .map(|decision| decision.action_id.clone())
            .collect(),
        decision_witnesses: decisions
            .iter()
            .map(|decision| decision.decision_witness.clone())
            .collect(),
    }))
}

#[allow(clippy::too_many_arguments)]
fn proposal_witness(
    project_id: &V6Identity,
    profile: &RecordedProfileResolution,
    evaluated_at: &V6Identity,
    classification_input_witness: &ContentWitness,
    classification_witness: &ContentWitness,
    catalog_witness: &ContentWitness,
    architecture_context_witness: &ContentWitness,
    proposer: &RecordedAttribution,
    group: Option<&RecordedDecisionGroup>,
    decisions: &[RecordedDecisionLeaf],
    rationale_code: &V6Identity,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        version: &'static str,
        project_id: &'a V6Identity,
        profile: &'a RecordedProfileResolution,
        evaluated_at: &'a V6Identity,
        classification_input_witness: &'a ContentWitness,
        classification_witness: &'a ContentWitness,
        catalog_witness: &'a ContentWitness,
        architecture_context_witness: &'a ContentWitness,
        proposer: &'a RecordedAttribution,
        group: Option<&'a RecordedDecisionGroup>,
        decisions: Vec<(&'a V6Identity, &'a ContentWitness)>,
        rationale_code: &'a V6Identity,
    }
    witness(
        b"elements.automation-decision-ledger.proposal/1\0",
        &Input {
            version: DECISION_LEDGER_VERSION,
            project_id,
            profile,
            evaluated_at,
            classification_input_witness,
            classification_witness,
            catalog_witness,
            architecture_context_witness,
            proposer,
            group,
            decisions: decisions
                .iter()
                .map(|decision| (&decision.action_id, &decision.decision_witness))
                .collect(),
            rationale_code,
        },
    )
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn validate_reviews(
    decisions: &[RecordedDecisionLeaf],
    proposer: &RecordedAttribution,
    reviews: &[RecordedReview],
    applier: Option<&RecordedAttribution>,
    lifecycle: AutomationDecisionLifecycle,
    proposal_witness: &ContentWitness,
    evaluated_at: &V6Identity,
    recorded_at: &V6Identity,
) -> Result<(), MachineError> {
    if reviews.len() > elements_schema::AUTOMATION_MAX_REVIEWERS {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "too_many_reviews",
            "decision bundle exceeds the reviewer bound",
        ));
    }
    let mut review_ids = BTreeSet::new();
    for review in reviews {
        validate_identity("review_id", &review.review.review_id)?;
        validate_actor("reviewer", &review.review.reviewer)?;
        validate_producer("review_producer", &review.producer)?;
        validate_text("review_rationale", &review.review.rationale)?;
        validate_time("reviewed_at", &review.review.reviewed_at)?;
        if review.review.reviewed_at < *evaluated_at || review.review.reviewed_at > *recorded_at {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "invalid_review_time",
                "review time must fall between classification evaluation and recording",
            ));
        }
        if review.review.decision_witness != *proposal_witness {
            return Err(ledger_error(
                ErrorKind::StaleState,
                "review_proposal_mismatch",
                "review does not bind the exact immutable bundle proposal",
            ));
        }
        if !review_ids.insert(&review.review.review_id) {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "duplicate_review",
                "review identities must be unique",
            ));
        }
    }
    let first = decisions
        .first()
        .expect("decision bundle validation receives nonempty decisions");
    let requirement = first.required_review.as_ref();
    let approved = reviews
        .iter()
        .filter(|review| review.review.decision == AutomationReviewDecision::Approved)
        .collect::<Vec<_>>();
    let denied = reviews
        .iter()
        .any(|review| review.review.decision == AutomationReviewDecision::Denied);
    let terminal_approval = matches!(
        lifecycle,
        AutomationDecisionLifecycle::Approved
            | AutomationDecisionLifecycle::Applied
            | AutomationDecisionLifecycle::Failed
            | AutomationDecisionLifecycle::PartiallyApplied
            | AutomationDecisionLifecycle::Superseded
            | AutomationDecisionLifecycle::Reversed
    );
    if lifecycle == AutomationDecisionLifecycle::Denied {
        if !denied && first.handling != AutomationHandling::Blocked {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "denial_evidence_missing",
                "denied non-blocked bundles require an exact denying review",
            ));
        }
        if applier.is_some() {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "denied_bundle_has_applier",
                "denied bundles cannot record an applier",
            ));
        }
        return Ok(());
    }
    if first.handling == AutomationHandling::Blocked && terminal_approval {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "blocked_bundle_approved",
            "blocked decisions cannot transition to an approved or applied lifecycle",
        ));
    }
    if terminal_approval {
        if denied {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "approval_contains_denial",
                "an approved bundle cannot contain a denying review",
            ));
        }
        validate_review_completion(requirement, proposer, &approved, applier)?;
    }
    if matches!(
        lifecycle,
        AutomationDecisionLifecycle::Proposed | AutomationDecisionLifecycle::AwaitingReview
    ) && applier.is_some()
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "premature_applier",
            "proposed or awaiting-review bundles cannot record an applier",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_review_completion(
    requirement: Option<&RecordedReviewRequirement>,
    proposer: &RecordedAttribution,
    approved: &[&RecordedReview],
    applier: Option<&RecordedAttribution>,
) -> Result<(), MachineError> {
    let Some(requirement) = requirement else {
        if approved.is_empty() {
            return Ok(());
        }
        return Err(ledger_error(
            ErrorKind::Conflict,
            "unexpected_review",
            "a bundle without review controls cannot acquire review authority",
        ));
    };
    if proposer.actor != requirement.authorized_proposer {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "unauthorized_proposer",
            "proposal actor does not match the exact validated delegation use",
        ));
    }
    if let Some(applier) = applier {
        if requirement.authorized_applier.as_ref() != Some(&applier.actor) {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "unauthorized_applier",
                "application actor does not match the exact validated delegation use",
            ));
        }
        if applier.actor.actor_id == proposer.actor.actor_id
            && !requirement.same_actor_application_allowed
        {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "self_application_not_permitted",
                "same-actor application requires both policy and delegation permission",
            ));
        }
    }
    let required = required_approval_count(requirement);
    let expected_before = matches!(
        requirement.review_timing,
        AutomationReviewTiming::BeforeApply | AutomationReviewTiming::BeforeAndAfter
    );
    let expected_after = matches!(
        requirement.review_timing,
        AutomationReviewTiming::AfterApply | AutomationReviewTiming::BeforeAndAfter
    );
    if requirement.completion_required_before_apply != expected_before
        || requirement.completion_required_after_apply != expected_after
        || (required != 0 && requirement.review_timing == AutomationReviewTiming::None)
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "review_timing_controls_mismatch",
            "effective review timing flags do not match the selected timing mode",
        ));
    }
    match requirement.review_timing {
        AutomationReviewTiming::None => {
            validate_approval_phase(requirement, proposer, approved, applier, required)
        }
        AutomationReviewTiming::BeforeApply => {
            if let Some(applier) = applier
                && approved
                    .iter()
                    .any(|review| review.review.reviewed_at > applier.occurred_at)
            {
                return Err(ledger_error(
                    ErrorKind::Conflict,
                    "review_after_application",
                    "before-apply approvals must not occur after application",
                ));
            }
            validate_approval_phase(requirement, proposer, approved, applier, required)
        }
        AutomationReviewTiming::AfterApply => {
            let applier = applier.ok_or_else(|| {
                ledger_error(
                    ErrorKind::Conflict,
                    "applier_required_for_post_review",
                    "after-apply review completion requires an exact application actor and time",
                )
            })?;
            if approved
                .iter()
                .any(|review| review.review.reviewed_at < applier.occurred_at)
            {
                return Err(ledger_error(
                    ErrorKind::Conflict,
                    "review_before_application",
                    "after-apply approvals must not occur before application",
                ));
            }
            validate_approval_phase(requirement, proposer, approved, Some(applier), required)
        }
        AutomationReviewTiming::BeforeAndAfter => {
            let applier = applier.ok_or_else(|| {
                ledger_error(
                    ErrorKind::Conflict,
                    "applier_required_for_split_review",
                    "before-and-after review completion requires an exact application time",
                )
            })?;
            let before = approved
                .iter()
                .filter(|review| review.review.reviewed_at <= applier.occurred_at)
                .copied()
                .collect::<Vec<_>>();
            let after = approved
                .iter()
                .filter(|review| review.review.reviewed_at > applier.occurred_at)
                .copied()
                .collect::<Vec<_>>();
            validate_approval_phase(requirement, proposer, &before, Some(applier), required)?;
            validate_approval_phase(requirement, proposer, &after, Some(applier), required)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn validate_approval_phase(
    requirement: &RecordedReviewRequirement,
    proposer: &RecordedAttribution,
    approved: &[&RecordedReview],
    applier: Option<&RecordedAttribution>,
    required: usize,
) -> Result<(), MachineError> {
    if approved.len() < required {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "review_requirement_incomplete",
            "each required review phase must independently satisfy the effective controls",
        )
        .with_detail("required", required.to_string())
        .with_detail("approved", approved.len().to_string()));
    }
    let approved_actor_ids = approved
        .iter()
        .map(|review| &review.review.reviewer.actor_id)
        .collect::<BTreeSet<_>>();
    if approved_actor_ids.len() != approved.len() {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "duplicate_approver",
            "one actor cannot count more than once within one review phase",
        ));
    }
    if approved
        .iter()
        .any(|review| review.review.reviewer.actor_id == proposer.actor.actor_id)
        && !requirement.same_actor_approval_allowed
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "self_approval_not_permitted",
            "same-actor approval requires both policy and delegation permission",
        ));
    }
    let same_actor_required = [
        requirement.policy_review_mode,
        requirement.delegation_review_mode,
    ]
    .contains(&AutomationReviewMode::SameActor);
    if same_actor_required
        && !approved
            .iter()
            .any(|review| review.review.reviewer.actor_id == proposer.actor.actor_id)
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "same_actor_review_missing",
            "same-actor approval must be visibly attributed to the proposer",
        ));
    }
    let reviewer_distinct = matches!(
        requirement.role_separation,
        AutomationRoleSeparation::ReviewerDistinctFromProposer
            | AutomationRoleSeparation::AllRolesDistinct
    ) || [
        requirement.policy_review_mode,
        requirement.delegation_review_mode,
    ]
    .iter()
    .any(|mode| {
        matches!(
            mode,
            AutomationReviewMode::SeparateReviewer
                | AutomationReviewMode::SeparateReviewerAndApplier
                | AutomationReviewMode::Quorum
        )
    });
    if reviewer_distinct
        && approved
            .iter()
            .any(|review| review.review.reviewer.actor_id == proposer.actor.actor_id)
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "reviewer_separation_violation",
            "effective controls require reviewers distinct from the proposer",
        ));
    }
    let applier_distinct = matches!(
        requirement.role_separation,
        AutomationRoleSeparation::ApplierDistinctFromProposer
            | AutomationRoleSeparation::AllRolesDistinct
    ) || [
        requirement.policy_review_mode,
        requirement.delegation_review_mode,
    ]
    .contains(&AutomationReviewMode::SeparateReviewerAndApplier);
    if applier_distinct {
        let applier = applier.ok_or_else(|| {
            ledger_error(
                ErrorKind::Conflict,
                "applier_required",
                "effective controls require an explicitly attributed applier",
            )
        })?;
        if applier.actor.actor_id == proposer.actor.actor_id
            || approved
                .iter()
                .any(|review| review.review.reviewer.actor_id == applier.actor.actor_id)
        {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "applier_separation_violation",
                "effective controls require the applier distinct from proposer and reviewers",
            ));
        }
    }
    Ok(())
}

fn required_approval_count(requirement: &RecordedReviewRequirement) -> usize {
    let count = |mode: AutomationReviewMode, quorum: u16| match mode {
        AutomationReviewMode::None => 0,
        AutomationReviewMode::Quorum => usize::from(quorum),
        AutomationReviewMode::SameActor
        | AutomationReviewMode::AnyReviewer
        | AutomationReviewMode::SeparateReviewer
        | AutomationReviewMode::SeparateReviewerAndApplier => 1,
    };
    count(requirement.policy_review_mode, requirement.policy_quorum).max(count(
        requirement.delegation_review_mode,
        requirement.delegation_quorum,
    ))
}

fn next_revision(
    loaded: &LoadedLedger,
    mutation: &DecisionLedgerMutation,
    family: &str,
) -> Result<DecisionLedgerRevision, MachineError> {
    if loaded.records.iter().any(|record| {
        record.revision().revision_id == mutation.revision_id
            && record.revision().stable_id != mutation.stable_id
    }) {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "revision_id_collision",
            "ledger revision identity already belongs to another stable record",
        ));
    }
    let current = loaded.current(&mutation.stable_id);
    match (current, &mutation.expected_current) {
        (None, None) => Ok(DecisionLedgerRevision {
            stable_id: mutation.stable_id.clone(),
            revision_id: mutation.revision_id.clone(),
            revision: 1,
            previous_revision_id: None,
            previous_content_witness: None,
            recorded_at: mutation.recorded_at.clone(),
            recorded_by: mutation.recorded_by.clone(),
            producer: mutation.producer.clone(),
            content_witness: zero_witness(),
        }),
        (Some(current), Some(expected))
            if record_witness(current) == *expected && current.family() == family =>
        {
            if mutation.recorded_at <= current.revision().recorded_at {
                return Err(ledger_error(
                    ErrorKind::StaleState,
                    "non_monotonic_record_time",
                    "new revision time must be later than the current head",
                ));
            }
            Ok(DecisionLedgerRevision {
                stable_id: mutation.stable_id.clone(),
                revision_id: mutation.revision_id.clone(),
                revision: current.revision().revision + 1,
                previous_revision_id: Some(current.revision().revision_id.clone()),
                previous_content_witness: Some(current.revision().content_witness.clone()),
                recorded_at: mutation.recorded_at.clone(),
                recorded_by: mutation.recorded_by.clone(),
                producer: mutation.producer.clone(),
                content_witness: zero_witness(),
            })
        }
        (Some(current), Some(expected)) => Err(ledger_error(
            ErrorKind::StaleState,
            "stale_record_head",
            "ledger record head differs from the reviewed compare-and-set witness",
        )
        .with_detail("expected_revision_id", expected.revision_id.to_string())
        .with_detail(
            "actual_revision_id",
            current.revision().revision_id.to_string(),
        )),
        (None, Some(_)) | (Some(_), None) => Err(ledger_error(
            ErrorKind::StaleState,
            "stale_record_head",
            "initial revisions require no head; later revisions require the exact current head",
        )),
    }
}

fn build_preview(
    operation: &'static str,
    source: &[u8],
    record: DecisionLedgerRecord,
    project_id: V6Identity,
) -> Result<DecisionLedgerMutationPreview, MachineError> {
    let append_jsonl = format!("{}\n", encode_record(&record)?);
    if append_jsonl.len().saturating_sub(1) > AUTOMATION_MAX_RECORD_BYTES {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "record_too_large",
            "decision ledger record cannot fit within its durable bound",
        ));
    }
    let source_content_witness = source_witness(source);
    let primary = record_witness(&record);
    let proposal_digest = witness(
        b"elements.automation-decision-ledger.preview/1\0",
        &(
            DECISION_LEDGER_VERSION,
            operation,
            &project_id,
            &source_content_witness,
            &primary,
            &record,
            &append_jsonl,
        ),
    )?;
    Ok(DecisionLedgerMutationPreview {
        operation,
        project_id,
        source_content_witness,
        primary,
        proposal_digest,
        record,
        append_jsonl,
    })
}

fn validate_mutation(mutation: &DecisionLedgerMutation) -> Result<(), MachineError> {
    validate_identity("stable_id", &mutation.stable_id)?;
    validate_identity("revision_id", &mutation.revision_id)?;
    validate_time("recorded_at", &mutation.recorded_at)?;
    validate_actor("recorded_by", &mutation.recorded_by)?;
    validate_producer("producer", &mutation.producer)?;
    Ok(())
}

fn validate_attribution(
    field: &str,
    attribution: &RecordedAttribution,
) -> Result<(), MachineError> {
    validate_actor(field, &attribution.actor)?;
    validate_producer(field, &attribution.producer)?;
    validate_time(field, &attribution.occurred_at)
}

fn validate_actor(field: &str, actor: &AutomationActor) -> Result<(), MachineError> {
    validate_identity(field, &actor.actor_id)?;
    if let Some(display_name) = &actor.display_name {
        validate_text(field, display_name)?;
    }
    Ok(())
}

fn validate_producer(field: &str, producer: &AutomationProducer) -> Result<(), MachineError> {
    validate_identity(field, &producer.tool_id)?;
    validate_identity(field, &producer.tool_version)?;
    if let Some(model_id) = &producer.model_id {
        validate_identity(field, model_id)?;
    }
    if let Some(session_id) = &producer.session_id {
        validate_identity(field, session_id)?;
    }
    Ok(())
}

fn validate_identity(field: &str, identity: &V6Identity) -> Result<(), MachineError> {
    if identity.as_str().len() > AUTOMATION_MAX_ID_BYTES {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "identity_too_large",
            format!("{field} exceeds {AUTOMATION_MAX_ID_BYTES} UTF-8 bytes"),
        ));
    }
    Ok(())
}

fn validate_text(field: &str, text: &str) -> Result<(), MachineError> {
    if text.trim().is_empty() || text.len() > AUTOMATION_MAX_TEXT_BYTES {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_text",
            format!("{field} must be nonblank and at most {AUTOMATION_MAX_TEXT_BYTES} bytes"),
        ));
    }
    Ok(())
}

fn validate_time(field: &str, time: &V6Identity) -> Result<(), MachineError> {
    validate_identity(field, time)?;
    if !is_canonical_automation_timestamp(time.as_str()) {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_timestamp",
            format!("{field} must be a canonical whole-second UTC timestamp"),
        ));
    }
    Ok(())
}

/// Constructs an immutable receipt from the exact retained decision bundle.
///
/// # Errors
///
/// Rejects missing or stale bundle references, incomplete/duplicate leaf
/// results, caller-selected aggregate mismatches, invalid relation chains,
/// malformed validation observations, and stale record heads.
#[allow(clippy::too_many_lines)]
pub fn preview_execution_receipt(
    path: &Path,
    request: &ExecutionReceiptPreviewRequest<'_>,
) -> Result<DecisionLedgerMutationPreview, MachineError> {
    validate_mutation(request.mutation)?;
    validate_attribution("proposer", request.proposer)?;
    if let Some(applier) = request.applier {
        validate_attribution("applier", applier)?;
    }
    validate_text("rationale", request.rationale)?;
    validate_identity("rationale_code", request.rationale_code)?;
    let loaded = LoadedLedger::read(path)?;
    let bundle = loaded
        .by_witness(request.decision_bundle)
        .and_then(|record| match record {
            DecisionLedgerRecord::DecisionBundle(bundle) => Some(bundle),
            DecisionLedgerRecord::ExecutionReceipt(_) => None,
        })
        .ok_or_else(|| {
            ledger_error(
                ErrorKind::NotFound,
                "decision_bundle_missing",
                "receipt requires the exact retained decision bundle revision",
            )
        })?;
    if request.mutation.recorded_at < bundle.revision.recorded_at {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "receipt_precedes_bundle",
            "receipt cannot be recorded before its decision bundle",
        ));
    }
    let revision = next_revision(&loaded, request.mutation, EXECUTION_RECEIPT_RECORD_TYPE)?;
    let mut results = request.results.to_vec();
    results.sort_by(|left, right| {
        left.action_id
            .cmp(&right.action_id)
            .then_with(|| left.decision_witness.cmp(&right.decision_witness))
    });
    validate_receipt_results(bundle, &results)?;
    let mut reviewers = request.reviewers.to_vec();
    reviewers.sort_by(|left, right| {
        left.review
            .reviewed_at
            .cmp(&right.review.reviewed_at)
            .then_with(|| left.review.review_id.cmp(&right.review.review_id))
    });
    for review in &reviewers {
        validate_actor("reviewer", &review.review.reviewer)?;
        validate_producer("review_producer", &review.producer)?;
        validate_time("reviewed_at", &review.review.reviewed_at)?;
        if review.review.decision_witness != bundle.proposal_witness {
            return Err(ledger_error(
                ErrorKind::StaleState,
                "receipt_review_mismatch",
                "receipt review does not bind the exact bundle proposal",
            ));
        }
    }
    if request.proposer != &bundle.proposer
        || reviewers != bundle.reviews
        || bundle
            .applier
            .as_ref()
            .is_some_and(|expected| request.applier != Some(expected))
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "receipt_actor_mismatch",
            "receipt must retain the exact proposal/review roles and any preselected applier",
        ));
    }
    validate_receipt_relation(
        &loaded,
        bundle,
        request.relation,
        &request.mutation.recorded_at,
    )?;
    let mut validations = request.validations.to_vec();
    validations.sort_by(|left, right| {
        left.observed_at
            .cmp(&right.observed_at)
            .then_with(|| left.validation_id.cmp(&right.validation_id))
    });
    validate_validations(&validations, &request.mutation.recorded_at)?;
    validate_result_validation_links(&results, &validations)?;
    let outcome = derive_receipt_outcome(request.relation, &results)?;
    validate_receipt_applier(outcome, request.applier)?;
    let bundle_denied = bundle.lifecycle == AutomationDecisionLifecycle::Denied
        || bundle
            .decisions
            .first()
            .is_some_and(|decision| decision.handling == AutomationHandling::Blocked);
    if (outcome == AutomationExecutionOutcome::Denied) != bundle_denied {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "receipt_bundle_lifecycle_mismatch",
            "denied bundles produce denied receipts; executable bundles require approved authority",
        ));
    }
    if !bundle_denied
        && !matches!(
            bundle.lifecycle,
            AutomationDecisionLifecycle::Approved
                | AutomationDecisionLifecycle::Applied
                | AutomationDecisionLifecycle::Failed
                | AutomationDecisionLifecycle::PartiallyApplied
        )
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "bundle_not_executable",
            "non-denied receipts require an approved or previously attempted bundle",
        ));
    }
    if outcome != AutomationExecutionOutcome::Denied {
        let approved = reviewers
            .iter()
            .filter(|review| review.review.decision == AutomationReviewDecision::Approved)
            .collect::<Vec<_>>();
        validate_review_completion(
            bundle
                .decisions
                .first()
                .and_then(|decision| decision.required_review.as_ref()),
            &bundle.proposer,
            &approved,
            request.applier,
        )?;
    }
    let mut record = DecisionLedgerRecord::ExecutionReceipt(ExecutionReceiptRevision {
        schema_version: DECISION_LEDGER_VERSION.into(),
        revision,
        project_id: bundle.project_id.clone(),
        decision_bundle: request.decision_bundle.clone(),
        profile: bundle.profile.clone(),
        classification_witness: bundle.classification_witness.clone(),
        architecture_context_before: request.architecture_context_before.clone(),
        architecture_context_after: request.architecture_context_after.cloned(),
        proposer: request.proposer.clone(),
        reviewers,
        applier: request.applier.cloned(),
        relation: request.relation.clone(),
        idempotency_key: request.idempotency_key.clone(),
        results,
        outcome,
        validations,
        rationale_code: request.rationale_code.clone(),
        rationale: request.rationale.into(),
    });
    if let DecisionLedgerRecord::ExecutionReceipt(receipt) = &record {
        validate_receipt_bundle_invariants(receipt, bundle)?;
    }
    stamp_record(&mut record)?;
    validate_record(&record, &loaded.records)?;
    build_preview(
        "record_execution_receipt",
        &loaded.bytes,
        record,
        bundle.project_id.clone(),
    )
}

fn validate_receipt_results(
    bundle: &DecisionBundleRevision,
    results: &[RecordedOperationResult],
) -> Result<(), MachineError> {
    if results.is_empty()
        || results.len() > AUTOMATION_MAX_COLLECTION_ITEMS
        || results.len() != bundle.decisions.len()
    {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "incomplete_receipt_results",
            "receipt must retain exactly one bounded result for every decision leaf",
        ));
    }
    let expected = bundle
        .decisions
        .iter()
        .map(|decision| {
            (
                decision.action_id.as_str(),
                (&decision.decision_witness, &decision.operation_witness),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut seen = BTreeSet::new();
    for result in results {
        validate_identity("result.action_id", &result.action_id)?;
        if !seen.insert(result.action_id.as_str()) {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "duplicate_receipt_result",
                "receipt cannot repeat one action result",
            ));
        }
        let Some((decision_witness, operation_witness)) = expected.get(result.action_id.as_str())
        else {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "unexpected_receipt_result",
                "receipt result does not belong to its decision bundle",
            ));
        };
        if *decision_witness != &result.decision_witness
            || *operation_witness != &result.operation_witness
        {
            return Err(ledger_error(
                ErrorKind::StaleState,
                "receipt_leaf_witness_mismatch",
                "receipt result does not bind the exact decision and operation",
            ));
        }
        if result.result_codes.len() > AUTOMATION_MAX_COLLECTION_ITEMS
            || result.validation_witnesses.len() > AUTOMATION_MAX_COLLECTION_ITEMS
            || result.result_codes.iter().collect::<BTreeSet<_>>().len()
                != result.result_codes.len()
        {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "invalid_receipt_result_bounds",
                "receipt result codes and validation witnesses must be bounded and unique",
            ));
        }
        for code in &result.result_codes {
            validate_identity("result_code", code)?;
        }
        match result.outcome {
            OperationResultOutcome::Applied
            | OperationResultOutcome::AlreadyApplied
            | OperationResultOutcome::Reversed => {
                if result.before_witness.is_none() || result.after_witness.is_none() {
                    return Err(ledger_error(
                        ErrorKind::Conflict,
                        "applied_result_witness_missing",
                        "applied, already-applied, and reversed results require before/after witnesses",
                    ));
                }
            }
            OperationResultOutcome::NoOp => {
                if result.before_witness.is_none() || result.before_witness != result.after_witness
                {
                    return Err(ledger_error(
                        ErrorKind::Conflict,
                        "noop_result_witness_mismatch",
                        "no-op results require identical before and after witnesses",
                    ));
                }
            }
            OperationResultOutcome::Denied
            | OperationResultOutcome::Failed
            | OperationResultOutcome::Recoverable => {
                if result.result_codes.is_empty() {
                    return Err(ledger_error(
                        ErrorKind::Conflict,
                        "result_code_missing",
                        "denied, failed, and recoverable results require stable result codes",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_validations(
    validations: &[RecordedValidationObservation],
    recorded_at: &V6Identity,
) -> Result<(), MachineError> {
    if validations.len() > AUTOMATION_MAX_COLLECTION_ITEMS {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "too_many_validations",
            "receipt validation observations exceed their bound",
        ));
    }
    let mut ids = BTreeSet::new();
    for validation in validations {
        validate_identity("validation_id", &validation.validation_id)?;
        validate_identity("validation_kind", &validation.kind)?;
        validate_identity("validation_source", &validation.source)?;
        validate_time("validation_observed_at", &validation.observed_at)?;
        validate_producer("validation_producer", &validation.producer)?;
        if validation.observed_at > *recorded_at {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "future_validation",
                "receipt validation cannot occur after receipt recording",
            ));
        }
        if validation.codes.len() > AUTOMATION_MAX_COLLECTION_ITEMS {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "too_many_validation_codes",
                "validation codes exceed their bound",
            ));
        }
        if !ids.insert(&validation.validation_id) {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "duplicate_validation",
                "validation identities must be unique",
            ));
        }
    }
    Ok(())
}

fn validate_result_validation_links(
    results: &[RecordedOperationResult],
    validations: &[RecordedValidationObservation],
) -> Result<(), MachineError> {
    let retained = validations
        .iter()
        .map(|validation| &validation.result_witness)
        .collect::<BTreeSet<_>>();
    for result in results {
        if result
            .validation_witnesses
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != result.validation_witnesses.len()
        {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "duplicate_result_validation",
                "one operation result cannot repeat a validation witness",
            ));
        }
        if result
            .validation_witnesses
            .iter()
            .any(|validation| !retained.contains(validation))
        {
            return Err(ledger_error(
                ErrorKind::NotFound,
                "result_validation_missing",
                "operation results may reference only exact retained validation outcomes",
            ));
        }
    }
    Ok(())
}

fn validate_receipt_relation(
    loaded: &LoadedLedger,
    bundle: &DecisionBundleRevision,
    relation: &ReceiptRelation,
    recorded_at: &V6Identity,
) -> Result<(), MachineError> {
    let prior = match relation {
        ReceiptRelation::Initial => return Ok(()),
        ReceiptRelation::RetryOf {
            prior_receipt,
            ordinal,
        } => {
            if *ordinal == 0 {
                return Err(ledger_error(
                    ErrorKind::InvalidInput,
                    "invalid_retry_ordinal",
                    "retry ordinals are one-based",
                ));
            }
            prior_receipt
        }
        ReceiptRelation::CorrectionOf { prior_receipt }
        | ReceiptRelation::Supersedes { prior_receipt }
        | ReceiptRelation::ReversalOf { prior_receipt } => prior_receipt,
    };
    let prior = loaded
        .by_witness(prior)
        .and_then(|record| match record {
            DecisionLedgerRecord::ExecutionReceipt(receipt) => Some(receipt),
            DecisionLedgerRecord::DecisionBundle(_) => None,
        })
        .ok_or_else(|| {
            ledger_error(
                ErrorKind::NotFound,
                "prior_receipt_missing",
                "receipt relation requires an exact prior receipt",
            )
        })?;
    let exact_bundle = DecisionLedgerRecordWitness {
        stable_id: bundle.revision.stable_id.clone(),
        revision_id: bundle.revision.revision_id.clone(),
        content_witness: bundle.revision.content_witness.clone(),
    };
    if prior.project_id != bundle.project_id || prior.decision_bundle != exact_bundle {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "receipt_relation_mismatch",
            "receipt relations cannot cross project or exact decision-bundle revision",
        ));
    }
    if recorded_at <= &prior.revision.recorded_at {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "noncausal_receipt_relation",
            "a related receipt must be recorded after its exact predecessor",
        ));
    }
    if let ReceiptRelation::RetryOf { ordinal, .. } = relation {
        if !matches!(
            prior.outcome,
            AutomationExecutionOutcome::Failed
                | AutomationExecutionOutcome::PartiallyApplied
                | AutomationExecutionOutcome::Recoverable
        ) {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "receipt_not_retryable",
                "only failed, partially applied, or recoverable receipts can be retried",
            ));
        }
        let expected = match &prior.relation {
            ReceiptRelation::RetryOf {
                ordinal: prior_ordinal,
                ..
            } => prior_ordinal.saturating_add(1),
            ReceiptRelation::Initial
            | ReceiptRelation::CorrectionOf { .. }
            | ReceiptRelation::Supersedes { .. }
            | ReceiptRelation::ReversalOf { .. } => 1,
        };
        if *ordinal != expected {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "retry_ordinal_gap",
                "retry relation ordinal must immediately follow its prior attempt",
            ));
        }
    }
    Ok(())
}

fn derive_receipt_outcome(
    relation: &ReceiptRelation,
    results: &[RecordedOperationResult],
) -> Result<AutomationExecutionOutcome, MachineError> {
    if matches!(relation, ReceiptRelation::Supersedes { .. }) {
        return Ok(AutomationExecutionOutcome::Superseded);
    }
    if matches!(relation, ReceiptRelation::ReversalOf { .. }) {
        if results
            .iter()
            .all(|result| result.outcome == OperationResultOutcome::Reversed)
        {
            return Ok(AutomationExecutionOutcome::Reversed);
        }
        return Err(ledger_error(
            ErrorKind::Conflict,
            "incomplete_reversal_results",
            "reversal receipts require every leaf result to be reversed",
        ));
    }
    if results
        .iter()
        .all(|result| result.outcome == OperationResultOutcome::Denied)
    {
        return Ok(AutomationExecutionOutcome::Denied);
    }
    if results
        .iter()
        .all(|result| result.outcome == OperationResultOutcome::NoOp)
    {
        return Ok(AutomationExecutionOutcome::NoOp);
    }
    let applied = results.iter().any(|result| {
        matches!(
            result.outcome,
            OperationResultOutcome::Applied | OperationResultOutcome::AlreadyApplied
        )
    });
    let failed = results
        .iter()
        .any(|result| result.outcome == OperationResultOutcome::Failed);
    let recoverable = results
        .iter()
        .any(|result| result.outcome == OperationResultOutcome::Recoverable);
    let denied = results
        .iter()
        .any(|result| result.outcome == OperationResultOutcome::Denied);
    if applied && !(failed || recoverable || denied) {
        Ok(AutomationExecutionOutcome::Complete)
    } else if applied {
        Ok(AutomationExecutionOutcome::PartiallyApplied)
    } else if recoverable {
        Ok(AutomationExecutionOutcome::Recoverable)
    } else if failed {
        Ok(AutomationExecutionOutcome::Failed)
    } else {
        Err(ledger_error(
            ErrorKind::Conflict,
            "invalid_result_outcome_set",
            "receipt leaf outcomes do not derive a supported aggregate outcome",
        ))
    }
}

fn validate_receipt_applier(
    outcome: AutomationExecutionOutcome,
    applier: Option<&RecordedAttribution>,
) -> Result<(), MachineError> {
    match outcome {
        AutomationExecutionOutcome::Denied if applier.is_some() => Err(ledger_error(
            ErrorKind::Conflict,
            "denied_receipt_has_applier",
            "denied receipts cannot claim an application actor",
        )),
        AutomationExecutionOutcome::NoOp
        | AutomationExecutionOutcome::Complete
        | AutomationExecutionOutcome::Failed
        | AutomationExecutionOutcome::PartiallyApplied
        | AutomationExecutionOutcome::Recoverable
        | AutomationExecutionOutcome::Superseded
        | AutomationExecutionOutcome::Reversed
            if applier.is_none() =>
        {
            Err(ledger_error(
                ErrorKind::Conflict,
                "receipt_applier_missing",
                "every non-denied execution attempt requires an attributed applier",
            ))
        }
        AutomationExecutionOutcome::Denied
        | AutomationExecutionOutcome::NoOp
        | AutomationExecutionOutcome::Complete
        | AutomationExecutionOutcome::Failed
        | AutomationExecutionOutcome::PartiallyApplied
        | AutomationExecutionOutcome::Recoverable
        | AutomationExecutionOutcome::Superseded
        | AutomationExecutionOutcome::Reversed => Ok(()),
    }
}

#[allow(clippy::too_many_lines)]
fn validate_receipt_bundle_invariants(
    receipt: &ExecutionReceiptRevision,
    bundle: &DecisionBundleRevision,
) -> Result<(), MachineError> {
    validate_attribution("receipt.proposer", &receipt.proposer)?;
    if receipt.revision.recorded_at < bundle.revision.recorded_at {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "receipt_precedes_bundle",
            "receipt cannot be recorded before its decision bundle",
        ));
    }
    if receipt.proposer != bundle.proposer
        || receipt.reviewers != bundle.reviews
        || bundle
            .applier
            .as_ref()
            .is_some_and(|expected| receipt.applier.as_ref() != Some(expected))
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "receipt_actor_mismatch",
            "receipt must retain the exact proposal/review roles and any preselected applier",
        ));
    }
    if let Some(applier) = &receipt.applier {
        validate_attribution("receipt.applier", applier)?;
        if applier.occurred_at < bundle.evaluated_at
            || applier.occurred_at > receipt.revision.recorded_at
        {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "invalid_receipt_applier_time",
                "receipt application attribution must follow evaluation and precede recording",
            ));
        }
    }
    validate_identity("receipt.rationale_code", &receipt.rationale_code)?;
    validate_text("receipt.rationale", &receipt.rationale)?;
    for review in &receipt.reviewers {
        validate_actor("receipt.reviewer", &review.review.reviewer)?;
        validate_producer("receipt.review_producer", &review.producer)?;
        validate_time("receipt.reviewed_at", &review.review.reviewed_at)?;
        if review.review.decision_witness != bundle.proposal_witness {
            return Err(ledger_error(
                ErrorKind::StaleState,
                "receipt_review_mismatch",
                "receipt review does not bind the exact bundle proposal",
            ));
        }
    }
    let bundle_denied = bundle.lifecycle == AutomationDecisionLifecycle::Denied
        || bundle
            .decisions
            .first()
            .is_some_and(|decision| decision.handling == AutomationHandling::Blocked);
    if (receipt.outcome == AutomationExecutionOutcome::Denied) != bundle_denied {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "receipt_bundle_lifecycle_mismatch",
            "denied bundles produce denied receipts; executable bundles require approved authority",
        ));
    }
    if !bundle_denied
        && !matches!(
            bundle.lifecycle,
            AutomationDecisionLifecycle::Approved
                | AutomationDecisionLifecycle::Applied
                | AutomationDecisionLifecycle::Failed
                | AutomationDecisionLifecycle::PartiallyApplied
        )
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "bundle_not_executable",
            "non-denied receipts require an approved or previously attempted bundle",
        ));
    }
    validate_receipt_applier(receipt.outcome, receipt.applier.as_ref())?;
    if receipt.outcome == AutomationExecutionOutcome::Denied {
        if receipt.architecture_context_after.is_some() {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "denied_receipt_has_after_context",
                "denied receipts cannot claim a post-application architecture context",
            ));
        }
    } else {
        let after = receipt.architecture_context_after.as_ref().ok_or_else(|| {
            ledger_error(
                ErrorKind::Conflict,
                "receipt_after_context_missing",
                "every non-denied execution attempt requires exact post-attempt context",
            )
        })?;
        if receipt.outcome == AutomationExecutionOutcome::NoOp
            && after != &receipt.architecture_context_before
        {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "noop_context_changed",
                "no-op receipts require identical before and after architecture contexts",
            ));
        }
        let approved = receipt
            .reviewers
            .iter()
            .filter(|review| review.review.decision == AutomationReviewDecision::Approved)
            .collect::<Vec<_>>();
        validate_review_completion(
            bundle
                .decisions
                .first()
                .and_then(|decision| decision.required_review.as_ref()),
            &bundle.proposer,
            &approved,
            receipt.applier.as_ref(),
        )?;
    }
    Ok(())
}

/// Applies an exact preview under a persistent adjacent lock, performs a
/// mutation-free dry run, or returns unchanged success for an exact retry.
///
/// # Errors
///
/// Rejects tampering, revision collisions, stale source/head state, invalid
/// prospective history, bounds overflow, and durable I/O failures.
pub fn apply_decision_ledger_preview(
    path: &Path,
    preview: &DecisionLedgerMutationPreview,
    dry_run: bool,
) -> Result<DecisionLedgerApplyResponse, MachineError> {
    verify_preview(preview)?;
    let _lock = if dry_run {
        None
    } else {
        Some(acquire_store_lock(path)?)
    };
    let loaded = LoadedLedger::read(path)?;
    if let Some(existing) = loaded
        .records
        .iter()
        .find(|record| record.revision().revision_id == preview.record.revision().revision_id)
    {
        if existing == &preview.record {
            return Ok(apply_response(
                "already_applied",
                dry_run,
                preview,
                &loaded.bytes,
                &loaded.bytes,
            ));
        }
        return Err(ledger_error(
            ErrorKind::Conflict,
            "revision_id_collision",
            "ledger revision identity is retained with different content",
        ));
    }
    let actual_source = source_witness(&loaded.bytes);
    if actual_source != preview.source_content_witness {
        return Err(ledger_error(
            ErrorKind::StaleState,
            "stale_source",
            "decision ledger changed after preview",
        )
        .with_detail(
            "expected_source_witness",
            preview.source_content_witness.to_string(),
        )
        .with_detail("actual_source_witness", actual_source.to_string()));
    }
    let mut records = loaded.records;
    records.push(preview.record.clone());
    if records.len() > MAX_DECISION_LEDGER_RECORDS {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "too_many_records",
            "decision ledger record count would exceed its hard bound",
        ));
    }
    validate_history(&records)?;
    let mut bytes = loaded.bytes;
    bytes.extend_from_slice(preview.append_jsonl.as_bytes());
    if bytes.len() > MAX_DECISION_LEDGER_BYTES {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "store_too_large",
            "decision ledger append would exceed its hard byte bound",
        ));
    }
    if !dry_run {
        crate::merge::write_file(path, &bytes)?;
    }
    Ok(apply_response(
        if dry_run { "dry_run" } else { "applied" },
        dry_run,
        preview,
        &bytes[..bytes.len() - preview.append_jsonl.len()],
        &bytes,
    ))
}

fn validate_history(records: &[DecisionLedgerRecord]) -> Result<(), MachineError> {
    let mut revision_ids = BTreeSet::new();
    let mut stable_revisions = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        if !revision_ids.insert(record.revision().revision_id.as_str()) {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "duplicate_revision_id",
                "decision ledger revision identities are globally unique",
            ));
        }
        if !stable_revisions.insert((
            record.revision().stable_id.as_str(),
            record.revision().revision,
        )) {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "duplicate_stable_revision",
                "decision ledger stable identity has a duplicate revision number",
            ));
        }
        validate_record(record, &records[..index])?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_record(
    record: &DecisionLedgerRecord,
    preceding: &[DecisionLedgerRecord],
) -> Result<(), MachineError> {
    if match record {
        DecisionLedgerRecord::DecisionBundle(value) => value.schema_version.as_str(),
        DecisionLedgerRecord::ExecutionReceipt(value) => value.schema_version.as_str(),
    } != DECISION_LEDGER_VERSION
    {
        return Err(ledger_error(
            ErrorKind::Unsupported,
            "unsupported_schema_version",
            "decision ledger record uses an unsupported schema version",
        ));
    }
    let revision = record.revision();
    validate_identity("revision.stable_id", &revision.stable_id)?;
    validate_identity("revision.revision_id", &revision.revision_id)?;
    validate_time("revision.recorded_at", &revision.recorded_at)?;
    validate_actor("revision.recorded_by", &revision.recorded_by)?;
    validate_producer("revision.producer", &revision.producer)?;
    if revision.revision == 0 {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_revision",
            "decision ledger revisions are one-based",
        ));
    }
    let previous = preceding
        .iter()
        .filter(|candidate| candidate.revision().stable_id == revision.stable_id)
        .max_by_key(|candidate| candidate.revision().revision);
    match (revision.revision, previous) {
        (1, None)
            if revision.previous_revision_id.is_none()
                && revision.previous_content_witness.is_none() => {}
        (number, Some(previous))
            if number == previous.revision().revision + 1
                && revision.previous_revision_id.as_ref()
                    == Some(&previous.revision().revision_id)
                && revision.previous_content_witness.as_ref()
                    == Some(&previous.revision().content_witness)
                && revision.recorded_at > previous.revision().recorded_at
                && record.family() == previous.family() => {}
        _ => {
            return Err(ledger_error(
                ErrorKind::StaleState,
                "invalid_revision_chain",
                "ledger revision does not extend the exact immediate predecessor",
            ));
        }
    }
    let expected = record_content_witness(record)?;
    if expected != revision.content_witness {
        return Err(ledger_error(
            ErrorKind::StaleState,
            "record_witness_mismatch",
            "decision ledger record fields do not match their content witness",
        ));
    }
    let encoded = encode_record(record)?;
    if encoded.len() > AUTOMATION_MAX_RECORD_BYTES {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "record_too_large",
            "decision ledger record exceeds the canonical record bound",
        ));
    }
    match record {
        DecisionLedgerRecord::DecisionBundle(bundle) => {
            validate_bundle_record(bundle)?;
        }
        DecisionLedgerRecord::ExecutionReceipt(receipt) => {
            let loaded = LoadedLedger {
                bytes: Vec::new(),
                records: preceding.to_vec(),
            };
            let bundle = loaded
                .by_witness(&receipt.decision_bundle)
                .and_then(|candidate| match candidate {
                    DecisionLedgerRecord::DecisionBundle(bundle) => Some(bundle),
                    DecisionLedgerRecord::ExecutionReceipt(_) => None,
                })
                .ok_or_else(|| {
                    ledger_error(
                        ErrorKind::NotFound,
                        "decision_bundle_missing",
                        "receipt references an absent or wrong-family decision bundle",
                    )
                })?;
            if receipt.project_id != bundle.project_id
                || receipt.profile != bundle.profile
                || receipt.classification_witness != bundle.classification_witness
            {
                return Err(ledger_error(
                    ErrorKind::Conflict,
                    "receipt_bundle_context_mismatch",
                    "receipt project, profile, and classification must match its bundle",
                ));
            }
            validate_receipt_bundle_invariants(receipt, bundle)?;
            validate_receipt_results(bundle, &receipt.results)?;
            validate_receipt_relation(
                &loaded,
                bundle,
                &receipt.relation,
                &receipt.revision.recorded_at,
            )?;
            validate_validations(&receipt.validations, &receipt.revision.recorded_at)?;
            validate_result_validation_links(&receipt.results, &receipt.validations)?;
            if derive_receipt_outcome(&receipt.relation, &receipt.results)? != receipt.outcome {
                return Err(ledger_error(
                    ErrorKind::Conflict,
                    "receipt_outcome_mismatch",
                    "receipt aggregate outcome is not derived from its exact leaf results",
                ));
            }
            validate_receipt_applier(receipt.outcome, receipt.applier.as_ref())?;
            if preceding.iter().any(|candidate| {
                matches!(
                    candidate,
                    DecisionLedgerRecord::ExecutionReceipt(prior)
                        if prior.idempotency_key == receipt.idempotency_key
                )
            }) {
                return Err(ledger_error(
                    ErrorKind::Conflict,
                    "idempotency_key_reused",
                    "idempotency key is already reserved by another immutable receipt",
                ));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_bundle_record(bundle: &DecisionBundleRevision) -> Result<(), MachineError> {
    validate_identity("project_id", &bundle.project_id)?;
    validate_time("evaluated_at", &bundle.evaluated_at)?;
    validate_attribution("proposer", &bundle.proposer)?;
    if bundle.proposer.occurred_at < bundle.evaluated_at
        || bundle.proposer.occurred_at > bundle.revision.recorded_at
    {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_proposer_time",
            "proposal attribution must follow evaluation and precede recording",
        ));
    }
    if let Some(applier) = &bundle.applier {
        validate_attribution("applier", applier)?;
        if applier.occurred_at < bundle.evaluated_at
            || applier.occurred_at > bundle.revision.recorded_at
        {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "invalid_applier_time",
                "application attribution must follow evaluation and precede recording",
            ));
        }
    }
    validate_identity("rationale_code", &bundle.rationale_code)?;
    validate_text("rationale", &bundle.rationale)?;
    if bundle.project_id != bundle.profile.project_id
        || bundle.catalog_witness != bundle.profile.catalog_witness
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "bundle_profile_mismatch",
            "bundle project/catalog do not match exact profile provenance",
        ));
    }
    if bundle.decisions.is_empty() || bundle.decisions.len() > AUTOMATION_MAX_COLLECTION_ITEMS {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_bundle_decision_count",
            "decision bundle must retain a nonempty bounded leaf collection",
        ));
    }
    let mut action_ids = BTreeSet::new();
    let mut decision_witnesses = BTreeSet::new();
    let mut prior_key: Option<(&V6Identity, &ContentWitness)> = None;
    for decision in &bundle.decisions {
        validate_identity("decision.action_id", &decision.action_id)?;
        if decision.action_id != decision.operation.action_id
            || !action_ids.insert(&decision.action_id)
            || !decision_witnesses.insert(&decision.decision_witness)
        {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "invalid_bundle_leaf_identity",
                "bundle leaf/action/decision identities must be exact and unique",
            ));
        }
        if recorded_operation_witness(&decision.operation) != decision.operation_witness
            || recorded_facts_witness(&decision.facts) != decision.facts_witness
            || recorded_decision_witness(decision)? != decision.decision_witness
        {
            return Err(ledger_error(
                ErrorKind::StaleState,
                "bundle_leaf_witness_mismatch",
                "bundle leaf fields do not match their classifier witnesses",
            ));
        }
        let key = (&decision.action_id, &decision.decision_witness);
        if prior_key.is_some_and(|prior| prior >= key) {
            return Err(ledger_error(
                ErrorKind::InvalidInput,
                "noncanonical_leaf_order",
                "decision leaves must be strictly ordered by action and witness",
            ));
        }
        prior_key = Some(key);
    }
    let refs = bundle.decisions.iter().collect::<Vec<_>>();
    validate_homogeneous_recorded_decisions(&refs)?;
    match &bundle.group {
        Some(group) => {
            if group.action_ids
                != bundle
                    .decisions
                    .iter()
                    .map(|decision| decision.action_id.clone())
                    .collect::<Vec<_>>()
                || group.decision_witnesses
                    != bundle
                        .decisions
                        .iter()
                        .map(|decision| decision.decision_witness.clone())
                        .collect::<Vec<_>>()
            {
                return Err(ledger_error(
                    ErrorKind::Conflict,
                    "bundle_group_leaf_mismatch",
                    "bundle group must enumerate every exact retained leaf",
                ));
            }
        }
        None if bundle
            .decisions
            .first()
            .is_some_and(|decision| decision.handling != AutomationHandling::AutomaticAction) =>
        {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "bundle_group_missing",
                "nonautomatic decision bundles require an exact queue group",
            ));
        }
        None => {}
    }
    let expected_proposal = proposal_witness(
        &bundle.project_id,
        &bundle.profile,
        &bundle.evaluated_at,
        &bundle.classification_input_witness,
        &bundle.classification_witness,
        &bundle.catalog_witness,
        &bundle.architecture_context_witness,
        &bundle.proposer,
        bundle.group.as_ref(),
        &bundle.decisions,
        &bundle.rationale_code,
    )?;
    if expected_proposal != bundle.proposal_witness {
        return Err(ledger_error(
            ErrorKind::StaleState,
            "proposal_witness_mismatch",
            "bundle proposal fields do not match the review target witness",
        ));
    }
    validate_reviews(
        &bundle.decisions,
        &bundle.proposer,
        &bundle.reviews,
        bundle.applier.as_ref(),
        bundle.lifecycle,
        &bundle.proposal_witness,
        &bundle.evaluated_at,
        &bundle.revision.recorded_at,
    )
}

fn validate_homogeneous_recorded_decisions(
    decisions: &[&RecordedDecisionLeaf],
) -> Result<(), MachineError> {
    let first = decisions
        .first()
        .expect("recorded decision collection is nonempty");
    for decision in &decisions[1..] {
        if decision.handling != first.handling
            || decision.effective_rule.as_ref().map(|rule| {
                (
                    &rule.policy,
                    &rule.rule_id,
                    rule.handling,
                    &rule.routed_missing_evidence,
                )
            }) != first.effective_rule.as_ref().map(|rule| {
                (
                    &rule.policy,
                    &rule.rule_id,
                    rule.handling,
                    &rule.routed_missing_evidence,
                )
            })
            || decision.delegation != first.delegation
            || decision.required_review != first.required_review
        {
            return Err(ledger_error(
                ErrorKind::Conflict,
                "heterogeneous_decision_bundle",
                "recorded compact bundle contains heterogeneous authority or review controls",
            ));
        }
    }
    if first.handling != AutomationHandling::Blocked
        && (first.effective_rule.is_none() || first.delegation.is_none())
    {
        return Err(ledger_error(
            ErrorKind::Conflict,
            "missing_bundle_authority",
            "non-blocked recorded decisions require exact policy and delegation",
        ));
    }
    Ok(())
}

fn recorded_operation_witness(operation: &AutomationOperation) -> ContentWitness {
    let mut operation = operation.clone();
    operation.scopes.sort_by(|left, right| {
        serde_json::to_vec(left)
            .expect("typed scope always serializes")
            .cmp(&serde_json::to_vec(right).expect("typed scope always serializes"))
    });
    let bytes = serde_json::to_vec(&operation).expect("typed operation always serializes");
    domain_witness(b"elements.automation-risk.operation/1\0", &bytes)
}

fn recorded_facts_witness(facts: &crate::risk_classification::ActionRiskFacts) -> ContentWitness {
    let mut facts = facts.clone();
    facts.impact.affected_element_ids.sort();
    facts.sensitive_boundaries.sort();
    facts.explicit_exception_codes.sort();
    let bytes = serde_json::to_vec(&facts).expect("typed risk facts always serialize");
    domain_witness(b"elements.automation-risk.facts/1\0", &bytes)
}

fn recorded_decision_witness(
    decision: &RecordedDecisionLeaf,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        operation: AutomationOperation,
        operation_witness: &'a ContentWitness,
        action_facts: &'a crate::risk_classification::ActionRiskFacts,
        facts_witness: &'a ContentWitness,
        evidence: &'a [AutomationEvidence],
        risk_preflight_witness: &'a ContentWitness,
        severity: AutomationRiskSeverity,
        risk_codes: &'a [V6Identity],
        facts: &'a [RecordedSupportingFact],
        policy_outcome: crate::policy_catalog::PolicyResolutionOutcome,
        policy_rationale_code: &'a str,
        effective_rule: Option<&'a PolicyResolutionCandidate>,
        delegation: Option<&'a AutomationDelegationWitness>,
        review: Option<&'a RecordedReviewRequirement>,
        handling: AutomationHandling,
        decision_codes: &'a [V6Identity],
    }
    let mut operation = decision.operation.clone();
    operation.scopes.sort_by(|left, right| {
        serde_json::to_vec(left)
            .expect("typed scope always serializes")
            .cmp(&serde_json::to_vec(right).expect("typed scope always serializes"))
    });
    witness(
        b"elements.automation-risk.decision/1\0",
        &Input {
            operation,
            operation_witness: &decision.operation_witness,
            action_facts: &decision.facts,
            facts_witness: &decision.facts_witness,
            evidence: &decision.evidence,
            risk_preflight_witness: &decision.risk_preflight_witness,
            severity: decision.severity,
            risk_codes: &decision.risk_codes,
            facts: &decision.supporting_facts,
            policy_outcome: decision.policy_outcome,
            policy_rationale_code: &decision.policy_rationale_code,
            effective_rule: decision.effective_rule.as_ref(),
            delegation: decision.delegation.as_ref(),
            review: decision.required_review.as_ref(),
            handling: decision.handling,
            decision_codes: &decision.decision_codes,
        },
    )
}

fn stamp_record(record: &mut DecisionLedgerRecord) -> Result<(), MachineError> {
    let content_witness = record_content_witness(record)?;
    match record {
        DecisionLedgerRecord::DecisionBundle(value) => {
            value.revision.content_witness = content_witness;
        }
        DecisionLedgerRecord::ExecutionReceipt(value) => {
            value.revision.content_witness = content_witness;
        }
    }
    Ok(())
}

fn record_content_witness(record: &DecisionLedgerRecord) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(record).map_err(|error| {
        ledger_error(
            ErrorKind::Internal,
            "record_serialization_failed",
            format!("serialize decision ledger record: {error}"),
        )
    })?;
    if let Value::Object(object) = &mut value
        && let Some(Value::Object(revision)) = object.get_mut("revision")
    {
        revision.remove("content_witness");
    }
    witness(b"elements.automation-decision-ledger.record/1\0", &value)
}

fn record_witness(record: &DecisionLedgerRecord) -> DecisionLedgerRecordWitness {
    DecisionLedgerRecordWitness {
        stable_id: record.revision().stable_id.clone(),
        revision_id: record.revision().revision_id.clone(),
        content_witness: record.revision().content_witness.clone(),
    }
}

fn encode_record(record: &DecisionLedgerRecord) -> Result<String, MachineError> {
    serde_json::to_string(&serde_json::to_value(record).map_err(|error| {
        ledger_error(
            ErrorKind::Internal,
            "record_serialization_failed",
            format!("serialize decision ledger record: {error}"),
        )
    })?)
    .map_err(|error| {
        ledger_error(
            ErrorKind::Internal,
            "record_encoding_failed",
            format!("encode decision ledger record: {error}"),
        )
    })
}

fn verify_preview(preview: &DecisionLedgerMutationPreview) -> Result<(), MachineError> {
    if preview.project_id != *preview.record.project_id()
        || preview.primary != record_witness(&preview.record)
        || record_content_witness(&preview.record)? != preview.record.revision().content_witness
        || preview.append_jsonl != format!("{}\n", encode_record(&preview.record)?)
    {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "preview_record_mismatch",
            "decision ledger preview fields or canonical append bytes were altered",
        ));
    }
    let expected = witness(
        b"elements.automation-decision-ledger.preview/1\0",
        &(
            DECISION_LEDGER_VERSION,
            preview.operation,
            &preview.project_id,
            &preview.source_content_witness,
            &preview.primary,
            &preview.record,
            &preview.append_jsonl,
        ),
    )?;
    if expected != preview.proposal_digest {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "preview_digest_mismatch",
            "decision ledger preview digest does not match its exact append",
        ));
    }
    Ok(())
}

fn apply_response(
    status: &'static str,
    dry_run: bool,
    preview: &DecisionLedgerMutationPreview,
    before: &[u8],
    after: &[u8],
) -> DecisionLedgerApplyResponse {
    DecisionLedgerApplyResponse {
        status,
        dry_run,
        record: preview.primary.clone(),
        proposal_digest: preview.proposal_digest.clone(),
        source_content_witness_before: source_witness(before),
        source_content_witness_after: source_witness(after),
        byte_count: after.len(),
    }
}

fn acquire_store_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| {
        ledger_error(
            ErrorKind::Internal,
            "lock_directory_failed",
            format!(
                "create decision ledger directory {}: {error}",
                parent.display()
            ),
        )
    })?;
    let mut name = path
        .file_name()
        .map_or_else(|| OsString::from("automation-decisions"), OsString::from);
    name.push(".lock");
    let lock_path: PathBuf = parent.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| {
            ledger_error(
                ErrorKind::Internal,
                "lock_open_failed",
                format!("open decision ledger lock {}: {error}", lock_path.display()),
            )
        })?;
    file.lock().map_err(|error| {
        ledger_error(
            ErrorKind::Internal,
            "lock_failed",
            format!("lock decision ledger {}: {error}", lock_path.display()),
        )
    })?;
    Ok(file)
}

fn source_witness(bytes: &[u8]) -> ContentWitness {
    domain_witness(b"elements.automation-decision-ledger.source/1\0", bytes)
}

fn domain_witness(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatter produces a valid witness")
}

fn witness(domain: &[u8], value: &impl Serialize) -> Result<ContentWitness, MachineError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        ledger_error(
            ErrorKind::Internal,
            "witness_serialization_failed",
            format!("serialize decision ledger witness input: {error}"),
        )
    })?;
    Ok(domain_witness(domain, &bytes))
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("zero SHA-256 witness is valid")
}

fn ledger_error(kind: ErrorKind, code: &'static str, message: impl Into<String>) -> MachineError {
    MachineError::new(kind, message, false).with_detail("decision_ledger_code", code)
}

/// Queryable ledger record families.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionLedgerFamily {
    DecisionBundle,
    ExecutionReceipt,
}

/// Projection policy. Redaction is a view only and never changes canonical
/// records or their authoritative witnesses.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionLedgerProjection {
    Full,
    Redacted,
}

/// Bounded snapshot query.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionLedgerQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<DecisionLedgerFamily>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_bundle_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outcomes: Vec<AutomationExecutionOutcome>,
    pub projection: DecisionLedgerProjection,
    pub limit: usize,
    pub max_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
}

impl Default for DecisionLedgerQuery {
    fn default() -> Self {
        Self {
            project_id: None,
            family: None,
            stable_id: None,
            decision_bundle_id: None,
            action_id: None,
            outcomes: Vec::new(),
            projection: DecisionLedgerProjection::Redacted,
            limit: DEFAULT_DECISION_LEDGER_PAGE_LIMIT,
            max_bytes: DEFAULT_DECISION_LEDGER_PAGE_BYTES,
            continuation: None,
        }
    }
}

/// Decision handle retained even in redacted projections.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RedactedDecisionHandle {
    pub action_id: V6Identity,
    pub decision_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handling: Option<AutomationHandling>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<AutomationRiskSeverity>,
    pub risk_codes: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_outcome: Option<OperationResultOutcome>,
    pub result_codes: Vec<V6Identity>,
}

/// Structural audit projection that omits correlation-sensitive contents.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RedactedLedgerSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<AutomationDecisionLifecycle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<AutomationExecutionOutcome>,
    pub decisions: Vec<RedactedDecisionHandle>,
    pub policy_witnesses: Vec<AutomationPolicyWitness>,
    pub delegation_witnesses: Vec<AutomationDelegationWitness>,
    pub proposer_kind: elements_schema::AutomationActorKind,
    pub reviewer_count: usize,
    pub applier_present: bool,
    pub same_actor_roles: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<&'static str>,
}

/// One full or redacted query item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DecisionLedgerQueryItem {
    pub sequence: usize,
    pub family: DecisionLedgerFamily,
    pub source_record_witness: DecisionLedgerRecordWitness,
    pub project_id: V6Identity,
    pub recorded_at: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical: Option<DecisionLedgerRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted: Option<RedactedLedgerSummary>,
    pub redacted_fields: Vec<&'static str>,
    pub projection_witness: ContentWitness,
}

/// Deterministic, byte-bounded snapshot page.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DecisionLedgerQueryPage {
    pub source_content_witness: ContentWitness,
    pub query_witness: ContentWitness,
    pub projection: DecisionLedgerProjection,
    pub snapshot_records: usize,
    pub offset: usize,
    pub returned: usize,
    pub total: usize,
    pub returned_bytes: usize,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    pub items: Vec<DecisionLedgerQueryItem>,
}

/// Queries one immutable prefix snapshot. A continuation remains valid after
/// later appends if that exact byte prefix is unchanged.
///
/// # Errors
///
/// Rejects malformed filters, bounds, altered cursors, changed prefixes, and
/// any unpageable result.
pub fn query_decision_ledger(
    path: &Path,
    query: &DecisionLedgerQuery,
) -> Result<DecisionLedgerQueryPage, MachineError> {
    validate_query(query)?;
    let loaded = LoadedLedger::read(path)?;
    let query_witness = query_witness(query)?;
    let cursor = decode_query_cursor(query.continuation.as_deref(), &query_witness)?;
    let (snapshot_bytes, snapshot_records, offset, source_content_witness) =
        if let Some(cursor) = cursor {
            if cursor.snapshot_bytes > loaded.bytes.len()
                || cursor.snapshot_records > loaded.records.len()
            {
                return Err(ledger_error(
                    ErrorKind::StaleState,
                    "stale_query_continuation",
                    "decision ledger is shorter than the cursor snapshot",
                ));
            }
            let prefix = &loaded.bytes[..cursor.snapshot_bytes];
            let actual = source_witness(prefix);
            if actual != cursor.source_content_witness {
                return Err(ledger_error(
                    ErrorKind::StaleState,
                    "stale_query_continuation",
                    "decision ledger snapshot prefix changed",
                ));
            }
            (
                cursor.snapshot_bytes,
                cursor.snapshot_records,
                cursor.offset,
                actual,
            )
        } else {
            (
                loaded.bytes.len(),
                loaded.records.len(),
                0,
                source_witness(&loaded.bytes),
            )
        };
    let matching = loaded.records[..snapshot_records]
        .iter()
        .enumerate()
        .filter(|(_, record)| record_matches(record, query))
        .collect::<Vec<_>>();
    if offset > matching.len() {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "query_continuation_out_of_range",
            "decision ledger cursor is beyond its result set",
        ));
    }
    let mut items = Vec::new();
    let mut returned_bytes = 0_usize;
    for (sequence, record) in matching.iter().skip(offset).take(query.limit) {
        let item = project_record(*sequence, record, query.projection)?;
        let bytes = serde_json::to_vec(&item).map_err(|error| {
            ledger_error(
                ErrorKind::Internal,
                "query_item_serialization_failed",
                format!("serialize decision ledger query item: {error}"),
            )
        })?;
        if returned_bytes.saturating_add(bytes.len()) > query.max_bytes {
            if items.is_empty() {
                return Err(ledger_error(
                    ErrorKind::InvalidInput,
                    "query_budget_too_small",
                    "decision ledger byte budget cannot contain one item",
                )
                .with_detail("required_bytes", bytes.len().to_string()));
            }
            break;
        }
        returned_bytes += bytes.len();
        items.push(item);
    }
    let next = offset + items.len();
    let has_more = next < matching.len();
    Ok(DecisionLedgerQueryPage {
        source_content_witness: source_content_witness.clone(),
        query_witness: query_witness.clone(),
        projection: query.projection,
        snapshot_records,
        offset,
        returned: items.len(),
        total: matching.len(),
        returned_bytes,
        has_more,
        continuation: has_more.then(|| {
            encode_query_cursor(
                &source_content_witness,
                snapshot_bytes,
                snapshot_records,
                &query_witness,
                next,
            )
        }),
        items,
    })
}

/// Shows one exact immutable record through the requested projection.
///
/// # Errors
///
/// Returns `NotFound` if the exact witness is not retained.
pub fn show_decision_ledger_record(
    path: &Path,
    witness: &DecisionLedgerRecordWitness,
    projection: DecisionLedgerProjection,
) -> Result<DecisionLedgerQueryItem, MachineError> {
    let loaded = LoadedLedger::read(path)?;
    let (sequence, record) = loaded
        .records
        .iter()
        .enumerate()
        .find(|(_, record)| record_witness(record) == *witness)
        .ok_or_else(|| {
            ledger_error(
                ErrorKind::NotFound,
                "record_missing",
                "exact decision ledger record is not retained",
            )
        })?;
    project_record(sequence, record, projection)
}

fn validate_query(query: &DecisionLedgerQuery) -> Result<(), MachineError> {
    if query.limit == 0 || query.limit > MAX_DECISION_LEDGER_PAGE_LIMIT {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_query_limit",
            format!("decision ledger query limit must be 1..={MAX_DECISION_LEDGER_PAGE_LIMIT}"),
        ));
    }
    if query.max_bytes == 0 || query.max_bytes > MAX_DECISION_LEDGER_PAGE_BYTES {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_query_byte_budget",
            format!("decision ledger byte budget must be 1..={MAX_DECISION_LEDGER_PAGE_BYTES}"),
        ));
    }
    for (field, value) in [
        ("project_id", query.project_id.as_ref()),
        ("stable_id", query.stable_id.as_ref()),
        ("decision_bundle_id", query.decision_bundle_id.as_ref()),
        ("action_id", query.action_id.as_ref()),
    ] {
        if let Some(value) = value {
            validate_identity(field, value)?;
        }
    }
    if query.outcomes.len() > AUTOMATION_MAX_COLLECTION_ITEMS
        || query
            .outcomes
            .iter()
            .map(|outcome| format!("{outcome:?}"))
            .collect::<BTreeSet<_>>()
            .len()
            != query.outcomes.len()
    {
        return Err(ledger_error(
            ErrorKind::InvalidInput,
            "invalid_query_outcomes",
            "query outcomes must be bounded and unique",
        ));
    }
    Ok(())
}

fn record_matches(record: &DecisionLedgerRecord, query: &DecisionLedgerQuery) -> bool {
    if query
        .project_id
        .as_ref()
        .is_some_and(|project| record.project_id() != project)
        || query
            .stable_id
            .as_ref()
            .is_some_and(|stable_id| &record.revision().stable_id != stable_id)
        || query.family.is_some_and(|family| {
            family
                != match record {
                    DecisionLedgerRecord::DecisionBundle(_) => DecisionLedgerFamily::DecisionBundle,
                    DecisionLedgerRecord::ExecutionReceipt(_) => {
                        DecisionLedgerFamily::ExecutionReceipt
                    }
                }
        })
    {
        return false;
    }
    match record {
        DecisionLedgerRecord::DecisionBundle(bundle) => {
            query
                .decision_bundle_id
                .as_ref()
                .is_none_or(|id| id == &bundle.revision.stable_id)
                && query.action_id.as_ref().is_none_or(|id| {
                    bundle
                        .decisions
                        .iter()
                        .any(|decision| &decision.action_id == id)
                })
                && query.outcomes.is_empty()
        }
        DecisionLedgerRecord::ExecutionReceipt(receipt) => {
            query
                .decision_bundle_id
                .as_ref()
                .is_none_or(|id| id == &receipt.decision_bundle.stable_id)
                && query
                    .action_id
                    .as_ref()
                    .is_none_or(|id| receipt.results.iter().any(|result| &result.action_id == id))
                && (query.outcomes.is_empty() || query.outcomes.contains(&receipt.outcome))
        }
    }
}

fn project_record(
    sequence: usize,
    record: &DecisionLedgerRecord,
    projection: DecisionLedgerProjection,
) -> Result<DecisionLedgerQueryItem, MachineError> {
    let family = match record {
        DecisionLedgerRecord::DecisionBundle(_) => DecisionLedgerFamily::DecisionBundle,
        DecisionLedgerRecord::ExecutionReceipt(_) => DecisionLedgerFamily::ExecutionReceipt,
    };
    let (canonical, redacted, redacted_fields) = match projection {
        DecisionLedgerProjection::Full => (Some(record.clone()), None, Vec::new()),
        DecisionLedgerProjection::Redacted => (
            None,
            Some(redacted_summary(record)),
            vec![
                "actor_ids",
                "actor_display_names",
                "producer_model_ids",
                "producer_session_ids",
                "evidence_ids",
                "evidence_sources",
                "scope_identities",
                "rationale",
                "review_rationale",
            ],
        ),
    };
    let source_record_witness = record_witness(record);
    let projection_witness = witness(
        b"elements.automation-decision-ledger.projection/1\0",
        &(
            DECISION_LEDGER_VERSION,
            sequence,
            projection,
            &source_record_witness,
            &canonical,
            &redacted,
            &redacted_fields,
        ),
    )?;
    Ok(DecisionLedgerQueryItem {
        sequence,
        family,
        source_record_witness,
        project_id: record.project_id().clone(),
        recorded_at: record.revision().recorded_at.clone(),
        canonical,
        redacted,
        redacted_fields,
        projection_witness,
    })
}

fn redacted_summary(record: &DecisionLedgerRecord) -> RedactedLedgerSummary {
    match record {
        DecisionLedgerRecord::DecisionBundle(bundle) => {
            let policy_witnesses = bundle
                .decisions
                .iter()
                .filter_map(|decision| {
                    decision
                        .effective_rule
                        .as_ref()
                        .map(|rule| rule.policy.clone())
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let delegation_witnesses = bundle
                .decisions
                .iter()
                .filter_map(|decision| decision.delegation.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            RedactedLedgerSummary {
                lifecycle: Some(bundle.lifecycle),
                outcome: None,
                decisions: bundle
                    .decisions
                    .iter()
                    .map(|decision| RedactedDecisionHandle {
                        action_id: decision.action_id.clone(),
                        decision_witness: decision.decision_witness.clone(),
                        handling: Some(decision.handling),
                        severity: Some(decision.severity),
                        risk_codes: decision.risk_codes.clone(),
                        result_outcome: None,
                        result_codes: Vec::new(),
                    })
                    .collect(),
                policy_witnesses,
                delegation_witnesses,
                proposer_kind: bundle.proposer.actor.kind,
                reviewer_count: bundle.reviews.len(),
                applier_present: bundle.applier.is_some(),
                same_actor_roles: same_actor_roles(
                    &bundle.proposer,
                    &bundle.reviews,
                    bundle.applier.as_ref(),
                ),
                relation: None,
            }
        }
        DecisionLedgerRecord::ExecutionReceipt(receipt) => {
            let relation = match receipt.relation {
                ReceiptRelation::Initial => "initial",
                ReceiptRelation::RetryOf { .. } => "retry_of",
                ReceiptRelation::CorrectionOf { .. } => "correction_of",
                ReceiptRelation::Supersedes { .. } => "supersedes",
                ReceiptRelation::ReversalOf { .. } => "reversal_of",
            };
            RedactedLedgerSummary {
                lifecycle: None,
                outcome: Some(receipt.outcome),
                decisions: receipt
                    .results
                    .iter()
                    .map(|result| RedactedDecisionHandle {
                        action_id: result.action_id.clone(),
                        decision_witness: result.decision_witness.clone(),
                        handling: None,
                        severity: None,
                        risk_codes: Vec::new(),
                        result_outcome: Some(result.outcome),
                        result_codes: result.result_codes.clone(),
                    })
                    .collect(),
                policy_witnesses: Vec::new(),
                delegation_witnesses: Vec::new(),
                proposer_kind: receipt.proposer.actor.kind,
                reviewer_count: receipt.reviewers.len(),
                applier_present: receipt.applier.is_some(),
                same_actor_roles: same_actor_roles(
                    &receipt.proposer,
                    &receipt.reviewers,
                    receipt.applier.as_ref(),
                ),
                relation: Some(relation),
            }
        }
    }
}

fn same_actor_roles(
    proposer: &RecordedAttribution,
    reviews: &[RecordedReview],
    applier: Option<&RecordedAttribution>,
) -> bool {
    reviews
        .iter()
        .any(|review| review.review.reviewer.actor_id == proposer.actor.actor_id)
        || applier.is_some_and(|applier| applier.actor.actor_id == proposer.actor.actor_id)
        || applier.is_some_and(|applier| {
            reviews
                .iter()
                .any(|review| review.review.reviewer.actor_id == applier.actor.actor_id)
        })
}

#[derive(Clone)]
struct QueryCursor {
    source_content_witness: ContentWitness,
    snapshot_bytes: usize,
    snapshot_records: usize,
    offset: usize,
}

fn query_witness(query: &DecisionLedgerQuery) -> Result<ContentWitness, MachineError> {
    witness(
        b"elements.automation-decision-ledger.query/1\0",
        &(
            DECISION_LEDGER_VERSION,
            &query.project_id,
            query.family,
            &query.stable_id,
            &query.decision_bundle_id,
            &query.action_id,
            &query.outcomes,
            query.projection,
            query.limit,
            query.max_bytes,
        ),
    )
}

fn encode_query_cursor(
    source_content_witness: &ContentWitness,
    snapshot_bytes: usize,
    snapshot_records: usize,
    query_witness: &ContentWitness,
    offset: usize,
) -> String {
    format!(
        "dlq1.{}.{}.{}.{}.{}",
        source_content_witness
            .as_str()
            .trim_start_matches("sha256:"),
        snapshot_bytes,
        snapshot_records,
        query_witness.as_str().trim_start_matches("sha256:"),
        offset
    )
}

fn decode_query_cursor(
    cursor: Option<&str>,
    expected_query: &ContentWitness,
) -> Result<Option<QueryCursor>, MachineError> {
    let Some(cursor) = cursor else {
        return Ok(None);
    };
    let parts = cursor.split('.').collect::<Vec<_>>();
    if parts.len() != 6
        || parts[0] != "dlq1"
        || parts[4] != expected_query.as_str().trim_start_matches("sha256:")
    {
        return Err(ledger_error(
            ErrorKind::StaleState,
            "stale_query_continuation",
            "decision ledger cursor does not match filters, projection, or bounds",
        ));
    }
    let source_content_witness =
        ContentWitness::new(format!("sha256:{}", parts[1])).map_err(|_| {
            ledger_error(
                ErrorKind::InvalidInput,
                "invalid_query_continuation",
                "decision ledger cursor source witness is malformed",
            )
        })?;
    let parse = |index: usize| {
        parts[index].parse::<usize>().map_err(|_| {
            ledger_error(
                ErrorKind::InvalidInput,
                "invalid_query_continuation",
                "decision ledger cursor numeric field is malformed",
            )
        })
    };
    Ok(Some(QueryCursor {
        source_content_witness,
        snapshot_bytes: parse(2)?,
        snapshot_records: parse(3)?,
        offset: parse(5)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        AutomationActionClass, AutomationActorKind, AutomationEvidenceFreshness,
        AutomationRelationshipVocabularyAuthority, AutomationScope,
    };
    use tempfile::TempDir;

    use crate::{
        delegation_validation::DelegatedRole,
        policy_catalog::AutomationPolicyCatalog,
        profile_selection::{resolve_effective_profile, target_for_profile},
        risk_classification::{
            ActionRiskFacts, ActionRiskInput, DelegationAssessment, ImpactFacts,
            RiskClassificationRequest, classify,
        },
    };

    const EVALUATED_AT: &str = "2026-07-29T00:00:00Z";

    fn id(value: impl Into<String>) -> V6Identity {
        V6Identity::new(value).expect("test identity must be valid")
    }

    fn content(value: &str) -> ContentWitness {
        domain_witness(
            b"elements.automation-decision-ledger.test/1\0",
            value.as_bytes(),
        )
    }

    fn actor(value: &str) -> AutomationActor {
        AutomationActor {
            actor_id: id(value),
            kind: AutomationActorKind::Agent,
            display_name: Some(format!("secret display {value}")),
        }
    }

    fn producer() -> AutomationProducer {
        AutomationProducer {
            tool_id: id("tool:decision-ledger-test"),
            tool_version: id("version:1"),
            model_id: Some(id("model:secret")),
            session_id: Some(id("session:secret")),
        }
    }

    fn attribution(value: &str, occurred_at: &str) -> RecordedAttribution {
        RecordedAttribution {
            actor: actor(value),
            producer: producer(),
            occurred_at: id(occurred_at),
        }
    }

    fn mutation(value: &str, recorded_at: &str) -> DecisionLedgerMutation {
        DecisionLedgerMutation {
            stable_id: id(format!("stable:{value}")),
            revision_id: id(format!("revision:{value}:1")),
            expected_current: None,
            recorded_at: id(recorded_at),
            recorded_by: actor("actor:recorder"),
            producer: producer(),
        }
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
            evidence_id: id(format!("evidence:secret:{index}")),
            kind,
            source: id("source:secret"),
            content_witness: content(&format!("evidence:{index}")),
            observed_at: id(EVALUATED_AT),
            freshness: AutomationEvidenceFreshness::Current,
        })
        .collect()
    }

    fn blocked_classification() -> RiskClassification {
        let project_id = id("project:decision-ledger-test");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let target = target_for_profile(&catalog, AutomationProfile::Solo).unwrap();
        let selection = resolve_effective_profile(
            Path::new("unused-selection-store"),
            &catalog,
            &project_id,
            Some(&target),
            &id(EVALUATED_AT),
        )
        .unwrap();
        let evidence = evidence();
        let action_id = id("action:blocked");
        let operation = AutomationOperation {
            action_id: action_id.clone(),
            action_class: AutomationActionClass::ArchitectureMutation,
            scopes: vec![AutomationScope::Project {
                project_id: project_id.clone(),
            }],
            payload_witness: content("payload:secret"),
            before_witness: Some(content("before")),
            after_witness: Some(content("after")),
        };
        let facts = ActionRiskFacts {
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
                affected_element_ids: vec![id("element:secret")],
                affected_count: 1,
                status: FactStatus::Current,
                content_witness: content("impact"),
            },
            reversal: ReversalSupport::Available,
            explicit_exception_codes: Vec::new(),
        };
        let action = ActionRiskInput {
            operation,
            facts,
            evidence_ids: evidence
                .iter()
                .map(|item| item.evidence_id.clone())
                .collect(),
            delegated_role: DelegatedRole::Proposer,
            delegation: DelegationAssessment::Rejected {
                failure: DelegationFailure::Missing,
            },
        };
        classify(
            &catalog,
            &RiskClassificationRequest {
                project_id: &project_id,
                evaluated_at: &id(EVALUATED_AT),
                effective_selection: &selection,
                selection_store_path: Path::new("unused-selection-store"),
                invocation_override: Some(&target),
                delegation_lifetime_seconds: 60,
                evidence: &evidence,
                actions: &[action],
            },
        )
        .unwrap()
    }

    fn denied_bundle_preview(
        path: &Path,
        classification: &RiskClassification,
        value: &str,
    ) -> DecisionLedgerMutationPreview {
        let group = list_queue_groups(classification, &QueuePageRequest::default())
            .unwrap()
            .items
            .into_iter()
            .next()
            .expect("blocked action has a queue group");
        let actions = list_queue_actions(
            classification,
            &group.group_id,
            &QueuePageRequest::default(),
        )
        .unwrap()
        .items
        .into_iter()
        .map(|decision| decision.action_id)
        .collect::<Vec<_>>();
        preview_decision_bundle(
            path,
            &DecisionBundlePreviewRequest {
                classification,
                action_ids: &actions,
                queue_group_id: Some(&group.group_id),
                architecture_context_witness: &content("architecture:before"),
                mutation: &mutation(value, "2026-07-29T00:00:02Z"),
                proposer: &attribution("actor:secret-proposer", "2026-07-29T00:00:01Z"),
                reviews: &[],
                applier: None,
                lifecycle: AutomationDecisionLifecycle::Denied,
                rationale_code: &id("rationale:blocked"),
                rationale: "secret rationale",
            },
        )
        .unwrap()
    }

    fn denied_result(bundle: &DecisionBundleRevision) -> RecordedOperationResult {
        let decision = &bundle.decisions[0];
        RecordedOperationResult {
            action_id: decision.action_id.clone(),
            decision_witness: decision.decision_witness.clone(),
            operation_witness: decision.operation_witness.clone(),
            outcome: OperationResultOutcome::Denied,
            before_witness: None,
            after_witness: None,
            result_codes: vec![id("result:policy-denied")],
            validation_witnesses: Vec::new(),
        }
    }

    fn denied_receipt_preview(
        path: &Path,
        bundle_preview: &DecisionLedgerMutationPreview,
        value: &str,
        relation: &ReceiptRelation,
    ) -> Result<DecisionLedgerMutationPreview, MachineError> {
        let DecisionLedgerRecord::DecisionBundle(bundle) = &bundle_preview.record else {
            panic!("fixture is a bundle");
        };
        let recorded_at = if matches!(relation, ReceiptRelation::Initial) {
            "2026-07-29T00:00:04Z"
        } else {
            "2026-07-29T00:00:05Z"
        };
        preview_execution_receipt(
            path,
            &ExecutionReceiptPreviewRequest {
                decision_bundle: &bundle_preview.primary,
                mutation: &mutation(value, recorded_at),
                proposer: &bundle.proposer,
                reviewers: &bundle.reviews,
                applier: None,
                relation,
                idempotency_key: &content(&format!("idempotency:{value}")),
                results: &[denied_result(bundle)],
                validations: &[],
                architecture_context_before: &content("architecture:before"),
                architecture_context_after: None,
                rationale_code: &id("rationale:receipt"),
                rationale: "secret receipt rationale",
            },
        )
    }

    fn executable_bundle_preview(
        path: &Path,
        classification: &RiskClassification,
    ) -> (DecisionLedgerMutationPreview, RecordedAttribution) {
        let mut preview = denied_bundle_preview(path, classification, "executable-bundle");
        let applier = attribution("actor:authorized-applier", "2026-07-29T00:00:03Z");
        let DecisionLedgerRecord::DecisionBundle(bundle) = &mut preview.record else {
            panic!("fixture is a bundle");
        };
        bundle.lifecycle = AutomationDecisionLifecycle::Approved;
        bundle.group = None;
        bundle.applier = None;
        let mut second = bundle.decisions[0].clone();
        for decision in [&mut bundle.decisions[0], &mut second] {
            decision.handling = AutomationHandling::AutomaticAction;
            let effective = decision
                .effective_rule
                .as_mut()
                .expect("missing delegation still retains a policy winner");
            effective.handling = AutomationHandling::AutomaticAction;
            effective.rule.handling = AutomationHandling::AutomaticAction;
            decision.delegation = Some(AutomationDelegationWitness {
                delegation_id: id("delegation:test"),
                revision_id: id("delegation:test:1"),
                assertion_witness: content("delegation-assertion"),
                content_witness: content("delegation"),
            });
            decision.required_review = Some(RecordedReviewRequirement {
                authorized_proposer: bundle.proposer.actor.clone(),
                authorized_applier: Some(applier.actor.clone()),
                same_actor_approval_allowed: false,
                same_actor_application_allowed: false,
                policy_review_mode: AutomationReviewMode::None,
                policy_quorum: 0,
                delegation_review_mode: AutomationReviewMode::None,
                delegation_quorum: 0,
                review_timing: AutomationReviewTiming::None,
                role_separation: AutomationRoleSeparation::None,
                completion_required_before_apply: false,
                completion_required_after_apply: false,
            });
        }
        second.action_id = id("action:second");
        second.operation.action_id = second.action_id.clone();
        second.operation.payload_witness = content("payload:second");
        second.operation_witness = recorded_operation_witness(&second.operation);
        second.decision_witness = recorded_decision_witness(&second).unwrap();
        bundle.decisions[0].decision_witness =
            recorded_decision_witness(&bundle.decisions[0]).unwrap();
        bundle.decisions.push(second);
        bundle.decisions.sort_by(|left, right| {
            left.action_id
                .cmp(&right.action_id)
                .then_with(|| left.decision_witness.cmp(&right.decision_witness))
        });
        bundle.proposal_witness = proposal_witness(
            &bundle.project_id,
            &bundle.profile,
            &bundle.evaluated_at,
            &bundle.classification_input_witness,
            &bundle.classification_witness,
            &bundle.catalog_witness,
            &bundle.architecture_context_witness,
            &bundle.proposer,
            None,
            &bundle.decisions,
            &bundle.rationale_code,
        )
        .unwrap();
        stamp_record(&mut preview.record).unwrap();
        validate_record(&preview.record, &[]).unwrap();
        let source = fs::read(path).unwrap_or_default();
        (
            build_preview(
                "record_decision_bundle",
                &source,
                preview.record,
                classification.project_id.clone(),
            )
            .unwrap(),
            applier,
        )
    }

    fn operation_results(
        bundle: &DecisionBundleRevision,
        outcomes: &[OperationResultOutcome],
        validation_witness: &ContentWitness,
    ) -> Vec<RecordedOperationResult> {
        bundle
            .decisions
            .iter()
            .zip(outcomes)
            .map(|(decision, outcome)| RecordedOperationResult {
                action_id: decision.action_id.clone(),
                decision_witness: decision.decision_witness.clone(),
                operation_witness: decision.operation_witness.clone(),
                outcome: *outcome,
                before_witness: match outcome {
                    OperationResultOutcome::Applied
                    | OperationResultOutcome::AlreadyApplied
                    | OperationResultOutcome::NoOp
                    | OperationResultOutcome::Reversed => {
                        Some(content(&format!("operation-before:{}", decision.action_id)))
                    }
                    OperationResultOutcome::Denied
                    | OperationResultOutcome::Failed
                    | OperationResultOutcome::Recoverable => None,
                },
                after_witness: match outcome {
                    OperationResultOutcome::Applied | OperationResultOutcome::AlreadyApplied => {
                        Some(content(&format!("operation-after:{}", decision.action_id)))
                    }
                    OperationResultOutcome::NoOp => {
                        Some(content(&format!("operation-before:{}", decision.action_id)))
                    }
                    OperationResultOutcome::Reversed => Some(content(&format!(
                        "operation-reversed:{}",
                        decision.action_id
                    ))),
                    OperationResultOutcome::Denied
                    | OperationResultOutcome::Failed
                    | OperationResultOutcome::Recoverable => None,
                },
                result_codes: match outcome {
                    OperationResultOutcome::Denied
                    | OperationResultOutcome::Failed
                    | OperationResultOutcome::Recoverable => {
                        vec![id(format!("result:{outcome:?}").to_lowercase())]
                    }
                    OperationResultOutcome::NoOp
                    | OperationResultOutcome::Applied
                    | OperationResultOutcome::AlreadyApplied
                    | OperationResultOutcome::Reversed => Vec::new(),
                },
                validation_witnesses: vec![validation_witness.clone()],
            })
            .collect()
    }

    fn executable_receipt_preview(
        path: &Path,
        bundle_preview: &DecisionLedgerMutationPreview,
        applier: &RecordedAttribution,
        value: &str,
        recorded_at: &str,
        relation: &ReceiptRelation,
        outcomes: &[OperationResultOutcome],
    ) -> DecisionLedgerMutationPreview {
        let DecisionLedgerRecord::DecisionBundle(bundle) = &bundle_preview.record else {
            panic!("fixture is a bundle");
        };
        let validation_witness = content(&format!("validation-result:{value}"));
        let validation = RecordedValidationObservation {
            validation_id: id(format!("validation:{value}")),
            kind: id("validation:architecture"),
            source: id("source:elements"),
            observed_at: id(recorded_at),
            producer: producer(),
            outcome: RecordedValidationOutcome::Passed,
            input_witness: content(&format!("validation-input:{value}")),
            result_witness: validation_witness.clone(),
            codes: Vec::new(),
        };
        let architecture_context_before = content(&format!("architecture-before:{value}"));
        let architecture_context_after = if outcomes
            .iter()
            .all(|outcome| *outcome == OperationResultOutcome::NoOp)
        {
            architecture_context_before.clone()
        } else {
            content(&format!("architecture-after:{value}"))
        };
        preview_execution_receipt(
            path,
            &ExecutionReceiptPreviewRequest {
                decision_bundle: &bundle_preview.primary,
                mutation: &mutation(value, recorded_at),
                proposer: &bundle.proposer,
                reviewers: &bundle.reviews,
                applier: Some(applier),
                relation,
                idempotency_key: &content(&format!("idempotency:{value}")),
                results: &operation_results(bundle, outcomes, &validation_witness),
                validations: &[validation],
                architecture_context_before: &architecture_context_before,
                architecture_context_after: Some(&architecture_context_after),
                rationale_code: &id("rationale:execution"),
                rationale: "exact execution rationale",
            },
        )
        .unwrap()
    }

    #[test]
    fn denied_bundle_and_receipt_are_exact_idempotent_append_only_records() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("ledger.jsonl");
        let classification = blocked_classification();
        let bundle = denied_bundle_preview(&path, &classification, "bundle");
        let dry_run = apply_decision_ledger_preview(&path, &bundle, true).unwrap();
        assert_eq!(dry_run.status, "dry_run");
        assert!(!path.exists());

        let applied = apply_decision_ledger_preview(&path, &bundle, false).unwrap();
        assert_eq!(applied.status, "applied");
        let retry = apply_decision_ledger_preview(&path, &bundle, false).unwrap();
        assert_eq!(retry.status, "already_applied");

        let receipt =
            denied_receipt_preview(&path, &bundle, "receipt", &ReceiptRelation::Initial).unwrap();
        apply_decision_ledger_preview(&path, &receipt, false).unwrap();
        let records = load(&path).unwrap();
        assert_eq!(records.len(), 2);
        let DecisionLedgerRecord::ExecutionReceipt(receipt) = &records[1] else {
            panic!("second record is a receipt");
        };
        assert_eq!(receipt.outcome, AutomationExecutionOutcome::Denied);
        assert!(receipt.applier.is_none());
        assert_eq!(receipt.decision_bundle, bundle.primary);
        assert_eq!(receipt.results.len(), 1);
    }

    #[test]
    fn stale_previews_and_malformed_history_fail_without_overwriting_bytes() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("ledger.jsonl");
        let classification = blocked_classification();
        let first = denied_bundle_preview(&path, &classification, "first");
        let competing = denied_bundle_preview(&path, &classification, "competing");
        apply_decision_ledger_preview(&path, &first, false).unwrap();
        let retained = fs::read(&path).unwrap();
        assert!(apply_decision_ledger_preview(&path, &competing, false).is_err());
        assert_eq!(fs::read(&path).unwrap(), retained);

        let truncated = temp.path().join("truncated.jsonl");
        let mut bytes = retained.clone();
        bytes.pop();
        fs::write(&truncated, &bytes).unwrap();
        assert!(load(&truncated).is_err());
        assert_eq!(fs::read(&truncated).unwrap(), bytes);

        let malformed = temp.path().join("malformed.jsonl");
        fs::write(&malformed, b"{}\n").unwrap();
        assert!(load(&malformed).is_err());
        assert_eq!(fs::read(&malformed).unwrap(), b"{}\n");
    }

    #[test]
    fn redacted_snapshot_queries_are_structural_bounded_and_append_stable() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("ledger.jsonl");
        let classification = blocked_classification();
        let bundle = denied_bundle_preview(&path, &classification, "bundle");
        apply_decision_ledger_preview(&path, &bundle, false).unwrap();
        let receipt =
            denied_receipt_preview(&path, &bundle, "receipt", &ReceiptRelation::Initial).unwrap();
        apply_decision_ledger_preview(&path, &receipt, false).unwrap();

        let query = DecisionLedgerQuery {
            limit: 1,
            ..DecisionLedgerQuery::default()
        };
        let first = query_decision_ledger(&path, &query).unwrap();
        assert_eq!(first.returned, 1);
        assert!(first.has_more);
        let serialized = serde_json::to_string(&first).unwrap();
        assert!(!serialized.contains("secret"));
        let handle = &first.items[0].redacted.as_ref().unwrap().decisions[0];
        assert!(handle.handling.is_some());
        assert!(handle.result_outcome.is_none());

        let correction = denied_receipt_preview(
            &path,
            &bundle,
            "correction",
            &ReceiptRelation::CorrectionOf {
                prior_receipt: receipt.primary.clone(),
            },
        )
        .unwrap();
        apply_decision_ledger_preview(&path, &correction, false).unwrap();

        let resumed = query_decision_ledger(
            &path,
            &DecisionLedgerQuery {
                continuation: first.continuation.clone(),
                ..query.clone()
            },
        )
        .unwrap();
        assert_eq!(resumed.snapshot_records, 2);
        assert_eq!(resumed.total, 2);
        assert_eq!(resumed.returned, 1);
        let receipt_handle = &resumed.items[0].redacted.as_ref().unwrap().decisions[0];
        assert!(receipt_handle.handling.is_none());
        assert_eq!(
            receipt_handle.result_outcome,
            Some(OperationResultOutcome::Denied)
        );

        assert!(
            query_decision_ledger(
                &path,
                &DecisionLedgerQuery {
                    projection: DecisionLedgerProjection::Full,
                    continuation: first.continuation,
                    ..query
                },
            )
            .is_err()
        );
        let full =
            show_decision_ledger_record(&path, &bundle.primary, DecisionLedgerProjection::Full)
                .unwrap();
        assert!(
            serde_json::to_string(&full)
                .unwrap()
                .contains("secret rationale")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn execution_attempt_amendment_and_reversal_chain_survives_reload() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("ledger.jsonl");
        let classification = blocked_classification();
        let (bundle, applier) = executable_bundle_preview(&path, &classification);
        apply_decision_ledger_preview(&path, &bundle, false).unwrap();

        let failed = executable_receipt_preview(
            &path,
            &bundle,
            &applier,
            "failed",
            "2026-07-29T00:00:04Z",
            &ReceiptRelation::Initial,
            &[
                OperationResultOutcome::Failed,
                OperationResultOutcome::Failed,
            ],
        );
        apply_decision_ledger_preview(&path, &failed, false).unwrap();
        let loaded_after_failure = LoadedLedger::read(&path).unwrap();
        let DecisionLedgerRecord::DecisionBundle(retained_bundle) =
            &loaded_after_failure.records[0]
        else {
            panic!("first record is a bundle");
        };
        assert!(
            validate_receipt_relation(
                &loaded_after_failure,
                retained_bundle,
                &ReceiptRelation::RetryOf {
                    prior_receipt: failed.primary.clone(),
                    ordinal: 1,
                },
                &id("2026-07-29T00:00:03Z"),
            )
            .is_err()
        );
        let mut other_bundle_revision = retained_bundle.clone();
        other_bundle_revision.revision.revision_id = id("revision:other-bundle:2");
        other_bundle_revision.revision.content_witness = content("other-bundle-revision");
        assert!(
            validate_receipt_relation(
                &loaded_after_failure,
                &other_bundle_revision,
                &ReceiptRelation::RetryOf {
                    prior_receipt: failed.primary.clone(),
                    ordinal: 1,
                },
                &id("2026-07-29T00:00:05Z"),
            )
            .is_err()
        );
        let partial = executable_receipt_preview(
            &path,
            &bundle,
            &applier,
            "partial",
            "2026-07-29T00:00:05Z",
            &ReceiptRelation::RetryOf {
                prior_receipt: failed.primary.clone(),
                ordinal: 1,
            },
            &[
                OperationResultOutcome::Applied,
                OperationResultOutcome::Failed,
            ],
        );
        apply_decision_ledger_preview(&path, &partial, false).unwrap();
        let correction = executable_receipt_preview(
            &path,
            &bundle,
            &applier,
            "correction",
            "2026-07-29T00:00:06Z",
            &ReceiptRelation::CorrectionOf {
                prior_receipt: partial.primary.clone(),
            },
            &[OperationResultOutcome::NoOp, OperationResultOutcome::NoOp],
        );
        apply_decision_ledger_preview(&path, &correction, false).unwrap();
        let superseded = executable_receipt_preview(
            &path,
            &bundle,
            &applier,
            "superseded",
            "2026-07-29T00:00:07Z",
            &ReceiptRelation::Supersedes {
                prior_receipt: correction.primary.clone(),
            },
            &[OperationResultOutcome::NoOp, OperationResultOutcome::NoOp],
        );
        apply_decision_ledger_preview(&path, &superseded, false).unwrap();
        let reversed = executable_receipt_preview(
            &path,
            &bundle,
            &applier,
            "reversed",
            "2026-07-29T00:00:08Z",
            &ReceiptRelation::ReversalOf {
                prior_receipt: superseded.primary.clone(),
            },
            &[
                OperationResultOutcome::Reversed,
                OperationResultOutcome::Reversed,
            ],
        );
        apply_decision_ledger_preview(&path, &reversed, false).unwrap();

        let records = load(&path).unwrap();
        assert_eq!(records.len(), 6);
        let outcomes = records
            .iter()
            .filter_map(|record| match record {
                DecisionLedgerRecord::DecisionBundle(_) => None,
                DecisionLedgerRecord::ExecutionReceipt(receipt) => Some(receipt.outcome),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            outcomes,
            [
                AutomationExecutionOutcome::Failed,
                AutomationExecutionOutcome::PartiallyApplied,
                AutomationExecutionOutcome::NoOp,
                AutomationExecutionOutcome::Superseded,
                AutomationExecutionOutcome::Reversed,
            ]
        );
        assert!(records.iter().skip(1).all(|record| {
            matches!(
                record,
                DecisionLedgerRecord::ExecutionReceipt(receipt)
                    if receipt.applier.as_ref() == Some(&applier)
                        && receipt.architecture_context_after.is_some()
                        && !receipt.validations.is_empty()
            )
        }));

        let mut rewritten = records.clone();
        let DecisionLedgerRecord::ExecutionReceipt(receipt) = &mut rewritten[1] else {
            panic!("second record is a receipt");
        };
        receipt.proposer = attribution("actor:unauthorized", "2026-07-29T00:00:01Z");
        stamp_record(&mut rewritten[1]).unwrap();
        let rewritten_path = temp.path().join("rewritten.jsonl");
        let mut bytes = String::new();
        for record in &rewritten {
            bytes.push_str(&encode_record(record).unwrap());
            bytes.push('\n');
        }
        fs::write(&rewritten_path, bytes).unwrap();
        assert!(load(&rewritten_path).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn outcomes_relations_validation_links_and_role_controls_fail_closed() {
        let leaf = |outcome: OperationResultOutcome,
                    before: Option<&str>,
                    after: Option<&str>,
                    code: Option<&str>| RecordedOperationResult {
            action_id: id("action:test"),
            decision_witness: content("decision"),
            operation_witness: content("operation"),
            outcome,
            before_witness: before.map(content),
            after_witness: after.map(content),
            result_codes: code.into_iter().map(id).collect(),
            validation_witnesses: Vec::new(),
        };
        assert_eq!(
            derive_receipt_outcome(
                &ReceiptRelation::Initial,
                &[leaf(
                    OperationResultOutcome::NoOp,
                    Some("same"),
                    Some("same"),
                    None
                )]
            )
            .unwrap(),
            AutomationExecutionOutcome::NoOp
        );
        assert_eq!(
            derive_receipt_outcome(
                &ReceiptRelation::Initial,
                &[leaf(
                    OperationResultOutcome::Applied,
                    Some("before"),
                    Some("after"),
                    None
                )]
            )
            .unwrap(),
            AutomationExecutionOutcome::Complete
        );
        assert_eq!(
            derive_receipt_outcome(
                &ReceiptRelation::Initial,
                &[
                    leaf(
                        OperationResultOutcome::Applied,
                        Some("before"),
                        Some("after"),
                        None
                    ),
                    leaf(
                        OperationResultOutcome::Recoverable,
                        None,
                        None,
                        Some("result:retry")
                    )
                ]
            )
            .unwrap(),
            AutomationExecutionOutcome::PartiallyApplied
        );
        assert_eq!(
            derive_receipt_outcome(
                &ReceiptRelation::Initial,
                &[leaf(
                    OperationResultOutcome::Recoverable,
                    None,
                    None,
                    Some("result:retry")
                )]
            )
            .unwrap(),
            AutomationExecutionOutcome::Recoverable
        );
        assert_eq!(
            derive_receipt_outcome(
                &ReceiptRelation::Initial,
                &[leaf(
                    OperationResultOutcome::Failed,
                    None,
                    None,
                    Some("result:failed")
                )]
            )
            .unwrap(),
            AutomationExecutionOutcome::Failed
        );
        let prior = DecisionLedgerRecordWitness {
            stable_id: id("stable:prior"),
            revision_id: id("revision:prior"),
            content_witness: content("prior"),
        };
        assert_eq!(
            derive_receipt_outcome(
                &ReceiptRelation::Supersedes {
                    prior_receipt: prior.clone()
                },
                &[leaf(
                    OperationResultOutcome::NoOp,
                    Some("same"),
                    Some("same"),
                    None
                )]
            )
            .unwrap(),
            AutomationExecutionOutcome::Superseded
        );
        assert_eq!(
            derive_receipt_outcome(
                &ReceiptRelation::ReversalOf {
                    prior_receipt: prior
                },
                &[leaf(
                    OperationResultOutcome::Reversed,
                    Some("after"),
                    Some("before"),
                    None
                )]
            )
            .unwrap(),
            AutomationExecutionOutcome::Reversed
        );

        let validation = RecordedValidationObservation {
            validation_id: id("validation:one"),
            kind: id("validation:test"),
            source: id("source:test"),
            observed_at: id("2026-07-29T00:00:01Z"),
            producer: producer(),
            outcome: RecordedValidationOutcome::Passed,
            input_witness: content("validation-input"),
            result_witness: content("validation-result"),
            codes: Vec::new(),
        };
        let mut unbound = leaf(
            OperationResultOutcome::NoOp,
            Some("same"),
            Some("same"),
            None,
        );
        unbound.validation_witnesses = vec![content("missing-validation")];
        assert!(validate_result_validation_links(&[unbound], &[validation]).is_err());

        let same_actor = attribution("actor:same", "2026-07-29T00:00:01Z");
        let review = RecordedReview {
            review: AutomationReview {
                review_id: id("review:same"),
                reviewer: same_actor.actor.clone(),
                decision: AutomationReviewDecision::Approved,
                reviewed_at: id("2026-07-29T00:00:01Z"),
                rationale: "review rationale".into(),
                decision_witness: content("proposal"),
            },
            producer: producer(),
        };
        assert!(same_actor_roles(
            &same_actor,
            std::slice::from_ref(&review),
            None
        ));
        let same_actor_requirement = RecordedReviewRequirement {
            authorized_proposer: same_actor.actor.clone(),
            authorized_applier: None,
            same_actor_approval_allowed: true,
            same_actor_application_allowed: false,
            policy_review_mode: AutomationReviewMode::SameActor,
            policy_quorum: 1,
            delegation_review_mode: AutomationReviewMode::None,
            delegation_quorum: 0,
            review_timing: AutomationReviewTiming::BeforeApply,
            role_separation: AutomationRoleSeparation::None,
            completion_required_before_apply: true,
            completion_required_after_apply: false,
        };
        assert!(
            validate_review_completion(
                Some(&same_actor_requirement),
                &same_actor,
                &[&review],
                None
            )
            .is_ok()
        );
        let mut self_approval_forbidden = same_actor_requirement.clone();
        self_approval_forbidden.same_actor_approval_allowed = false;
        assert!(
            validate_review_completion(
                Some(&self_approval_forbidden),
                &same_actor,
                &[&review],
                None
            )
            .is_err()
        );
        let mut self_application = same_actor_requirement.clone();
        self_application.authorized_applier = Some(same_actor.actor.clone());
        assert!(
            validate_review_completion(
                Some(&self_application),
                &same_actor,
                &[&review],
                Some(&same_actor)
            )
            .is_err()
        );
        self_application.same_actor_application_allowed = true;
        assert!(
            validate_review_completion(
                Some(&self_application),
                &same_actor,
                &[&review],
                Some(&same_actor)
            )
            .is_ok()
        );
        let mut late_review = review.clone();
        late_review.review.reviewed_at = id("2026-07-29T00:00:02Z");
        assert!(
            validate_review_completion(
                Some(&self_application),
                &same_actor,
                &[&late_review],
                Some(&same_actor)
            )
            .is_err()
        );
        let mut after_apply = self_application.clone();
        after_apply.review_timing = AutomationReviewTiming::AfterApply;
        after_apply.completion_required_before_apply = false;
        after_apply.completion_required_after_apply = true;
        let mut later_applier = same_actor.clone();
        later_applier.occurred_at = id("2026-07-29T00:00:02Z");
        assert!(
            validate_review_completion(
                Some(&after_apply),
                &same_actor,
                &[&review],
                Some(&later_applier)
            )
            .is_err()
        );
        let mut split = after_apply;
        split.review_timing = AutomationReviewTiming::BeforeAndAfter;
        split.completion_required_before_apply = true;
        assert!(
            validate_review_completion(Some(&split), &same_actor, &[&review], Some(&later_applier))
                .is_err()
        );
        let mut wrong_actor_after = review.clone();
        wrong_actor_after.review.review_id = id("review:wrong-after");
        wrong_actor_after.review.reviewer = actor("actor:other-reviewer");
        wrong_actor_after.review.reviewed_at = id("2026-07-29T00:00:03Z");
        assert!(
            validate_review_completion(
                Some(&split),
                &same_actor,
                &[&review, &wrong_actor_after],
                Some(&later_applier)
            )
            .is_err()
        );
        let mut same_actor_after = review.clone();
        same_actor_after.review.review_id = id("review:same-after");
        same_actor_after.review.reviewed_at = id("2026-07-29T00:00:03Z");
        assert!(
            validate_review_completion(
                Some(&split),
                &same_actor,
                &[&review, &same_actor_after],
                Some(&later_applier)
            )
            .is_ok()
        );
        let mut separated = same_actor_requirement;
        separated.role_separation = AutomationRoleSeparation::ReviewerDistinctFromProposer;
        assert!(
            validate_review_completion(Some(&separated), &same_actor, &[&review], None).is_err()
        );
    }

    #[test]
    fn schema_rejects_cross_domain_status_fields_and_retrying_denial() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("ledger.jsonl");
        let classification = blocked_classification();
        let bundle = denied_bundle_preview(&path, &classification, "bundle");
        let mut value = serde_json::to_value(&bundle.record).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("goal_fulfillment".into(), Value::String("complete".into()));
        assert!(serde_json::from_value::<DecisionLedgerRecord>(value).is_err());

        apply_decision_ledger_preview(&path, &bundle, false).unwrap();
        let receipt =
            denied_receipt_preview(&path, &bundle, "receipt", &ReceiptRelation::Initial).unwrap();
        apply_decision_ledger_preview(&path, &receipt, false).unwrap();
        assert!(
            denied_receipt_preview(
                &path,
                &bundle,
                "retry",
                &ReceiptRelation::RetryOf {
                    prior_receipt: receipt.primary,
                    ordinal: 1,
                },
            )
            .is_err()
        );
    }
}
