//! Wire contracts for a reviewed atomic intent-set transaction.
//!
//! The transaction is deliberately limited to one native v6 authority stream.
//! A plan carries both the exact bytes to append and a complete effect manifest
//! so a reviewer can see every assertion and correspondence revision consumed
//! by the compare-and-set application.

use serde::{Deserialize, Serialize};

use crate::{ContentWitness, V6Identity};

pub const INTENT_SET_TRANSACTION_PLAN_SCHEMA_VERSION: &str =
    "elements.intent_set_transaction_plan/2.0";
pub const INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION: &str =
    "elements.intent_set_transaction_ledger/2.0";
pub const INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS: usize = 1024;
pub const INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS: usize = 2048;
pub const INTENT_SET_TRANSACTION_MAX_AFFECTED_REVISIONS: usize =
    INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS
        + INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS;
pub const INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES: usize = 8 * 1024 * 1024;
pub const INTENT_SET_TRANSACTION_MAX_ENCODED_APPEND_BYTES: usize = 8 * 1024 * 1024;
pub const INTENT_SET_TRANSACTION_MAX_DECISION_REASON_BYTES: usize = 4096;
pub const INTENT_SET_TRANSACTION_MAX_LEDGER_RECORD_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentSetTransactionOperation {
    AddRoot,
    Replace,
    /// Accept a complete proposed as-built baseline through the same reviewed
    /// compare-and-set authority transition as other intent-set mutations.
    Bootstrap,
    /// Accept an as-built refinement that appends only uncovered assertions.
    AsBuiltAddition,
}

/// Complete canonical operation set used by cross-planner conformance checks.
pub const INTENT_SET_TRANSACTION_OPERATIONS: [IntentSetTransactionOperation; 4] = [
    IntentSetTransactionOperation::AddRoot,
    IntentSetTransactionOperation::Replace,
    IntentSetTransactionOperation::Bootstrap,
    IntentSetTransactionOperation::AsBuiltAddition,
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentSetEffectOperation {
    /// Append the first revision for a new stable identity.
    AppendNew,
    /// Append the next immutable revision for an existing stable identity.
    AppendRevision,
    /// Attach immutable as-built provenance to an already retained assertion
    /// revision. This does not append a v6 authority record.
    AttachBasis,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSetAssertionEffect {
    pub operation: IntentSetEffectOperation,
    pub assertion_id: V6Identity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<V6Identity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<ContentWitness>,
    pub revision_id: V6Identity,
    pub revision_content_witness: ContentWitness,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSetCorrespondenceEffect {
    pub operation: IntentSetEffectOperation,
    pub correspondence_id: V6Identity,
    pub planned_assertion_id: V6Identity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<V6Identity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<ContentWitness>,
    pub revision_id: V6Identity,
    pub revision_content_witness: ContentWitness,
}

/// Complete, digest-addressed intent-set mutation awaiting review.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSetTransactionPlan {
    pub schema_version: String,
    pub operation: IntentSetTransactionOperation,
    pub source_content_witness: ContentWitness,
    /// Exact source witness for the separate v7.2 basis authority. Present
    /// only for atomic as-built operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis_source_content_witness: Option<ContentWitness>,
    pub plan_digest: ContentWitness,
    pub assertion_effects: Vec<IntentSetAssertionEffect>,
    pub correspondence_effects: Vec<IntentSetCorrespondenceEffect>,
    pub affected_revision_ids: Vec<V6Identity>,
    /// Exact canonical JSONL bytes used for the single authority transition.
    pub append_jsonl: String,
    /// Exact canonical v7.2 basis bytes appended with an as-built transition.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub basis_append_jsonl: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentSetDecisionDisposition {
    Accept,
    Reject,
    Defer,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSetTransactionDecision {
    pub schema_version: String,
    pub decision: IntentSetDecisionDisposition,
    pub actor: V6Identity,
    pub reason: String,
    pub decided_at: V6Identity,
    pub plan_digest: ContentWitness,
    pub source_content_witness: ContentWitness,
    pub record_witness: ContentWitness,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentSetApplicationOutcome {
    Applied,
    RecoveredReceipt,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSetTransactionReceipt {
    pub schema_version: String,
    pub decision_witness: ContentWitness,
    pub actor: V6Identity,
    pub applied_at: V6Identity,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub assertion_revision_ids: Vec<V6Identity>,
    pub correspondence_revision_ids: Vec<V6Identity>,
    pub affected_revision_ids: Vec<V6Identity>,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
    pub outcome: IntentSetApplicationOutcome,
    pub record_witness: ContentWitness,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
pub enum IntentSetTransactionLedgerRecord {
    Plan(Box<IntentSetTransactionPlan>),
    Decision(IntentSetTransactionDecision),
    Receipt(IntentSetTransactionReceipt),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_storage_effect_vocabulary_is_explicit_and_rejects_v1_domain_aliases() {
        assert_eq!(
            INTENT_SET_TRANSACTION_PLAN_SCHEMA_VERSION,
            "elements.intent_set_transaction_plan/2.0"
        );
        assert_eq!(
            INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION,
            "elements.intent_set_transaction_ledger/2.0"
        );
        assert_eq!(
            [
                IntentSetEffectOperation::AppendNew,
                IntentSetEffectOperation::AppendRevision,
                IntentSetEffectOperation::AttachBasis,
            ]
            .map(|operation| serde_json::to_string(&operation).unwrap()),
            ["\"append_new\"", "\"append_revision\"", "\"attach_basis\""]
        );
        for legacy in ["append", "replace", "retire", "supersede", "clear"] {
            assert!(
                serde_json::from_str::<IntentSetEffectOperation>(&format!("\"{legacy}\"")).is_err(),
                "legacy v1 effect {legacy} must not be an implicit alias"
            );
        }
    }
}
