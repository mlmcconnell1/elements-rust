//! Minimal contracts for reviewing exact Elements architecture mutations.
//!
//! These records intentionally model one accountable actor and one exact
//! planned-architecture mutation. They do not represent organizational
//! profiles, delegated authority, quorums, generalized risk, or execution.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::{ContentWitness, PlannedArchitectureAssertion, V6Identity};

/// Version of the complete, content-addressed architecture mutation plan.
pub const ARCHITECTURE_MUTATION_PLAN_SCHEMA_VERSION: &str =
    "elements.architecture_mutation_plan/1.0";
/// Version of the additive bounded atomic assertion-acceptance plan.
pub const ARCHITECTURE_BATCH_ACCEPTANCE_PLAN_SCHEMA_VERSION: &str =
    "elements.architecture_batch_acceptance_plan/1.0";
/// Maximum number of assertions reviewed in one atomic decision.
pub const ARCHITECTURE_BATCH_ACCEPTANCE_MAX_ITEMS: usize = 256;
/// Version of append-only architecture plan, decision, and application records.
pub const ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION: &str =
    "elements.architecture_decision_ledger/1.0";
/// Maximum encoded size of one complete reviewable mutation plan.
pub const ARCHITECTURE_MUTATION_PLAN_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum encoded size of one append-only decision-ledger record.
pub const ARCHITECTURE_DECISION_RECORD_MAX_BYTES: usize = ARCHITECTURE_MUTATION_PLAN_MAX_BYTES;
/// Maximum UTF-8 byte length of an attributable decision reason.
pub const ARCHITECTURE_DECISION_REASON_MAX_BYTES: usize = 4096;

/// Reports whether text is a canonical whole-second UTC timestamp.
///
/// This intentionally accepts only `YYYY-MM-DDTHH:MM:SSZ`, keeping lexical
/// ordering identical to chronological ordering within the supported range.
#[must_use]
pub fn is_canonical_whole_second_utc_timestamp(value: &str) -> bool {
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

/// The only data authority governed by the minimal architecture gate.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureMutationScope {
    PlannedArchitectureAssertions,
}

/// Canonical retained-assertion mutation represented by an exact plan.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureMutationOperation {
    Propose,
    Revise,
    Accept,
    Defer,
    Reject,
    Withdraw,
    NotApplicable,
    Replace,
    Supersede,
}

impl ArchitectureMutationOperation {
    /// Returns the canonical operation spelling used by the assertion workflow.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Propose => "propose",
            Self::Revise => "revise",
            Self::Accept => "accept",
            Self::Defer => "defer",
            Self::Reject => "reject",
            Self::Withdraw => "withdraw",
            Self::NotApplicable => "not_applicable",
            Self::Replace => "replace",
            Self::Supersede => "supersede",
        }
    }
}

impl TryFrom<&str> for ArchitectureMutationOperation {
    type Error = ArchitectureDecisionSchemaError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "propose" => Ok(Self::Propose),
            "revise" => Ok(Self::Revise),
            "accept" => Ok(Self::Accept),
            "defer" => Ok(Self::Defer),
            "reject" => Ok(Self::Reject),
            "withdraw" => Ok(Self::Withdraw),
            "not_applicable" => Ok(Self::NotApplicable),
            "replace" => Ok(Self::Replace),
            "supersede" => Ok(Self::Supersede),
            _ => Err(ArchitectureDecisionSchemaError::new(format!(
                "unsupported planned-architecture operation {value:?}"
            ))),
        }
    }
}

/// Complete bounded plan submitted for review and later exact application.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureMutationPlan {
    pub schema_version: String,
    pub scope: ArchitectureMutationScope,
    pub operation: ArchitectureMutationOperation,
    pub assertion_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<ContentWitness>,
    pub source_content_witness: ContentWitness,
    pub plan_digest: ContentWitness,
    pub record: PlannedArchitectureAssertion,
    /// Exact canonical JSONL bytes applied by the retained assertion workflow.
    pub append_jsonl: String,
}

/// One complete item in a bounded atomic acceptance plan.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureBatchAcceptancePlanItem {
    pub assertion_id: V6Identity,
    pub previous_revision_id: V6Identity,
    pub previous_content_witness: ContentWitness,
    pub record: PlannedArchitectureAssertion,
    pub append_jsonl: String,
    /// Complete validation warnings for this item; never truncated.
    pub warnings: Vec<String>,
}

/// One digest-addressed decision over a complete, canonically ordered item set.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureBatchAcceptancePlan {
    pub schema_version: String,
    pub scope: ArchitectureMutationScope,
    pub operation: ArchitectureMutationOperation,
    pub source_content_witness: ContentWitness,
    pub plan_digest: ContentWitness,
    pub items: Vec<ArchitectureBatchAcceptancePlanItem>,
}

impl ArchitectureBatchAcceptancePlan {
    /// Validates completeness, canonical ordering, identities, and public bounds.
    ///
    /// # Errors
    /// Rejects foreign schemas, invalid bounds or ordering, incomplete items,
    /// noncanonical append payloads, and plans beyond the encoded byte limit.
    pub fn validate(&self) -> Result<(), ArchitectureDecisionSchemaError> {
        if self.schema_version != ARCHITECTURE_BATCH_ACCEPTANCE_PLAN_SCHEMA_VERSION
            || self.scope != ArchitectureMutationScope::PlannedArchitectureAssertions
            || self.operation != ArchitectureMutationOperation::Accept
        {
            return Err(ArchitectureDecisionSchemaError::new(
                "unsupported architecture batch acceptance plan",
            ));
        }
        if self.items.is_empty() || self.items.len() > ARCHITECTURE_BATCH_ACCEPTANCE_MAX_ITEMS {
            return Err(ArchitectureDecisionSchemaError::new(format!(
                "architecture batch acceptance plan must contain 1..={ARCHITECTURE_BATCH_ACCEPTANCE_MAX_ITEMS} items"
            )));
        }
        let mut previous: Option<&str> = None;
        for item in &self.items {
            if previous.is_some_and(|value| value >= item.assertion_id.as_str()) {
                return Err(ArchitectureDecisionSchemaError::new(
                    "architecture batch items must have unique ascending assertion identities",
                ));
            }
            previous = Some(item.assertion_id.as_str());
            if item.record.assertion_id != item.assertion_id
                || !item.append_jsonl.ends_with('\n')
                || item.append_jsonl.lines().count() != 1
            {
                return Err(ArchitectureDecisionSchemaError::new(
                    "architecture batch item identity or append payload is invalid",
                ));
            }
        }
        let encoded = serde_json::to_vec(self).map_err(|error| {
            ArchitectureDecisionSchemaError::new(format!("serialize batch plan: {error}"))
        })?;
        if encoded.len() > ARCHITECTURE_MUTATION_PLAN_MAX_BYTES {
            return Err(ArchitectureDecisionSchemaError::new(format!(
                "architecture batch acceptance plan exceeds {ARCHITECTURE_MUTATION_PLAN_MAX_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

impl ArchitectureMutationPlan {
    /// Validates the fixed scope, complete mutation identity, and encoded bound.
    ///
    /// # Errors
    /// Rejects a foreign schema, inconsistent record identity, malformed JSONL,
    /// or a plan larger than the public deterministic bound.
    pub fn validate(&self) -> Result<(), ArchitectureDecisionSchemaError> {
        if self.schema_version != ARCHITECTURE_MUTATION_PLAN_SCHEMA_VERSION {
            return Err(ArchitectureDecisionSchemaError::new(
                "unsupported architecture mutation plan schema",
            ));
        }
        if self.assertion_id.as_str() != self.record.assertion_id.as_str() {
            return Err(ArchitectureDecisionSchemaError::new(
                "plan assertion identity does not match its retained record",
            ));
        }
        if !self.append_jsonl.ends_with('\n') || self.append_jsonl.lines().count() != 1 {
            return Err(ArchitectureDecisionSchemaError::new(
                "plan append payload must be exactly one canonical JSONL record",
            ));
        }
        let encoded = serde_json::to_vec(self).map_err(|error| {
            ArchitectureDecisionSchemaError::new(format!(
                "serialize architecture mutation plan: {error}"
            ))
        })?;
        if encoded.len() > ARCHITECTURE_MUTATION_PLAN_MAX_BYTES {
            return Err(ArchitectureDecisionSchemaError::new(format!(
                "architecture mutation plan exceeds {ARCHITECTURE_MUTATION_PLAN_MAX_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

/// Attributable review outcome for one exact architecture plan.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureDecisionDisposition {
    Accept,
    Reject,
    Defer,
}

/// One immutable append-only review decision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureDecisionRecord {
    pub schema_version: String,
    pub decision: ArchitectureDecisionDisposition,
    pub actor: V6Identity,
    pub reason: String,
    pub decided_at: V6Identity,
    pub plan_digest: ContentWitness,
    pub source_content_witness: ContentWitness,
    pub record_witness: ContentWitness,
}

/// Whether a receipt was written immediately or reconstructed after the exact
/// mutation had already committed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureApplicationOutcome {
    Applied,
    RecoveredReceipt,
}

/// Immutable evidence that one accepted plan consumed one exact approval.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureApplicationReceipt {
    pub schema_version: String,
    pub decision_witness: ContentWitness,
    pub actor: V6Identity,
    pub applied_at: V6Identity,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub assertion_id: V6Identity,
    pub revision_id: V6Identity,
    pub revision_content_witness: ContentWitness,
    pub outcome: ArchitectureApplicationOutcome,
    pub record_witness: ContentWitness,
}

/// Per-assertion audit identity retained by an atomic batch receipt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureBatchApplicationReceiptItem {
    pub assertion_id: V6Identity,
    pub previous_revision_id: V6Identity,
    pub previous_content_witness: ContentWitness,
    pub revision_id: V6Identity,
    pub revision_content_witness: ContentWitness,
}

/// Immutable evidence for one complete atomic batch application.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureBatchApplicationReceipt {
    pub schema_version: String,
    pub decision_witness: ContentWitness,
    pub actor: V6Identity,
    pub applied_at: V6Identity,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub items: Vec<ArchitectureBatchApplicationReceiptItem>,
    pub outcome: ArchitectureApplicationOutcome,
    pub record_witness: ContentWitness,
}

/// Supported append-only architecture gate ledger records.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
pub enum ArchitectureDecisionLedgerRecord {
    ArchitectureMutationPlan(Box<ArchitectureMutationPlan>),
    ArchitectureBatchAcceptancePlan(Box<ArchitectureBatchAcceptancePlan>),
    ArchitectureDecision(ArchitectureDecisionRecord),
    ArchitectureApplicationReceipt(ArchitectureApplicationReceipt),
    ArchitectureBatchApplicationReceipt(ArchitectureBatchApplicationReceipt),
}

/// Validation failure for the minimal architecture decision schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchitectureDecisionSchemaError {
    message: String,
}

impl ArchitectureDecisionSchemaError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ArchitectureDecisionSchemaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ArchitectureDecisionSchemaError {}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn ledger_contract_is_strict_and_round_trips_all_solo_decisions() {
        for decision in [
            ArchitectureDecisionDisposition::Accept,
            ArchitectureDecisionDisposition::Reject,
            ArchitectureDecisionDisposition::Defer,
        ] {
            let value = json!({
                "record_type": "architecture_decision",
                "schema_version": ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION,
                "decision": decision,
                "actor": "user:local",
                "reason": "reviewed the complete plan",
                "decided_at": "2026-07-29T17:00:00Z",
                "plan_digest": format!("sha256:{}", "1".repeat(64)),
                "source_content_witness": format!("sha256:{}", "2".repeat(64)),
                "record_witness": format!("sha256:{}", "3".repeat(64))
            });
            let decoded: ArchitectureDecisionLedgerRecord =
                serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(decoded).unwrap(), value);
        }
    }

    #[test]
    fn ledger_contract_retains_complete_digest_addressable_plans() {
        let value = json!({
            "record_type": "architecture_mutation_plan",
            "schema_version": ARCHITECTURE_MUTATION_PLAN_SCHEMA_VERSION,
            "scope": "planned_architecture_assertions",
            "operation": "propose",
            "assertion_id": "assertion:api",
            "source_content_witness": format!("sha256:{}", "1".repeat(64)),
            "plan_digest": format!("sha256:{}", "2".repeat(64)),
            "record": {
                "schema_version": "elements.intent/4.0",
                "record_type": "planned_architecture_assertion",
                "assertion_id": "assertion:api",
                "id": "assertion-revision:api:1",
                "revision": 1,
                "content_witness": format!("sha256:{}", "3".repeat(64)),
                "project_id": "project:test",
                "applicability": {
                    "project_id": "project:test",
                    "semantic_plane": "semantic"
                },
                "lifecycle": "proposed",
                "rationale": "review exact API placement",
                "target": {
                    "kind": "node",
                    "name": "API",
                    "element_kind": "semantic/package",
                    "direct_realization": "required"
                },
                "provenance": {
                    "kind": "declared",
                    "actor": "user:local"
                },
                "recorded_at": "2026-07-30T04:00:00Z"
            },
            "append_jsonl": "{\"record_type\":\"planned_architecture_assertion\"}\n"
        });
        let decoded: ArchitectureDecisionLedgerRecord =
            serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    }

    #[test]
    fn operation_spellings_are_closed_to_the_elements_allowlist() {
        assert_eq!(
            ArchitectureMutationOperation::try_from("not_applicable")
                .unwrap()
                .as_str(),
            "not_applicable"
        );
        assert!(ArchitectureMutationOperation::try_from("write_source").is_err());
    }

    #[test]
    fn architecture_timestamps_are_real_whole_second_utc_values() {
        for valid in [
            "2024-02-29T23:59:59Z",
            "2026-07-28T00:00:00Z",
            "2000-02-29T12:34:56Z",
        ] {
            assert!(is_canonical_whole_second_utc_timestamp(valid), "{valid}");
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
            assert!(
                !is_canonical_whole_second_utc_timestamp(invalid),
                "{invalid}"
            );
        }
    }
}
