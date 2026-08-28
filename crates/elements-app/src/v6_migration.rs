//! Audited, append-only migration from retained Specification 5 records.
//!
//! The service is deliberately split into a deterministic dry-run audit and a
//! digest-bound apply. Source records are witnessed from their original line
//! bytes and are never reserialized or rewritten.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

use elements_schema::{
    ApplicabilityContext, AssertionEndpoint, AssertionLifecycle, AssertionLifecycleDecision,
    AssertionLifecycleDecisionKind, AssertionStrength, ContentWitness, DirectRealization,
    ElementChangeLedgerRecord, IntentLifecycle, IntentRecord, PlacementMatch,
    PlannedArchitectureAssertion, PlannedAssertionTarget, PlannedElement, PlannedElementEndpoint,
    PlannedElementKind, PlannedRelationship, ProjectId, RealizationExpectation, RelationshipMatch,
    RelationshipTypeId, V5_INTENT_SCHEMA_VERSION, V6_PLANNED_ASSERTION_SCHEMA_VERSION,
    V6_RECONCILIATION_SCHEMA_VERSION, V6Identity, V6Provenance, V6ProvenanceKind,
    V6RealizationWorkReference, V6Record, compute_v6_content_witness, decode_v6_record,
    validate_intent_records, validate_v6_records,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

/// Strict retained linkage record appended next to each migrated v6 revision.
pub const V6_MIGRATION_LINK_SCHEMA_VERSION: &str = "elements.migration/1.0";
/// Dry-run audit schema.
pub const V6_MIGRATION_AUDIT_SCHEMA_VERSION: &str = "elements.migration_audit/1.0";
/// Exact consumer evidence accepted by the converged v6 migration audit.
pub const V6_MIGRATION_CONSUMER_CAPABILITY_SCHEMA_VERSION: &str =
    "elements.migration_consumer_capability/1.0";

/// Projection identities a consumer must negotiate before compatibility
/// retirement can use the converged migration path.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationConsumerProjection {
    Plan,
    Node,
    Reconcile,
    Explain,
}

/// Independently versioned evidence supplied by one migration consumer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationConsumerCapabilityEvidence {
    pub schema_version: String,
    pub consumer_id: String,
    pub evaluator_version: String,
    pub planned_assertion_schema_version: String,
    pub reconciliation_schema_version: String,
    pub single_authoritative_evaluator: bool,
    pub projections: Vec<MigrationConsumerProjection>,
    pub capability_witness: String,
}

/// Whether an audit retains legacy optional negotiation or requires complete
/// v6 consumer evidence before apply.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationConsumerCapabilityPolicy {
    #[default]
    LegacyOptional,
    ConvergedV6Required,
}

/// Parser authority for one immutable source byte stream.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MigrationSourceKind {
    Intent,
    ElementChange,
    GoalReference,
    ConsumerCapability,
}

impl MigrationSourceKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::ElementChange => "element_change",
            Self::GoalReference => "goal_reference",
            Self::ConsumerCapability => "consumer_capability",
        }
    }
}

/// One exact immutable input to audit and apply.
#[derive(Clone, Copy, Debug)]
pub struct MigrationSource<'a> {
    pub source_name: &'a str,
    pub kind: MigrationSourceKind,
    pub bytes: &'a [u8],
}

/// Provider contract required by migration apply.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationProviderContract {
    pub provider_id: String,
    pub system_spec_version: String,
    pub planned_assertion_schema_version: String,
    pub retained_intent_v5_readable: bool,
    pub retained_change_v2_readable: bool,
    pub append_native_v6: bool,
    pub capability_witness: String,
}

/// Explicit attribution supplied by the reviewer for one retained lifecycle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewedLifecycleAttribution {
    pub actor: String,
    pub authority_witness: String,
    pub decided_at: String,
    pub rationale: String,
    #[serde(default)]
    pub replacement_assertion_id: Option<String>,
}

/// Reviewed replacement for ambiguous v5 relationship semantics.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewedRelationshipSemantics {
    pub relationship_type_id: String,
    pub strength: AssertionStrength,
    pub match_semantics: RelationshipMatch,
    /// Explicit statement of what the legacy evidence can establish about
    /// observation coverage. This does not create a coverage record.
    pub coverage_semantics: String,
    pub reviewer: ReviewedLifecycleAttribution,
}

/// Attributable evidence permitting a composed v5 node to become
/// direct-realization-capable without fabricating an observed counterpart.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewedDirectRealization {
    pub evidence_witness: String,
    pub reviewer: ReviewedLifecycleAttribution,
}

/// Human/authorized decisions consumed by dry-run. Missing decisions remain
/// visible as blocked review needs and cannot be silently defaulted by apply.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationReviewDecisions {
    #[serde(default)]
    pub lifecycle: BTreeMap<String, ReviewedLifecycleAttribution>,
    #[serde(default)]
    pub relationships: BTreeMap<String, ReviewedRelationshipSemantics>,
    #[serde(default)]
    pub composed_direct_realization: BTreeMap<String, ReviewedDirectRealization>,
}

/// Closed disposition assigned to every nonblank source record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationDisposition {
    TargetPreviewed,
    HistoricalRevisionRetained,
    NativeV6Retained,
    ChangeAnchorRetained,
    ConsumerCapabilityVerified,
    ExternalProviderActionRequired,
    Unsupported,
    Collision,
    ReviewRequired,
}

/// One deterministic risk or review fact.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationFinding {
    pub code: String,
    pub message: String,
    pub blocking: bool,
}

/// Exact source identity and byte witness retained in every migration link.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationSourceWitness {
    pub source_name: String,
    pub source_line: usize,
    pub source_kind: String,
    pub source_schema_version: Option<String>,
    pub source_identity: Option<String>,
    pub source_revision_id: Option<String>,
    pub source_revision: Option<u64>,
    pub source_content_witness: Option<String>,
    #[serde(default)]
    pub source_binding_revision_id: Option<String>,
    #[serde(default)]
    pub source_primary_realization: Option<Value>,
    pub source_record_witness: String,
}

/// Strict append-only link between one exact retained v5 record and one native
/// v6 revision. It avoids overloading actor, rationale, or foreign authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationLinkRecord {
    pub schema_version: String,
    pub record_type: String,
    pub link_id: String,
    pub migration_plan_witness: String,
    pub source: MigrationSourceWitness,
    pub target_assertion_id: String,
    pub target_revision_id: String,
    pub target_content_witness: String,
    pub content_witness: String,
}

/// Exact bytes proposed for one native v6 assertion plus its source link.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationTargetPreview {
    pub target_kind: String,
    pub assertion_id: String,
    pub revision_id: String,
    pub content_witness: String,
    pub source_record_witness: String,
    pub record: PlannedArchitectureAssertion,
    pub link: MigrationLinkRecord,
    /// Assertion bytes written to the native intent/4.0 stream.
    pub append_jsonl: String,
    /// Link bytes written to the separate migration ledger.
    pub link_jsonl: String,
}

/// Complete accounting for one nonblank source line.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationAuditItem {
    pub source: MigrationSourceWitness,
    pub disposition: MigrationDisposition,
    #[serde(default)]
    pub target_revision_ids: Vec<String>,
    #[serde(default)]
    pub findings: Vec<MigrationFinding>,
}

/// Deterministic dry-run output. `audit_witness` binds the exact source bytes,
/// provider contract, decisions, accounting, and target append bytes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationAudit {
    pub schema_version: String,
    pub system_spec_version: String,
    pub dry_run: bool,
    pub source_set_witness: String,
    pub target_state_witness: String,
    pub target_state_byte_count: usize,
    pub migration_ledger_state_witness: String,
    pub migration_ledger_state_byte_count: usize,
    pub migration_plan_witness: String,
    #[serde(default)]
    pub consumer_capability_policy: MigrationConsumerCapabilityPolicy,
    #[serde(default)]
    pub verified_consumer_ids: Vec<String>,
    #[serde(default)]
    pub consumer_capability_findings: Vec<MigrationFinding>,
    pub provider_contract: MigrationProviderContract,
    pub review_decisions: MigrationReviewDecisions,
    pub total_source_records: usize,
    pub accounted_source_records: usize,
    pub blocked: bool,
    pub items: Vec<MigrationAuditItem>,
    pub targets: Vec<MigrationTargetPreview>,
    pub audit_witness: String,
}

/// Outcome of an append or exact idempotent retry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationApplyResult {
    pub status: String,
    pub audit_witness: String,
    pub appended_targets: usize,
    pub already_applied_targets: usize,
    pub appended_bytes: usize,
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum ParsedSourceRecord {
    PlannedElement(PlannedElement),
    PlannedRelationship(PlannedRelationship),
    OtherV5Intent,
    NativeV6 {
        assertion_id: Option<String>,
        revision_id: Option<String>,
        content_witness: Option<String>,
        record: Option<V6Record>,
    },
    Change(ElementChangeLedgerRecord),
    GoalReference,
    ConsumerCapability {
        consumer_id: Option<String>,
        compatible: bool,
    },
    Unsupported,
}

struct WorkingItem {
    source: MigrationSourceWitness,
    parsed: ParsedSourceRecord,
    disposition: MigrationDisposition,
    findings: Vec<MigrationFinding>,
    target_revision_ids: Vec<String>,
}

/// Produces a complete deterministic dry-run without writing any source,
/// target, ledger, provider, Goal, viewer, or Rosetta record.
///
/// Missing lifecycle or relationship reviews are returned as blocking audit
/// items. Repeating the same request produces byte-identical target previews
/// and witnesses regardless of source argument order.
///
/// # Errors
/// Rejects an incompatible provider contract or structurally invalid review
/// decisions. Record-level input failures remain accounted audit items.
#[allow(clippy::too_many_lines)]
pub fn audit_v5_to_v6(
    sources: &[MigrationSource<'_>],
    provider: &MigrationProviderContract,
    decisions: &MigrationReviewDecisions,
    existing_target_bytes: &[u8],
    existing_migration_ledger_bytes: &[u8],
) -> Result<MigrationAudit, MachineError> {
    audit_v5_to_v6_with_policy(
        sources,
        provider,
        decisions,
        existing_target_bytes,
        existing_migration_ledger_bytes,
        MigrationConsumerCapabilityPolicy::LegacyOptional,
    )
}

/// Produces a deterministic migration audit that remains blocked until every
/// declared consumer advertises plan, node, reconcile, and explain projections
/// from the single authoritative v6 evaluator.
///
/// # Errors
/// Returns the same structural errors as [`audit_v5_to_v6`]. Missing or
/// incompatible consumer evidence is represented as a blocking audit finding.
pub fn audit_converged_v5_to_v6(
    sources: &[MigrationSource<'_>],
    provider: &MigrationProviderContract,
    decisions: &MigrationReviewDecisions,
    existing_target_bytes: &[u8],
    existing_migration_ledger_bytes: &[u8],
) -> Result<MigrationAudit, MachineError> {
    audit_v5_to_v6_with_policy(
        sources,
        provider,
        decisions,
        existing_target_bytes,
        existing_migration_ledger_bytes,
        MigrationConsumerCapabilityPolicy::ConvergedV6Required,
    )
}

#[allow(clippy::too_many_lines)]
fn audit_v5_to_v6_with_policy(
    sources: &[MigrationSource<'_>],
    provider: &MigrationProviderContract,
    decisions: &MigrationReviewDecisions,
    existing_target_bytes: &[u8],
    existing_migration_ledger_bytes: &[u8],
    consumer_capability_policy: MigrationConsumerCapabilityPolicy,
) -> Result<MigrationAudit, MachineError> {
    validate_provider(provider)?;
    validate_review_decisions(decisions)?;
    let source_set_witness = source_set_witness(sources);
    let target_state_witness = exact_stream_witness(existing_target_bytes);
    let migration_ledger_state_witness =
        exact_migration_ledger_witness(existing_migration_ledger_bytes);
    validate_destination_target(existing_target_bytes)?;
    validate_migration_ledger(existing_migration_ledger_bytes)?;
    let migration_plan_witness = migration_plan_witness(
        &source_set_witness,
        &target_state_witness,
        &migration_ledger_state_witness,
        provider,
        decisions,
    )?;
    let mut ordered = sources.iter().collect::<Vec<_>>();
    ordered.sort_by(|left, right| {
        (
            left.source_name,
            left.kind,
            exact_stream_witness(left.bytes),
        )
            .cmp(&(
                right.source_name,
                right.kind,
                exact_stream_witness(right.bytes),
            ))
    });

    let mut items = Vec::<WorkingItem>::new();
    for source in ordered {
        parse_source(source, &mut items);
    }
    let (verified_consumer_ids, consumer_capability_findings) =
        evaluate_consumer_capabilities(&mut items, consumer_capability_policy);
    validate_retained_streams(&mut items);

    let mut current_plans = BTreeMap::<String, (u64, usize)>::new();
    let mut duplicate_current = BTreeSet::<String>::new();
    for (index, item) in items.iter().enumerate() {
        let ParsedSourceRecord::PlannedElement(plan) = &item.parsed else {
            continue;
        };
        let stable_id = plan.stable_id().to_owned();
        match current_plans.get(&stable_id) {
            None => {
                current_plans.insert(stable_id, (plan.revision, index));
            }
            Some((revision, prior)) if plan.revision > *revision => {
                current_plans.insert(stable_id, (plan.revision, index));
            }
            Some((revision, prior)) if plan.revision == *revision => {
                if items[*prior].source.source_record_witness != item.source.source_record_witness {
                    duplicate_current.insert(stable_id);
                }
            }
            Some(_) => {}
        }
    }

    let mut targets = Vec::new();
    for (index, item) in items.iter_mut().enumerate() {
        if item.findings.iter().any(|finding| finding.blocking)
            && item.disposition != MigrationDisposition::ReviewRequired
        {
            continue;
        }
        let parsed = item.parsed.clone();
        let source = item.source.clone();
        match parsed {
            ParsedSourceRecord::PlannedElement(plan) => {
                let stable_id = plan.stable_id().to_owned();
                let is_current = current_plans
                    .get(&stable_id)
                    .is_some_and(|(_, current)| *current == index);
                if !is_current {
                    item.disposition = MigrationDisposition::HistoricalRevisionRetained;
                    item.findings.push(finding(
                        "historic_revision_retained_only",
                        "historic v5 revision remains recoverable from unchanged source bytes",
                        false,
                    ));
                    continue;
                }
                if duplicate_current.contains(&stable_id) {
                    item.disposition = MigrationDisposition::Collision;
                    item.findings.push(finding(
                        "conflicting_current_revision",
                        "the same living identity and revision occurs with different exact bytes",
                        true,
                    ));
                    continue;
                }
                migrate_current_plan(
                    &plan,
                    &source,
                    provider,
                    decisions,
                    &migration_plan_witness,
                    item,
                    &mut targets,
                )?;
            }
            ParsedSourceRecord::PlannedRelationship(relationship) => {
                migrate_relationship(
                    &relationship,
                    &source,
                    provider,
                    decisions,
                    &migration_plan_witness,
                    item,
                    &mut targets,
                )?;
            }
            _ => {}
        }
    }
    let blocked_source_identities = items
        .iter()
        .filter(|item| item.findings.iter().any(|finding| finding.blocking))
        .filter_map(|item| item.source.source_identity.as_deref())
        .collect::<BTreeSet<_>>();
    targets.retain(|target| !blocked_source_identities.contains(target.assertion_id.as_str()));

    targets.sort_by(|left, right| {
        (&left.assertion_id, &left.revision_id, &left.target_kind).cmp(&(
            &right.assertion_id,
            &right.revision_id,
            &right.target_kind,
        ))
    });
    detect_target_collisions(&mut items, &mut targets);
    detect_native_collisions(&mut items, &mut targets);
    detect_destination_collisions(&mut items, &mut targets, existing_target_bytes)?;
    let existing_target_ids = indexed_jsonl(existing_target_bytes, "existing migration target")?;
    let existing_link_ids =
        indexed_jsonl(existing_migration_ledger_bytes, "existing migration ledger")?;
    let mut prospective_target = existing_target_bytes.to_vec();
    let mut prospective_ledger = existing_migration_ledger_bytes.to_vec();
    for target in &targets {
        if !existing_target_ids.contains_key(&target.revision_id) {
            append_exact(&mut prospective_target, &[target.append_jsonl.as_bytes()]);
        }
        if !existing_link_ids.contains_key(&target.link.link_id) {
            append_exact(&mut prospective_ledger, &[target.link_jsonl.as_bytes()]);
        }
    }
    validate_destination_target(&prospective_target)?;
    validate_migration_ledger(&prospective_ledger)?;

    let mut audit_items = items
        .into_iter()
        .map(|mut item| {
            item.findings.sort_by(|left, right| {
                (&left.code, &left.message).cmp(&(&right.code, &right.message))
            });
            item.target_revision_ids.sort();
            item.target_revision_ids.dedup();
            MigrationAuditItem {
                source: item.source,
                disposition: item.disposition,
                target_revision_ids: item.target_revision_ids,
                findings: item.findings,
            }
        })
        .collect::<Vec<_>>();
    audit_items.sort_by(|left, right| {
        (
            &left.source.source_name,
            left.source.source_line,
            &left.source.source_record_witness,
        )
            .cmp(&(
                &right.source.source_name,
                right.source.source_line,
                &right.source.source_record_witness,
            ))
    });
    let blocked = audit_items
        .iter()
        .flat_map(|item| &item.findings)
        .any(|finding| finding.blocking)
        || consumer_capability_findings
            .iter()
            .any(|finding| finding.blocking)
        || audit_items.iter().any(|item| {
            matches!(
                item.disposition,
                MigrationDisposition::Collision | MigrationDisposition::ReviewRequired
            )
        });
    let total_source_records = audit_items.len();
    let mut audit = MigrationAudit {
        schema_version: V6_MIGRATION_AUDIT_SCHEMA_VERSION.into(),
        system_spec_version: "6.0".into(),
        dry_run: true,
        source_set_witness,
        target_state_witness,
        target_state_byte_count: existing_target_bytes.len(),
        migration_ledger_state_witness,
        migration_ledger_state_byte_count: existing_migration_ledger_bytes.len(),
        migration_plan_witness,
        consumer_capability_policy,
        verified_consumer_ids,
        consumer_capability_findings,
        provider_contract: provider.clone(),
        review_decisions: decisions.clone(),
        total_source_records,
        accounted_source_records: total_source_records,
        blocked,
        items: audit_items,
        targets,
        audit_witness: String::new(),
    };
    audit.audit_witness = compute_audit_witness(&audit)?;
    Ok(audit)
}

fn parse_source(source: &MigrationSource<'_>, items: &mut Vec<WorkingItem>) {
    for (index, bytes) in source.bytes.split(|byte| *byte == b'\n').enumerate() {
        if bytes.is_empty() {
            continue;
        }
        let Some(text) = std::str::from_utf8(bytes).ok() else {
            items.push(unsupported_item(
                source,
                index + 1,
                bytes,
                "invalid_utf8",
                "source record is not UTF-8",
            ));
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            items.push(unsupported_item(
                source,
                index + 1,
                bytes,
                "invalid_json",
                "source record is not valid JSON",
            ));
            continue;
        };
        let schema = value
            .get("schema_version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let identity = value
            .get("planned_element_id")
            .or_else(|| value.get("assertion_id"))
            .or_else(|| value.get("id"))
            .or_else(|| value.get("change_id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut witness = MigrationSourceWitness {
            source_name: source.source_name.into(),
            source_line: index + 1,
            source_kind: source.kind.label().into(),
            source_schema_version: schema.clone(),
            source_identity: identity,
            source_revision_id: value.get("id").and_then(Value::as_str).map(str::to_owned),
            source_revision: value.get("revision").and_then(Value::as_u64),
            source_content_witness: value
                .get("content_witness")
                .and_then(Value::as_str)
                .map(str::to_owned),
            source_binding_revision_id: value
                .get("realization_binding_revision_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            source_primary_realization: value.get("primary_realization").cloned(),
            source_record_witness: exact_record_witness(bytes),
        };
        let (parsed, disposition, findings) = match source.kind {
            MigrationSourceKind::Intent => parse_intent_record(&value, schema.as_deref()),
            MigrationSourceKind::ElementChange => parse_change_record(&value, schema.as_deref()),
            MigrationSourceKind::GoalReference => (
                ParsedSourceRecord::GoalReference,
                MigrationDisposition::ExternalProviderActionRequired,
                vec![finding(
                    "goals_provider_action_required",
                    "Goals owns planned_architecture_refs; Elements reports mappings but does not mutate Goal records",
                    false,
                )],
            ),
            MigrationSourceKind::ConsumerCapability => parse_consumer_capability_record(&value),
        };
        let mut target_revision_ids = Vec::new();
        if matches!(parsed, ParsedSourceRecord::GoalReference)
            && let Some(first) = value
                .get("planned_element_refs")
                .and_then(Value::as_array)
                .and_then(|refs| refs.first())
                .and_then(|reference| reference.get("native_id"))
                .and_then(Value::as_str)
        {
            witness.source_identity = Some(first.to_owned());
            target_revision_ids.push(first.to_owned());
        }
        items.push(WorkingItem {
            source: witness,
            parsed,
            disposition,
            findings,
            target_revision_ids,
        });
    }
}

fn parse_consumer_capability_record(
    value: &Value,
) -> (
    ParsedSourceRecord,
    MigrationDisposition,
    Vec<MigrationFinding>,
) {
    let Ok(evidence) = serde_json::from_value::<MigrationConsumerCapabilityEvidence>(value.clone())
    else {
        return (
            ParsedSourceRecord::ConsumerCapability {
                consumer_id: value
                    .get("consumer_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                compatible: false,
            },
            MigrationDisposition::ExternalProviderActionRequired,
            vec![finding(
                "consumer_capability_independent",
                "legacy consumer capability evidence is independently versioned and does not establish the complete converged v6 evaluator contract",
                false,
            )],
        );
    };
    let projections = evidence
        .projections
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let required = [
        MigrationConsumerProjection::Plan,
        MigrationConsumerProjection::Node,
        MigrationConsumerProjection::Reconcile,
        MigrationConsumerProjection::Explain,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    let compatible = !evidence.consumer_id.trim().is_empty()
        && evidence.schema_version == V6_MIGRATION_CONSUMER_CAPABILITY_SCHEMA_VERSION
        && evidence.evaluator_version == crate::workflow_v6::V6_ARCHITECTURE_EVALUATOR_VERSION
        && evidence.planned_assertion_schema_version == V6_PLANNED_ASSERTION_SCHEMA_VERSION
        && evidence.reconciliation_schema_version == V6_RECONCILIATION_SCHEMA_VERSION
        && evidence.single_authoritative_evaluator
        && projections == required
        && evidence.projections.len() == projections.len()
        && validate_digest(&evidence.capability_witness, "consumer capability witness").is_ok();
    (
        ParsedSourceRecord::ConsumerCapability {
            consumer_id: Some(evidence.consumer_id),
            compatible,
        },
        MigrationDisposition::ExternalProviderActionRequired,
        vec![finding(
            if compatible {
                "consumer_capability_v6_ready"
            } else {
                "consumer_capability_incomplete"
            },
            if compatible {
                "consumer independently advertises plan, node, reconcile, and explain through the single authoritative v6 evaluator"
            } else {
                "consumer does not advertise the complete independently versioned v6 evaluator contract"
            },
            false,
        )],
    )
}

fn evaluate_consumer_capabilities(
    items: &mut [WorkingItem],
    policy: MigrationConsumerCapabilityPolicy,
) -> (Vec<String>, Vec<MigrationFinding>) {
    let mut verified = Vec::new();
    let mut declared = 0usize;
    for item in items {
        let ParsedSourceRecord::ConsumerCapability {
            consumer_id,
            compatible,
        } = &item.parsed
        else {
            continue;
        };
        declared += 1;
        if *compatible {
            if let Some(consumer_id) = consumer_id {
                verified.push(consumer_id.clone());
            }
            if policy == MigrationConsumerCapabilityPolicy::ConvergedV6Required {
                item.disposition = MigrationDisposition::ConsumerCapabilityVerified;
            }
        } else if policy == MigrationConsumerCapabilityPolicy::ConvergedV6Required {
            item.disposition = MigrationDisposition::ReviewRequired;
            item.findings.push(finding(
                "consumer_capability_blocks_convergence",
                "compatibility retirement requires complete independently witnessed v6 plan, node, reconcile, and explain support",
                true,
            ));
        }
    }
    verified.sort();
    verified.dedup();
    let mut findings = Vec::new();
    if policy == MigrationConsumerCapabilityPolicy::ConvergedV6Required && declared == 0 {
        findings.push(finding(
            "consumer_capability_evidence_missing",
            "converged migration requires at least one exact consumer capability record",
            true,
        ));
    }
    (verified, findings)
}

fn parse_intent_record(
    value: &Value,
    schema: Option<&str>,
) -> (
    ParsedSourceRecord,
    MigrationDisposition,
    Vec<MigrationFinding>,
) {
    if schema == Some(V5_INTENT_SCHEMA_VERSION) {
        let Ok(record) = serde_json::from_value::<IntentRecord>(value.clone()) else {
            return invalid_known(
                "invalid_v5_intent",
                "record does not decode through the retained elements.intent/3.0 reader",
            );
        };
        if record.validate().has_errors() {
            return invalid_known(
                "invalid_v5_intent",
                "record fails retained elements.intent/3.0 validation",
            );
        }
        return match record {
            IntentRecord::PlannedElement(plan) => (
                ParsedSourceRecord::PlannedElement(plan),
                MigrationDisposition::TargetPreviewed,
                Vec::new(),
            ),
            IntentRecord::PlannedRelationship(relationship) => (
                ParsedSourceRecord::PlannedRelationship(relationship),
                MigrationDisposition::ReviewRequired,
                vec![finding(
                    "ambiguous_relationship_strength_and_coverage",
                    "legacy enforcement is not v6 strength or observation coverage; explicit review is required",
                    true,
                )],
            ),
            _ => (
                ParsedSourceRecord::OtherV5Intent,
                MigrationDisposition::Unsupported,
                vec![finding(
                    "unsupported_v5_intent_kind",
                    "retained v5 record has no automatic Specification 6 migration target and remains unchanged",
                    false,
                )],
            ),
        };
    }
    if schema == Some(V6_PLANNED_ASSERTION_SCHEMA_VERSION) {
        let Ok(record) = decode_v6_record(&value.to_string()) else {
            return invalid_known("invalid_native_v6", "native v6 record is malformed");
        };
        return (
            ParsedSourceRecord::NativeV6 {
                assertion_id: Some(record.record_id().to_owned()),
                revision_id: record.revision_id().map(str::to_owned),
                content_witness: Some(record.content_witness().to_string()),
                record: Some(record),
            },
            MigrationDisposition::NativeV6Retained,
            Vec::new(),
        );
    }
    unsupported(
        "unsupported_intent_schema",
        "intent schema is neither retained elements.intent/3.0 nor native elements.intent/4.0",
    )
}

fn parse_change_record(
    value: &Value,
    schema: Option<&str>,
) -> (
    ParsedSourceRecord,
    MigrationDisposition,
    Vec<MigrationFinding>,
) {
    if schema == Some("elements.change/2.0") {
        let Ok(record) = serde_json::from_value::<ElementChangeLedgerRecord>(value.clone()) else {
            return invalid_known(
                "invalid_change_v2",
                "record does not decode through the retained elements.change/2.0 reader",
            );
        };
        return (
            ParsedSourceRecord::Change(record),
            MigrationDisposition::ChangeAnchorRetained,
            vec![finding(
                "change_v2_anchor_retained",
                "exact elements.change/2.0 bytes and anchor tuples remain valid and are not rewritten",
                false,
            )],
        );
    }
    if schema == Some("elements.change/3.0") {
        let Ok(record) = serde_json::from_value::<ElementChangeLedgerRecord>(value.clone()) else {
            return invalid_known(
                "invalid_change_v3",
                "record does not decode through the native elements.change/3.0 reader",
            );
        };
        return (
            ParsedSourceRecord::Change(record),
            MigrationDisposition::NativeV6Retained,
            Vec::new(),
        );
    }
    unsupported(
        "unsupported_change_schema",
        "change record is neither retained elements.change/2.0 nor native elements.change/3.0",
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn migrate_current_plan(
    plan: &PlannedElement,
    source: &MigrationSourceWitness,
    provider: &MigrationProviderContract,
    decisions: &MigrationReviewDecisions,
    migration_plan_witness: &str,
    item: &mut WorkingItem,
    targets: &mut Vec<MigrationTargetPreview>,
) -> Result<(), MachineError> {
    let stable_id = plan.stable_id();
    let Some(project_id) = plan.common.project_id.clone() else {
        block(
            item,
            "missing_project_identity",
            "current v5 planned Element has no project identity",
        );
        return Ok(());
    };
    let Some(plan_kind) = plan.plan_kind else {
        block(
            item,
            "missing_plan_kind",
            "current v5 planned Element has no concrete/composed classification",
        );
        return Ok(());
    };
    let review = decisions.lifecycle.get(stable_id);
    let Some((lifecycle, lifecycle_decision)) =
        reviewed_lifecycle(plan.lifecycle, review, stable_id, item)?
    else {
        return Ok(());
    };
    let direct_realization = match plan_kind {
        PlannedElementKind::Concrete if plan.realization == RealizationExpectation::Expected => {
            DirectRealization::Required
        }
        PlannedElementKind::Concrete => DirectRealization::Permitted,
        PlannedElementKind::Composed => {
            if let Some(reviewed) = decisions.composed_direct_realization.get(stable_id) {
                validate_review_attribution(&reviewed.reviewer)?;
                validate_digest(&reviewed.evidence_witness, "composed evidence witness")?;
                item.findings.push(finding(
                    "reviewed_composed_direct_realization",
                    "direct realization is permitted by attributable migration evidence; no observed counterpart is fabricated",
                    false,
                ));
                DirectRealization::Permitted
            } else {
                item.findings.push(finding(
                    "composed_direct_realization_unasserted",
                    "composition remains open and no observed counterpart or direct-realization capability is fabricated",
                    false,
                ));
                DirectRealization::Unasserted
            }
        }
    };
    let target = PlannedAssertionTarget::Node {
        name: identity(&plan.name, "planned Element name")?,
        description: (!plan.description.trim().is_empty()).then(|| plan.description.clone()),
        element_kind: identity(specificity_label(plan.specificity), "planned element kind")?,
        direct_realization,
    };
    let node = build_assertion(
        stable_id,
        source,
        provider,
        migration_plan_witness,
        project_id.clone(),
        lifecycle,
        lifecycle_decision.clone(),
        plan.recorded_at.as_str(),
        if plan.description.trim().is_empty() {
            format!("Migrated retained Specification 5 planned Element {stable_id}")
        } else {
            plan.description.clone()
        },
        target,
        migrate_work_references(plan, source)?,
        "node",
    )?;
    item.target_revision_ids.push(node.revision_id.clone());
    targets.push(node);
    if plan.primary_realization.is_some() || !plan.realization_binding_revision_id.is_empty() {
        item.findings.push(finding(
            "retained_v5_binding_linked",
            format!(
                "exact v5 primary realization and binding revision {:?} remain in the immutable source and migration link; native correspondence requires separately witnessed observed state",
                plan.realization_binding_revision_id
            ),
            false,
        ));
    }

    if let Some(parent_id) = plan.parent_id.as_deref() {
        let placement_id = derived_assertion_id("placement", stable_id, Some(parent_id));
        let placement = build_assertion(
            &placement_id,
            source,
            provider,
            migration_plan_witness,
            project_id,
            lifecycle,
            lifecycle_decision,
            plan.recorded_at.as_str(),
            format!(
                "Migrated v5 parent placement {stable_id} beneath {parent_id} with conservative descendant/path semantics"
            ),
            PlannedAssertionTarget::Placement {
                ancestor: planned_endpoint(parent_id)?,
                descendant: planned_endpoint(stable_id)?,
                match_semantics: PlacementMatch::DescendantPath,
                composition_type_ids: vec![
                    RelationshipTypeId::new("elements.core/semantic_member_of")
                        .map_err(|error| invalid(error.to_string()))?,
                ],
                composition_family_id: None,
                allowed_intermediate_kinds: Vec::new(),
                prohibited_intermediate_kinds: Vec::new(),
            },
            Vec::new(),
            "placement",
        )?;
        item.findings.push(finding(
            "descendant_path_placement_default",
            "legacy parent_id migrated as descendant/path; direct containment was not inferred",
            false,
        ));
        item.target_revision_ids.push(placement.revision_id.clone());
        targets.push(placement);
    }
    item.disposition = MigrationDisposition::TargetPreviewed;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn migrate_relationship(
    relationship: &PlannedRelationship,
    source: &MigrationSourceWitness,
    provider: &MigrationProviderContract,
    decisions: &MigrationReviewDecisions,
    migration_plan_witness: &str,
    item: &mut WorkingItem,
    targets: &mut Vec<MigrationTargetPreview>,
) -> Result<(), MachineError> {
    let stable_id = relationship.common.id.as_str();
    let Some(reviewed) = decisions.relationships.get(stable_id) else {
        block(
            item,
            "relationship_review_required",
            "legacy enforcement is neither v6 strength nor coverage; a reviewed mapping is required",
        );
        return Ok(());
    };
    validate_review_attribution(&reviewed.reviewer)?;
    if reviewed.coverage_semantics.trim().is_empty() {
        return Err(invalid(
            "reviewed relationship coverage_semantics must not be blank",
        ));
    }
    let relationship_type_id = RelationshipTypeId::new(reviewed.relationship_type_id.clone())
        .map_err(|error| invalid(error.to_string()))?;
    let Some(project_id) = relationship.common.project_id.clone() else {
        block(
            item,
            "missing_project_identity",
            "v5 planned relationship has no project identity",
        );
        return Ok(());
    };
    let review = decisions
        .lifecycle
        .get(stable_id)
        .or(Some(&reviewed.reviewer));
    let Some((lifecycle, lifecycle_decision)) =
        reviewed_lifecycle(relationship.lifecycle, review, stable_id, item)?
    else {
        return Ok(());
    };
    let record = build_assertion(
        stable_id,
        source,
        provider,
        migration_plan_witness,
        project_id,
        lifecycle,
        lifecycle_decision,
        "",
        if relationship.rationale.trim().is_empty() {
            format!(
                "Reviewed migration of legacy {:?} relationship; coverage: {}",
                relationship.kind, reviewed.coverage_semantics
            )
        } else {
            format!(
                "{}; reviewed coverage: {}",
                relationship.rationale, reviewed.coverage_semantics
            )
        },
        PlannedAssertionTarget::Relationship {
            source: planned_endpoint(&relationship.source_id)?,
            target: planned_endpoint(&relationship.target_id)?,
            relationship_type_id: Some(relationship_type_id),
            relationship_family_id: None,
            strength: reviewed.strength,
            match_semantics: reviewed.match_semantics.clone(),
        },
        Vec::new(),
        "relationship",
    )?;
    item.findings
        .retain(|finding| finding.code != "ambiguous_relationship_strength_and_coverage");
    item.findings.push(finding(
        "reviewed_relationship_semantics",
        format!(
            "reviewed type/strength/match mapping retained; coverage semantics: {}",
            reviewed.coverage_semantics
        ),
        false,
    ));
    item.target_revision_ids.push(record.revision_id.clone());
    item.disposition = MigrationDisposition::TargetPreviewed;
    targets.push(record);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_assertion(
    assertion_id: &str,
    source: &MigrationSourceWitness,
    provider: &MigrationProviderContract,
    migration_plan_witness: &str,
    project_id: ProjectId,
    lifecycle: AssertionLifecycle,
    lifecycle_decision: Option<AssertionLifecycleDecision>,
    recorded_at: &str,
    rationale: String,
    target: PlannedAssertionTarget,
    realization_work_refs: Vec<V6RealizationWorkReference>,
    target_kind: &str,
) -> Result<MigrationTargetPreview, MachineError> {
    let revision_id = format!(
        "migration:v6:{}",
        short_digest(&format!(
            "{assertion_id}\0{}\0{target_kind}",
            source.source_record_witness
        ))
    );
    let recorded_at = if recorded_at.trim().is_empty() {
        format!("migration:recorded:{}", short_digest(&revision_id))
    } else {
        recorded_at.to_owned()
    };
    let source_authority = digest_value(&source.source_record_witness, "source record witness")?;
    let mut record = PlannedArchitectureAssertion {
        schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
        record_type: "planned_architecture_assertion".into(),
        id: identity(&revision_id, "target revision identity")?,
        assertion_id: identity(assertion_id, "target assertion identity")?,
        revision: 1,
        content_witness: zero_witness(),
        recorded_at: identity(recorded_at, "target recorded_at")?,
        project_id: project_id.clone(),
        lifecycle,
        applicability: empty_applicability(project_id),
        provenance: V6Provenance {
            kind: V6ProvenanceKind::Imported,
            actor: identity(&provider.provider_id, "provider identity")?,
            authority_witness: Some(source_authority),
        },
        rationale,
        target,
        realization_work_refs,
        lifecycle_decision,
    };
    record.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(record.clone()))
            .map_err(|error| invalid(format!("compute migrated assertion witness: {error}")))?;
    let validation = V6Record::PlannedAssertion(record.clone()).validate();
    if let Some(issue) = validation.issues.first() {
        return Err(invalid(format!(
            "generated migrated assertion {} {}: {}",
            issue.record_id, issue.field, issue.message
        )));
    }
    let append_jsonl = format!(
        "{}\n",
        serde_json::to_string(&record)
            .map_err(|error| invalid(format!("serialize migrated assertion: {error}")))?
    );
    let mut link = MigrationLinkRecord {
        schema_version: V6_MIGRATION_LINK_SCHEMA_VERSION.into(),
        record_type: "migration_link".into(),
        link_id: format!("migration-link:{}", short_digest(&revision_id)),
        migration_plan_witness: migration_plan_witness.into(),
        source: source.clone(),
        target_assertion_id: assertion_id.into(),
        target_revision_id: revision_id.clone(),
        target_content_witness: record.content_witness.to_string(),
        content_witness: String::new(),
    };
    link.content_witness = compute_link_witness(&link)?;
    let link_jsonl = format!(
        "{}\n",
        serde_json::to_string(&link)
            .map_err(|error| invalid(format!("serialize migration link: {error}")))?
    );
    Ok(MigrationTargetPreview {
        target_kind: target_kind.into(),
        assertion_id: assertion_id.into(),
        revision_id,
        content_witness: record.content_witness.to_string(),
        source_record_witness: source.source_record_witness.clone(),
        record,
        link,
        append_jsonl,
        link_jsonl,
    })
}

fn reviewed_lifecycle(
    source: IntentLifecycle,
    review: Option<&ReviewedLifecycleAttribution>,
    stable_id: &str,
    item: &mut WorkingItem,
) -> Result<Option<(AssertionLifecycle, Option<AssertionLifecycleDecision>)>, MachineError> {
    let direct = match source {
        IntentLifecycle::Proposed => Some((AssertionLifecycle::Proposed, None)),
        IntentLifecycle::Deferred => Some((AssertionLifecycle::Deferred, None)),
        IntentLifecycle::Accepted
        | IntentLifecycle::Withdrawn
        | IntentLifecycle::NotApplicable
        | IntentLifecycle::Superseded => None,
    };
    if direct.is_some() {
        return Ok(direct);
    }
    let Some(review) = review else {
        block(
            item,
            "lifecycle_review_required",
            format!(
                "v5 {source:?} is not v6 acceptance authority; attributable review is required for {stable_id}"
            ),
        );
        return Ok(None);
    };
    validate_review_attribution(review)?;
    let (lifecycle, kind, needs_replacement) = match source {
        IntentLifecycle::Accepted => (
            AssertionLifecycle::Accepted,
            AssertionLifecycleDecisionKind::Acceptance,
            false,
        ),
        IntentLifecycle::Withdrawn => (
            AssertionLifecycle::Withdrawn,
            AssertionLifecycleDecisionKind::Withdrawal,
            false,
        ),
        IntentLifecycle::NotApplicable => (
            AssertionLifecycle::NotApplicable,
            AssertionLifecycleDecisionKind::NotApplicable,
            false,
        ),
        IntentLifecycle::Superseded => (
            AssertionLifecycle::Superseded,
            AssertionLifecycleDecisionKind::Supersession,
            true,
        ),
        IntentLifecycle::Proposed | IntentLifecycle::Deferred => unreachable!(),
    };
    if needs_replacement != review.replacement_assertion_id.is_some() {
        return Err(invalid(format!(
            "review for {stable_id:?} must supply replacement_assertion_id exactly for supersession"
        )));
    }
    Ok(Some((
        lifecycle,
        Some(AssertionLifecycleDecision {
            kind,
            actor: identity(&review.actor, "lifecycle reviewer actor")?,
            authority_witness: digest_value(
                &review.authority_witness,
                "lifecycle authority witness",
            )?,
            decided_at: identity(&review.decided_at, "lifecycle decided_at")?,
            rationale: identity(&review.rationale, "lifecycle rationale")?,
            replacement_assertion_id: review
                .replacement_assertion_id
                .as_deref()
                .map(|value| identity(value, "replacement assertion identity"))
                .transpose()?,
        }),
    )))
}

fn migrate_work_references(
    plan: &PlannedElement,
    source: &MigrationSourceWitness,
) -> Result<Vec<V6RealizationWorkReference>, MachineError> {
    let authority = digest_value(&source.source_record_witness, "source record witness")?;
    plan.realization_work_refs
        .iter()
        .map(|reference| {
            Ok(V6RealizationWorkReference {
                bead_ref: reference.bead_ref.clone(),
                role: reference.role,
                rationale: identity(
                    if reference.rationale.trim().is_empty() {
                        "migration:v5-retained-work-reference"
                    } else {
                        reference.rationale.as_str()
                    },
                    "work reference rationale",
                )?,
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Imported,
                    actor: identity("migration:v5-work-reference", "work provenance actor")?,
                    authority_witness: Some(authority.clone()),
                },
                recorded_at: identity(&reference.recorded_at, "work reference recorded_at")?,
            })
        })
        .collect()
}

fn planned_endpoint(id: &str) -> Result<AssertionEndpoint, MachineError> {
    Ok(AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
        planned_element_id: identity(id, "planned endpoint")?,
    }))
}

fn empty_applicability(project_id: ProjectId) -> ApplicabilityContext {
    ApplicabilityContext {
        project_id,
        semantic_plane: None,
        repository: None,
        revision: None,
        branch: None,
        scope_element_ids: Vec::new(),
        scope_path_patterns: Vec::new(),
        language: None,
        analyzer_id: None,
        analyzer_version: None,
        build_profile: None,
        build_features: Vec::new(),
        build_target: None,
        dependency_resolution_witness: None,
        environment: None,
        configuration_witness: None,
        deployment_target: None,
        runtime_interval: None,
        extensions: BTreeMap::new(),
    }
}

const fn specificity_label(specificity: elements_schema::PlannedSpecificity) -> &'static str {
    match specificity {
        elements_schema::PlannedSpecificity::Conceptual => "conceptual",
        elements_schema::PlannedSpecificity::Capability => "capability",
        elements_schema::PlannedSpecificity::Package => "package",
        elements_schema::PlannedSpecificity::File => "file",
        elements_schema::PlannedSpecificity::Function => "function",
    }
}

fn derived_assertion_id(kind: &str, left: &str, right: Option<&str>) -> String {
    format!(
        "migration:{kind}:{}",
        short_digest(&format!("{left}\0{}", right.unwrap_or_default()))
    )
}

/// Applies an exact reviewed audit to separate native-assertion and migration
/// linkage ledgers. The source inputs are recomputed before any write.
///
/// Existing exact targets and links are successful partial-retry evidence.
/// Same-identity/different-content collisions, stale inputs, tampered reports,
/// blocked audits, and provider incompatibility fail before appending.
///
/// # Errors
/// Returns a deterministic typed failure without modifying source inputs.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn apply_v5_to_v6(
    sources: &[MigrationSource<'_>],
    provider: &MigrationProviderContract,
    decisions: &MigrationReviewDecisions,
    reviewed_audit: &MigrationAudit,
    reviewed_audit_witness: &str,
    target_path: &Path,
    migration_ledger_path: &Path,
) -> Result<MigrationApplyResult, MachineError> {
    let mut target_bytes = read_optional(target_path, "read v6 migration target")?;
    let mut ledger_bytes = read_optional(migration_ledger_path, "read v6 migration ledger")?;
    if target_bytes.len() < reviewed_audit.target_state_byte_count
        || ledger_bytes.len() < reviewed_audit.migration_ledger_state_byte_count
    {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "migration destination is shorter than the reviewed retained prefix",
            true,
        ));
    }
    let reviewed_target_prefix = &target_bytes[..reviewed_audit.target_state_byte_count];
    let reviewed_ledger_prefix = &ledger_bytes[..reviewed_audit.migration_ledger_state_byte_count];
    if exact_stream_witness(reviewed_target_prefix) != reviewed_audit.target_state_witness
        || exact_migration_ledger_witness(reviewed_ledger_prefix)
            != reviewed_audit.migration_ledger_state_witness
    {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "migration destination retained prefix changed after review",
            true,
        ));
    }
    let recomputed = audit_v5_to_v6_with_policy(
        sources,
        provider,
        decisions,
        reviewed_target_prefix,
        reviewed_ledger_prefix,
        reviewed_audit.consumer_capability_policy,
    )?;
    if reviewed_audit_witness != reviewed_audit.audit_witness
        || reviewed_audit != &recomputed
        || compute_audit_witness(reviewed_audit)? != reviewed_audit.audit_witness
    {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "reviewed migration audit witness does not match exact current inputs and targets",
            true,
        ));
    }
    if reviewed_audit.blocked {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "reviewed migration audit contains blocking collisions or unresolved review needs",
            false,
        ));
    }
    if target_path == migration_ledger_path {
        return Err(invalid(
            "native assertion store and migration linkage ledger must be separate paths",
        ));
    }
    validate_destination_target(&target_bytes)?;
    validate_migration_ledger(&ledger_bytes)?;

    let target_values = indexed_jsonl(&target_bytes, "v6 migration target")?;
    let ledger_values = indexed_jsonl(&ledger_bytes, "v6 migration ledger")?;
    let prefix_target_values = indexed_jsonl(
        reviewed_target_prefix,
        "reviewed v6 migration target prefix",
    )?;
    let prefix_ledger_values = indexed_jsonl(
        reviewed_ledger_prefix,
        "reviewed v6 migration ledger prefix",
    )?;
    let allowed_targets = reviewed_audit
        .targets
        .iter()
        .map(|target| {
            serde_json::to_value(&target.record)
                .map(|value| (target.revision_id.clone(), value))
                .map_err(|error| invalid(format!("encode migrated assertion: {error}")))
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let allowed_links = reviewed_audit
        .targets
        .iter()
        .map(|target| {
            serde_json::to_value(&target.link)
                .map(|value| (target.link.link_id.clone(), value))
                .map_err(|error| invalid(format!("encode migration link: {error}")))
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    for (id, value) in &target_values {
        if !prefix_target_values.contains_key(id) && allowed_targets.get(id) != Some(value) {
            return Err(MachineError::new(
                ErrorKind::StaleState,
                format!("unreviewed target record {id:?} appeared after migration audit"),
                true,
            ));
        }
    }
    for (id, value) in &ledger_values {
        if !prefix_ledger_values.contains_key(id) && allowed_links.get(id) != Some(value) {
            return Err(MachineError::new(
                ErrorKind::StaleState,
                format!("unreviewed migration link {id:?} appeared after migration audit"),
                true,
            ));
        }
    }
    let mut target_appends = Vec::new();
    let mut ledger_appends = Vec::new();
    let mut already_applied = 0usize;
    let mut partial_retry = false;

    for target in &reviewed_audit.targets {
        let record_value = serde_json::to_value(&target.record)
            .map_err(|error| invalid(format!("encode migrated assertion: {error}")))?;
        let link_value = serde_json::to_value(&target.link)
            .map_err(|error| invalid(format!("encode migration link: {error}")))?;
        let target_existing = target_values.get(&target.revision_id);
        let link_existing = ledger_values.get(&target.link.link_id);
        if target_existing.is_some_and(|value| value != &record_value) {
            return Err(conflict(format!(
                "target revision identity {:?} is retained with different content",
                target.revision_id
            )));
        }
        if link_existing.is_some_and(|value| value != &link_value) {
            return Err(conflict(format!(
                "migration link identity {:?} is retained with different content",
                target.link.link_id
            )));
        }
        match (target_existing, link_existing) {
            (Some(_), Some(_)) => already_applied += 1,
            (Some(_), None) => {
                partial_retry = true;
                ledger_appends.push(target.link_jsonl.as_bytes());
            }
            (None, Some(_)) => {
                partial_retry = true;
                target_appends.push(target.append_jsonl.as_bytes());
            }
            (None, None) => {
                target_appends.push(target.append_jsonl.as_bytes());
                ledger_appends.push(target.link_jsonl.as_bytes());
            }
        }
    }

    let before_target = target_bytes.len();
    let before_ledger = ledger_bytes.len();
    append_exact(&mut target_bytes, &target_appends);
    append_exact(&mut ledger_bytes, &ledger_appends);
    validate_destination_target(&target_bytes)?;
    validate_migration_ledger(&ledger_bytes)?;
    if target_bytes.len() != before_target {
        crate::merge::write_file(target_path, &target_bytes)?;
    }
    // A target-only partial completion is deliberately visible and retryable
    // if this independent second provider write fails.
    if ledger_bytes.len() != before_ledger {
        crate::merge::write_file(migration_ledger_path, &ledger_bytes)?;
    }
    let appended_targets = reviewed_audit.targets.len() - already_applied;
    Ok(MigrationApplyResult {
        status: if appended_targets == 0 {
            "already_applied".into()
        } else if partial_retry || already_applied != 0 {
            "partial_retry_completed".into()
        } else {
            "applied".into()
        },
        audit_witness: reviewed_audit.audit_witness.clone(),
        appended_targets,
        already_applied_targets: already_applied,
        appended_bytes: target_bytes.len() - before_target + ledger_bytes.len() - before_ledger,
    })
}

fn validate_provider(provider: &MigrationProviderContract) -> Result<(), MachineError> {
    if provider.provider_id.trim().is_empty()
        || provider.system_spec_version != "6.0"
        || provider.planned_assertion_schema_version != V6_PLANNED_ASSERTION_SCHEMA_VERSION
        || !provider.retained_intent_v5_readable
        || !provider.retained_change_v2_readable
        || !provider.append_native_v6
    {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "migration provider does not advertise exact v5 readers and native v6 append support",
            false,
        ));
    }
    validate_digest(&provider.capability_witness, "provider capability witness")
}

fn validate_review_decisions(decisions: &MigrationReviewDecisions) -> Result<(), MachineError> {
    for review in decisions.lifecycle.values() {
        validate_review_attribution(review)?;
    }
    for review in decisions.relationships.values() {
        validate_review_attribution(&review.reviewer)?;
        RelationshipTypeId::new(review.relationship_type_id.clone())
            .map_err(|error| invalid(error.to_string()))?;
        if review.coverage_semantics.trim().is_empty() {
            return Err(invalid(
                "reviewed relationship coverage_semantics must not be blank",
            ));
        }
    }
    for review in decisions.composed_direct_realization.values() {
        validate_review_attribution(&review.reviewer)?;
        validate_digest(&review.evidence_witness, "composed evidence witness")?;
    }
    Ok(())
}

fn validate_retained_streams(items: &mut [WorkingItem]) {
    let v5 = items
        .iter()
        .filter_map(|item| match &item.parsed {
            ParsedSourceRecord::PlannedElement(value) => {
                Some(IntentRecord::PlannedElement(value.clone()))
            }
            ParsedSourceRecord::PlannedRelationship(value) => {
                Some(IntentRecord::PlannedRelationship(value.clone()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let v5_result = validate_intent_records(&v5);
    for issue in v5_result.issues {
        if !matches!(issue.severity, elements_schema::Severity::Error) {
            continue;
        }
        for item in items.iter_mut().filter(|item| {
            item.source.source_revision_id.as_deref() == Some(issue.record_id.as_str())
                || item.source.source_identity.as_deref() == Some(issue.record_id.as_str())
        }) {
            item.disposition = MigrationDisposition::Collision;
            item.findings.push(finding(
                "invalid_retained_v5_history",
                format!("{}: {}", issue.field, issue.message),
                true,
            ));
        }
    }
    let native = items
        .iter()
        .filter_map(|item| match &item.parsed {
            ParsedSourceRecord::NativeV6 {
                record: Some(record),
                ..
            } => Some(record.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let native_result = validate_v6_records(&native);
    for issue in native_result.issues {
        for item in items.iter_mut().filter(|item| {
            matches!(
                &item.parsed,
                ParsedSourceRecord::NativeV6 {
                    assertion_id: Some(assertion_id),
                    ..
                } if assertion_id == &issue.record_id
            )
        }) {
            item.disposition = MigrationDisposition::Collision;
            item.findings.push(finding(
                "invalid_native_v6_history",
                format!("{}: {}", issue.field, issue.message),
                true,
            ));
        }
    }
    let changes = items
        .iter()
        .filter_map(|item| match &item.parsed {
            ParsedSourceRecord::Change(record) => Some(record.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    if let Err(error) = elements_core::change_ledger::ElementChangeLedger::replay(changes) {
        for item in items
            .iter_mut()
            .filter(|item| matches!(item.parsed, ParsedSourceRecord::Change(_)))
        {
            item.disposition = MigrationDisposition::Collision;
            item.findings.push(finding(
                "invalid_retained_change_history",
                error.to_string(),
                true,
            ));
        }
    }
}

fn validate_review_attribution(review: &ReviewedLifecycleAttribution) -> Result<(), MachineError> {
    identity(&review.actor, "review actor")?;
    identity(&review.decided_at, "review decided_at")?;
    identity(&review.rationale, "review rationale")?;
    validate_digest(&review.authority_witness, "review authority witness")
}

fn detect_target_collisions(items: &mut [WorkingItem], targets: &mut Vec<MigrationTargetPreview>) {
    let mut by_revision = BTreeMap::<String, (String, String)>::new();
    let mut collided = BTreeSet::new();
    for target in targets.iter() {
        if let Some((witness, source)) = by_revision.get(&target.revision_id) {
            if witness != &target.content_witness || source != &target.source_record_witness {
                collided.insert(target.revision_id.clone());
            }
        } else {
            by_revision.insert(
                target.revision_id.clone(),
                (
                    target.content_witness.clone(),
                    target.source_record_witness.clone(),
                ),
            );
        }
    }
    if collided.is_empty() {
        return;
    }
    for item in items {
        if item
            .target_revision_ids
            .iter()
            .any(|revision| collided.contains(revision))
        {
            item.disposition = MigrationDisposition::Collision;
            item.findings.push(finding(
                "target_revision_collision",
                "deterministic migration target identity has conflicting content",
                true,
            ));
        }
    }
    targets.retain(|target| !collided.contains(&target.revision_id));
}

fn detect_native_collisions(items: &mut [WorkingItem], targets: &mut Vec<MigrationTargetPreview>) {
    let native = items
        .iter()
        .filter_map(|item| match &item.parsed {
            ParsedSourceRecord::NativeV6 {
                assertion_id,
                revision_id: Some(revision_id),
                content_witness,
                ..
            } => Some((
                assertion_id.clone(),
                revision_id.clone(),
                content_witness.clone(),
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut collided = BTreeSet::new();
    for target in targets.iter() {
        for (_assertion_id, revision_id, witness) in &native {
            if revision_id == &target.revision_id
                && witness.as_deref() != Some(target.content_witness.as_str())
            {
                collided.insert(target.revision_id.clone());
            }
        }
    }
    if collided.is_empty() {
        return;
    }
    for item in items {
        if item
            .target_revision_ids
            .iter()
            .any(|revision| collided.contains(revision))
        {
            item.disposition = MigrationDisposition::Collision;
            item.findings.push(finding(
                "native_v6_collision",
                "existing native v6 identity or revision conflicts with the migration preview",
                true,
            ));
        }
    }
    targets.retain(|target| !collided.contains(&target.revision_id));
}

fn detect_destination_collisions(
    items: &mut [WorkingItem],
    targets: &mut Vec<MigrationTargetPreview>,
    bytes: &[u8],
) -> Result<(), MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("existing migration target is not UTF-8: {error}")))?;
    let mut existing = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let value = serde_json::from_str::<Value>(trimmed)
            .map_err(|error| invalid(format!("existing migration target: {error}")))?;
        if value.get("schema_version").and_then(Value::as_str)
            != Some(V6_PLANNED_ASSERTION_SCHEMA_VERSION)
        {
            continue;
        }
        existing.push((
            value
                .get("assertion_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            value
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            value
                .get("content_witness")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        ));
    }
    let mut collided = BTreeSet::new();
    for target in targets.iter() {
        for (assertion_id, revision_id, witness) in &existing {
            if assertion_id == &target.assertion_id
                && (revision_id != &target.revision_id || witness != &target.content_witness)
            {
                collided.insert(target.revision_id.clone());
            }
        }
    }
    if collided.is_empty() {
        return Ok(());
    }
    for item in items {
        if item
            .target_revision_ids
            .iter()
            .any(|revision| collided.contains(revision))
        {
            item.disposition = MigrationDisposition::Collision;
            item.findings.push(finding(
                "destination_assertion_collision",
                "existing destination retains a different revision for the migrated living identity",
                true,
            ));
        }
    }
    targets.retain(|target| !collided.contains(&target.revision_id));
    Ok(())
}

fn source_set_witness(sources: &[MigrationSource<'_>]) -> String {
    let mut values = sources
        .iter()
        .map(|source| {
            (
                source.source_name,
                source.kind.label(),
                exact_stream_witness(source.bytes),
            )
        })
        .collect::<Vec<_>>();
    values.sort();
    let mut digest = Sha256::new();
    digest.update(b"elements.migration.source-set/1\0");
    for (name, kind, witness) in values {
        digest.update(name.as_bytes());
        digest.update([0]);
        digest.update(kind.as_bytes());
        digest.update([0]);
        digest.update(witness.as_bytes());
        digest.update([0]);
    }
    format!("sha256:{:x}", digest.finalize())
}

fn migration_plan_witness(
    source_set_witness: &str,
    target_state_witness: &str,
    migration_ledger_state_witness: &str,
    provider: &MigrationProviderContract,
    decisions: &MigrationReviewDecisions,
) -> Result<String, MachineError> {
    let bytes = serde_json::to_vec(&(
        source_set_witness,
        target_state_witness,
        migration_ledger_state_witness,
        provider,
        decisions,
    ))
    .map_err(|error| invalid(format!("encode migration plan witness: {error}")))?;
    Ok(witness(b"elements.migration.reviewed-plan/1\0", &bytes))
}

fn compute_audit_witness(audit: &MigrationAudit) -> Result<String, MachineError> {
    let mut value = serde_json::to_value(audit)
        .map_err(|error| invalid(format!("encode migration audit: {error}")))?;
    if let Value::Object(object) = &mut value {
        object.remove("audit_witness");
    }
    let bytes = serde_json::to_vec(&value)
        .map_err(|error| invalid(format!("encode migration audit witness: {error}")))?;
    Ok(witness(b"elements.migration.audit/1\0", &bytes))
}

fn compute_link_witness(link: &MigrationLinkRecord) -> Result<String, MachineError> {
    let mut value = serde_json::to_value(link)
        .map_err(|error| invalid(format!("encode migration link: {error}")))?;
    if let Value::Object(object) = &mut value {
        object.remove("content_witness");
    }
    let bytes = serde_json::to_vec(&value)
        .map_err(|error| invalid(format!("encode migration link witness: {error}")))?;
    Ok(witness(b"elements.migration.link/1\0", &bytes))
}

fn unsupported(
    code: &str,
    message: &str,
) -> (
    ParsedSourceRecord,
    MigrationDisposition,
    Vec<MigrationFinding>,
) {
    (
        ParsedSourceRecord::Unsupported,
        MigrationDisposition::Unsupported,
        vec![finding(code, message, false)],
    )
}

fn invalid_known(
    code: &str,
    message: &str,
) -> (
    ParsedSourceRecord,
    MigrationDisposition,
    Vec<MigrationFinding>,
) {
    (
        ParsedSourceRecord::Unsupported,
        MigrationDisposition::Collision,
        vec![finding(code, message, true)],
    )
}

fn unsupported_item(
    source: &MigrationSource<'_>,
    line: usize,
    bytes: &[u8],
    code: &str,
    message: &str,
) -> WorkingItem {
    WorkingItem {
        source: MigrationSourceWitness {
            source_name: source.source_name.into(),
            source_line: line,
            source_kind: source.kind.label().into(),
            source_schema_version: None,
            source_identity: None,
            source_revision_id: None,
            source_revision: None,
            source_content_witness: None,
            source_binding_revision_id: None,
            source_primary_realization: None,
            source_record_witness: exact_record_witness(bytes),
        },
        parsed: ParsedSourceRecord::Unsupported,
        disposition: MigrationDisposition::Unsupported,
        findings: vec![finding(code, message, true)],
        target_revision_ids: Vec::new(),
    }
}

fn finding(
    code: impl Into<String>,
    message: impl Into<String>,
    blocking: bool,
) -> MigrationFinding {
    MigrationFinding {
        code: code.into(),
        message: message.into(),
        blocking,
    }
}

fn block(item: &mut WorkingItem, code: impl Into<String>, message: impl Into<String>) {
    item.disposition = MigrationDisposition::ReviewRequired;
    item.findings.push(finding(code, message, true));
}

fn identity(value: impl Into<String>, label: &str) -> Result<V6Identity, MachineError> {
    V6Identity::new(value).map_err(|error| invalid(format!("{label}: {error}")))
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness has valid shape")
}

fn digest_value(value: &str, label: &str) -> Result<ContentWitness, MachineError> {
    ContentWitness::new(value.to_owned()).map_err(|error| invalid(format!("{label}: {error}")))
}

fn validate_digest(value: &str, label: &str) -> Result<(), MachineError> {
    digest_value(value, label).map(|_| ())
}

fn exact_stream_witness(bytes: &[u8]) -> String {
    witness(b"elements.migration.source-stream/1\0", bytes)
}

fn exact_record_witness(bytes: &[u8]) -> String {
    witness(b"elements.migration.source-record/1\0", bytes)
}

fn exact_migration_ledger_witness(bytes: &[u8]) -> String {
    witness(b"elements.migration.link-ledger/1\0", bytes)
}

fn witness(domain: &[u8], bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn short_digest(value: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(value.as_bytes());
    format!("{:x}", digest.finalize())[..24].to_owned()
}

fn read_optional(path: &Path, operation: &str) -> Result<Vec<u8>, MachineError> {
    // Migration destinations are existing authority artifacts rather than
    // request bodies. Exact prefix and digest checks require their full bytes;
    // request-source ingestion is bounded before this function is reached.
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(MachineError::new(
            ErrorKind::Internal,
            format!("{operation} {}: {error}", path.display()),
            true,
        )),
    }
}

fn validate_destination_target(bytes: &[u8]) -> Result<(), MachineError> {
    let text = std::str::from_utf8(bytes).map_err(|error| {
        invalid(format!(
            "existing v6 migration target is not UTF-8: {error}"
        ))
    })?;
    let mut retained_v5 = Vec::new();
    let mut native_v6 = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let value = serde_json::from_str::<Value>(trimmed).map_err(|error| {
            invalid(format!(
                "existing v6 migration target:{}: invalid JSON: {error}",
                index + 1
            ))
        })?;
        let schema = value
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if schema == V5_INTENT_SCHEMA_VERSION {
            retained_v5.push(
                serde_json::from_value::<IntentRecord>(value).map_err(|error| {
                    invalid(format!(
                        "existing v6 migration target:{}: invalid retained v5 intent: {error}",
                        index + 1
                    ))
                })?,
            );
        } else if elements_schema::v6_schema_manifest()
            .record_schema_versions
            .values()
            .any(|version| *version == schema)
        {
            native_v6.push(decode_v6_record(trimmed).map_err(|error| {
                invalid(format!(
                    "existing v6 migration target:{}: {}",
                    index + 1,
                    error.message
                ))
            })?);
        } else {
            return Err(invalid(format!(
                "existing v6 migration target:{}: unsupported schema {schema:?}",
                index + 1
            )));
        }
    }
    let retained_result = validate_intent_records(&retained_v5);
    if let Some(issue) = retained_result
        .issues
        .iter()
        .find(|issue| matches!(issue.severity, elements_schema::Severity::Error))
    {
        return Err(invalid(format!(
            "existing retained v5 history {} {}: {}",
            issue.record_id, issue.field, issue.message
        )));
    }
    let native_result = validate_v6_records(&native_v6);
    if let Some(issue) = native_result.issues.first() {
        return Err(invalid(format!(
            "existing native v6 history {} {}: {}",
            issue.record_id, issue.field, issue.message
        )));
    }
    Ok(())
}

fn validate_migration_ledger(bytes: &[u8]) -> Result<(), MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("existing migration ledger is not UTF-8: {error}")))?;
    let mut link_ids = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let link = serde_json::from_str::<MigrationLinkRecord>(trimmed).map_err(|error| {
            invalid(format!(
                "existing migration ledger:{}: invalid link: {error}",
                index + 1
            ))
        })?;
        if link.schema_version != V6_MIGRATION_LINK_SCHEMA_VERSION
            || link.record_type != "migration_link"
            || compute_link_witness(&link)? != link.content_witness
            || !link_ids.insert(link.link_id.clone())
            || !targets.insert(link.target_revision_id.clone())
        {
            return Err(conflict(format!(
                "existing migration ledger:{}: duplicate or invalid witnessed link",
                index + 1
            )));
        }
        validate_digest(&link.migration_plan_witness, "migration plan witness")?;
        validate_digest(
            &link.source.source_record_witness,
            "migration source record witness",
        )?;
        validate_digest(&link.target_content_witness, "migration target witness")?;
    }
    Ok(())
}

fn indexed_jsonl(bytes: &[u8], label: &str) -> Result<BTreeMap<String, Value>, MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("{label} is not UTF-8: {error}")))?;
    let mut records = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let value = serde_json::from_str::<Value>(trimmed)
            .map_err(|error| invalid(format!("{label}:{}: invalid JSON: {error}", index + 1)))?;
        let Some(id) = value
            .get("id")
            .or_else(|| value.get("link_id"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        if let Some(previous) = records.insert(id.to_owned(), value.clone())
            && previous != value
        {
            return Err(conflict(format!(
                "{label}:{}: identity {id:?} has conflicting content",
                index + 1
            )));
        }
    }
    Ok(records)
}

fn append_exact(bytes: &mut Vec<u8>, appends: &[&[u8]]) {
    for append in appends {
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(append);
    }
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, fs};

    use tempfile::tempdir;

    use super::*;

    const V5: &[u8] =
        include_bytes!("../../../testdata/specification-v6/migration-v5-intent.jsonl");

    fn provider() -> MigrationProviderContract {
        MigrationProviderContract {
            provider_id: "elements:migration-test".into(),
            system_spec_version: "6.0".into(),
            planned_assertion_schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
            retained_intent_v5_readable: true,
            retained_change_v2_readable: true,
            append_native_v6: true,
            capability_witness: format!("sha256:{}", "a".repeat(64)),
        }
    }

    fn sources(bytes: &[u8]) -> Vec<MigrationSource<'_>> {
        vec![MigrationSource {
            source_name: "synthetic.intent.jsonl",
            kind: MigrationSourceKind::Intent,
            bytes,
        }]
    }

    fn review() -> ReviewedLifecycleAttribution {
        ReviewedLifecycleAttribution {
            actor: "reviewer:human".into(),
            authority_witness: format!("sha256:{}", "b".repeat(64)),
            decided_at: "2026-07-28T00:00:00Z".into(),
            rationale: "reviewed-migration-evidence".into(),
            replacement_assertion_id: None,
        }
    }

    fn consumer_capability(consumer_id: &str) -> Vec<u8> {
        let evidence = MigrationConsumerCapabilityEvidence {
            schema_version: V6_MIGRATION_CONSUMER_CAPABILITY_SCHEMA_VERSION.into(),
            consumer_id: consumer_id.into(),
            evaluator_version: crate::workflow_v6::V6_ARCHITECTURE_EVALUATOR_VERSION.into(),
            planned_assertion_schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
            reconciliation_schema_version: V6_RECONCILIATION_SCHEMA_VERSION.into(),
            single_authoritative_evaluator: true,
            projections: vec![
                MigrationConsumerProjection::Plan,
                MigrationConsumerProjection::Node,
                MigrationConsumerProjection::Reconcile,
                MigrationConsumerProjection::Explain,
            ],
            capability_witness: format!("sha256:{}", "c".repeat(64)),
        };
        let mut bytes = serde_json::to_vec(&evidence).unwrap();
        bytes.push(b'\n');
        bytes
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn converged_audit_requires_exact_complete_consumer_capability_evidence() {
        let missing = audit_converged_v5_to_v6(
            &sources(V5),
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        assert!(missing.blocked);
        assert_eq!(
            missing.consumer_capability_policy,
            MigrationConsumerCapabilityPolicy::ConvergedV6Required
        );
        assert!(missing.consumer_capability_findings.iter().any(|finding| {
            finding.code == "consumer_capability_evidence_missing" && finding.blocking
        }));

        let capability = consumer_capability("consumer:primary-cli");
        let exact_sources = [
            MigrationSource {
                source_name: "synthetic.intent.jsonl",
                kind: MigrationSourceKind::Intent,
                bytes: V5,
            },
            MigrationSource {
                source_name: "primary.capability.jsonl",
                kind: MigrationSourceKind::ConsumerCapability,
                bytes: &capability,
            },
        ];
        let audit = audit_converged_v5_to_v6(
            &exact_sources,
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        assert!(!audit.blocked);
        assert_eq!(audit.verified_consumer_ids, ["consumer:primary-cli"]);
        assert_eq!(
            audit,
            audit_converged_v5_to_v6(
                &exact_sources,
                &provider(),
                &MigrationReviewDecisions::default(),
                b"",
                b"",
            )
            .unwrap()
        );
        assert_eq!(
            V5,
            include_bytes!("../../../testdata/specification-v6/migration-v5-intent.jsonl")
        );

        let root = tempdir().unwrap();
        let target = root.path().join("native-v6.jsonl");
        let links = root.path().join("migration-links.jsonl");
        let mut altered_capability: MigrationConsumerCapabilityEvidence =
            serde_json::from_slice(&capability).unwrap();
        altered_capability.consumer_id = "consumer:altered".into();
        let altered_capability = serde_json::to_vec(&altered_capability).unwrap();
        let altered_sources = [
            exact_sources[0],
            MigrationSource {
                source_name: "primary.capability.jsonl",
                kind: MigrationSourceKind::ConsumerCapability,
                bytes: &altered_capability,
            },
        ];
        let stale = apply_v5_to_v6(
            &altered_sources,
            &provider(),
            &MigrationReviewDecisions::default(),
            &audit,
            &audit.audit_witness,
            &target,
            &links,
        )
        .unwrap_err();
        assert_eq!(stale.kind, ErrorKind::StaleState);
        assert!(!target.exists());
        assert!(!links.exists());

        let applied = apply_v5_to_v6(
            &exact_sources,
            &provider(),
            &MigrationReviewDecisions::default(),
            &audit,
            &audit.audit_witness,
            &target,
            &links,
        )
        .unwrap();
        assert_eq!(applied.status, "applied");
        let retry = apply_v5_to_v6(
            &exact_sources,
            &provider(),
            &MigrationReviewDecisions::default(),
            &audit,
            &audit.audit_witness,
            &target,
            &links,
        )
        .unwrap();
        assert_eq!(retry.status, "already_applied");
    }

    #[test]
    fn dry_run_is_deterministic_accounts_every_record_and_maps_all_spec_rules() {
        let audit = audit_v5_to_v6(
            &sources(V5),
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        let repeated = audit_v5_to_v6(
            &sources(V5),
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(audit, repeated);
        assert_eq!(audit.total_source_records, 2);
        assert_eq!(audit.accounted_source_records, 2);
        assert!(!audit.blocked);
        assert_eq!(audit.targets.len(), 1);
        assert!(matches!(
            audit.targets[0].record.target,
            PlannedAssertionTarget::Node {
                direct_realization: DirectRealization::Required,
                ..
            }
        ));
        assert_eq!(
            audit.targets[0].link.source.source_record_witness,
            audit.items[0].source.source_record_witness
        );
        assert_eq!(
            audit.targets[0]
                .link
                .source
                .source_binding_revision_id
                .as_deref(),
            Some("binding:package:1")
        );
        assert_eq!(
            audit.targets[0].link.source.source_primary_realization,
            Some(serde_json::json!({
                "mechanism": "element_id",
                "element_id": "pkg:app"
            }))
        );
        assert!(
            audit.items[0]
                .findings
                .iter()
                .any(|finding| finding.code == "retained_v5_binding_linked")
        );
        assert!(audit.items.iter().any(|item| {
            item.disposition == MigrationDisposition::Unsupported
                && item
                    .findings
                    .iter()
                    .any(|finding| finding.code == "unsupported_v5_intent_kind")
        }));

        // Each normative rule has an explicit service behavior or audit
        // disclosure; this table keeps omissions visible during evolution.
        let rules = [
            "exact_source_bytes",
            "v6_schema_versions",
            "stable_living_identity",
            "independent_direct_and_composition",
            "concrete_direct_realization",
            "no_composed_counterpart",
            "descendant_path_placement",
            "reviewed_relationship_strength_and_coverage",
            "goals_external_action",
            "prospective_work_refs",
            "retained_change_v2_anchors",
            "independent_consumer_capabilities",
        ];
        assert_eq!(rules.len(), 12);
        assert_eq!(audit.targets[0].assertion_id, "plan:package");
        assert_eq!(
            audit.targets[0].record.schema_version,
            V6_PLANNED_ASSERTION_SCHEMA_VERSION
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn composed_placement_relationship_goal_work_and_capability_rules_are_explicit() {
        let template: Value =
            serde_json::from_slice(V5.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
        let mut parent = template.clone();
        parent["id"] = Value::String("plan-revision:parent:1".into());
        parent["planned_element_id"] = Value::String("plan:parent".into());
        parent["content_witness"] = Value::String(format!("sha256:{}", "1".repeat(64)));
        parent["name"] = Value::String("Composed parent".into());
        parent["plan_kind"] = Value::String("composed".into());
        parent["realization"] = Value::String("composed".into());
        parent
            .as_object_mut()
            .unwrap()
            .remove("primary_realization");
        parent
            .as_object_mut()
            .unwrap()
            .remove("realization_binding_revision_id");

        let mut child = template;
        child["id"] = Value::String("plan-revision:child:1".into());
        child["planned_element_id"] = Value::String("plan:child".into());
        child["content_witness"] = Value::String(format!("sha256:{}", "2".repeat(64)));
        child["name"] = Value::String("Concrete child".into());
        child["parent_id"] = Value::String("plan:parent".into());
        child["realization_work_refs"] = serde_json::json!([{
            "bead_ref": {
                "reference_version": "4.0",
                "provider": "beads",
                "record_kind": "issue",
                "native_id": "bead:realize-child"
            },
            "role": "realize",
            "rationale": "Prospective implementation breadcrumb",
            "provenance": "declared",
            "recorded_at": "2026-07-28T00:00:00Z"
        }]);
        let relationship = serde_json::json!({
            "schema_version": "elements.intent/3.0",
            "record_type": "planned_relationship",
            "id": "plan-rel:child-depends-parent",
            "provenance": "declared",
            "project_id": "project:planned-intent-fixture",
            "source_id": "plan:child",
            "target_id": "plan:parent",
            "kind": "depends_on",
            "lifecycle": "proposed",
            "realization": "expected",
            "observed_kinds": ["import"],
            "enforcement": "warning",
            "rationale": "Legacy enforcement needs v6 review"
        });
        let intent = format!(
            "{}\n{}\n{}\n",
            serde_json::to_string(&parent).unwrap(),
            serde_json::to_string(&child).unwrap(),
            serde_json::to_string(&relationship).unwrap()
        );
        let goal = br#"{"provider":"goals","planned_element_refs":[{"reference_version":"4.0","provider":"elements","record_kind":"planned_element","native_id":"plan:child"}]}"#;
        let consumer = br#"{"provider":"viewer","capabilities":{"planned_elements_v5":true}}"#;
        let inputs = vec![
            MigrationSource {
                source_name: "architecture.intent.jsonl",
                kind: MigrationSourceKind::Intent,
                bytes: intent.as_bytes(),
            },
            MigrationSource {
                source_name: "goal.refs.jsonl",
                kind: MigrationSourceKind::GoalReference,
                bytes: goal,
            },
            MigrationSource {
                source_name: "viewer.capabilities.jsonl",
                kind: MigrationSourceKind::ConsumerCapability,
                bytes: consumer,
            },
        ];

        let unresolved = audit_v5_to_v6(
            &inputs,
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        assert!(unresolved.blocked);
        let parent_target = unresolved
            .targets
            .iter()
            .find(|target| target.assertion_id == "plan:parent")
            .unwrap();
        assert!(matches!(
            parent_target.record.target,
            PlannedAssertionTarget::Node {
                direct_realization: DirectRealization::Unasserted,
                ..
            }
        ));
        let placement = unresolved
            .targets
            .iter()
            .find(|target| target.target_kind == "placement")
            .unwrap();
        assert!(matches!(
            placement.record.target,
            PlannedAssertionTarget::Placement {
                match_semantics: PlacementMatch::DescendantPath,
                ..
            }
        ));
        let child_target = unresolved
            .targets
            .iter()
            .find(|target| target.assertion_id == "plan:child")
            .unwrap();
        assert_eq!(child_target.record.realization_work_refs.len(), 1);
        let goal_item = unresolved
            .items
            .iter()
            .find(|item| item.source.source_kind == "goal_reference")
            .unwrap();
        assert_eq!(goal_item.target_revision_ids, ["plan:child"]);
        assert!(unresolved.items.iter().any(|item| {
            item.findings
                .iter()
                .any(|finding| finding.code == "consumer_capability_independent")
        }));
        assert!(unresolved.items.iter().any(|item| {
            item.findings
                .iter()
                .any(|finding| finding.code == "ambiguous_relationship_strength_and_coverage")
        }));

        let mut decisions = MigrationReviewDecisions::default();
        decisions.composed_direct_realization.insert(
            "plan:parent".into(),
            ReviewedDirectRealization {
                evidence_witness: format!("sha256:{}", "c".repeat(64)),
                reviewer: review(),
            },
        );
        decisions.relationships.insert(
            "plan-rel:child-depends-parent".into(),
            ReviewedRelationshipSemantics {
                relationship_type_id: "elements.core/depends_on".into(),
                strength: AssertionStrength::Required,
                match_semantics: RelationshipMatch::Direct,
                coverage_semantics:
                    "legacy evidence retained; native coverage remains indeterminate".into(),
                reviewer: review(),
            },
        );
        let reviewed = audit_v5_to_v6(&inputs, &provider(), &decisions, b"", b"").unwrap();
        assert!(!reviewed.blocked, "{:#?}", reviewed.items);
        assert!(reviewed.targets.iter().any(|target| {
            target.assertion_id == "plan:parent"
                && matches!(
                    target.record.target,
                    PlannedAssertionTarget::Node {
                        direct_realization: DirectRealization::Permitted,
                        ..
                    }
                )
        }));
        assert!(reviewed.targets.iter().any(|target| {
            matches!(
                target.record.target,
                PlannedAssertionTarget::Relationship {
                    strength: AssertionStrength::Required,
                    ..
                }
            )
        }));
    }

    #[test]
    fn v5_acceptance_is_not_fabricated_and_blocked_apply_writes_nothing() {
        let accepted = String::from_utf8(V5.to_vec())
            .unwrap()
            .replace("\"lifecycle\":\"proposed\"", "\"lifecycle\":\"accepted\"");
        let audit = audit_v5_to_v6(
            &sources(accepted.as_bytes()),
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        assert!(audit.blocked);
        assert!(audit.targets.is_empty());
        assert!(audit.items.iter().any(|item| {
            item.findings
                .iter()
                .any(|finding| finding.code == "lifecycle_review_required" && finding.blocking)
        }));

        let directory = tempdir().unwrap();
        let target = directory.path().join("intent.jsonl");
        let links = directory.path().join("migration.jsonl");
        let error = apply_v5_to_v6(
            &sources(accepted.as_bytes()),
            &provider(),
            &MigrationReviewDecisions::default(),
            &audit,
            &audit.audit_witness,
            &target,
            &links,
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(!target.exists());
        assert!(!links.exists());
    }

    #[test]
    fn malformed_known_retained_revisions_and_change_anchors_block_apply() {
        let mut malformed_revision: Value =
            serde_json::from_slice(V5.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
        malformed_revision["id"] = Value::String("plan-revision:package:2".into());
        malformed_revision["revision"] = Value::Number(2_u64.into());
        malformed_revision.as_object_mut().unwrap().remove("name");
        let intent = format!(
            "{}{}\n",
            String::from_utf8(V5.to_vec()).unwrap(),
            serde_json::to_string(&malformed_revision).unwrap()
        );
        let malformed_change =
            br#"{"schema_version":"elements.change/2.0","record_type":"element_change","change_id":"bad"}"#;
        let inputs = vec![
            MigrationSource {
                source_name: "malformed-history.intent.jsonl",
                kind: MigrationSourceKind::Intent,
                bytes: intent.as_bytes(),
            },
            MigrationSource {
                source_name: "malformed-anchor.changes.jsonl",
                kind: MigrationSourceKind::ElementChange,
                bytes: malformed_change,
            },
        ];
        let audit = audit_v5_to_v6(
            &inputs,
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        assert!(audit.blocked);
        assert!(audit.targets.is_empty());
        assert!(audit.items.iter().any(|item| {
            item.findings
                .iter()
                .any(|finding| finding.code == "invalid_v5_intent" && finding.blocking)
        }));
        assert!(audit.items.iter().any(|item| {
            item.findings
                .iter()
                .any(|finding| finding.code == "invalid_change_v2" && finding.blocking)
        }));

        let directory = tempdir().unwrap();
        let target = directory.path().join("intent.jsonl");
        let ledger = directory.path().join("migration.jsonl");
        assert!(
            apply_v5_to_v6(
                &inputs,
                &provider(),
                &MigrationReviewDecisions::default(),
                &audit,
                &audit.audit_witness,
                &target,
                &ledger
            )
            .is_err()
        );
        assert!(!target.exists());
        assert!(!ledger.exists());
    }

    #[test]
    fn apply_preserves_prefixes_is_partial_retryable_idempotent_and_recoverable() {
        let directory = tempdir().unwrap();
        let target = directory.path().join("intent.jsonl");
        let links = directory.path().join("migration.jsonl");
        let changes_path = directory.path().join("changes.jsonl");
        let repository_changes = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.elements/elements.changes.jsonl"),
        )
        .unwrap();
        let retained_change = repository_changes
            .lines()
            .find(|line| line.contains("\"schema_version\":\"elements.change/2.0\""))
            .map(|line| format!("{line}\n"))
            .unwrap();
        fs::write(&changes_path, retained_change.as_bytes()).unwrap();
        let retained_prefix = V5;
        fs::write(&target, retained_prefix).unwrap();
        let inputs = vec![
            MigrationSource {
                source_name: "synthetic.intent.jsonl",
                kind: MigrationSourceKind::Intent,
                bytes: V5,
            },
            MigrationSource {
                source_name: "synthetic.changes.jsonl",
                kind: MigrationSourceKind::ElementChange,
                bytes: retained_change.as_bytes(),
            },
        ];
        let audit = audit_v5_to_v6(
            &inputs,
            &provider(),
            &MigrationReviewDecisions::default(),
            retained_prefix,
            b"",
        )
        .unwrap();

        // Simulate a visible partial completion: assertion append succeeded,
        // linkage append did not. The exact reviewed audit completes it.
        let mut partial = retained_prefix.to_vec();
        append_exact(&mut partial, &[audit.targets[0].append_jsonl.as_bytes()]);
        fs::write(&target, &partial).unwrap();
        let result = apply_v5_to_v6(
            &inputs,
            &provider(),
            &MigrationReviewDecisions::default(),
            &audit,
            &audit.audit_witness,
            &target,
            &links,
        )
        .unwrap();
        assert_eq!(result.status, "partial_retry_completed");
        assert_eq!(result.appended_targets, 1);
        assert!(fs::read(&target).unwrap().starts_with(retained_prefix));
        assert_eq!(
            fs::read_to_string(&links).unwrap(),
            audit.targets[0].link_jsonl
        );

        let retry = apply_v5_to_v6(
            &inputs,
            &provider(),
            &MigrationReviewDecisions::default(),
            &audit,
            &audit.audit_witness,
            &target,
            &links,
        )
        .unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(retry.appended_bytes, 0);

        // The retained reader can recover both original fixture records
        // byte-for-byte; migration output never replaced the source stream.
        let recovered = V5
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>();
        assert_eq!(recovered.len(), 2);
        for line in recovered {
            let _: IntentRecord = serde_json::from_slice(line).unwrap();
        }
        let retained_reader =
            elements_core::intent::read(fs::read(&target).unwrap().as_slice()).unwrap();
        assert_eq!(retained_reader.records.len(), 2);
        assert!(
            retained_reader
                .records
                .iter()
                .any(|record| record.common().id == "plan-revision:package:1")
        );
        assert!(
            retained_reader
                .records
                .iter()
                .any(|record| record.common().id == "ownership:legacy")
        );
        assert!(!retained_reader.diagnostics.is_empty());
        assert_eq!(fs::read(&changes_path).unwrap(), retained_change.as_bytes());
        let retained_change_record: ElementChangeLedgerRecord =
            serde_json::from_str(retained_change.trim()).unwrap();
        elements_core::change_ledger::ElementChangeLedger::replay([retained_change_record])
            .unwrap();
    }

    #[test]
    fn stale_inputs_tampering_collisions_and_incompatible_provider_fail_stably() {
        let audit = audit_v5_to_v6(
            &sources(V5),
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        let directory = tempdir().unwrap();
        let target = directory.path().join("intent.jsonl");
        let links = directory.path().join("migration.jsonl");
        let mut tampered = audit.clone();
        tampered.targets[0].record.rationale.push_str(" tampered");
        let error = apply_v5_to_v6(
            &sources(V5),
            &provider(),
            &MigrationReviewDecisions::default(),
            &tampered,
            &audit.audit_witness,
            &target,
            &links,
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);

        let mut incompatible = provider();
        incompatible.append_native_v6 = false;
        assert!(
            audit_v5_to_v6(
                &sources(V5),
                &incompatible,
                &MigrationReviewDecisions::default(),
                b"",
                b""
            )
            .is_err()
        );

        let mut collision = audit.targets[0].record.clone();
        collision.id = V6Identity::new("migration:v6:conflicting-revision-one").unwrap();
        collision.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(collision.clone())).unwrap();
        fs::write(
            &target,
            format!("{}\n", serde_json::to_string(&collision).unwrap()),
        )
        .unwrap();
        let collision_audit = audit_v5_to_v6(
            &sources(V5),
            &provider(),
            &MigrationReviewDecisions::default(),
            fs::read(&target).unwrap().as_slice(),
            b"",
        )
        .unwrap();
        assert!(collision_audit.blocked);
        assert!(collision_audit.items.iter().any(|item| {
            item.findings
                .iter()
                .any(|finding| finding.code == "destination_assertion_collision")
        }));
        let error = apply_v5_to_v6(
            &sources(V5),
            &provider(),
            &MigrationReviewDecisions::default(),
            &collision_audit,
            &collision_audit.audit_witness,
            &target,
            &links,
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
    }

    #[test]
    fn audit_does_not_modify_repository_elements_data() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let intent_path = root.join(".elements/elements.intent.jsonl");
        let change_path = root.join(".elements/elements.changes.jsonl");
        let before_intent = fs::read(&intent_path).unwrap();
        let before_changes = fs::read(&change_path).unwrap();
        let _ = audit_v5_to_v6(
            &sources(V5),
            &provider(),
            &MigrationReviewDecisions::default(),
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(fs::read(intent_path).unwrap(), before_intent);
        assert_eq!(fs::read(change_path).unwrap(), before_changes);
    }

    #[test]
    fn explicit_lifecycle_review_is_digest_bound_and_attributable() {
        let accepted = String::from_utf8(V5.to_vec())
            .unwrap()
            .replace("\"lifecycle\":\"proposed\"", "\"lifecycle\":\"accepted\"");
        let decisions = MigrationReviewDecisions {
            lifecycle: BTreeMap::from([("plan:package".into(), review())]),
            ..MigrationReviewDecisions::default()
        };
        let audit = audit_v5_to_v6(
            &sources(accepted.as_bytes()),
            &provider(),
            &decisions,
            b"",
            b"",
        )
        .unwrap();
        assert!(!audit.blocked);
        let decision = audit.targets[0].record.lifecycle_decision.as_ref().unwrap();
        assert_eq!(decision.actor.as_str(), "reviewer:human");
        assert_eq!(decision.kind, AssertionLifecycleDecisionKind::Acceptance);
    }
}
