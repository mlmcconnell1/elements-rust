//! Read-only Specification 6 compatibility views over retained v5 records.
//!
//! A compatibility projection is evidence about an existing record. It is
//! deliberately not a v6 retained assertion, graph fact, coverage statement,
//! correspondence, or migration write.

use elements_schema::{
    ELEMENT_CHANGE_SCHEMA_VERSION, ELEMENT_CHANGE_V2_SCHEMA_VERSION, ElementChangeLedgerRecord,
    ExternalReference, IntentLifecycle, IntentRecord, IntentRecordType, PlannedElementKind,
    PlannedLifecycleDecision, PlannedRelationshipKind, PlannedSpecificity, PolicyEnforcement,
    PrimaryRealizationDeclaration, ProjectId, RealizationWorkReference, SupportingObservedEvidence,
    V5_INTENT_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Wire version of the read-only compatibility view.
pub const V6_COMPATIBILITY_PROJECTION_SCHEMA_VERSION: &str =
    "elements.compatibility_projection/1.0";
/// Default number of projection or audit entries returned in one page.
pub const DEFAULT_COMPATIBILITY_PAGE_LIMIT: usize = 100;
/// Hard bound for one compatibility-projection page.
pub const MAX_COMPATIBILITY_PAGE_LIMIT: usize = 1_000;

/// The parser appropriate for one retained source stream.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CompatibilitySourceKind {
    Intent,
    ElementChange,
    Reference,
}

impl CompatibilitySourceKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::ElementChange => "element_change",
            Self::Reference => "reference",
        }
    }
}

/// One immutable input to a projection request.
#[derive(Clone, Copy, Debug)]
pub struct CompatibilitySource<'a> {
    pub source_name: &'a str,
    pub kind: CompatibilitySourceKind,
    pub bytes: &'a [u8],
}

/// Bounded page selection. Continuations are bound to the exact source bytes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CompatibilityPageRequest {
    pub limit: Option<usize>,
    pub continuation: Option<String>,
}

/// Capability disclosure that prevents compatibility evidence from being
/// mistaken for native v6 support.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityCapabilitySupport {
    ReadOnlyProjection,
    Unsupported,
}

/// Capability disclosure that prevents compatibility evidence from being
/// mistaken for native v6 support.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityProjectionCapabilities {
    pub v5_projection: CompatibilityCapabilitySupport,
    pub intent_v5: CompatibilityCapabilitySupport,
    pub element_change_v5: CompatibilityCapabilitySupport,
    pub reference_v4: CompatibilityCapabilitySupport,
    pub native_v6_planned_assertions: CompatibilityCapabilitySupport,
    pub native_v6_semantic_graph: CompatibilityCapabilitySupport,
    pub native_v6_observation_coverage: CompatibilityCapabilitySupport,
    pub native_v6_level_skipping: CompatibilityCapabilitySupport,
}

impl Default for CompatibilityProjectionCapabilities {
    fn default() -> Self {
        Self {
            v5_projection: CompatibilityCapabilitySupport::ReadOnlyProjection,
            intent_v5: CompatibilityCapabilitySupport::ReadOnlyProjection,
            element_change_v5: CompatibilityCapabilitySupport::ReadOnlyProjection,
            reference_v4: CompatibilityCapabilitySupport::ReadOnlyProjection,
            native_v6_planned_assertions: CompatibilityCapabilitySupport::Unsupported,
            native_v6_semantic_graph: CompatibilityCapabilitySupport::Unsupported,
            native_v6_observation_coverage: CompatibilityCapabilitySupport::Unsupported,
            native_v6_level_skipping: CompatibilityCapabilitySupport::Unsupported,
        }
    }
}

/// Exact provenance shared by every successful compatibility projection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityProjectionProvenance {
    pub mode: String,
    pub read_only: bool,
    pub native_v6_fact: bool,
    pub source_name: String,
    pub source_line: usize,
    pub source_schema_version: String,
    pub source_record_witness: String,
}

/// Compatibility interpretation of v5 `plan_kind`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectRealizationCompatibility {
    /// A v5 concrete plan can be directly realized, but this view does not
    /// assert that its retained mechanism currently resolves.
    Capable,
    /// A composed plan requires reviewed correspondence or migration evidence
    /// before it can gain a direct observed counterpart.
    RequiresReviewedEvidence,
}

/// Composition remains independently open for v5 concrete and composed plans.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompositionCompatibility {
    Open,
}

/// Conservative placement semantics for a v5 `parent_id`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityPlacement {
    pub ancestor_id: String,
    pub semantics: String,
    pub direct_containment_established: bool,
    pub uncertainty: String,
}

/// Read-only view of one exact retained v5 planned Element revision.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedElementCompatibilityProjection {
    pub provenance: CompatibilityProjectionProvenance,
    pub stable_id: String,
    pub retained_revision_id: String,
    pub revision: u64,
    pub content_witness: String,
    pub project_id: Option<ProjectId>,
    pub name: String,
    pub specificity: PlannedSpecificity,
    pub lifecycle: IntentLifecycle,
    pub lifecycle_decision: Option<PlannedLifecycleDecision>,
    pub direct_realization: DirectRealizationCompatibility,
    pub composition: CompositionCompatibility,
    pub retained_primary_realization: Option<PrimaryRealizationDeclaration>,
    pub retained_binding_revision_id: Option<String>,
    pub supporting_observed_evidence: Vec<SupportingObservedEvidence>,
    pub realization_work_refs: Vec<RealizationWorkReference>,
    pub placement: Option<CompatibilityPlacement>,
    pub original_record: String,
}

/// Conservative interpretation of legacy relationship enforcement.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyRelationshipSemantics {
    AmbiguousRequiresReview,
}

/// Read-only view of a retained v5 planned relationship.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedRelationshipCompatibilityProjection {
    pub provenance: CompatibilityProjectionProvenance,
    pub retained_id: String,
    pub source_id: String,
    pub target_id: String,
    pub kind: PlannedRelationshipKind,
    pub lifecycle: IntentLifecycle,
    pub retained_observed_kinds: Vec<elements_schema::DependencyKind>,
    pub retained_enforcement: Option<PolicyEnforcement>,
    pub strength: LegacyRelationshipSemantics,
    pub coverage: LegacyRelationshipSemantics,
    pub requires_review: bool,
    pub original_record: String,
}

/// Any valid v5 intent record outside the two planned-record specializations.
/// The payload remains available without assigning new v6 meaning.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedIntentCompatibilityProjection {
    pub provenance: CompatibilityProjectionProvenance,
    pub retained_id: String,
    pub record_type: IntentRecordType,
    pub semantic_interpretation: String,
    pub retained_record: Value,
    pub original_record: String,
}

/// Read-only view of an immutable v5-era Element-change ledger record.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ElementChangeCompatibilityProjection {
    pub provenance: CompatibilityProjectionProvenance,
    pub native_id: String,
    pub record_type: String,
    pub anchors: Vec<Value>,
    pub reference_envelopes: Vec<Value>,
    pub retained_record: Value,
    pub original_record: String,
}

/// Read-only view of a Specification 4.0 provider reference envelope.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceCompatibilityProjection {
    pub provenance: CompatibilityProjectionProvenance,
    pub provider: String,
    pub record_kind: String,
    pub native_id: String,
    pub project_id: Option<String>,
    pub retained_reference: Value,
    pub original_record: String,
}

/// A supported compatibility view or one bounded typed audit result.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "entry_type", rename_all = "snake_case")]
pub enum CompatibilityProjectionEntry {
    PlannedElement(Box<PlannedElementCompatibilityProjection>),
    PlannedRelationship(PlannedRelationshipCompatibilityProjection),
    RetainedIntent(RetainedIntentCompatibilityProjection),
    ElementChange(ElementChangeCompatibilityProjection),
    Reference(ReferenceCompatibilityProjection),
    Audit(CompatibilityAuditItem),
}

/// Stable audit categories for records that cannot be projected.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityAuditCode {
    InvalidUtf8,
    InvalidJson,
    InvalidRecord,
    UnsupportedSchema,
    UnsupportedRecordType,
}

/// A typed, source-attributed unsupported-record result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityAuditItem {
    pub code: CompatibilityAuditCode,
    pub source_name: String,
    pub source_line: usize,
    pub source_kind: String,
    pub schema_version: Option<String>,
    pub record_type: Option<String>,
    pub source_record_witness: String,
    pub message: String,
    pub original_record: Option<String>,
}

/// One deterministic page over both supported projections and audit items.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityProjectionPage {
    pub schema_version: String,
    pub system_spec_version: String,
    pub read_only: bool,
    pub source_set_witness: String,
    pub capabilities: CompatibilityProjectionCapabilities,
    pub total_entries: usize,
    pub returned_entries: usize,
    pub items: Vec<CompatibilityProjectionEntry>,
    pub next_continuation: Option<String>,
}

/// Stable request failures. Record-level failures are returned as audit items.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum CompatibilityProjectionError {
    InvalidLimit { requested: usize, maximum: usize },
    InvalidContinuation,
    StaleContinuation,
}

impl std::fmt::Display for CompatibilityProjectionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLimit { requested, maximum } => {
                write!(formatter, "page limit {requested} is outside 1..={maximum}")
            }
            Self::InvalidContinuation => formatter.write_str("invalid continuation token"),
            Self::StaleContinuation => {
                formatter.write_str("continuation does not match the retained source bytes")
            }
        }
    }
}

impl std::error::Error for CompatibilityProjectionError {}

#[derive(Clone, Debug)]
struct OrderedEntry {
    sort_key: String,
    entry: CompatibilityProjectionEntry,
}

/// Projects retained v5 inputs without writing, normalizing, or reserializing
/// any source record.
///
/// The same source bytes and request always produce the same page. Source
/// argument order is irrelevant. A continuation is rejected after any source
/// byte changes.
///
/// # Errors
///
/// Returns a request error for an invalid limit or continuation. Unsupported
/// records are represented as typed audit entries instead of aborting the page.
pub fn project_v5_compatibility(
    sources: &[CompatibilitySource<'_>],
    request: &CompatibilityPageRequest,
) -> Result<CompatibilityProjectionPage, CompatibilityProjectionError> {
    let limit = request.limit.unwrap_or(DEFAULT_COMPATIBILITY_PAGE_LIMIT);
    if limit == 0 || limit > MAX_COMPATIBILITY_PAGE_LIMIT {
        return Err(CompatibilityProjectionError::InvalidLimit {
            requested: limit,
            maximum: MAX_COMPATIBILITY_PAGE_LIMIT,
        });
    }

    let source_set_witness = source_set_witness(sources);
    let offset = continuation_offset(request.continuation.as_deref(), &source_set_witness)?;
    let mut ordered_sources = sources.iter().collect::<Vec<_>>();
    ordered_sources.sort_by(|left, right| {
        (left.source_name, left.kind, exact_witness(left.bytes)).cmp(&(
            right.source_name,
            right.kind,
            exact_witness(right.bytes),
        ))
    });

    let mut entries = Vec::new();
    for source in ordered_sources {
        project_source(source, &mut entries);
    }
    entries.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));

    let total_entries = entries.len();
    if offset > total_entries {
        return Err(CompatibilityProjectionError::InvalidContinuation);
    }
    let start = offset;
    let end = start.saturating_add(limit).min(total_entries);
    let items = entries[start..end]
        .iter()
        .map(|entry| entry.entry.clone())
        .collect::<Vec<_>>();
    let next_continuation = (end < total_entries).then(|| {
        format!(
            "v1|{}|{end}",
            source_set_witness.trim_start_matches("sha256:")
        )
    });

    Ok(CompatibilityProjectionPage {
        schema_version: V6_COMPATIBILITY_PROJECTION_SCHEMA_VERSION.into(),
        system_spec_version: "6.0".into(),
        read_only: true,
        source_set_witness,
        capabilities: CompatibilityProjectionCapabilities::default(),
        total_entries,
        returned_entries: items.len(),
        items,
        next_continuation,
    })
}

fn continuation_offset(
    continuation: Option<&str>,
    source_set_witness: &str,
) -> Result<usize, CompatibilityProjectionError> {
    let Some(continuation) = continuation else {
        return Ok(0);
    };
    let mut parts = continuation.split('|');
    let (Some("v1"), Some(witness), Some(offset), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(CompatibilityProjectionError::InvalidContinuation);
    };
    if witness != source_set_witness.trim_start_matches("sha256:") {
        return Err(CompatibilityProjectionError::StaleContinuation);
    }
    offset
        .parse::<usize>()
        .map_err(|_| CompatibilityProjectionError::InvalidContinuation)
}

fn source_set_witness(sources: &[CompatibilitySource<'_>]) -> String {
    let mut inputs = sources
        .iter()
        .map(|source| {
            (
                source.source_name,
                source.kind.label(),
                exact_witness(source.bytes),
            )
        })
        .collect::<Vec<_>>();
    inputs.sort();
    let mut digest = Sha256::new();
    digest.update(b"elements.compatibility-projection.source-set/1\0");
    for (name, kind, witness) in inputs {
        digest.update(name.as_bytes());
        digest.update([0]);
        digest.update(kind.as_bytes());
        digest.update([0]);
        digest.update(witness.as_bytes());
        digest.update([0]);
    }
    format!("sha256:{:x}", digest.finalize())
}

fn exact_witness(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"elements.compatibility-projection.source-record/1\0");
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn project_source(source: &CompatibilitySource<'_>, entries: &mut Vec<OrderedEntry>) {
    for (index, bytes) in source.bytes.split(|byte| *byte == b'\n').enumerate() {
        let source_line = index + 1;
        if bytes.is_empty() {
            continue;
        }
        let Ok(original) = std::str::from_utf8(bytes) else {
            push_audit(
                entries,
                source,
                source_line,
                bytes,
                None,
                None,
                CompatibilityAuditCode::InvalidUtf8,
                "record is not valid UTF-8",
                None,
            );
            continue;
        };
        let trimmed = original.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(original) else {
            push_audit(
                entries,
                source,
                source_line,
                bytes,
                None,
                None,
                CompatibilityAuditCode::InvalidJson,
                "record is not valid JSON",
                Some(original.to_owned()),
            );
            continue;
        };
        let schema_version = value
            .get("schema_version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let record_type = value
            .get("record_type")
            .and_then(Value::as_str)
            .map(str::to_owned);
        match source.kind {
            CompatibilitySourceKind::Intent => project_intent(
                entries,
                source,
                source_line,
                bytes,
                original,
                value,
                schema_version,
                record_type,
            ),
            CompatibilitySourceKind::ElementChange => project_change(
                entries,
                source,
                source_line,
                bytes,
                original,
                value,
                schema_version,
                record_type,
            ),
            CompatibilitySourceKind::Reference => {
                project_reference(entries, source, source_line, bytes, original, value);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn project_intent(
    entries: &mut Vec<OrderedEntry>,
    source: &CompatibilitySource<'_>,
    source_line: usize,
    bytes: &[u8],
    original: &str,
    value: Value,
    schema_version: Option<String>,
    record_type: Option<String>,
) {
    if schema_version.as_deref() != Some(V5_INTENT_SCHEMA_VERSION) {
        push_audit(
            entries,
            source,
            source_line,
            bytes,
            schema_version,
            record_type,
            CompatibilityAuditCode::UnsupportedSchema,
            "intent compatibility projection supports only elements.intent/3.0",
            Some(original.to_owned()),
        );
        return;
    }
    if !matches!(
        record_type.as_deref(),
        Some(
            "intended_boundary"
                | "relationship_rule"
                | "layer"
                | "ownership"
                | "applicability"
                | "planned_element"
                | "planned_relationship"
        )
    ) {
        push_audit(
            entries,
            source,
            source_line,
            bytes,
            schema_version,
            record_type,
            CompatibilityAuditCode::UnsupportedRecordType,
            "record_type is not supported by the retained elements.intent/3.0 reader",
            Some(original.to_owned()),
        );
        return;
    }
    let Ok(record) = serde_json::from_value::<IntentRecord>(value.clone()) else {
        push_audit(
            entries,
            source,
            source_line,
            bytes,
            schema_version,
            record_type,
            CompatibilityAuditCode::InvalidRecord,
            "record does not satisfy the retained elements.intent/3.0 contract",
            Some(original.to_owned()),
        );
        return;
    };
    if record.validate().has_errors() {
        push_audit(
            entries,
            source,
            source_line,
            bytes,
            schema_version,
            record_type,
            CompatibilityAuditCode::InvalidRecord,
            "record fails retained elements.intent/3.0 validation",
            Some(original.to_owned()),
        );
        return;
    }

    push_valid_intent_projection(entries, source, source_line, bytes, original, value, record);
}

fn push_valid_intent_projection(
    entries: &mut Vec<OrderedEntry>,
    source: &CompatibilitySource<'_>,
    source_line: usize,
    bytes: &[u8],
    original: &str,
    value: Value,
    record: IntentRecord,
) {
    let provenance = projection_provenance(source, source_line, V5_INTENT_SCHEMA_VERSION, bytes);
    match record {
        IntentRecord::PlannedElement(plan) => {
            push_planned_element_projection(
                entries,
                source,
                source_line,
                original,
                provenance,
                plan,
            );
        }
        IntentRecord::PlannedRelationship(relationship) => {
            push_planned_relationship_projection(
                entries,
                source,
                source_line,
                original,
                provenance,
                relationship,
            );
        }
        other => {
            let retained_id = other.common().id.clone();
            let retained_type = other.record_type();
            entries.push(OrderedEntry {
                sort_key: format!(
                    "2|retained_intent|{:?}|{retained_id}|{}|{:020}",
                    retained_type, source.source_name, source_line
                ),
                entry: CompatibilityProjectionEntry::RetainedIntent(
                    RetainedIntentCompatibilityProjection {
                        provenance,
                        retained_id,
                        record_type: retained_type,
                        semantic_interpretation:
                            "retained v5 evidence; no native v6 semantics inferred".into(),
                        retained_record: value,
                        original_record: original.to_owned(),
                    },
                ),
            });
        }
    }
}

fn push_planned_element_projection(
    entries: &mut Vec<OrderedEntry>,
    source: &CompatibilitySource<'_>,
    source_line: usize,
    original: &str,
    provenance: CompatibilityProjectionProvenance,
    plan: elements_schema::PlannedElement,
) {
    let direct_realization = match plan.plan_kind {
        Some(PlannedElementKind::Concrete) => DirectRealizationCompatibility::Capable,
        Some(PlannedElementKind::Composed) | None => {
            DirectRealizationCompatibility::RequiresReviewedEvidence
        }
    };
    let stable_id = plan.stable_id().to_owned();
    let retained_revision_id = plan.common.id.clone();
    let placement = plan.parent_id.map(|ancestor_id| CompatibilityPlacement {
        ancestor_id,
        semantics: "descendant_or_path".into(),
        direct_containment_established: false,
        uncertainty:
            "legacy parent_id does not establish direct containment without stronger evidence"
                .into(),
    });
    let retained_binding_revision_id = (!plan.realization_binding_revision_id.is_empty())
        .then_some(plan.realization_binding_revision_id);
    let sort_key = format!(
        "0|planned_element|{stable_id}|{:020}|{}|{:020}",
        plan.revision, source.source_name, source_line
    );
    entries.push(OrderedEntry {
        sort_key,
        entry: CompatibilityProjectionEntry::PlannedElement(Box::new(
            PlannedElementCompatibilityProjection {
                provenance,
                stable_id,
                retained_revision_id,
                revision: plan.revision,
                content_witness: plan.content_witness,
                project_id: plan.common.project_id,
                name: plan.name,
                specificity: plan.specificity,
                lifecycle: plan.lifecycle,
                lifecycle_decision: plan.lifecycle_decision,
                direct_realization,
                composition: CompositionCompatibility::Open,
                retained_primary_realization: plan.primary_realization,
                retained_binding_revision_id,
                supporting_observed_evidence: plan.supporting_observed_evidence,
                realization_work_refs: plan.realization_work_refs,
                placement,
                original_record: original.to_owned(),
            },
        )),
    });
}

fn push_planned_relationship_projection(
    entries: &mut Vec<OrderedEntry>,
    source: &CompatibilitySource<'_>,
    source_line: usize,
    original: &str,
    provenance: CompatibilityProjectionProvenance,
    relationship: elements_schema::PlannedRelationship,
) {
    let retained_id = relationship.common.id.clone();
    entries.push(OrderedEntry {
        sort_key: format!(
            "1|planned_relationship|{retained_id}|{}|{:020}",
            source.source_name, source_line
        ),
        entry: CompatibilityProjectionEntry::PlannedRelationship(
            PlannedRelationshipCompatibilityProjection {
                provenance,
                retained_id,
                source_id: relationship.source_id,
                target_id: relationship.target_id,
                kind: relationship.kind,
                lifecycle: relationship.lifecycle,
                retained_observed_kinds: relationship.observed_kinds,
                retained_enforcement: relationship.enforcement,
                strength: LegacyRelationshipSemantics::AmbiguousRequiresReview,
                coverage: LegacyRelationshipSemantics::AmbiguousRequiresReview,
                requires_review: true,
                original_record: original.to_owned(),
            },
        ),
    });
}

#[allow(clippy::too_many_arguments)]
fn project_change(
    entries: &mut Vec<OrderedEntry>,
    source: &CompatibilitySource<'_>,
    source_line: usize,
    bytes: &[u8],
    original: &str,
    value: Value,
    schema_version: Option<String>,
    record_type: Option<String>,
) {
    if !matches!(
        record_type.as_deref(),
        Some("element_change" | "change_amendment")
    ) {
        push_audit(
            entries,
            source,
            source_line,
            bytes,
            schema_version,
            record_type,
            CompatibilityAuditCode::UnsupportedRecordType,
            "record_type is not supported by the retained Element-change reader",
            Some(original.to_owned()),
        );
        return;
    }
    if !matches!(
        schema_version.as_deref(),
        Some(ELEMENT_CHANGE_SCHEMA_VERSION | ELEMENT_CHANGE_V2_SCHEMA_VERSION)
    ) && record_type.as_deref() != Some("change_amendment")
    {
        push_audit(
            entries,
            source,
            source_line,
            bytes,
            schema_version,
            record_type,
            CompatibilityAuditCode::UnsupportedSchema,
            "change compatibility projection supports retained Element-change ledger records",
            Some(original.to_owned()),
        );
        return;
    }
    let Ok(record) = serde_json::from_value::<ElementChangeLedgerRecord>(value.clone()) else {
        push_audit(
            entries,
            source,
            source_line,
            bytes,
            schema_version,
            record_type,
            CompatibilityAuditCode::InvalidRecord,
            "record does not satisfy a retained Element-change ledger contract",
            Some(original.to_owned()),
        );
        return;
    };
    let native_id = record.native_id().to_owned();
    let schema = value
        .get("schema_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let retained_type = value
        .get("record_type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let anchors = value
        .get("anchors")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let reference_envelopes = value
        .get("bead_refs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    entries.push(OrderedEntry {
        sort_key: format!(
            "3|element_change|{native_id}|{}|{:020}",
            source.source_name, source_line
        ),
        entry: CompatibilityProjectionEntry::ElementChange(ElementChangeCompatibilityProjection {
            provenance: projection_provenance(source, source_line, &schema, bytes),
            native_id,
            record_type: retained_type,
            anchors,
            reference_envelopes,
            retained_record: value,
            original_record: original.to_owned(),
        }),
    });
}

fn project_reference(
    entries: &mut Vec<OrderedEntry>,
    source: &CompatibilitySource<'_>,
    source_line: usize,
    bytes: &[u8],
    original: &str,
    value: Value,
) {
    let Ok(reference) = serde_json::from_value::<ExternalReference>(value.clone()) else {
        push_audit(
            entries,
            source,
            source_line,
            bytes,
            value
                .get("reference_version")
                .and_then(Value::as_str)
                .map(str::to_owned),
            value
                .get("record_kind")
                .and_then(Value::as_str)
                .map(str::to_owned),
            CompatibilityAuditCode::InvalidRecord,
            "record does not satisfy the reference_version 4.0 envelope",
            Some(original.to_owned()),
        );
        return;
    };
    let native_id = reference.native_id().as_str().to_owned();
    entries.push(OrderedEntry {
        sort_key: format!(
            "4|reference|{}|{}|{native_id}|{}|{:020}",
            reference.provider().as_str(),
            reference.record_kind().as_str(),
            source.source_name,
            source_line
        ),
        entry: CompatibilityProjectionEntry::Reference(ReferenceCompatibilityProjection {
            provenance: projection_provenance(source, source_line, "reference/4.0", bytes),
            provider: reference.provider().as_str().to_owned(),
            record_kind: reference.record_kind().as_str().to_owned(),
            native_id,
            project_id: reference.project_id().map(|id| id.as_str().to_owned()),
            retained_reference: value,
            original_record: original.to_owned(),
        }),
    });
}

fn projection_provenance(
    source: &CompatibilitySource<'_>,
    source_line: usize,
    source_schema_version: &str,
    bytes: &[u8],
) -> CompatibilityProjectionProvenance {
    CompatibilityProjectionProvenance {
        mode: "read_only_v5_compatibility_projection".into(),
        read_only: true,
        native_v6_fact: false,
        source_name: source.source_name.to_owned(),
        source_line,
        source_schema_version: source_schema_version.to_owned(),
        source_record_witness: exact_witness(bytes),
    }
}

#[allow(clippy::too_many_arguments)]
fn push_audit(
    entries: &mut Vec<OrderedEntry>,
    source: &CompatibilitySource<'_>,
    source_line: usize,
    bytes: &[u8],
    schema_version: Option<String>,
    record_type: Option<String>,
    code: CompatibilityAuditCode,
    message: &str,
    original_record: Option<String>,
) {
    let witness = exact_witness(bytes);
    entries.push(OrderedEntry {
        sort_key: format!(
            "9|audit|{}|{}|{:020}|{witness}",
            source.kind.label(),
            source.source_name,
            source_line
        ),
        entry: CompatibilityProjectionEntry::Audit(CompatibilityAuditItem {
            code,
            source_name: source.source_name.to_owned(),
            source_line,
            source_kind: source.kind.label().into(),
            schema_version,
            record_type,
            source_record_witness: witness,
            message: message.into(),
            original_record,
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const CONCRETE: &str = r#" { "schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:1","planned_element_id":"plan:api","revision":1,"content_witness":"sha256:0000000000000000000000000000000000000000000000000000000000000000","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"package","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:api"},"realization_binding_revision_id":"binding:api:1","parent_id":"plan:system","realization_work_refs":[{"bead_ref":{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work:api"},"role":"realize","rationale":"build it","provenance":"declared","recorded_at":"2026-07-23T00:00:00Z"}]} "#;
    const COMPOSED: &str = r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:system:1","planned_element_id":"plan:system","revision":1,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"System","specificity":"capability","lifecycle":"accepted","plan_kind":"composed","realization":"composed"}"#;
    const RELATIONSHIP: &str = r#"{"schema_version":"elements.intent/3.0","record_type":"planned_relationship","id":"plan-rel:api-db","provenance":"declared","project_id":"project:test","source_id":"plan:api","target_id":"plan:system","kind":"depends_on","lifecycle":"accepted","realization":"expected","observed_kinds":["call"],"enforcement":"warning","rationale":"legacy"}"#;
    const RETAINED_LAYER: &str = r#"{"schema_version":"elements.intent/3.0","record_type":"layer","id":"layer:api","provenance":"declared","project_id":"project:test","name":"API","rank":1,"members":{"element_ids":["el:api"]}}"#;
    const CHANGE: &str = r#"{"schema_version":"elements.change/2.0","record_type":"element_change","change_id":"change:api:v2","revision":1,"action":"modify","reason":"Implement accepted API plan","element_ids":["el:api"],"anchors":[{"observed_element_id":"el:api","observed_state_witness":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","planned_element_id":"plan:api","planned_element_revision_id":"plan-revision:api:1","realization_binding_revision_id":"binding:api:1"}],"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work:api"}],"provenance":"managed","producer":"agent:codex","recorded_at":"2026-07-23T10:01:00Z","applicability":{"project_id":"project:test"},"outcome":"completed"}"#;
    const REFERENCE: &str = r#"{"reference_version":"4.0","provider":"goals","record_kind":"goal","native_id":"goal:api","project_id":"project:test"}"#;

    fn sources<'a>(
        intent: &'a str,
        change: &'a str,
        reference: &'a str,
    ) -> [CompatibilitySource<'a>; 3] {
        [
            CompatibilitySource {
                source_name: "intent.jsonl",
                kind: CompatibilitySourceKind::Intent,
                bytes: intent.as_bytes(),
            },
            CompatibilitySource {
                source_name: "changes.jsonl",
                kind: CompatibilitySourceKind::ElementChange,
                bytes: change.as_bytes(),
            },
            CompatibilitySource {
                source_name: "refs.jsonl",
                kind: CompatibilitySourceKind::Reference,
                bytes: reference.as_bytes(),
            },
        ]
    }

    #[test]
    fn preserves_exact_v5_records_and_projects_only_conservative_semantics() {
        let intent = format!("{CONCRETE}\n{COMPOSED}\n{RELATIONSHIP}\n");
        let page = project_v5_compatibility(
            &sources(&intent, CHANGE, REFERENCE),
            &CompatibilityPageRequest {
                limit: Some(20),
                continuation: None,
            },
        )
        .unwrap();

        assert!(page.read_only);
        assert_eq!(
            page.capabilities.v5_projection,
            CompatibilityCapabilitySupport::ReadOnlyProjection
        );
        assert_eq!(
            page.capabilities.native_v6_semantic_graph,
            CompatibilityCapabilitySupport::Unsupported
        );
        assert_eq!(
            page.capabilities.native_v6_observation_coverage,
            CompatibilityCapabilitySupport::Unsupported
        );
        assert_eq!(
            page.capabilities.native_v6_level_skipping,
            CompatibilityCapabilitySupport::Unsupported
        );
        assert_eq!(page.total_entries, 5);

        let concrete = page
            .items
            .iter()
            .find_map(|entry| match entry {
                CompatibilityProjectionEntry::PlannedElement(plan)
                    if plan.stable_id == "plan:api" =>
                {
                    Some(plan)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(concrete.original_record, CONCRETE);
        assert_eq!(
            concrete.direct_realization,
            DirectRealizationCompatibility::Capable
        );
        assert_eq!(concrete.composition, CompositionCompatibility::Open);
        assert_eq!(
            concrete.retained_binding_revision_id.as_deref(),
            Some("binding:api:1")
        );
        assert_eq!(concrete.realization_work_refs.len(), 1);
        let placement = concrete.placement.as_ref().unwrap();
        assert_eq!(placement.semantics, "descendant_or_path");
        assert!(!placement.direct_containment_established);

        let composed = page
            .items
            .iter()
            .find_map(|entry| match entry {
                CompatibilityProjectionEntry::PlannedElement(plan)
                    if plan.stable_id == "plan:system" =>
                {
                    Some(plan)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            composed.direct_realization,
            DirectRealizationCompatibility::RequiresReviewedEvidence
        );
        assert!(composed.retained_primary_realization.is_none());

        let relationship = page
            .items
            .iter()
            .find_map(|entry| match entry {
                CompatibilityProjectionEntry::PlannedRelationship(relationship) => {
                    Some(relationship)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            relationship.strength,
            LegacyRelationshipSemantics::AmbiguousRequiresReview
        );
        assert_eq!(
            relationship.coverage,
            LegacyRelationshipSemantics::AmbiguousRequiresReview
        );
    }

    #[test]
    fn retains_exact_change_anchors_and_reference_envelopes() {
        let page = project_v5_compatibility(
            &sources(CONCRETE, CHANGE, REFERENCE),
            &CompatibilityPageRequest {
                limit: Some(20),
                continuation: None,
            },
        )
        .unwrap();
        let change = page
            .items
            .iter()
            .find_map(|entry| match entry {
                CompatibilityProjectionEntry::ElementChange(change) => Some(change),
                _ => None,
            })
            .unwrap();
        assert_eq!(change.original_record, CHANGE);
        assert_eq!(
            change.anchors[0]["planned_element_revision_id"],
            "plan-revision:api:1"
        );
        assert_eq!(
            change.anchors[0]["realization_binding_revision_id"],
            "binding:api:1"
        );
        assert_eq!(change.reference_envelopes[0]["reference_version"], "4.0");

        let reference = page
            .items
            .iter()
            .find_map(|entry| match entry {
                CompatibilityProjectionEntry::Reference(reference) => Some(reference),
                _ => None,
            })
            .unwrap();
        assert_eq!(reference.original_record, REFERENCE);
        assert_eq!(reference.native_id, "goal:api");
        assert_eq!(reference.provenance.source_schema_version, "reference/4.0");
    }

    #[test]
    fn other_supported_v5_intent_records_remain_uninterpreted_evidence() {
        let page = project_v5_compatibility(
            &[CompatibilitySource {
                source_name: "intent.jsonl",
                kind: CompatibilitySourceKind::Intent,
                bytes: RETAINED_LAYER.as_bytes(),
            }],
            &CompatibilityPageRequest {
                limit: Some(20),
                continuation: None,
            },
        )
        .unwrap();
        let retained = match &page.items[0] {
            CompatibilityProjectionEntry::RetainedIntent(retained) => retained,
            unexpected => panic!("expected retained intent, got {unexpected:?}"),
        };
        assert_eq!(retained.retained_id, "layer:api");
        assert_eq!(retained.record_type, IntentRecordType::Layer);
        assert_eq!(retained.original_record, RETAINED_LAYER);
        assert_eq!(
            retained.semantic_interpretation,
            "retained v5 evidence; no native v6 semantics inferred"
        );
    }

    #[test]
    fn pages_deterministically_and_rejects_stale_continuations() {
        let intent = format!("{RELATIONSHIP}\n{COMPOSED}\n{CONCRETE}\n");
        let original_sources = sources(&intent, CHANGE, REFERENCE);
        let first = project_v5_compatibility(
            &original_sources,
            &CompatibilityPageRequest {
                limit: Some(2),
                continuation: None,
            },
        )
        .unwrap();
        assert_eq!(first.returned_entries, 2);
        let token = first.next_continuation.clone().unwrap();
        let second = project_v5_compatibility(
            &[
                original_sources[2],
                original_sources[0],
                original_sources[1],
            ],
            &CompatibilityPageRequest {
                limit: Some(2),
                continuation: Some(token.clone()),
            },
        )
        .unwrap();
        assert_eq!(second.returned_entries, 2);

        let changed_intent = format!("{intent}\n");
        let changed_sources = sources(&changed_intent, CHANGE, REFERENCE);
        assert_eq!(
            project_v5_compatibility(
                &changed_sources,
                &CompatibilityPageRequest {
                    limit: Some(2),
                    continuation: Some(token),
                }
            ),
            Err(CompatibilityProjectionError::StaleContinuation)
        );
    }

    #[test]
    fn unsupported_records_are_typed_bounded_audit_entries() {
        let intent = concat!(
            "{\"schema_version\":\"elements.intent/9.0\",\"record_type\":\"planned_element\"}\n",
            "{broken\n"
        );
        let page = project_v5_compatibility(
            &[CompatibilitySource {
                source_name: "unsupported.jsonl",
                kind: CompatibilitySourceKind::Intent,
                bytes: intent.as_bytes(),
            }],
            &CompatibilityPageRequest {
                limit: Some(1),
                continuation: None,
            },
        )
        .unwrap();
        assert_eq!(page.total_entries, 2);
        assert_eq!(page.items.len(), 1);
        assert!(page.next_continuation.is_some());
        assert!(matches!(
            page.items[0],
            CompatibilityProjectionEntry::Audit(CompatibilityAuditItem {
                code: CompatibilityAuditCode::InvalidJson
                    | CompatibilityAuditCode::UnsupportedSchema,
                ..
            })
        ));
    }

    #[test]
    fn invalid_page_requests_fail_with_stable_typed_errors() {
        assert_eq!(
            project_v5_compatibility(
                &[],
                &CompatibilityPageRequest {
                    limit: Some(0),
                    continuation: None,
                }
            ),
            Err(CompatibilityProjectionError::InvalidLimit {
                requested: 0,
                maximum: MAX_COMPATIBILITY_PAGE_LIMIT,
            })
        );
        assert_eq!(
            project_v5_compatibility(
                &[],
                &CompatibilityPageRequest {
                    limit: Some(1),
                    continuation: Some("garbage".into()),
                }
            ),
            Err(CompatibilityProjectionError::InvalidContinuation)
        );
    }

    #[test]
    fn projection_is_byte_read_only_and_idempotent() {
        let intent = format!("{CONCRETE}\n{COMPOSED}\n");
        let original_sources = sources(&intent, CHANGE, REFERENCE);
        let before = original_sources
            .iter()
            .map(|source| source.bytes.to_vec())
            .collect::<Vec<_>>();
        let request = CompatibilityPageRequest {
            limit: Some(20),
            continuation: None,
        };
        let first = project_v5_compatibility(&original_sources, &request).unwrap();
        let second = project_v5_compatibility(&original_sources, &request).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            before,
            original_sources
                .iter()
                .map(|source| source.bytes.to_vec())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn source_set_witness_accounts_for_kind_name_and_exact_bytes() {
        let mut values = BTreeMap::new();
        values.insert(
            "a",
            source_set_witness(&[CompatibilitySource {
                source_name: "a",
                kind: CompatibilitySourceKind::Intent,
                bytes: CONCRETE.as_bytes(),
            }]),
        );
        values.insert(
            "b",
            source_set_witness(&[CompatibilitySource {
                source_name: "b",
                kind: CompatibilitySourceKind::Intent,
                bytes: CONCRETE.as_bytes(),
            }]),
        );
        assert_ne!(values["a"], values["b"]);
    }
}
