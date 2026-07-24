//! Validated, deterministic mutations of the canonical architecture-intent sidecar.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use elements_schema::{
    IntentLifecycle, IntentRecord, IntentSelector, MappingCardinality, MappingRequirement,
    ObservedMapping, PlannedElement, validate_intent_records,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{DatasetContext, ErrorKind, MachineError};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Default)]
pub struct MutationOptions {
    pub dry_run: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ViewOptions {
    pub ids: BTreeSet<String>,
    pub record_types: BTreeSet<String>,
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentDiagnostic {
    pub record_id: Option<String>,
    pub field: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ValidationResponse {
    pub valid: bool,
    pub record_count: usize,
    pub diagnostics: Vec<IntentDiagnostic>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct MutationSummary {
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub dry_run: bool,
    pub changed_ids: Vec<String>,
    pub record_count: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MutationResponse {
    pub summary: MutationSummary,
    /// The complete validated prospective stream. This makes dry runs reviewable.
    pub records: Vec<IntentRecord>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ViewResponse {
    pub records: Vec<IntentRecord>,
    pub total_matches: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MappingSuggestion {
    pub mechanism: &'static str,
    pub mapping: ObservedMapping,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MappingSuggestionResponse {
    pub observed_id: String,
    pub observed_kind: String,
    pub observed_path: String,
    pub recommended: MappingSuggestion,
    pub alternatives: Vec<MappingSuggestion>,
    pub guidance: Vec<String>,
}

pub const DEFAULT_PROMOTION_LIMIT: usize = 200;
pub const MAX_PROMOTION_LIMIT: usize = 1_000;

#[derive(Clone, Debug)]
pub struct PromotionOptions {
    pub ids: BTreeSet<String>,
    pub parent_id: Option<String>,
    pub all_proposed: bool,
    pub limit: usize,
}

impl Default for PromotionOptions {
    fn default() -> Self {
        Self {
            ids: BTreeSet::new(),
            parent_id: None,
            all_proposed: false,
            limit: DEFAULT_PROMOTION_LIMIT,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PromotionWarning {
    pub code: &'static str,
    pub message: String,
    pub related_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PromotionItem {
    pub id: String,
    pub record_type: String,
    pub current_lifecycle: IntentLifecycle,
    pub target_lifecycle: IntentLifecycle,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description_or_rationale: String,
    pub mappings: Vec<ObservedMapping>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PromotionApplyInstruction {
    pub command: &'static str,
    pub proposal_digest: String,
    pub selected_ids: Vec<String>,
    pub requires_explicit_human_approval: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PromotionProposal {
    pub status: &'static str,
    pub proposal_digest: String,
    pub review_required: bool,
    pub approval_prompt: &'static str,
    pub total_matches: usize,
    pub truncated: bool,
    pub items: Vec<PromotionItem>,
    pub warnings: Vec<PromotionWarning>,
    /// Exact records to merge into the canonical stream. Legacy records and
    /// relationships replace the selected ID; v5 planned Elements are new
    /// retained revisions with distinct exact IDs.
    pub mutation_preview: Vec<IntentRecord>,
    pub apply: PromotionApplyInstruction,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PromotionApplyResponse {
    pub status: &'static str,
    pub proposal_digest: String,
    pub summary: MutationSummary,
    pub promoted_ids: Vec<String>,
}

/// Build deterministic mapping clauses from one observed element.
///
/// # Errors
/// Returns `not_found` when the ID or repository-relative path is not unique.
pub fn suggest_mapping(
    context: &DatasetContext,
    query: &str,
    mapping_id: &str,
) -> Result<MappingSuggestionResponse, MachineError> {
    if mapping_id.trim().is_empty() {
        return Err(invalid("mapping id is required"));
    }
    let exact_file = || {
        let mut matches = context.model.elements().filter(|element| {
            element.kind == elements_schema::ElementKind::File
                && element
                    .semantic_locator
                    .as_ref()
                    .is_some_and(|locator| locator.repo_relative_path == query)
        });
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    };
    let element = context
        .model
        .element(query)
        .or_else(exact_file)
        .or_else(|| context.model.element_by_path(query).ok())
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                format!("observed element does not exist or is ambiguous: {query}"),
                false,
            )
            .with_detail("query", query)
        })?;
    let observed_id = element.common.id.clone();
    let observed_kind = enum_name(element.kind);
    let observed_path = element
        .semantic_locator
        .as_ref()
        .map_or_else(String::new, |locator| locator.repo_relative_path.clone());
    let mapping = |element_ids, semantic_locators, selector| ObservedMapping {
        id: mapping_id.to_owned(),
        element_ids,
        semantic_locators,
        selector,
        requirement: MappingRequirement::Required,
        cardinality: MappingCardinality::One,
        rationale: String::new(),
    };
    let recommended = MappingSuggestion {
        mechanism: "element_id",
        mapping: mapping(vec![observed_id.clone()], Vec::new(), None),
    };
    let mut alternatives = Vec::new();
    if let Some(locator) = &element.semantic_locator {
        alternatives.push(MappingSuggestion {
            mechanism: "semantic_locator",
            mapping: mapping(Vec::new(), vec![locator.clone()], None),
        });
    }
    if !observed_path.is_empty() {
        alternatives.push(MappingSuggestion {
            mechanism: "kind_qualified_path_selector",
            mapping: mapping(
                Vec::new(),
                Vec::new(),
                Some(IntentSelector {
                    kinds: vec![observed_kind.clone()],
                    path_globs: vec![observed_path.clone()],
                    ..IntentSelector::default()
                }),
            ),
        });
    }
    Ok(MappingSuggestionResponse {
        observed_id,
        observed_kind,
        observed_path,
        recommended,
        alternatives,
        guidance: vec![
            "element_id is exact and uses the persistent scaffold identity".into(),
            "semantic_locator must retain every emitted identity field".into(),
            "path selectors include kind to avoid matching declarations in the same file".into(),
        ],
    })
}

fn enum_name(value: impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Parse one JSON object, a JSON array, or a JSONL intent stream.
///
/// # Errors
/// Returns typed invalid input with all available JSONL diagnostics.
pub fn parse_intent_input(input: &[u8]) -> Result<Vec<IntentRecord>, MachineError> {
    let text = std::str::from_utf8(input)
        .map_err(|error| invalid(format!("intent input is not UTF-8: {error}")))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(invalid("no intent records found"));
    }
    if trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|error| invalid(format!("invalid intent array: {error}")));
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed)
        && value.is_object()
    {
        return serde_json::from_value(value)
            .map(|record| vec![record])
            .map_err(|error| invalid(format!("invalid intent record: {error}")));
    }
    let report = elements_core::intent::read(input);
    let report = report.map_err(|error| invalid(format!("read intent input: {error}")))?;
    if report.diagnostics.is_empty() {
        Ok(report.records)
    } else {
        let message = report
            .diagnostics
            .iter()
            .map(|item| format!("{}:{}: {}", item.line, item.column, item.message))
            .collect::<Vec<_>>()
            .join("; ");
        Err(invalid(message))
    }
}

/// Validate a complete prospective intent stream.
#[must_use]
pub fn validate(records: &[IntentRecord]) -> ValidationResponse {
    let validation = validate_intent_records(records);
    let diagnostics = validation
        .issues
        .into_iter()
        .map(|issue| IntentDiagnostic {
            record_id: Some(issue.record_id),
            field: Some(issue.field),
            message: issue.message,
        })
        .collect::<Vec<_>>();
    ValidationResponse {
        valid: diagnostics.is_empty(),
        record_count: records.len(),
        diagnostics,
    }
}

/// Read and validate an intent artifact for inspection.
///
/// # Errors
/// Returns typed I/O or invalid-input failures.
pub fn validate_file(path: &Path) -> Result<ValidationResponse, MachineError> {
    let records = read_existing(path, false)?;
    Ok(validate(&records))
}

/// Import records by stable ID while preserving unrelated records and order.
///
/// # Errors
/// Rejects duplicate input IDs or any invalid prospective whole-stream state.
pub fn import_intent(
    path: &Path,
    records: Vec<IntentRecord>,
    options: &MutationOptions,
) -> Result<MutationResponse, MachineError> {
    if records.is_empty() {
        return Err(invalid("no intent records found"));
    }
    reject_duplicate_batch(&records)?;
    let existing = read_existing(path, true)?;
    apply_records(path, existing, records, options)
}

/// Upsert exactly one full intent record by stable ID.
///
/// # Errors
/// Rejects an invalid prospective whole-stream state or an I/O failure.
pub fn upsert_intent(
    path: &Path,
    record: IntentRecord,
    options: &MutationOptions,
) -> Result<MutationResponse, MachineError> {
    let existing = read_existing(path, true)?;
    apply_records(path, existing, vec![record], options)
}

/// Build a stable, read-only proposal for promoting reviewed planned intent.
///
/// # Errors
/// Rejects ambiguous selections, unknown IDs, non-proposed records, and invalid
/// source streams. This operation never writes the intent artifact.
pub fn propose_promotion(
    path: &Path,
    options: &PromotionOptions,
) -> Result<PromotionProposal, MachineError> {
    let records = read_existing(path, false)?;
    build_promotion_proposal(&records, options)
}

/// Apply a promotion only when the caller supplies the digest from the exact
/// proposal recomputed against the current intent stream.
///
/// # Errors
/// Refuses missing confirmation, stale proposals, truncated review sets,
/// already-changed records, invalid selections, and invalid prospective state.
pub fn apply_promotion(
    path: &Path,
    options: &PromotionOptions,
    confirmed_digest: &str,
    mutation: &MutationOptions,
) -> Result<PromotionApplyResponse, MachineError> {
    if confirmed_digest.trim().is_empty() {
        return Err(invalid(
            "explicit human approval is required via --confirm-proposal <digest>",
        ));
    }
    let existing = read_existing(path, false)?;
    let proposal = build_promotion_proposal(&existing, options)?;
    if proposal.truncated {
        return Err(invalid(
            "promotion proposal is truncated; narrow the selection before approval",
        ));
    }
    if proposal.items.is_empty() {
        return Err(invalid(
            "no proposed planned records match; records may already have changed lifecycle",
        ));
    }
    if proposal.proposal_digest != confirmed_digest {
        return Err(invalid(format!(
            "stale or mismatched promotion proposal: expected confirmation digest {:?}, current digest {:?}",
            confirmed_digest, proposal.proposal_digest
        )));
    }
    let promoted_ids = proposal.apply.selected_ids.clone();
    let response = apply_records(path, existing, proposal.mutation_preview, mutation)?;
    Ok(PromotionApplyResponse {
        status: if mutation.dry_run {
            "dry_run"
        } else {
            "promoted"
        },
        proposal_digest: proposal.proposal_digest,
        summary: response.summary,
        promoted_ids,
    })
}

fn build_promotion_proposal(
    records: &[IntentRecord],
    options: &PromotionOptions,
) -> Result<PromotionProposal, MachineError> {
    validate_promotion_options(options)?;
    let mut selected = selected_promotion_indexes(records, options)?;
    let total_matches = selected.len();
    let limit = options.limit.min(MAX_PROMOTION_LIMIT);
    selected.truncate(limit);
    let truncated = selected.len() < total_matches;
    let selected_ids = selected
        .iter()
        .map(|index| records[*index].common().id.clone())
        .collect::<Vec<_>>();
    let selected_id_set = selected_ids.iter().cloned().collect::<BTreeSet<_>>();
    let items = selected
        .iter()
        .map(|index| promotion_item(&records[*index]))
        .collect::<Result<Vec<_>, _>>()?;
    let occupied_ids = records
        .iter()
        .map(|record| record.common().id.as_str())
        .collect::<BTreeSet<_>>();
    let mutation_preview = selected
        .iter()
        .map(|index| promoted_record(&records[*index], &occupied_ids))
        .collect::<Result<Vec<_>, _>>()?;
    let warnings = promotion_warnings(records, &selected_id_set, truncated);
    let proposal_digest = promotion_digest(records, &mutation_preview)?;
    Ok(PromotionProposal {
        status: if selected.is_empty() {
            "no_matches"
        } else if truncated {
            "review_incomplete"
        } else {
            "awaiting_human_approval"
        },
        proposal_digest: proposal_digest.clone(),
        review_required: true,
        approval_prompt: "Do you approve promoting exactly these planned intent records from proposed to accepted?",
        total_matches,
        truncated,
        items,
        warnings,
        mutation_preview,
        apply: PromotionApplyInstruction {
            command: "elements-rust intent promote <same selection> --confirm-proposal <proposal_digest>",
            proposal_digest,
            selected_ids,
            requires_explicit_human_approval: true,
        },
    })
}

fn validate_promotion_options(options: &PromotionOptions) -> Result<(), MachineError> {
    let methods = usize::from(options.all_proposed)
        + usize::from(!options.ids.is_empty())
        + usize::from(options.parent_id.is_some());
    if methods != 1 {
        return Err(invalid(
            "select exactly one of --all-proposed, --id, or --parent-id",
        ));
    }
    if options.limit == 0 || options.limit > MAX_PROMOTION_LIMIT {
        return Err(invalid(format!(
            "promotion limit must be between 1 and {MAX_PROMOTION_LIMIT}"
        )));
    }
    Ok(())
}

fn selected_promotion_indexes(
    records: &[IntentRecord],
    options: &PromotionOptions,
) -> Result<Vec<usize>, MachineError> {
    let current_v5 = current_v5_revision_indexes(records);
    let by_id = records
        .iter()
        .enumerate()
        .map(|(index, record)| (record.common().id.as_str(), (index, record)))
        .collect::<BTreeMap<_, _>>();
    let resolve_id = |id: &str| {
        by_id
            .get(id)
            .map(|(index, record)| (*index, *record))
            .or_else(|| current_v5.get(id).map(|index| (*index, &records[*index])))
    };
    let mut selected_ids = BTreeSet::new();
    if options.all_proposed {
        selected_ids.extend(
            records
                .iter()
                .enumerate()
                .filter(|(index, record)| is_current_proposed_planned(*index, record, &current_v5))
                .map(|(_, record)| record)
                .map(|record| record.common().id.clone()),
        );
    } else if !options.ids.is_empty() {
        for id in &options.ids {
            let Some((index, record)) = resolve_id(id) else {
                return Err(invalid(format!("unknown intent id {id:?}")));
            };
            if !is_current_proposed_planned(index, record, &current_v5) {
                return Err(invalid(format!(
                    "intent {id:?} is not a current proposed planned record"
                )));
            }
            selected_ids.insert(record.common().id.clone());
        }
    } else if let Some(parent_id) = &options.parent_id {
        selected_ids.extend(select_proposed_descendants(
            records,
            parent_id,
            &current_v5,
            &by_id,
        )?);
    }
    let selected_elements = selected_ids
        .iter()
        .filter(|id| {
            matches!(
                by_id.get(id.as_str()).map(|(_, record)| *record),
                Some(IntentRecord::PlannedElement(_))
            )
        })
        .filter_map(|id| {
            by_id.get(id.as_str()).and_then(|(_, record)| match record {
                IntentRecord::PlannedElement(value) => Some(value.stable_id().to_owned()),
                _ => None,
            })
        })
        .collect::<BTreeSet<_>>();
    for record in records {
        if let IntentRecord::PlannedRelationship(relationship) = record
            && relationship.lifecycle == IntentLifecycle::Proposed
            && selected_elements.contains(&relationship.source_id)
            && selected_elements.contains(&relationship.target_id)
        {
            selected_ids.insert(relationship.common.id.clone());
        }
    }
    Ok(records
        .iter()
        .enumerate()
        .filter_map(|(index, record)| selected_ids.contains(&record.common().id).then_some(index))
        .collect())
}

fn select_proposed_descendants(
    records: &[IntentRecord],
    parent_id: &str,
    current_v5: &BTreeMap<&str, usize>,
    by_id: &BTreeMap<&str, (usize, &IntentRecord)>,
) -> Result<BTreeSet<String>, MachineError> {
    let resolved_parent = by_id
        .get(parent_id)
        .map(|(index, record)| (*index, *record))
        .or_else(|| {
            current_v5
                .get(parent_id)
                .map(|index| (*index, &records[*index]))
        });
    let Some((parent_index, IntentRecord::PlannedElement(parent))) = resolved_parent else {
        return Err(invalid(format!(
            "parent {parent_id:?} is not a planned element"
        )));
    };
    if parent.is_v5() && current_v5.get(parent.stable_id()).copied() != Some(parent_index) {
        return Err(invalid(format!(
            "parent {parent_id:?} is not the current planned element revision"
        )));
    }

    let parent_stable_id = parent.stable_id();
    let mut selected_ids = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        let IntentRecord::PlannedElement(element) = record else {
            continue;
        };
        if element.is_v5() && current_v5.get(element.stable_id()).copied() != Some(index) {
            continue;
        }
        let mut current = Some(element.stable_id());
        while let Some(id) = current {
            if id == parent_stable_id {
                if element.lifecycle == IntentLifecycle::Proposed {
                    selected_ids.insert(element.common.id.clone());
                }
                break;
            }
            current = records.iter().find_map(|record| match record {
                IntentRecord::PlannedElement(value)
                    if value.stable_id() == id
                        && (!value.is_v5()
                            || current_v5.get(value.stable_id()).is_some_and(|current| {
                                records[*current].common().id == value.common.id
                            })) =>
                {
                    value.parent_id.as_deref()
                }
                _ => None,
            });
        }
    }
    Ok(selected_ids)
}

fn current_v5_revision_indexes(records: &[IntentRecord]) -> BTreeMap<&str, usize> {
    let mut current = BTreeMap::<&str, (u64, usize)>::new();
    for (index, record) in records.iter().enumerate() {
        let IntentRecord::PlannedElement(value) = record else {
            continue;
        };
        if !value.is_v5() {
            continue;
        }
        let candidate = (value.revision, index);
        if current
            .get(value.stable_id())
            .is_none_or(|existing| candidate.0 > existing.0)
        {
            current.insert(value.stable_id(), candidate);
        }
    }
    current
        .into_iter()
        .map(|(stable_id, (_, index))| (stable_id, index))
        .collect()
}

fn is_current_proposed_planned(
    index: usize,
    record: &IntentRecord,
    current_v5: &BTreeMap<&str, usize>,
) -> bool {
    match record {
        IntentRecord::PlannedElement(value) => {
            value.lifecycle == IntentLifecycle::Proposed
                && (!value.is_v5() || current_v5.get(value.stable_id()).copied() == Some(index))
        }
        IntentRecord::PlannedRelationship(value) => value.lifecycle == IntentLifecycle::Proposed,
        _ => false,
    }
}

fn promotion_item(record: &IntentRecord) -> Result<PromotionItem, MachineError> {
    match record {
        IntentRecord::PlannedElement(value) => Ok(PromotionItem {
            id: value.common.id.clone(),
            record_type: "planned_element".into(),
            current_lifecycle: value.lifecycle,
            target_lifecycle: IntentLifecycle::Accepted,
            parent_id: value.parent_id.clone(),
            source_id: None,
            target_id: None,
            description_or_rationale: value.description.clone(),
            mappings: value.mappings.clone(),
        }),
        IntentRecord::PlannedRelationship(value) => Ok(PromotionItem {
            id: value.common.id.clone(),
            record_type: "planned_relationship".into(),
            current_lifecycle: value.lifecycle,
            target_lifecycle: IntentLifecycle::Accepted,
            parent_id: None,
            source_id: Some(value.source_id.clone()),
            target_id: Some(value.target_id.clone()),
            description_or_rationale: value.rationale.clone(),
            mappings: Vec::new(),
        }),
        _ => Err(invalid("promotion selection contains a non-planned record")),
    }
}

fn promoted_record(
    record: &IntentRecord,
    occupied_ids: &BTreeSet<&str>,
) -> Result<IntentRecord, MachineError> {
    let mut promoted = record.clone();
    match &mut promoted {
        IntentRecord::PlannedElement(value) if value.is_v5() => {
            promote_v5_revision(value, occupied_ids)?;
        }
        IntentRecord::PlannedElement(value) => value.lifecycle = IntentLifecycle::Accepted,
        IntentRecord::PlannedRelationship(value) => value.lifecycle = IntentLifecycle::Accepted,
        _ => return Err(invalid("promotion selection contains a non-planned record")),
    }
    Ok(promoted)
}

fn promote_v5_revision(
    value: &mut PlannedElement,
    occupied_ids: &BTreeSet<&str>,
) -> Result<(), MachineError> {
    let previous_revision = value.revision;
    value.revision = value
        .revision
        .checked_add(1)
        .ok_or_else(|| invalid("planned Element revision cannot be incremented"))?;
    value.common.id = promoted_revision_id(value, previous_revision);
    if occupied_ids.contains(value.common.id.as_str()) {
        return Err(invalid(format!(
            "promoted planned revision id {:?} already exists",
            value.common.id
        )));
    }
    value.lifecycle = IntentLifecycle::Accepted;

    // PromotionOptions intentionally has no timestamp input. Copying recorded_at
    // and provenance from the reviewed predecessor is the only deterministic
    // rule that neither invents a wall-clock event nor changes source authority.
    // The new exact ID, revision, lifecycle, and content witness still make the
    // promotion a distinct retained state.
    value.content_witness.clear();
    let mut digest = Sha256::new();
    digest.update(b"elements.intent/3.0-planned-promotion-revision-v1\n");
    serde_json::to_writer(DigestWriter(&mut digest), value).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize promoted planned revision: {error}"),
            true,
        )
    })?;
    value.content_witness = format!("sha256:{:x}", digest.finalize());
    Ok(())
}

fn promoted_revision_id(value: &PlannedElement, previous_revision: u64) -> String {
    let previous_suffix = format!(":{previous_revision}");
    value.common.id.strip_suffix(&previous_suffix).map_or_else(
        || format!("{}:revision:{}", value.stable_id(), value.revision),
        |prefix| format!("{prefix}:{}", value.revision),
    )
}

fn promotion_warnings(
    records: &[IntentRecord],
    selected: &BTreeSet<String>,
    truncated: bool,
) -> Vec<PromotionWarning> {
    let selected_elements = records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::PlannedElement(value) if selected.contains(&value.common.id) => {
                Some(value.stable_id().to_owned())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut related = BTreeMap::<String, Vec<String>>::new();
    for record in records {
        let IntentRecord::PlannedRelationship(value) = record else {
            continue;
        };
        if value.lifecycle != IntentLifecycle::Proposed {
            continue;
        }
        for id in [&value.source_id, &value.target_id] {
            if selected_elements.contains(id) {
                related
                    .entry(id.clone())
                    .or_default()
                    .push(value.common.id.clone());
            }
        }
    }
    let mut warnings = Vec::new();
    for id in selected_elements {
        let relationship_ids = related.remove(&id).unwrap_or_default();
        let omitted = relationship_ids
            .iter()
            .filter(|relationship_id| !selected.contains(*relationship_id))
            .cloned()
            .collect::<Vec<_>>();
        if relationship_ids.is_empty() {
            warnings.push(PromotionWarning {
                code: "no_related_relationships",
                message: format!("planned element {id:?} has no proposed relationships"),
                related_ids: vec![id],
            });
        } else if !omitted.is_empty() {
            warnings.push(PromotionWarning {
                code: "related_relationships_omitted",
                message: format!(
                    "planned element {id:?} has proposed relationships outside this promotion"
                ),
                related_ids: omitted,
            });
        }
    }
    if truncated {
        warnings.push(PromotionWarning {
            code: "review_truncated",
            message: "promotion review is truncated; narrow the selection before approval".into(),
            related_ids: Vec::new(),
        });
    }
    warnings
}

fn promotion_digest(
    records: &[IntentRecord],
    preview: &[IntentRecord],
) -> Result<String, MachineError> {
    let mut digest = Sha256::new();
    digest.update(b"elements-rust-intent-promotion-v1\ncurrent\n");
    for record in records {
        serde_json::to_writer(DigestWriter(&mut digest), record).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("serialize promotion proposal: {error}"),
                true,
            )
        })?;
        digest.update(b"\n");
    }
    digest.update(b"preview\n");
    for record in preview {
        serde_json::to_writer(DigestWriter(&mut digest), record).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("serialize promotion preview: {error}"),
                true,
            )
        })?;
        digest.update(b"\n");
    }
    Ok(format!("sha256:{:x}", digest.finalize()))
}

struct DigestWriter<'a, D>(&'a mut D);

impl<D: Digest> Write for DigestWriter<'_, D> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.update(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Return a bounded, stable-order view of an intent artifact.
///
/// # Errors
/// Returns typed I/O or invalid-input failures.
pub fn view_intent(path: &Path, options: &ViewOptions) -> Result<ViewResponse, MachineError> {
    let records = read_existing(path, false)?;
    let mut matches = records
        .into_iter()
        .filter(|record| {
            (options.ids.is_empty() || options.ids.contains(&record.common().id))
                && (options.record_types.is_empty()
                    || options.record_types.contains(&record_type_name(record)))
        })
        .collect::<Vec<_>>();
    let total_matches = matches.len();
    if let Some(limit) = options.limit {
        matches.truncate(limit);
    }
    Ok(ViewResponse {
        truncated: matches.len() < total_matches,
        records: matches,
        total_matches,
    })
}

fn apply_records(
    path: &Path,
    mut existing: Vec<IntentRecord>,
    incoming: Vec<IntentRecord>,
    options: &MutationOptions,
) -> Result<MutationResponse, MachineError> {
    let mut positions = existing
        .iter()
        .enumerate()
        .map(|(index, record)| (record.common().id.clone(), index))
        .collect::<BTreeMap<_, _>>();
    let mut summary = MutationSummary {
        dry_run: options.dry_run,
        ..MutationSummary::default()
    };
    for record in incoming {
        let id = record.common().id.clone();
        if let Some(position) = positions.get(&id).copied() {
            if existing[position] == record {
                summary.unchanged += 1;
            } else {
                existing[position] = record;
                summary.updated += 1;
                summary.changed_ids.push(id);
            }
        } else {
            positions.insert(id.clone(), existing.len());
            existing.push(record);
            summary.created += 1;
            summary.changed_ids.push(id);
        }
    }
    let validation = validate(&existing);
    if !validation.valid {
        return Err(validation_error(&validation));
    }
    summary.record_count = existing.len();
    if !options.dry_run && !summary.changed_ids.is_empty() {
        write_atomic(path, &existing)?;
    }
    Ok(MutationResponse {
        summary,
        records: existing,
    })
}

fn read_existing(path: &Path, missing_is_empty: bool) -> Result<Vec<IntentRecord>, MachineError> {
    let report = match elements_core::intent::read_file(path) {
        Ok(report) => report,
        Err(error) if missing_is_empty && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => {
            return Err(MachineError::new(
                ErrorKind::Internal,
                format!("read architecture intent {}: {error}", path.display()),
                true,
            ));
        }
    };
    if !report.diagnostics.is_empty() {
        let message = report
            .diagnostics
            .iter()
            .map(|item| format!("{}:{}: {}", item.line, item.column, item.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(invalid(format!(
            "invalid architecture intent {}: {message}",
            path.display()
        )));
    }
    Ok(report.records)
}

fn reject_duplicate_batch(records: &[IntentRecord]) -> Result<(), MachineError> {
    let mut ids = BTreeSet::new();
    if let Some(duplicate) = records
        .iter()
        .map(|record| record.common().id.as_str())
        .find(|id| !ids.insert((*id).to_owned()))
    {
        return Err(invalid(format!(
            "duplicate intent id {duplicate:?} in import batch"
        )));
    }
    Ok(())
}

fn validation_error(response: &ValidationResponse) -> MachineError {
    invalid(
        response
            .diagnostics
            .iter()
            .map(|item| {
                format!(
                    "{}{}: {}",
                    item.record_id.as_deref().unwrap_or("intent"),
                    item.field
                        .as_deref()
                        .map_or_else(String::new, |field| format!(".{field}")),
                    item.message
                )
            })
            .collect::<Vec<_>>()
            .join("; "),
    )
}

fn record_type_name(record: &IntentRecord) -> String {
    serde_json::to_value(record.record_type())
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn write_atomic(path: &Path, records: &[IntentRecord]) -> Result<(), MachineError> {
    let mut bytes = Vec::new();
    for record in records {
        serde_json::to_writer(&mut bytes, record).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("serialize architecture intent: {error}"),
                true,
            )
        })?;
        bytes.push(b'\n');
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("elements.intent.jsonl");
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| write_error(path, &error))?;
    file.write_all(&bytes)
        .map_err(|error| write_error(path, &error))?;
    file.sync_all().map_err(|error| write_error(path, &error))?;
    drop(file);
    fs::rename(&temporary, path).map_err(|error| write_error(path, &error))?;
    if let Ok(directory) = fs::File::open(parent) {
        directory
            .sync_all()
            .map_err(|error| write_error(path, &error))?;
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn write_error(path: &Path, error: &std::io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("write architecture intent {}: {error}", path.display()),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str) -> IntentRecord {
        serde_json::from_str(&format!(
            r#"{{"schema_version":"1.0","record_type":"layer","id":"{id}","provenance":"declared","name":"{id}","rank":1,"members":{{"path_globs":["src/**"]}}}}"#
        ))
        .unwrap()
    }

    fn planned_records() -> Vec<IntentRecord> {
        [
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:root","provenance":"declared","name":"Root","specificity":"conceptual","lifecycle":"proposed"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:a","provenance":"declared","name":"A","specificity":"file","lifecycle":"proposed","realization":"expected","parent_id":"plan:root","description":"Implement A","mappings":[{"id":"a","element_ids":["file:a"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:b","provenance":"declared","name":"B","specificity":"file","lifecycle":"proposed","realization":"expected","parent_id":"plan:root","mappings":[{"id":"b","element_ids":["file:b"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_relationship","id":"plan-rel:a-b","provenance":"declared","source_id":"plan:a","target_id":"plan:b","kind":"depends_on","lifecycle":"proposed","realization":"expected","observed_kinds":["import"],"rationale":"A uses B"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:existing","provenance":"declared","name":"Existing","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"existing","element_ids":["file:existing"]}]}"#,
        ]
        .into_iter()
        .map(|json| serde_json::from_str(json).unwrap())
        .collect()
    }

    fn v5_planned_records() -> Vec<IntentRecord> {
        [
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:root:1","planned_element_id":"plan:root","revision":1,"content_witness":"sha256:0000000000000000000000000000000000000000000000000000000000000000","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Root","specificity":"conceptual","lifecycle":"proposed","plan_kind":"composed","realization":"composed"}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:a:1","planned_element_id":"plan:a","revision":1,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"A","specificity":"file","lifecycle":"proposed","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:a"},"realization_binding_revision_id":"binding:a:1","parent_id":"plan:root"}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:b:1","planned_element_id":"plan:b","revision":1,"content_witness":"sha256:2222222222222222222222222222222222222222222222222222222222222222","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"B","specificity":"file","lifecycle":"proposed","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:b"},"realization_binding_revision_id":"binding:b:1","parent_id":"plan:root"}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_relationship","id":"plan-rel:a-b","provenance":"declared","project_id":"project:test","source_id":"plan:a","target_id":"plan:b","kind":"depends_on","lifecycle":"proposed","realization":"expected","observed_kinds":["import"],"rationale":"A uses B"}"#,
        ]
        .into_iter()
        .map(|json| serde_json::from_str(json).unwrap())
        .collect()
    }

    fn write_records(path: &Path, records: &[IntentRecord]) {
        write_atomic(path, records).unwrap();
    }

    #[test]
    fn parses_object_array_and_jsonl() {
        let one = serde_json::to_vec(&record("one")).unwrap();
        assert_eq!(parse_intent_input(&one).unwrap().len(), 1);
        let array = serde_json::to_vec(&vec![record("one"), record("two")]).unwrap();
        assert_eq!(parse_intent_input(&array).unwrap().len(), 2);
        let jsonl = format!(
            "{}\n{}\n",
            serde_json::to_string(&record("one")).unwrap(),
            serde_json::to_string(&record("two")).unwrap()
        );
        assert_eq!(parse_intent_input(jsonl.as_bytes()).unwrap().len(), 2);
    }

    #[test]
    fn mapping_suggestion_is_exact_and_kind_qualifies_paths() {
        let root = tempfile::tempdir().unwrap();
        let dataset = root.path().join("elements.scaffold.jsonl");
        fs::write(
            &dataset,
            concat!(
                "{\"record_type\":\"element\",\"id\":\"file\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"function\",\"kind\":\"function\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"function\",\"language\":\"rust\",\"package_path\":\".\",\"qualified_name\":\"run\",\"repo_relative_path\":\"src/lib.rs\"}}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(&dataset), root.path()).unwrap();
        let suggestion = suggest_mapping(&context, "src/lib.rs", "implementation").unwrap();
        assert_eq!(suggestion.observed_id, "file");
        assert_eq!(suggestion.recommended.mapping.element_ids, ["file"]);
        let selector = suggestion
            .alternatives
            .iter()
            .find(|item| item.mechanism == "kind_qualified_path_selector")
            .and_then(|item| item.mapping.selector.as_ref())
            .unwrap();
        assert_eq!(selector.kinds, ["file"]);
        assert_eq!(selector.path_globs, ["src/lib.rs"]);
        let locator = suggestion
            .alternatives
            .iter()
            .find(|item| item.mechanism == "semantic_locator")
            .unwrap();
        assert_eq!(locator.mapping.semantic_locators[0].language, "rust");
    }

    #[test]
    fn dry_run_previews_without_writing() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        let response = import_intent(
            &path,
            vec![record("one")],
            &MutationOptions { dry_run: true },
        )
        .unwrap();
        assert_eq!(response.summary.created, 1);
        assert!(!path.exists());
        assert_eq!(response.records.len(), 1);
    }

    #[test]
    fn import_and_upsert_preserve_order_and_unrelated_records() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        import_intent(
            &path,
            vec![record("one"), record("two")],
            &MutationOptions::default(),
        )
        .unwrap();
        let mut changed = record("one");
        if let IntentRecord::Layer(layer) = &mut changed {
            layer.rank = 9;
        }
        let response = upsert_intent(&path, changed, &MutationOptions::default()).unwrap();
        assert_eq!(response.summary.updated, 1);
        assert_eq!(response.records[0].common().id, "one");
        assert_eq!(response.records[1].common().id, "two");
        assert_eq!(read_existing(&path, false).unwrap(), response.records);
    }

    #[test]
    fn invalid_prospective_stream_does_not_replace_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        import_intent(&path, vec![record("one")], &MutationOptions::default()).unwrap();
        let before = fs::read(&path).unwrap();
        let applicability: IntentRecord = serde_json::from_str(
            r#"{"schema_version":"1.0","record_type":"applicability","id":"apply","provenance":"declared","intent_ids":["missing"]}"#,
        )
        .unwrap();
        let error = upsert_intent(&path, applicability, &MutationOptions::default()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn view_filters_and_bounds_without_reordering() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        import_intent(
            &path,
            vec![record("one"), record("two")],
            &MutationOptions::default(),
        )
        .unwrap();
        let response = view_intent(
            &path,
            &ViewOptions {
                record_types: ["layer".to_owned()].into(),
                limit: Some(1),
                ..ViewOptions::default()
            },
        )
        .unwrap();
        assert_eq!(response.records[0].common().id, "one");
        assert_eq!(response.total_matches, 2);
        assert!(response.truncated);
    }

    #[test]
    fn promotion_proposal_is_stable_complete_and_read_only() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        let records = planned_records();
        write_records(&path, &records);
        let before = fs::read(&path).unwrap();
        let options = PromotionOptions {
            all_proposed: true,
            ..PromotionOptions::default()
        };
        let first = propose_promotion(&path, &options).unwrap();
        let second = propose_promotion(&path, &options).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.status, "awaiting_human_approval");
        assert!(first.review_required);
        assert_eq!(first.total_matches, 4);
        assert_eq!(first.items.len(), 4);
        assert_eq!(first.items[1].description_or_rationale, "Implement A");
        assert_eq!(first.items[1].mappings[0].id, "a");
        assert_eq!(first.items[3].source_id.as_deref(), Some("plan:a"));
        assert_eq!(first.items[3].target_id.as_deref(), Some("plan:b"));
        assert!(first.mutation_preview.iter().all(|record| match record {
            IntentRecord::PlannedElement(value) => value.lifecycle == IntentLifecycle::Accepted,
            IntentRecord::PlannedRelationship(value) =>
                value.lifecycle == IntentLifecycle::Accepted,
            _ => false,
        }));
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn promotion_filters_include_internal_relationships_and_warn_about_omissions() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        write_records(&path, &planned_records());
        let subtree = propose_promotion(
            &path,
            &PromotionOptions {
                parent_id: Some("plan:root".into()),
                ..PromotionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(subtree.total_matches, 4);
        assert_eq!(subtree.items[3].id, "plan-rel:a-b");

        let one = propose_promotion(
            &path,
            &PromotionOptions {
                ids: BTreeSet::from(["plan:a".into()]),
                ..PromotionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(one.items.len(), 1);
        assert_eq!(one.warnings[0].code, "related_relationships_omitted");
        assert_eq!(one.warnings[0].related_ids, ["plan-rel:a-b"]);

        assert!(propose_promotion(&path, &PromotionOptions::default()).is_err());
        assert!(
            propose_promotion(
                &path,
                &PromotionOptions {
                    ids: BTreeSet::from(["missing".into()]),
                    ..PromotionOptions::default()
                }
            )
            .is_err()
        );
        assert!(
            propose_promotion(
                &path,
                &PromotionOptions {
                    ids: BTreeSet::from(["plan:existing".into()]),
                    ..PromotionOptions::default()
                }
            )
            .is_err()
        );

        let truncated = propose_promotion(
            &path,
            &PromotionOptions {
                all_proposed: true,
                limit: 1,
                ..PromotionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(truncated.status, "review_incomplete");
        assert!(truncated.truncated);
        assert!(
            apply_promotion(
                &path,
                &PromotionOptions {
                    all_proposed: true,
                    limit: 1,
                    ..PromotionOptions::default()
                },
                &truncated.proposal_digest,
                &MutationOptions::default()
            )
            .is_err()
        );
    }

    #[test]
    fn promotion_requires_exact_confirmation_and_rejects_stale_or_repeated_apply() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        write_records(&path, &planned_records());
        let options = PromotionOptions {
            all_proposed: true,
            ..PromotionOptions::default()
        };
        let proposal = propose_promotion(&path, &options).unwrap();
        assert!(apply_promotion(&path, &options, "", &MutationOptions::default()).is_err());
        assert!(
            apply_promotion(
                &path,
                &options,
                "sha256:not-the-proposal",
                &MutationOptions::default()
            )
            .is_err()
        );

        let dry_run = apply_promotion(
            &path,
            &options,
            &proposal.proposal_digest,
            &MutationOptions { dry_run: true },
        )
        .unwrap();
        assert_eq!(dry_run.status, "dry_run");
        assert_eq!(
            read_existing(&path, false).unwrap()[0],
            planned_records()[0]
        );

        let applied = apply_promotion(
            &path,
            &options,
            &proposal.proposal_digest,
            &MutationOptions::default(),
        )
        .unwrap();
        assert_eq!(applied.status, "promoted");
        assert_eq!(applied.summary.updated, 4);
        assert_eq!(applied.promoted_ids.len(), 4);
        let mut expected = planned_records();
        for record in &mut expected[..4] {
            *record = promoted_record(record, &BTreeSet::new()).unwrap();
        }
        assert_eq!(read_existing(&path, false).unwrap(), expected);
        assert!(
            apply_promotion(
                &path,
                &options,
                &proposal.proposal_digest,
                &MutationOptions::default()
            )
            .is_err()
        );
    }

    #[test]
    fn stale_and_invalid_promotions_leave_the_artifact_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        let mut records = planned_records();
        write_records(&path, &records);
        let options = PromotionOptions {
            all_proposed: true,
            ..PromotionOptions::default()
        };
        let proposal = propose_promotion(&path, &options).unwrap();
        if let IntentRecord::PlannedElement(value) = &mut records[1] {
            value.description = "changed after review".into();
        }
        write_records(&path, &records);
        let changed = fs::read(&path).unwrap();
        assert!(
            apply_promotion(
                &path,
                &options,
                &proposal.proposal_digest,
                &MutationOptions::default()
            )
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), changed);

        let invalid_path = root.path().join("invalid.intent.jsonl");
        let invalid_records = [
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"old","provenance":"declared","name":"Old","specificity":"file","lifecycle":"superseded"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"new-a","provenance":"declared","name":"A","specificity":"file","lifecycle":"accepted","supersedes":["old"]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"new-b","provenance":"declared","name":"B","specificity":"file","lifecycle":"proposed","supersedes":["old"]}"#,
        ]
        .map(|json| serde_json::from_str(json).unwrap());
        write_records(&invalid_path, &invalid_records);
        let invalid_options = PromotionOptions {
            all_proposed: true,
            ..PromotionOptions::default()
        };
        let invalid_proposal = propose_promotion(&invalid_path, &invalid_options).unwrap();
        let before = fs::read(&invalid_path).unwrap();
        assert!(
            apply_promotion(
                &invalid_path,
                &invalid_options,
                &invalid_proposal.proposal_digest,
                &MutationOptions::default()
            )
            .is_err()
        );
        assert_eq!(fs::read(invalid_path).unwrap(), before);
    }

    #[test]
    fn v5_promotion_appends_retained_revisions_and_binds_related_relationships() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        let original = v5_planned_records();
        write_records(&path, &original);
        let options = PromotionOptions {
            all_proposed: true,
            ..PromotionOptions::default()
        };

        let proposal = propose_promotion(&path, &options).unwrap();
        assert_eq!(proposal, propose_promotion(&path, &options).unwrap());
        assert_eq!(proposal.items.len(), 4);
        assert_eq!(proposal.mutation_preview.len(), 4);
        let promoted_revisions = proposal
            .mutation_preview
            .iter()
            .filter_map(|record| match record {
                IntentRecord::PlannedElement(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(promoted_revisions.len(), 3);
        assert!(promoted_revisions.iter().all(|revision| {
            revision.revision == 2
                && revision.lifecycle == IntentLifecycle::Accepted
                && revision.recorded_at == "2026-07-23T00:00:00Z"
                && revision.common.provenance == original[0].common().provenance
                && revision.content_witness.starts_with("sha256:")
                && !original
                    .iter()
                    .any(|record| record.common().id == revision.common.id)
        }));
        assert!(proposal.mutation_preview.iter().any(|record| matches!(
            record,
            IntentRecord::PlannedRelationship(value)
                if value.common.id == "plan-rel:a-b"
                    && value.lifecycle == IntentLifecycle::Accepted
        )));

        let applied = apply_promotion(
            &path,
            &options,
            &proposal.proposal_digest,
            &MutationOptions::default(),
        )
        .unwrap();
        assert_eq!(applied.summary.created, 3);
        assert_eq!(applied.summary.updated, 1);
        let retained = read_existing(&path, false).unwrap();
        assert_eq!(retained.len(), 7);
        assert_eq!(&retained[..3], &original[..3]);
        assert!(validate(&retained).valid);
        for stable_id in ["plan:root", "plan:a", "plan:b"] {
            let history = retained
                .iter()
                .filter_map(|record| match record {
                    IntentRecord::PlannedElement(value) if value.stable_id() == stable_id => {
                        Some(value)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(history.len(), 2);
            assert_eq!(history[0].lifecycle, IntentLifecycle::Proposed);
            assert_eq!(history[1].lifecycle, IntentLifecycle::Accepted);
            assert_eq!(history[1].revision, 2);
        }
    }

    #[test]
    fn v5_parent_and_id_selection_resolve_stable_identity_to_current_revision() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        write_records(&path, &v5_planned_records());

        let subtree = propose_promotion(
            &path,
            &PromotionOptions {
                parent_id: Some("plan:root".into()),
                ..PromotionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(subtree.total_matches, 4);
        assert_eq!(
            subtree
                .items
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            [
                "plan-revision:root:1",
                "plan-revision:a:1",
                "plan-revision:b:1",
                "plan-rel:a-b",
            ]
        );
        assert!(!subtree.warnings.iter().any(|warning| {
            warning.code == "no_related_relationships"
                && warning
                    .related_ids
                    .iter()
                    .any(|id| id == "plan:a" || id == "plan:b")
        }));

        let stable_id = propose_promotion(
            &path,
            &PromotionOptions {
                ids: BTreeSet::from(["plan:a".into()]),
                ..PromotionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(stable_id.items.len(), 1);
        assert_eq!(stable_id.items[0].id, "plan-revision:a:1");
    }

    #[test]
    fn v5_promotion_retry_is_idempotently_rejected_and_stale_digest_cannot_apply() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        let options = PromotionOptions {
            all_proposed: true,
            ..PromotionOptions::default()
        };
        write_records(&path, &v5_planned_records());
        let proposal = propose_promotion(&path, &options).unwrap();

        let mut changed = v5_planned_records();
        let first = propose_promotion(&path, &options).unwrap();
        let IntentRecord::PlannedRelationship(changed_relationship) = &mut changed[3] else {
            unreachable!();
        };
        changed_relationship.rationale = "relationship changed after review".into();
        write_records(&path, &changed);
        let relationship_changed = propose_promotion(&path, &options).unwrap();
        assert_ne!(first.proposal_digest, relationship_changed.proposal_digest);
        assert!(
            relationship_changed
                .mutation_preview
                .iter()
                .any(|record| matches!(
                    record,
                    IntentRecord::PlannedRelationship(value)
                        if value.rationale == "relationship changed after review"
                ))
        );

        let mut changed = v5_planned_records();
        let IntentRecord::PlannedElement(changed_a) = &mut changed[1] else {
            unreachable!();
        };
        changed_a.description = "changed after human review".into();
        write_records(&path, &changed);
        let changed_bytes = fs::read(&path).unwrap();
        let stale = apply_promotion(
            &path,
            &options,
            &proposal.proposal_digest,
            &MutationOptions::default(),
        )
        .unwrap_err();
        assert!(stale.message.contains("stale or mismatched"));
        assert_eq!(fs::read(&path).unwrap(), changed_bytes);

        let current = propose_promotion(&path, &options).unwrap();
        apply_promotion(
            &path,
            &options,
            &current.proposal_digest,
            &MutationOptions::default(),
        )
        .unwrap();
        let promoted_bytes = fs::read(&path).unwrap();
        let retry = apply_promotion(
            &path,
            &options,
            &current.proposal_digest,
            &MutationOptions::default(),
        )
        .unwrap_err();
        assert!(retry.message.contains("no proposed planned records"));
        assert_eq!(fs::read(&path).unwrap(), promoted_bytes);

        let old_exact_id = "plan-revision:a:1".to_owned();
        let old_revision = propose_promotion(
            &path,
            &PromotionOptions {
                ids: BTreeSet::from([old_exact_id]),
                ..PromotionOptions::default()
            },
        )
        .unwrap_err();
        assert!(old_revision.message.contains("not a current proposed"));

        let old_parent_revision = propose_promotion(
            &path,
            &PromotionOptions {
                parent_id: Some("plan-revision:root:1".into()),
                ..PromotionOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            old_parent_revision
                .message
                .contains("not the current planned element revision")
        );
    }
}
