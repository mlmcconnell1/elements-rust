//! Native v6 correspondence queries and reviewed append-only authoring.

use std::{
    collections::BTreeMap,
    fs,
    fs::OpenOptions,
    io,
    path::{Path, PathBuf},
};

use elements_core::correspondence::{
    CorrespondencePage, CorrespondenceResolution, RetainedCorrespondences, finalize_correspondence,
};
use elements_schema::{
    ApplicabilityContext, ContentWitness, CorrespondenceRevision, IntentLifecycle, IntentRecord,
    PrimaryRealizationDeclaration, ProjectId, Provenance, V5_INTENT_SCHEMA_VERSION, V6Identity,
    V6Record, decode_v6_record,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

pub const DEFAULT_CORRESPONDENCE_LEDGER: &str = ".elements/elements.correspondence-decisions.jsonl";
const DEFAULT_V6_AUTHORITY: &str = ".elements/elements.v6.jsonl";
const DEFAULT_V6_OBSERVATIONS: &str = ".elements/elements.observations.jsonl";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrespondenceMutationPlan {
    pub schema_version: String,
    pub source_content_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_content_witness: Option<ContentWitness>,
    pub plan_digest: ContentWitness,
    pub record: CorrespondenceRevision,
    pub append_jsonl: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrespondenceDecisionDisposition {
    Accept,
    Reject,
    Defer,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrespondenceDecision {
    pub schema_version: String,
    pub plan_digest: ContentWitness,
    pub source_content_witness: ContentWitness,
    pub decision: CorrespondenceDecisionDisposition,
    pub actor: V6Identity,
    pub reason: String,
    pub decided_at: V6Identity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrespondenceApplicationReceipt {
    pub schema_version: String,
    pub plan_digest: ContentWitness,
    pub actor: V6Identity,
    pub applied_at: V6Identity,
    pub correspondence_id: V6Identity,
    pub revision_id: V6Identity,
    pub content_witness: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_content_witness_before: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_content_witness_after: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_snapshot_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_snapshot_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_observed_state_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_observed_state_witness: Option<ContentWitness>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
enum CorrespondenceGateRecord {
    #[serde(rename = "correspondence_mutation_plan")]
    Plan(Box<CorrespondenceMutationPlan>),
    #[serde(rename = "correspondence_decision")]
    Decision(CorrespondenceDecision),
    #[serde(rename = "correspondence_application_receipt")]
    Receipt(Box<CorrespondenceApplicationReceipt>),
}

/// A retained v5 binding reference. This is deliberately not a v6 correspondence.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RetainedV5BindingReference {
    pub source_schema_version: &'static str,
    pub planned_element_id: String,
    pub planned_element_revision_id: String,
    pub planned_element_revision: u64,
    pub planned_element_witness: String,
    pub lifecycle: IntentLifecycle,
    pub recorded_at: String,
    pub provenance: Provenance,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    pub realization_binding_revision_id: String,
    pub primary_realization: PrimaryRealizationDeclaration,
    /// Original nonblank JSONL record bytes without a line terminator.
    pub original_record: String,
}

/// A deterministic native-v6 page plus explicitly separate legacy references.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlannedCorrespondenceLookup {
    pub native_v6: CorrespondencePage<CorrespondenceResolution>,
    pub retained_v5_bindings: Vec<RetainedV5BindingReference>,
    pub retained_v5_total: usize,
    pub retained_v5_has_more: bool,
}

/// Bounded retained v5 references. These records have no v6 context or snapshot.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RetainedV5BindingPage {
    pub records: Vec<RetainedV5BindingReference>,
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
    pub has_more: bool,
}

/// Binding-ID lookup retaining history and every current legacy candidate.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RetainedV5BindingLookup {
    pub history: RetainedV5BindingPage,
    pub current_candidates: Vec<RetainedV5BindingReference>,
    pub ambiguous_current: bool,
}

/// Independent pagination for one result collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct CorrespondencePageRequest {
    pub offset: usize,
    pub limit: usize,
}

/// Validated mixed-version correspondence dataset.
#[derive(Clone, Debug)]
pub struct CorrespondenceDataset {
    native: RetainedCorrespondences,
    legacy: Vec<RetainedV5BindingReference>,
}

impl CorrespondenceDataset {
    /// Reads a mixed JSONL store without interpreting v5 bindings as v6 records.
    ///
    /// # Errors
    /// Rejects malformed v6 records, malformed retained v5 planned records, or invalid exact
    /// native correspondence inputs.
    pub fn read(path: &Path) -> Result<Self, MachineError> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(io_error("read correspondence dataset", path, &error)),
        };
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("correspondence dataset is not UTF-8: {error}"),
                false,
            )
            .with_detail("path", path.display().to_string())
        })?;
        let mut native = Vec::new();
        let mut legacy = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            let envelope = serde_json::from_str::<Value>(trimmed).map_err(|error| {
                MachineError::new(
                    ErrorKind::InvalidInput,
                    format!("{}:{}: malformed JSON: {error}", path.display(), index + 1),
                    false,
                )
            })?;
            let schema = envelope
                .get("schema_version")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if schema == V5_INTENT_SCHEMA_VERSION
                && envelope.get("record_type").and_then(Value::as_str) == Some("planned_element")
            {
                let record = serde_json::from_value::<IntentRecord>(envelope).map_err(|error| {
                    MachineError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "{}:{}: malformed retained v5 planned record: {error}",
                            path.display(),
                            index + 1
                        ),
                        false,
                    )
                })?;
                if let IntentRecord::PlannedElement(record) = record
                    && let (Some(stable_id), Some(primary)) =
                        (record.planned_element_id, record.primary_realization)
                    && !record.realization_binding_revision_id.is_empty()
                {
                    legacy.push(RetainedV5BindingReference {
                        source_schema_version: V5_INTENT_SCHEMA_VERSION,
                        planned_element_id: stable_id,
                        planned_element_revision_id: record.common.id,
                        planned_element_revision: record.revision,
                        planned_element_witness: record.content_witness,
                        lifecycle: record.lifecycle,
                        recorded_at: record.recorded_at,
                        provenance: record.common.provenance,
                        project_id: record.common.project_id,
                        realization_binding_revision_id: record.realization_binding_revision_id,
                        primary_realization: primary,
                        original_record: line.to_owned(),
                    });
                }
            } else if elements_schema::v6_schema_manifest()
                .record_schema_versions
                .values()
                .any(|version| *version == schema)
            {
                native.push(decode_v6_record(trimmed).map_err(|error| {
                    MachineError::new(ErrorKind::InvalidInput, error.message, false)
                        .with_detail("path", path.display().to_string())
                        .with_detail("line", (index + 1).to_string())
                })?);
            }
        }
        legacy.sort_by(|left, right| {
            left.planned_element_id
                .cmp(&right.planned_element_id)
                .then_with(|| {
                    left.planned_element_revision
                        .cmp(&right.planned_element_revision)
                })
                .then_with(|| {
                    left.planned_element_revision_id
                        .cmp(&right.planned_element_revision_id)
                })
        });
        Ok(Self {
            native: RetainedCorrespondences::try_from_records(native)?,
            legacy,
        })
    }

    /// Bounded native current records in stable correspondence-identity order.
    ///
    /// # Errors
    /// Rejects an invalid native bound or offset.
    pub fn current(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<CorrespondencePage<CorrespondenceResolution>, MachineError> {
        self.native.current_page(offset, limit).map_err(Into::into)
    }

    /// Bounded native immutable history.
    ///
    /// # Errors
    /// Rejects an invalid native bound or offset.
    pub fn history(
        &self,
        correspondence_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<CorrespondencePage<elements_schema::CorrespondenceRevision>, MachineError> {
        self.native
            .history_page(correspondence_id, offset, limit)
            .map_err(Into::into)
    }

    /// Bounded native history with derived current, stale, or superseded state.
    ///
    /// # Errors
    ///
    /// Returns an error when the requested page bound or offset is invalid.
    pub fn history_resolution(
        &self,
        correspondence_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<CorrespondencePage<CorrespondenceResolution>, MachineError> {
        self.native
            .history_resolution_page(correspondence_id, offset, limit)
            .map_err(Into::into)
    }

    /// Resolves one stable plan against native v6 records and separately retained v5 bindings.
    ///
    /// A legacy-only result has an empty `native_v6.records` collection; no snapshot,
    /// applicability, candidate, or v6 correspondence identity is invented.
    ///
    /// # Errors
    /// Rejects invalid independent native or legacy pagination and malformed context.
    pub fn for_planned(
        &self,
        planned_assertion_id: &str,
        applicability: &ApplicabilityContext,
        semantic_plane: &str,
        native_page: CorrespondencePageRequest,
        legacy_page: CorrespondencePageRequest,
    ) -> Result<PlannedCorrespondenceLookup, MachineError> {
        let native_v6 = self.native.current_for_planned(
            planned_assertion_id,
            applicability,
            semantic_plane,
            native_page.offset,
            native_page.limit,
        )?;
        let legacy =
            self.legacy_for_planned(planned_assertion_id, legacy_page.offset, legacy_page.limit)?;
        Ok(PlannedCorrespondenceLookup {
            native_v6,
            retained_v5_bindings: legacy.records,
            retained_v5_total: legacy.total,
            retained_v5_has_more: legacy.has_more,
        })
    }

    /// Bounded legacy-only history for one stable planned Element.
    ///
    /// # Errors
    /// Rejects an invalid legacy bound or offset.
    pub fn legacy_for_planned(
        &self,
        planned_element_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<RetainedV5BindingPage, MachineError> {
        legacy_page(
            self.legacy
                .iter()
                .filter(|reference| reference.planned_element_id == planned_element_id),
            offset,
            limit,
        )
    }

    /// Bounded lookup by opaque v5 binding ID with deterministic current candidates.
    ///
    /// Reuse across revisions or stable plans remains visible. `ambiguous_current`
    /// is true when the opaque ID names more than one current planned Element.
    ///
    /// # Errors
    /// Rejects an invalid legacy bound or offset.
    pub fn legacy_for_binding(
        &self,
        realization_binding_revision_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<RetainedV5BindingLookup, MachineError> {
        let history = legacy_page(
            self.legacy.iter().filter(|reference| {
                reference.realization_binding_revision_id == realization_binding_revision_id
            }),
            offset,
            limit,
        )?;
        let mut current = BTreeMap::<&str, &RetainedV5BindingReference>::new();
        for reference in &self.legacy {
            current
                .entry(&reference.planned_element_id)
                .and_modify(|retained| {
                    if reference.planned_element_revision > retained.planned_element_revision {
                        *retained = reference;
                    }
                })
                .or_insert(reference);
        }
        let current_candidates = current
            .into_values()
            .filter(|reference| {
                reference.realization_binding_revision_id == realization_binding_revision_id
            })
            .cloned()
            .collect::<Vec<_>>();
        Ok(RetainedV5BindingLookup {
            ambiguous_current: current_candidates.len() > 1,
            current_candidates,
            history,
        })
    }
}

fn legacy_page<'a>(
    records: impl Iterator<Item = &'a RetainedV5BindingReference>,
    offset: usize,
    limit: usize,
) -> Result<RetainedV5BindingPage, MachineError> {
    if limit == 0 || limit > elements_core::correspondence::MAX_CORRESPONDENCE_QUERY_LIMIT {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!(
                "legacy binding query limit must be in 1..={}",
                elements_core::correspondence::MAX_CORRESPONDENCE_QUERY_LIMIT
            ),
            false,
        ));
    }
    let records = records.cloned().collect::<Vec<_>>();
    if offset > records.len() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "legacy binding query offset exceeds total",
            false,
        ));
    }
    let end = offset.saturating_add(limit).min(records.len());
    Ok(RetainedV5BindingPage {
        records: records[offset..end].to_vec(),
        offset,
        limit,
        total: records.len(),
        has_more: end < records.len(),
    })
}

fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        if error.kind() == io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        },
        format!("{operation} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}

/// Builds an exact, write-free correspondence append plan.
///
/// # Errors
/// Rejects malformed, stale, or incompletely witnessed inputs.
pub fn plan_correspondence(
    repository_root: &Path,
    record: CorrespondenceRevision,
) -> Result<CorrespondenceMutationPlan, MachineError> {
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let source = fs::read(&authority_path)
        .map_err(|error| io_error("read v6 architecture authority", &authority_path, &error))?;
    let mut composed = composed_records(repository_root, &source)?;
    let record = if record.supersedes.is_some() {
        let finalized =
            finalize_correspondence(record).map_err(|error| invalid(error.to_string()))?;
        elements_core::correspondence::RetainedCorrespondences::validate_exact_correspondence_inputs(
            composed.clone(),
            &finalized,
        )
        .map_err(|error| invalid(error.to_string()))?;
        composed.push(V6Record::Correspondence(finalized.clone()));
        RetainedCorrespondences::try_from_records_allow_stale_compatible(composed)
            .map_err(|error| invalid(error.to_string()))?;
        finalized
    } else {
        let retained =
            RetainedCorrespondences::try_from_records_allow_stale_compatible(composed.clone())
                .map_err(|error| invalid(error.to_string()))?;
        let finalized = retained
            .preview_append(record)
            .map_err(|error| invalid(error.to_string()))?;
        elements_core::correspondence::RetainedCorrespondences::validate_exact_correspondence_inputs(
            composed.clone(),
            &finalized,
        )
        .map_err(|error| invalid(error.to_string()))?;
        finalized
    };
    let mut append_jsonl =
        serde_json::to_string(&record).map_err(|error| internal(error.to_string()))?;
    append_jsonl.push('\n');
    let source_content_witness = bytes_witness(&source)?;
    let observation_content_witness = record
        .supersedes
        .as_ref()
        .map(|_| observation_bytes(repository_root))
        .transpose()?
        .map(|bytes| bytes_witness(&bytes))
        .transpose()?;
    let plan_digest = if let Some(observation_witness) = &observation_content_witness {
        supersession_plan_witness(
            &source_content_witness,
            observation_witness,
            &record,
            &append_jsonl,
        )?
    } else {
        plan_witness(&source_content_witness, &record, &append_jsonl)?
    };
    Ok(CorrespondenceMutationPlan {
        schema_version: "elements.correspondence-mutation-plan/1.0".into(),
        source_content_witness,
        observation_content_witness,
        plan_digest,
        record,
        append_jsonl,
    })
}

/// Retains a digest-addressed plan for separate review.
///
/// # Errors
/// Rejects altered or stale plans, digest collisions, and persistence failures.
pub fn retain_correspondence_plan(
    repository_root: &Path,
    plan: &CorrespondenceMutationPlan,
) -> Result<&'static str, MachineError> {
    validate_plan(repository_root, plan)?;
    let _ledger_lock = acquire_lock(&repository_root.join(DEFAULT_CORRESPONDENCE_LEDGER))?;
    let mut records = gate_records(repository_root)?;
    if let Some(existing) = records.iter().find_map(|record| match record {
        CorrespondenceGateRecord::Plan(value) if value.plan_digest == plan.plan_digest => {
            Some(value.as_ref())
        }
        _ => None,
    }) {
        return if existing == plan {
            Ok("already_retained")
        } else {
            Err(conflict("correspondence plan digest collision"))
        };
    }
    records.push(CorrespondenceGateRecord::Plan(Box::new(plan.clone())));
    write_gate_records(repository_root, &records)?;
    Ok("retained")
}

/// Loads one exact retained correspondence plan.
///
/// # Errors
/// Rejects malformed ledger data or an unknown digest.
pub fn retained_correspondence_plan(
    repository_root: &Path,
    digest: &ContentWitness,
) -> Result<CorrespondenceMutationPlan, MachineError> {
    gate_records(repository_root)?
        .into_iter()
        .find_map(|record| match record {
            CorrespondenceGateRecord::Plan(plan) if &plan.plan_digest == digest => Some(*plan),
            _ => None,
        })
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                "correspondence plan is not retained",
                false,
            )
        })
}

/// Records an attributable decision without applying the correspondence.
///
/// # Errors
/// Rejects stale plans, invalid attribution, conflicting decisions, or I/O failures.
pub fn decide_correspondence(
    repository_root: &Path,
    plan: &CorrespondenceMutationPlan,
    decision: CorrespondenceDecisionDisposition,
    actor: V6Identity,
    reason: String,
    decided_at: V6Identity,
) -> Result<CorrespondenceDecision, MachineError> {
    validate_plan(repository_root, plan)?;
    validate_review(&actor, &reason, &decided_at)?;
    let _ledger_lock = acquire_lock(&repository_root.join(DEFAULT_CORRESPONDENCE_LEDGER))?;
    let candidate = CorrespondenceDecision {
        schema_version: "elements.correspondence-decision/1.0".into(),
        plan_digest: plan.plan_digest.clone(),
        source_content_witness: plan.source_content_witness.clone(),
        decision,
        actor,
        reason,
        decided_at,
    };
    let mut records = gate_records(repository_root)?;
    if let Some(existing) = records.iter().find_map(|record| match record {
        CorrespondenceGateRecord::Decision(value) if value.plan_digest == candidate.plan_digest => {
            Some(value)
        }
        _ => None,
    }) {
        return if existing == &candidate {
            Ok(existing.clone())
        } else {
            Err(conflict(
                "correspondence plan already has a different decision",
            ))
        };
    }
    records.push(CorrespondenceGateRecord::Decision(candidate.clone()));
    write_gate_records(repository_root, &records)?;
    Ok(candidate)
}

/// Applies one accepted exact plan and retains an immutable receipt.
///
/// # Errors
/// Rejects missing approval, actor mismatch, stale authority, replay, or I/O failures.
pub fn apply_correspondence(
    repository_root: &Path,
    plan: &CorrespondenceMutationPlan,
    actor: V6Identity,
    applied_at: V6Identity,
) -> Result<CorrespondenceApplicationReceipt, MachineError> {
    validate_review(&actor, "apply accepted correspondence", &applied_at)?;
    let _ledger_lock = acquire_lock(&repository_root.join(DEFAULT_CORRESPONDENCE_LEDGER))?;
    let mut ledger = gate_records(repository_root)?;
    if let Some(receipt) = ledger.iter().find_map(|record| match record {
        CorrespondenceGateRecord::Receipt(value) if value.plan_digest == plan.plan_digest => {
            Some(value.as_ref())
        }
        _ => None,
    }) {
        return if receipt.actor == actor && receipt.applied_at == applied_at {
            Ok(receipt.clone())
        } else {
            Err(conflict("correspondence plan was already applied"))
        };
    }
    let decision = ledger
        .iter()
        .rev()
        .find_map(|record| match record {
            CorrespondenceGateRecord::Decision(value) if value.plan_digest == plan.plan_digest => {
                Some(value)
            }
            _ => None,
        })
        .ok_or_else(|| conflict("correspondence plan has no retained decision"))?;
    if decision.decision != CorrespondenceDecisionDisposition::Accept || decision.actor != actor {
        return Err(conflict(
            "correspondence must be applied by its accepting actor",
        ));
    }
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let _observation_lock = plan
        .observation_content_witness
        .as_ref()
        .map(|_| acquire_lock(&repository_root.join(DEFAULT_V6_OBSERVATIONS)))
        .transpose()?;
    let _lock = acquire_lock(&authority_path)?;
    validate_plan(repository_root, plan)?;
    let mut bytes = fs::read(&authority_path)
        .map_err(|error| io_error("read v6 architecture authority", &authority_path, &error))?;
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(plan.append_jsonl.as_bytes());
    let observation_after = plan
        .observation_content_witness
        .as_ref()
        .map(|_| observation_bytes(repository_root))
        .transpose()?
        .map(|bytes| bytes_witness(&bytes))
        .transpose()?;
    if observation_after != plan.observation_content_witness {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "observations changed while applying correspondence supersession",
            true,
        ));
    }
    crate::merge::write_file(&authority_path, &bytes)?;
    let anchor = plan.record.supersedes.as_ref();
    let selected_witness = |revision: &CorrespondenceRevision| {
        revision
            .selected_primary_element_id
            .as_ref()
            .and_then(|id| {
                revision
                    .candidates
                    .iter()
                    .find(|candidate| &candidate.observed_element_id == id)
                    .map(|candidate| candidate.observed_state_witness.clone())
            })
    };
    let receipt = CorrespondenceApplicationReceipt {
        schema_version: "elements.correspondence-application/1.0".into(),
        plan_digest: plan.plan_digest.clone(),
        actor,
        applied_at,
        correspondence_id: plan.record.correspondence_id.clone(),
        revision_id: plan.record.revision_id.clone(),
        content_witness: plan.record.content_witness.clone(),
        source_content_witness_before: plan.source_content_witness.clone(),
        source_content_witness_after: bytes_witness(&bytes)?,
        observation_content_witness_before: plan.observation_content_witness.clone(),
        observation_content_witness_after: observation_after,
        superseded_revision_id: anchor.map(|value| value.predecessor_revision_id.clone()),
        predecessor_snapshot_witness: anchor
            .map(|value| value.predecessor_snapshot.content_witness.clone()),
        replacement_snapshot_witness: anchor.map(|_| plan.record.snapshot.content_witness.clone()),
        predecessor_observed_state_witness: anchor
            .map(|value| value.predecessor_observed_state_witness.clone()),
        replacement_observed_state_witness: anchor.and_then(|_| selected_witness(&plan.record)),
    };
    ledger.push(CorrespondenceGateRecord::Receipt(Box::new(receipt.clone())));
    write_gate_records(repository_root, &ledger)?;
    Ok(receipt)
}

/// Validates one exact correspondence plan against the current authority.
///
/// # Errors
/// Rejects an altered, stale, or malformed correspondence plan.
pub fn validate_correspondence_plan(
    repository_root: &Path,
    plan: &CorrespondenceMutationPlan,
) -> Result<(), MachineError> {
    validate_plan(repository_root, plan)
}

fn validate_plan(root: &Path, plan: &CorrespondenceMutationPlan) -> Result<(), MachineError> {
    let canonical =
        serde_json::to_string(&plan.record).map_err(|error| internal(error.to_string()))? + "\n";
    let expected_digest = if let Some(observation_witness) = &plan.observation_content_witness {
        supersession_plan_witness(
            &plan.source_content_witness,
            observation_witness,
            &plan.record,
            &plan.append_jsonl,
        )?
    } else {
        plan_witness(
            &plan.source_content_witness,
            &plan.record,
            &plan.append_jsonl,
        )?
    };
    if plan.schema_version != "elements.correspondence-mutation-plan/1.0"
        || canonical != plan.append_jsonl
        || expected_digest != plan.plan_digest
    {
        return Err(invalid("invalid or altered correspondence plan"));
    }
    let path = root.join(DEFAULT_V6_AUTHORITY);
    let authority = fs::read(&path)
        .map_err(|error| io_error("read v6 architecture authority", &path, &error))?;
    if bytes_witness(&authority)? != plan.source_content_witness {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "v6 architecture authority changed after correspondence planning",
            true,
        ));
    }
    if let Some(expected_observations) = &plan.observation_content_witness {
        let observations = observation_bytes(root)?;
        let actual = bytes_witness(&observations)?;
        if &actual != expected_observations {
            return Err(MachineError::new(
                ErrorKind::StaleState,
                "observations changed after correspondence supersession planning",
                true,
            ));
        }
    }
    let mut records = composed_records(root, &authority)?;
    RetainedCorrespondences::validate_exact_correspondence_inputs(records.clone(), &plan.record)
        .map_err(|error| invalid(error.to_string()))?;
    records.push(V6Record::Correspondence(plan.record.clone()));
    RetainedCorrespondences::try_from_records_allow_stale_compatible(records)
        .map_err(|error| invalid(error.to_string()))?;
    Ok(())
}

fn composed_records(root: &Path, authority: &[u8]) -> Result<Vec<V6Record>, MachineError> {
    let mut records = decode_records(authority)?;
    let observations = observation_bytes(root)?;
    if !observations.is_empty() {
        records.extend(decode_records(&observations)?);
    }
    Ok(records)
}

fn observation_bytes(root: &Path) -> Result<Vec<u8>, MachineError> {
    let path = root.join(DEFAULT_V6_OBSERVATIONS);
    match fs::read(&path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io_error("read v6 observations", &path, &error)),
    }
}

fn decode_records(bytes: &[u8]) -> Result<Vec<V6Record>, MachineError> {
    let text = std::str::from_utf8(bytes).map_err(|error| invalid(error.to_string()))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| decode_v6_record(line).map_err(|error| invalid(error.to_string())))
        .collect()
}

fn bytes_witness(bytes: &[u8]) -> Result<ContentWitness, MachineError> {
    ContentWitness::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .map_err(|error| internal(error.to_string()))
}
fn plan_witness(
    source: &ContentWitness,
    record: &CorrespondenceRevision,
    append: &str,
) -> Result<ContentWitness, MachineError> {
    bytes_witness(
        &serde_json::to_vec(&(source, record, append))
            .map_err(|error| internal(error.to_string()))?,
    )
}

fn supersession_plan_witness(
    source: &ContentWitness,
    observations: &ContentWitness,
    record: &CorrespondenceRevision,
    append: &str,
) -> Result<ContentWitness, MachineError> {
    bytes_witness(
        &serde_json::to_vec(&(
            "correspondence-supersession/1",
            source,
            observations,
            record,
            append,
        ))
        .map_err(|error| internal(error.to_string()))?,
    )
}

fn gate_records(root: &Path) -> Result<Vec<CorrespondenceGateRecord>, MachineError> {
    let path = root.join(DEFAULT_CORRESPONDENCE_LEDGER);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(io_error(
                "read correspondence decision ledger",
                &path,
                &error,
            ));
        }
    };
    std::str::from_utf8(&bytes)
        .map_err(|error| invalid(error.to_string()))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line).map_err(|error| {
                invalid(format!("invalid correspondence decision ledger: {error}"))
            })
        })
        .collect()
}

fn write_gate_records(
    root: &Path,
    records: &[CorrespondenceGateRecord],
) -> Result<(), MachineError> {
    let mut bytes = Vec::new();
    for record in records {
        serde_json::to_writer(&mut bytes, record).map_err(|error| internal(error.to_string()))?;
        bytes.push(b'\n');
    }
    crate::merge::write_file(&root.join(DEFAULT_CORRESPONDENCE_LEDGER), &bytes)
}

fn validate_review(
    actor: &V6Identity,
    reason: &str,
    timestamp: &V6Identity,
) -> Result<(), MachineError> {
    if actor.as_str().is_empty()
        || reason.trim().is_empty()
        || !elements_schema::is_canonical_whole_second_utc_timestamp(timestamp.as_str())
    {
        return Err(invalid(
            "correspondence review requires an actor, nonblank reason, and canonical whole-second UTC timestamp",
        ));
    }
    Ok(())
}

fn acquire_lock(path: &Path) -> Result<fs::File, MachineError> {
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| io_error("open correspondence lock", &lock_path, &error))?;
    file.lock()
        .map_err(|error| io_error("lock correspondence authority", &lock_path, &error))?;
    Ok(file)
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}
fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
}
fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    fn correspondence_fixture() -> (String, String, CorrespondenceRevision) {
        let mut authority = String::new();
        let mut observations = String::new();
        let mut correspondence = None;
        for line in include_str!("../../../testdata/specification-v6/wire-contracts.jsonl").lines()
        {
            match decode_v6_record(line).unwrap() {
                V6Record::PlannedAssertion(_) => {
                    authority.push_str(line);
                    authority.push('\n');
                }
                V6Record::Correspondence(value) => correspondence = Some(value),
                V6Record::Reconciliation(_) => {}
                _ => {
                    observations.push_str(line);
                    observations.push('\n');
                }
            }
        }
        (authority, observations, correspondence.unwrap())
    }

    #[test]
    fn correspondence_plan_review_apply_is_separate_stale_safe_and_retryable() {
        let temp = tempdir().unwrap();
        let (authority, observations, record) = correspondence_fixture();
        fs::create_dir_all(temp.path().join(".elements")).unwrap();
        fs::write(temp.path().join(DEFAULT_V6_AUTHORITY), &authority).unwrap();
        fs::write(temp.path().join(DEFAULT_V6_OBSERVATIONS), observations).unwrap();

        let plan = plan_correspondence(temp.path(), record).unwrap();
        assert_eq!(
            retain_correspondence_plan(temp.path(), &plan).unwrap(),
            "retained"
        );
        let actor = V6Identity::new("user:architect").unwrap();
        let decided_at = V6Identity::new("2026-08-02T05:30:00Z").unwrap();
        decide_correspondence(
            temp.path(),
            &plan,
            CorrespondenceDecisionDisposition::Accept,
            actor.clone(),
            "reviewed exact observed counterpart".into(),
            decided_at,
        )
        .unwrap();
        let applied_at = V6Identity::new("2026-08-02T05:31:00Z").unwrap();
        let receipt =
            apply_correspondence(temp.path(), &plan, actor.clone(), applied_at.clone()).unwrap();
        assert_eq!(receipt.revision_id, plan.record.revision_id);
        assert_eq!(
            apply_correspondence(temp.path(), &plan, actor, applied_at).unwrap(),
            receipt
        );
        assert!(
            fs::read_to_string(temp.path().join(DEFAULT_V6_AUTHORITY))
                .unwrap()
                .contains("correspondence_revision")
        );
    }

    #[test]
    fn correspondence_plan_rejects_stale_authority() {
        let temp = tempdir().unwrap();
        let (authority, observations, record) = correspondence_fixture();
        fs::create_dir_all(temp.path().join(".elements")).unwrap();
        fs::write(temp.path().join(DEFAULT_V6_AUTHORITY), &authority).unwrap();
        fs::write(temp.path().join(DEFAULT_V6_OBSERVATIONS), observations).unwrap();
        let plan = plan_correspondence(temp.path(), record).unwrap();
        fs::write(
            temp.path().join(DEFAULT_V6_AUTHORITY),
            format!("{authority}\n"),
        )
        .unwrap();
        let error = retain_correspondence_plan(temp.path(), &plan).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn supersession_binds_observation_cas_and_receipt_witnesses() {
        let temp = tempdir().unwrap();
        let (authority, observations, record) = correspondence_fixture();
        fs::create_dir_all(temp.path().join(".elements")).unwrap();
        fs::write(temp.path().join(DEFAULT_V6_AUTHORITY), &authority).unwrap();
        fs::write(temp.path().join(DEFAULT_V6_OBSERVATIONS), &observations).unwrap();

        let initial = plan_correspondence(temp.path(), record.clone()).unwrap();
        retain_correspondence_plan(temp.path(), &initial).unwrap();
        let actor = V6Identity::new("user:architect").unwrap();
        decide_correspondence(
            temp.path(),
            &initial,
            CorrespondenceDecisionDisposition::Accept,
            actor.clone(),
            "review initial counterpart".into(),
            V6Identity::new("2026-08-09T05:30:00Z").unwrap(),
        )
        .unwrap();
        apply_correspondence(
            temp.path(),
            &initial,
            actor.clone(),
            V6Identity::new("2026-08-09T05:31:00Z").unwrap(),
        )
        .unwrap();

        let mut refreshed_records = decode_records(observations.as_bytes()).unwrap();
        let selected = record.selected_primary_element_id.clone().unwrap();
        let mut refreshed_observed_witness = None;
        for value in &mut refreshed_records {
            let V6Record::ObservedElement(observed) = value else {
                continue;
            };
            if observed.id != selected {
                continue;
            }
            observed.revision_id = V6Identity::new("observed:api:2").unwrap();
            observed.snapshot.snapshot_id = V6Identity::new("snapshot:api:2").unwrap();
            observed.snapshot.content_witness =
                ContentWitness::new(format!("sha256:{}", "9".repeat(64))).unwrap();
            let refreshed = elements_schema::compute_v6_content_witness(
                &V6Record::ObservedElement(observed.clone()),
            )
            .unwrap();
            observed.content_witness = refreshed;
            refreshed_observed_witness = Some(observed.content_witness.clone());
        }
        let refreshed_observed_witness = refreshed_observed_witness.unwrap();
        let refreshed_bytes = refreshed_records
            .iter()
            .map(|value| serde_json::to_string(value).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(temp.path().join(DEFAULT_V6_OBSERVATIONS), refreshed_bytes).unwrap();

        let mut replacement = record;
        replacement.revision = 2;
        replacement.revision_id = V6Identity::new("correspondence-revision:api:2").unwrap();
        replacement.snapshot.snapshot_id = V6Identity::new("snapshot:api:2").unwrap();
        replacement.snapshot.content_witness =
            ContentWitness::new(format!("sha256:{}", "9".repeat(64))).unwrap();
        replacement.candidates[0].observed_state_witness = refreshed_observed_witness.clone();
        replacement.supersedes = Some(elements_schema::CorrespondenceSupersessionAnchor {
            predecessor_correspondence_id: initial.record.correspondence_id.clone(),
            predecessor_revision_id: initial.record.revision_id.clone(),
            predecessor_content_witness: initial.record.content_witness.clone(),
            predecessor_selected_primary_element_id: selected,
            predecessor_observed_state_witness: initial.record.candidates[0]
                .observed_state_witness
                .clone(),
            predecessor_snapshot: initial.record.snapshot.clone(),
        });
        let replacement =
            elements_core::correspondence::finalize_correspondence(replacement).unwrap();
        let plan = plan_correspondence(temp.path(), replacement).unwrap();
        assert!(plan.observation_content_witness.is_some());
        retain_correspondence_plan(temp.path(), &plan).unwrap();
        decide_correspondence(
            temp.path(),
            &plan,
            CorrespondenceDecisionDisposition::Accept,
            actor.clone(),
            "review refreshed observation for stable Element".into(),
            V6Identity::new("2026-08-09T05:32:00Z").unwrap(),
        )
        .unwrap();
        let receipt = apply_correspondence(
            temp.path(),
            &plan,
            actor,
            V6Identity::new("2026-08-09T05:33:00Z").unwrap(),
        )
        .unwrap();
        assert_eq!(
            receipt.superseded_revision_id,
            Some(initial.record.revision_id)
        );
        assert_eq!(
            receipt.replacement_observed_state_witness,
            Some(refreshed_observed_witness)
        );
        assert_eq!(
            receipt.predecessor_snapshot_witness,
            Some(initial.record.snapshot.content_witness)
        );
        assert_eq!(
            receipt.replacement_snapshot_witness,
            Some(plan.record.snapshot.content_witness)
        );
    }

    const V5_REVISION_1: &str = r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:1","planned_element_id":"plan:api","revision":1,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"file","lifecycle":"proposed","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:api-old"},"realization_binding_revision_id":"binding:api:1"}"#;
    const V5_REVISION_2: &str = r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:2","planned_element_id":"plan:api","revision":2,"content_witness":"sha256:2222222222222222222222222222222222222222222222222222222222222222","recorded_at":"2026-07-23T01:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:api"},"realization_binding_revision_id":"binding:api:1"}"#;
    const V5_REVISION_2_CHANGED_BINDING: &str = r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:2","planned_element_id":"plan:api","revision":2,"content_witness":"sha256:2222222222222222222222222222222222222222222222222222222222222222","recorded_at":"2026-07-23T01:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:api"},"realization_binding_revision_id":"binding:api:2"}"#;

    fn context() -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:test",
            "semantic_plane": "semantic"
        }))
        .unwrap()
    }

    #[test]
    fn retained_v5_revisions_are_explicit_and_never_fabricated_as_v6() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("intent.jsonl");
        fs::write(&path, format!("  {V5_REVISION_2} \n{V5_REVISION_1}\n")).unwrap();

        let dataset = CorrespondenceDataset::read(&path).unwrap();
        let result = dataset
            .for_planned(
                "plan:api",
                &context(),
                "semantic",
                CorrespondencePageRequest {
                    offset: 0,
                    limit: 10,
                },
                CorrespondencePageRequest {
                    offset: 0,
                    limit: 10,
                },
            )
            .unwrap();

        assert!(result.native_v6.records.is_empty());
        assert_eq!(result.retained_v5_total, 2);
        assert_eq!(
            result
                .retained_v5_bindings
                .iter()
                .map(|reference| reference.planned_element_revision_id.as_str())
                .collect::<Vec<_>>(),
            ["plan-revision:api:1", "plan-revision:api:2"]
        );
        assert!(result.retained_v5_bindings.iter().all(|reference| {
            reference.realization_binding_revision_id == "binding:api:1"
                && reference.source_schema_version == V5_INTENT_SCHEMA_VERSION
                && reference
                    .original_record
                    .contains("\"planned_element_id\":\"plan:api\"")
        }));
        assert_eq!(
            result.retained_v5_bindings[1].original_record,
            format!("  {V5_REVISION_2} ")
        );
    }

    #[test]
    fn legacy_lookup_is_bounded_and_deterministic() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("intent.jsonl");
        fs::write(&path, format!("{V5_REVISION_2}\n{V5_REVISION_1}\n")).unwrap();
        let dataset = CorrespondenceDataset::read(&path).unwrap();

        let first = dataset.legacy_for_planned("plan:api", 0, 1).unwrap();
        assert_eq!(first.records[0].planned_element_revision, 1);
        assert!(first.has_more);
        let binding = dataset.legacy_for_binding("binding:api:1", 0, 10).unwrap();
        assert_eq!(binding.history.total, 2);
        assert_eq!(binding.current_candidates.len(), 1);
        assert!(!binding.ambiguous_current);
    }

    #[test]
    fn old_reused_binding_is_historical_after_plan_changes_binding() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("intent.jsonl");
        fs::write(
            &path,
            format!("{V5_REVISION_1}\n{V5_REVISION_2_CHANGED_BINDING}\n"),
        )
        .unwrap();
        let dataset = CorrespondenceDataset::read(&path).unwrap();

        let old = dataset.legacy_for_binding("binding:api:1", 0, 10).unwrap();
        assert_eq!(old.history.total, 1);
        assert!(old.current_candidates.is_empty());
        let current = dataset.legacy_for_binding("binding:api:2", 0, 10).unwrap();
        assert_eq!(current.current_candidates.len(), 1);
        assert_eq!(current.current_candidates[0].planned_element_revision, 2);
    }
}
