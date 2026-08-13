//! Deterministic preview and append-only storage for retained v6 planned assertions.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use elements_core::planned_assertions::{
    AssertionProposal, AssertionTransition, RetainedAssertions, ReviewAttribution,
    RevisionAttribution,
};
use elements_schema::{
    ARCHITECTURE_BATCH_ACCEPTANCE_MAX_ITEMS, ApplicabilityContext, AssertionLifecycle,
    ContentWitness, PlannedArchitectureAssertion, V6Identity, V6Record, decode_v6_record,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

/// Default native-v6 architecture authority used by repository-level workflows.
///
/// The compatibility-only `.elements/elements.intent.jsonl` stream retains v5
/// history and must not receive newly reviewed v6 assertions.
pub const DEFAULT_PLANNED_ASSERTION_STORE: &str = ".elements/elements.v6.jsonl";

/// Reviewable, content-addressed preview of exactly one retained revision append.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AssertionMutationPreview {
    pub operation: &'static str,
    pub assertion_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<String>,
    pub source_content_witness: String,
    pub proposal_digest: String,
    pub record: PlannedArchitectureAssertion,
    /// Exact canonical bytes appended after an optional separating newline.
    pub append_jsonl: String,
}

/// Result of applying or retrying an exact reviewed preview.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AssertionApplyResponse {
    pub status: &'static str,
    pub dry_run: bool,
    pub assertion_id: String,
    pub revision_id: String,
    pub revision: u64,
    pub content_witness: String,
    pub proposal_digest: String,
    pub source_content_witness_before: String,
    pub source_content_witness_after: String,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
}

/// Exact current assertion and attribution selected for one atomic acceptance.
#[derive(Clone, Debug)]
pub struct BatchAcceptanceSelection {
    pub assertion_id: V6Identity,
    pub revision_id: V6Identity,
    pub content_witness: ContentWitness,
    pub attribution: RevisionAttribution,
    pub review: ReviewAttribution,
}

/// Canonically ordered preview of a bounded, atomic acceptance batch.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BatchAcceptancePreview {
    pub source_content_witness: String,
    pub proposal_digest: String,
    pub items: Vec<AssertionMutationPreview>,
}

/// Result of applying or exactly retrying a complete batch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BatchAcceptanceApplyResponse {
    pub status: &'static str,
    pub dry_run: bool,
    pub proposal_digest: String,
    pub source_content_witness_before: String,
    pub source_content_witness_after: String,
    pub records: Vec<PlannedArchitectureAssertion>,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
}

/// Current retained v6 assertion revisions, independent of v5 compatibility records.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CurrentAssertions {
    pub records: Vec<PlannedArchitectureAssertion>,
}

/// Builds a deterministic preview for the first revision of a living assertion.
///
/// # Errors
/// Rejects malformed retained histories, identity collisions, or invalid proposal content.
pub fn preview_proposal(
    path: &Path,
    attribution: RevisionAttribution,
    proposal: AssertionProposal,
) -> Result<AssertionMutationPreview, MachineError> {
    let loaded = LoadedIntent::read(path)?;
    if let Some((index, existing)) = loaded
        .assertions
        .iter()
        .enumerate()
        .find(|(_, record)| record.id == attribution.revision_id)
    {
        let source = loaded.source_before_revision(&attribution.revision_id)?;
        let histories =
            RetainedAssertions::try_from_records(loaded.assertions[..index].iter().cloned())
                .map_err(MachineError::from)?;
        let expected = histories
            .preview_proposal(attribution, proposal)
            .map_err(MachineError::from)?;
        if &expected != existing {
            return Err(retained_preview_collision(&expected.id));
        }
        return build_preview("propose", source, None, expected);
    }
    let histories = loaded.histories()?;
    let record = histories.preview_proposal(attribution, proposal)?;
    build_preview("propose", &loaded.bytes, None, record)
}

/// Builds a deterministic preview for a review or lifecycle transition.
///
/// # Errors
/// Rejects stale identities, invalid transitions, malformed histories, and invalid records.
pub fn preview_transition(
    path: &Path,
    assertion_id: &str,
    attribution: RevisionAttribution,
    transition: AssertionTransition,
) -> Result<AssertionMutationPreview, MachineError> {
    let loaded = LoadedIntent::read(path)?;
    if let Some((index, existing)) = loaded
        .assertions
        .iter()
        .enumerate()
        .find(|(_, record)| record.id == attribution.revision_id)
    {
        let source = loaded.source_before_revision(&attribution.revision_id)?;
        let histories =
            RetainedAssertions::try_from_records(loaded.assertions[..index].iter().cloned())
                .map_err(MachineError::from)?;
        let current = histories.current(assertion_id).ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                format!("unknown planned assertion {assertion_id:?}"),
                false,
            )
        })?;
        let previous = Some((current.id.to_string(), current.content_witness.to_string()));
        let operation = transition.operation();
        let expected = histories
            .preview_transition(assertion_id, attribution, transition)
            .map_err(MachineError::from)?;
        if &expected != existing {
            return Err(retained_preview_collision(&expected.id));
        }
        return build_preview(operation, source, previous, expected);
    }
    let histories = loaded.histories()?;
    let current = histories.current(assertion_id).ok_or_else(|| {
        MachineError::new(
            ErrorKind::NotFound,
            format!("unknown planned assertion {assertion_id:?}"),
            false,
        )
    })?;
    let previous = Some((current.id.to_string(), current.content_witness.to_string()));
    let operation = transition.operation();
    let record = histories.preview_transition(assertion_id, attribution, transition)?;
    build_preview(operation, &loaded.bytes, previous, record)
}

/// Builds one deterministic acceptance preview over an exact bounded set.
///
/// # Errors
/// Rejects invalid bounds, duplicates, missing or stale revisions, and non-proposed items.
pub fn preview_batch_acceptance(
    path: &Path,
    mut selections: Vec<BatchAcceptanceSelection>,
) -> Result<BatchAcceptancePreview, MachineError> {
    if selections.is_empty() || selections.len() > ARCHITECTURE_BATCH_ACCEPTANCE_MAX_ITEMS {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!(
                "batch acceptance must select 1..={ARCHITECTURE_BATCH_ACCEPTANCE_MAX_ITEMS} assertions"
            ),
            false,
        ));
    }
    selections.sort_by(|left, right| left.assertion_id.as_str().cmp(right.assertion_id.as_str()));
    for pair in selections.windows(2) {
        if pair[0].assertion_id == pair[1].assertion_id {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                "batch acceptance contains a duplicate assertion identity",
                false,
            ));
        }
    }
    let loaded = LoadedIntent::read(path)?;
    if let Some(preview) = reconstruct_retained_batch(&loaded, &selections)? {
        return Ok(preview);
    }
    let histories = loaded.histories()?;
    let mut items = Vec::with_capacity(selections.len());
    for selection in selections {
        let current = histories
            .current(selection.assertion_id.as_str())
            .ok_or_else(|| {
                MachineError::new(
                    ErrorKind::NotFound,
                    "batch assertion is not retained",
                    false,
                )
                .with_detail("assertion_id", selection.assertion_id.to_string())
            })?;
        if current.id != selection.revision_id
            || current.content_witness != selection.content_witness
        {
            return Err(MachineError::new(
                ErrorKind::StaleState,
                "batch assertion revision or content witness is not current",
                true,
            )
            .with_detail("assertion_id", selection.assertion_id.to_string()));
        }
        if current.lifecycle != AssertionLifecycle::Proposed {
            return Err(MachineError::new(
                ErrorKind::Conflict,
                "batch acceptance requires proposed current assertions",
                false,
            )
            .with_detail("assertion_id", selection.assertion_id.to_string()));
        }
        let record = histories.preview_transition(
            selection.assertion_id.as_str(),
            selection.attribution,
            AssertionTransition::Accept(selection.review),
        )?;
        items.push(build_preview(
            "accept",
            &loaded.bytes,
            Some((current.id.to_string(), current.content_witness.to_string())),
            record,
        )?);
    }
    let source_content_witness = content_witness(&loaded.bytes);
    let proposal_digest = batch_preview_digest(&source_content_witness, &items)?;
    Ok(BatchAcceptancePreview {
        source_content_witness,
        proposal_digest,
        items,
    })
}

fn reconstruct_retained_batch(
    loaded: &LoadedIntent,
    selections: &[BatchAcceptanceSelection],
) -> Result<Option<BatchAcceptancePreview>, MachineError> {
    let retained = selections
        .iter()
        .map(|selection| {
            loaded
                .assertions
                .iter()
                .position(|record| record.id == selection.attribution.revision_id)
        })
        .collect::<Vec<_>>();
    if retained.iter().all(Option::is_some) {
        let first_index = retained
            .first()
            .and_then(|index| *index)
            .ok_or_else(|| MachineError::new(ErrorKind::Internal, "empty retained batch", false))?;
        let source = loaded.source_before_revision(&loaded.assertions[first_index].id)?;
        let source_content_witness = content_witness(source);
        let mut items = Vec::with_capacity(selections.len());
        for (selection, index) in selections.iter().zip(retained) {
            let index = index.expect("all retained indexes are present");
            let histories =
                RetainedAssertions::try_from_records(loaded.assertions[..index].iter().cloned())?;
            let current = histories
                .current(selection.assertion_id.as_str())
                .ok_or_else(|| retained_preview_collision(&selection.attribution.revision_id))?;
            if current.id != selection.revision_id
                || current.content_witness != selection.content_witness
            {
                return Err(retained_preview_collision(
                    &selection.attribution.revision_id,
                ));
            }
            let expected = histories.preview_transition(
                selection.assertion_id.as_str(),
                selection.attribution.clone(),
                AssertionTransition::Accept(selection.review.clone()),
            )?;
            if expected != loaded.assertions[index] {
                return Err(retained_preview_collision(&expected.id));
            }
            items.push(build_preview(
                "accept",
                source,
                Some((current.id.to_string(), current.content_witness.to_string())),
                expected,
            )?);
        }
        let proposal_digest = batch_preview_digest(&source_content_witness, &items)?;
        return Ok(Some(BatchAcceptancePreview {
            source_content_witness,
            proposal_digest,
            items,
        }));
    }
    if retained.iter().any(Option::is_some) {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "partial batch application is retained",
            false,
        ));
    }
    Ok(None)
}

/// Applies all selected acceptance revisions under one file lock and replacement.
///
/// # Errors
/// Rejects altered previews, stale sources or item heads, partial history, and I/O failures.
#[allow(clippy::too_many_lines)]
pub fn apply_batch_acceptance_with_options(
    path: &Path,
    preview: &BatchAcceptancePreview,
    dry_run: bool,
) -> Result<BatchAcceptanceApplyResponse, MachineError> {
    if preview.items.is_empty()
        || preview.items.len() > ARCHITECTURE_BATCH_ACCEPTANCE_MAX_ITEMS
        || batch_preview_digest(&preview.source_content_witness, &preview.items)?
            != preview.proposal_digest
    {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "invalid batch acceptance preview",
            false,
        ));
    }
    let _lock = if dry_run {
        None
    } else {
        Some(acquire_store_lock(path)?)
    };
    let loaded = LoadedIntent::read(path)?;
    let all_retained = preview
        .items
        .iter()
        .all(|item| loaded.by_revision_id.get(item.record.id.as_str()) == Some(&item.record));
    if all_retained {
        let mut expected_offset = None;
        let mut after_offset = 0usize;
        for item in &preview.items {
            let (start, end) = loaded.revision_byte_range(&item.record.id)?;
            if expected_offset.is_none() {
                let exact_prefix = content_witness(&loaded.bytes[..start]);
                let separated_prefix = start.checked_sub(1).filter(|offset| {
                    loaded.bytes[*offset] == b'\n'
                        && content_witness(&loaded.bytes[..*offset])
                            == preview.source_content_witness
                });
                if exact_prefix != preview.source_content_witness && separated_prefix.is_none() {
                    return Err(MachineError::new(
                        ErrorKind::Conflict,
                        "retained batch does not begin at its exact source witness",
                        false,
                    ));
                }
            } else if expected_offset != Some(start) {
                return Err(MachineError::new(
                    ErrorKind::Conflict,
                    "retained batch revisions are not one contiguous atomic append",
                    false,
                ));
            }
            expected_offset = Some(end);
            after_offset = end;
        }
        let after = &loaded.bytes[..after_offset];
        return Ok(BatchAcceptanceApplyResponse {
            status: "already_applied",
            dry_run,
            proposal_digest: preview.proposal_digest.clone(),
            source_content_witness_before: preview.source_content_witness.clone(),
            source_content_witness_after: content_witness(after),
            records: preview
                .items
                .iter()
                .map(|item| item.record.clone())
                .collect(),
            byte_count: after_offset,
        });
    }
    if preview
        .items
        .iter()
        .any(|item| loaded.by_revision_id.contains_key(item.record.id.as_str()))
    {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "partial batch application is retained",
            false,
        ));
    }
    let actual_source = content_witness(&loaded.bytes);
    if actual_source != preview.source_content_witness {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "batch source stream changed after preview",
            true,
        )
        .with_detail("expected_source_witness", &preview.source_content_witness)
        .with_detail("actual_source_witness", actual_source));
    }
    let histories = loaded.histories()?;
    for item in &preview.items {
        verify_preview_digest(item)?;
        if canonical_append_jsonl(&item.record)? != item.append_jsonl {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                "batch append bytes are not canonical",
                false,
            ));
        }
        let current = histories.current(&item.assertion_id);
        if current.is_none_or(|current| {
            Some(current.id.as_str()) != item.previous_revision_id.as_deref()
                || Some(current.content_witness.as_str())
                    != item.previous_content_witness.as_deref()
                || current.lifecycle != AssertionLifecycle::Proposed
        }) {
            return Err(MachineError::new(
                ErrorKind::StaleState,
                "batch assertion changed after preview",
                true,
            )
            .with_detail("assertion_id", &item.assertion_id));
        }
    }
    let records = preview
        .items
        .iter()
        .map(|item| item.record.clone())
        .collect::<Vec<_>>();
    let mut prospective = loaded.assertions;
    prospective.extend(records.iter().cloned());
    RetainedAssertions::try_from_records(prospective)?;
    let mut after = loaded.bytes;
    if !after.is_empty() && !after.ends_with(b"\n") {
        after.push(b'\n');
    }
    for item in &preview.items {
        after.extend_from_slice(item.append_jsonl.as_bytes());
    }
    if !dry_run {
        crate::merge::write_file(path, &after)?;
    }
    Ok(BatchAcceptanceApplyResponse {
        status: if dry_run { "dry_run" } else { "applied" },
        dry_run,
        proposal_digest: preview.proposal_digest.clone(),
        source_content_witness_before: preview.source_content_witness.clone(),
        source_content_witness_after: content_witness(&after),
        records,
        byte_count: after.len(),
    })
}

/// Applies an exact preview atomically, or reports an unchanged successful retry.
///
/// Existing bytes are copied verbatim and the new v6 record is appended. No v5
/// record is decoded and re-encoded, and realization work references are never
/// resolved against a work provider.
///
/// # Errors
/// Rejects stale source content, changed current revisions, and exact-ID collisions.
pub fn apply_preview(
    path: &Path,
    preview: &AssertionMutationPreview,
) -> Result<AssertionApplyResponse, MachineError> {
    apply_preview_with_options(path, preview, false)
}

/// Applies, dry-runs, or unchanged-retries one exact preview under an adjacent
/// persistent file lock.
///
/// # Errors
///
/// Rejects the same stale or malformed inputs as [`apply_preview`]. A dry run
/// performs every prospective-history check without writing.
pub fn apply_preview_with_options(
    path: &Path,
    preview: &AssertionMutationPreview,
    dry_run: bool,
) -> Result<AssertionApplyResponse, MachineError> {
    verify_preview_digest(preview)?;
    let _lock = if dry_run {
        None
    } else {
        Some(acquire_store_lock(path)?)
    };
    let canonical_append = canonical_append_jsonl(&preview.record)?;
    if canonical_append != preview.append_jsonl {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "planned assertion append bytes do not match the canonical preview record",
            false,
        ));
    }
    let loaded = LoadedIntent::read(path)?;
    if let Some(existing) = loaded.by_revision_id.get(preview.record.id.as_str()) {
        if existing == &preview.record {
            let (_, after_offset) = loaded.revision_byte_range(&preview.record.id)?;
            let after = &loaded.bytes[..after_offset];
            return Ok(apply_response(
                "already_applied",
                dry_run,
                preview,
                after,
                after.len(),
            ));
        }
        return Err(MachineError::new(
            ErrorKind::Conflict,
            format!(
                "assertion revision identity {:?} is retained with different content",
                preview.record.id.as_str()
            ),
            false,
        ));
    }
    let source_witness = content_witness(&loaded.bytes);
    if source_witness != preview.source_content_witness {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "planned assertion preview was built from different source bytes",
            true,
        )
        .with_detail("expected_source_witness", &preview.source_content_witness)
        .with_detail("actual_source_witness", source_witness));
    }
    let histories = loaded.histories()?;
    match (
        preview.previous_revision_id.as_deref(),
        histories.current(&preview.assertion_id),
    ) {
        (None, None) => {}
        (Some(expected_id), Some(current))
            if current.id.as_str() == expected_id
                && preview.previous_content_witness.as_deref()
                    == Some(current.content_witness.as_str()) => {}
        _ => {
            return Err(MachineError::new(
                ErrorKind::StaleState,
                "planned assertion current revision changed after preview",
                true,
            ));
        }
    }
    let mut prospective = loaded.assertions.clone();
    prospective.push(preview.record.clone());
    RetainedAssertions::try_from_records(prospective)?;

    let mut bytes = loaded.bytes;
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(preview.append_jsonl.as_bytes());
    if !dry_run {
        crate::merge::write_file(path, &bytes)?;
    }
    Ok(apply_response(
        if dry_run { "dry_run" } else { "applied" },
        dry_run,
        preview,
        &bytes,
        bytes.len(),
    ))
}

/// Returns current revisions in stable assertion-identity order.
///
/// # Errors
/// Rejects malformed retained v6 assertion records or histories.
pub fn current(path: &Path) -> Result<CurrentAssertions, MachineError> {
    let loaded = LoadedIntent::read(path)?;
    let histories = loaded.histories()?;
    Ok(CurrentAssertions {
        records: histories.current_revisions().cloned().collect(),
    })
}

/// Returns every retained immutable v6 assertion revision in source order.
///
/// This is used by validators that must reconstruct complete living-assertion
/// histories rather than evaluating only their current heads.
///
/// # Errors
/// Rejects malformed retained v6 assertion records or histories.
pub fn retained(path: &Path) -> Result<CurrentAssertions, MachineError> {
    let loaded = LoadedIntent::read(path)?;
    loaded.histories()?;
    Ok(CurrentAssertions {
        records: loaded.assertions,
    })
}

/// Resolves the exact planned-assertion revision whose canonical mutation
/// produced both a retained source-content witness and operation payload.
///
/// Later appends do not obscure the historical prefix witness, so execution
/// receipts can identify the exact assertion revision they introduced.
///
/// # Errors
///
/// Rejects malformed retained intent using the same validation as [`current`].
pub fn revision_for_source_witness(
    path: &Path,
    source_after: &ContentWitness,
    payload_witness: &ContentWitness,
) -> Result<Option<PlannedArchitectureAssertion>, MachineError> {
    let loaded = LoadedIntent::read(path)?;
    let mut offset = 0usize;
    for line in loaded.bytes.split_inclusive(|byte| *byte == b'\n') {
        offset = offset.saturating_add(line.len());
        if content_witness(&loaded.bytes[..offset]) != source_after.as_str() {
            continue;
        }
        let trimmed = std::str::from_utf8(line)
            .map_err(|error| {
                MachineError::new(
                    ErrorKind::InvalidInput,
                    format!("planned assertion store line is not UTF-8: {error}"),
                    false,
                )
            })?
            .trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            return Ok(None);
        }
        let envelope = serde_json::from_str::<Value>(trimmed).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("malformed retained intent JSON: {error}"),
                false,
            )
        })?;
        let is_planned_v6 = envelope.get("schema_version").and_then(Value::as_str)
            == Some(elements_schema::V6_PLANNED_ASSERTION_SCHEMA_VERSION)
            && envelope.get("record_type").and_then(Value::as_str)
                == Some("planned_architecture_assertion");
        if !is_planned_v6 {
            return Ok(None);
        }
        let V6Record::PlannedAssertion(record) = decode_v6_record(trimmed).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("invalid retained planned assertion: {error}"),
                false,
            )
        })?
        else {
            unreachable!("planned assertion discriminator decoded another v6 record");
        };
        let previous = if record.revision == 1 {
            None
        } else {
            loaded
                .assertions
                .iter()
                .find(|candidate| {
                    candidate.assertion_id == record.assertion_id
                        && candidate.revision + 1 == record.revision
                })
                .map(|candidate| {
                    (
                        candidate.id.to_string(),
                        candidate.content_witness.to_string(),
                    )
                })
        };
        let source_before = &loaded.bytes[..offset.saturating_sub(line.len())];
        let operations: &[&str] = if record.revision == 1 {
            &["propose"]
        } else {
            &[
                "revise",
                "accept",
                "defer",
                "reject",
                "withdraw",
                "not_applicable",
                "replace",
                "supersede",
            ]
        };
        for operation in operations {
            let candidate =
                build_preview(operation, source_before, previous.clone(), record.clone())?;
            if candidate.proposal_digest == payload_witness.as_str() {
                return Ok(Some(record));
            }
        }
        return Ok(None);
    }
    Ok(None)
}

/// Returns only attributable accepted assertions applicable to the exact context.
///
/// # Errors
/// Rejects malformed retained v6 assertion records or histories.
pub fn normative_current(
    path: &Path,
    context: &ApplicabilityContext,
) -> Result<CurrentAssertions, MachineError> {
    let loaded = LoadedIntent::read(path)?;
    let histories = loaded.histories()?;
    Ok(CurrentAssertions {
        records: histories.normative(context).cloned().collect(),
    })
}

struct LoadedIntent {
    bytes: Vec<u8>,
    assertions: Vec<PlannedArchitectureAssertion>,
    by_revision_id: BTreeMap<String, PlannedArchitectureAssertion>,
}

impl LoadedIntent {
    fn read(path: &Path) -> Result<Self, MachineError> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(io_error("read planned assertion store", path, &error)),
        };
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("planned assertion store is not UTF-8: {error}"),
                false,
            )
            .with_detail("path", path.display().to_string())
        })?;
        let mut assertions = Vec::new();
        let mut by_revision_id = BTreeMap::new();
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
            let is_planned_v6 = envelope.get("schema_version").and_then(Value::as_str)
                == Some(elements_schema::V6_PLANNED_ASSERTION_SCHEMA_VERSION)
                && envelope.get("record_type").and_then(Value::as_str)
                    == Some("planned_architecture_assertion");
            if !is_planned_v6 {
                continue;
            }
            let V6Record::PlannedAssertion(record) =
                decode_v6_record(trimmed).map_err(|error| {
                    MachineError::new(
                        ErrorKind::InvalidInput,
                        format!("{}:{}: {error}", path.display(), index + 1),
                        false,
                    )
                })?
            else {
                unreachable!("planned assertion discriminator decoded another v6 record");
            };
            if let Some(existing) = by_revision_id.insert(record.id.to_string(), record.clone())
                && existing != record
            {
                return Err(MachineError::new(
                    ErrorKind::Conflict,
                    format!(
                        "{}:{}: assertion revision identity {:?} has conflicting content",
                        path.display(),
                        index + 1,
                        record.id.as_str()
                    ),
                    false,
                ));
            }
            assertions.push(record);
        }
        Ok(Self {
            bytes,
            assertions,
            by_revision_id,
        })
    }

    fn histories(&self) -> Result<RetainedAssertions, MachineError> {
        RetainedAssertions::try_from_records(self.assertions.clone()).map_err(Into::into)
    }

    fn source_before_revision(&self, revision_id: &V6Identity) -> Result<&[u8], MachineError> {
        let (offset, _) = self.revision_byte_range(revision_id)?;
        Ok(&self.bytes[..offset])
    }

    fn revision_byte_range(
        &self,
        revision_id: &V6Identity,
    ) -> Result<(usize, usize), MachineError> {
        let mut offset = 0_usize;
        for line in self.bytes.split_inclusive(|byte| *byte == b'\n') {
            let trimmed = std::str::from_utf8(line)
                .map_err(|error| {
                    MachineError::new(
                        ErrorKind::InvalidInput,
                        format!("planned assertion store line is not UTF-8: {error}"),
                        false,
                    )
                })?
                .trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//") {
                let envelope = serde_json::from_str::<Value>(trimmed).map_err(|error| {
                    MachineError::new(
                        ErrorKind::InvalidInput,
                        format!("malformed retained intent JSON: {error}"),
                        false,
                    )
                })?;
                if envelope.get("schema_version").and_then(Value::as_str)
                    == Some(elements_schema::V6_PLANNED_ASSERTION_SCHEMA_VERSION)
                    && envelope.get("record_type").and_then(Value::as_str)
                        == Some("planned_architecture_assertion")
                    && envelope.get("id").and_then(Value::as_str) == Some(revision_id.as_str())
                {
                    return Ok((offset, offset.saturating_add(line.len())));
                }
            }
            offset = offset.saturating_add(line.len());
        }
        Err(MachineError::new(
            ErrorKind::Internal,
            "retained planned assertion revision has no source byte range",
            false,
        )
        .with_detail("revision_id", revision_id.to_string()))
    }
}

fn retained_preview_collision(revision_id: &V6Identity) -> MachineError {
    MachineError::new(
        ErrorKind::Conflict,
        "planned assertion revision identity is retained with different canonical content",
        false,
    )
    .with_detail("revision_id", revision_id.to_string())
}

fn build_preview(
    operation: &'static str,
    source: &[u8],
    previous: Option<(String, String)>,
    record: PlannedArchitectureAssertion,
) -> Result<AssertionMutationPreview, MachineError> {
    let append_jsonl = canonical_append_jsonl(&record)?;
    let (previous_revision_id, previous_content_witness) =
        previous.map_or((None, None), |(id, witness)| (Some(id), Some(witness)));
    let mut preview = AssertionMutationPreview {
        operation,
        assertion_id: record.assertion_id.to_string(),
        previous_revision_id,
        previous_content_witness,
        source_content_witness: content_witness(source),
        proposal_digest: String::new(),
        record,
        append_jsonl,
    };
    preview.proposal_digest = preview_digest(&preview)?;
    Ok(preview)
}

fn canonical_append_jsonl(record: &PlannedArchitectureAssertion) -> Result<String, MachineError> {
    let mut append_jsonl = serde_json::to_string(record).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize planned assertion preview: {error}"),
            true,
        )
    })?;
    append_jsonl.push('\n');
    Ok(append_jsonl)
}

fn verify_preview_digest(preview: &AssertionMutationPreview) -> Result<(), MachineError> {
    let expected = preview_digest(preview)?;
    if expected == preview.proposal_digest {
        Ok(())
    } else {
        Err(MachineError::new(
            ErrorKind::InvalidInput,
            "planned assertion preview digest does not match its mutation",
            false,
        )
        .with_detail("expected_proposal_digest", expected)
        .with_detail("actual_proposal_digest", &preview.proposal_digest))
    }
}

pub(crate) fn preview_digest(preview: &AssertionMutationPreview) -> Result<String, MachineError> {
    #[derive(Serialize)]
    struct DigestInput<'a> {
        operation: &'a str,
        assertion_id: &'a str,
        previous_revision_id: &'a Option<String>,
        previous_content_witness: &'a Option<String>,
        source_content_witness: &'a str,
        record: &'a PlannedArchitectureAssertion,
        append_jsonl: &'a str,
    }
    let input = DigestInput {
        operation: preview.operation,
        assertion_id: &preview.assertion_id,
        previous_revision_id: &preview.previous_revision_id,
        previous_content_witness: &preview.previous_content_witness,
        source_content_witness: &preview.source_content_witness,
        record: &preview.record,
        append_jsonl: &preview.append_jsonl,
    };
    let bytes = serde_json::to_vec(&input).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize planned assertion proposal digest: {error}"),
            true,
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(b"elements.intent/4.0-planned-assertion-preview/1\0");
    digest.update(bytes);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

fn batch_preview_digest(
    source_content_witness: &str,
    items: &[AssertionMutationPreview],
) -> Result<String, MachineError> {
    #[derive(Serialize)]
    struct DigestInput<'a> {
        source_content_witness: &'a str,
        items: &'a [AssertionMutationPreview],
    }
    let bytes = serde_json::to_vec(&DigestInput {
        source_content_witness,
        items,
    })
    .map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize batch acceptance digest: {error}"),
            true,
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(b"elements.architecture-batch-acceptance-preview/1\0");
    digest.update(bytes);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

fn content_witness(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"elements.intent/4.0-planned-assertion-source/1\0");
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn apply_response(
    status: &'static str,
    dry_run: bool,
    preview: &AssertionMutationPreview,
    after: &[u8],
    byte_count: usize,
) -> AssertionApplyResponse {
    AssertionApplyResponse {
        status,
        dry_run,
        assertion_id: preview.assertion_id.clone(),
        revision_id: preview.record.id.to_string(),
        revision: preview.record.revision,
        content_witness: preview.record.content_witness.to_string(),
        proposal_digest: preview.proposal_digest.clone(),
        source_content_witness_before: preview.source_content_witness.clone(),
        source_content_witness_after: content_witness(after),
        byte_count,
    }
}

fn acquire_store_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| io_error("create planned assertion directory", parent, &error))?;
    let mut name = path
        .file_name()
        .map_or_else(|| OsString::from("elements.intent"), OsString::from);
    name.push(".lock");
    let lock_path: PathBuf = parent.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| io_error("open planned assertion lock", &lock_path, &error))?;
    file.lock()
        .map_err(|error| io_error("lock planned assertion store", &lock_path, &error))?;
    Ok(file)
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

#[cfg(test)]
mod tests {
    use elements_core::planned_assertions::{
        AssertionProposal, AssertionTransition, ReviewAttribution, RevisionAttribution,
    };
    use elements_schema::{
        ApplicabilityContext, ContentWitness, ProjectId, V6Identity, V6Provenance,
        V6ProvenanceKind, V6RealizationWorkReference,
    };

    use super::*;

    const V5: &str = r#"  {"schema_version":"elements.intent/3.0", "record_type":"planned_element","id":"plan-revision:legacy:1","planned_element_id":"plan:legacy","revision":1,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Legacy","specificity":"package","lifecycle":"proposed","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:legacy"},"realization_binding_revision_id":"binding:legacy:1"}	"#;

    fn identity(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn context(plane: &str) -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:test",
            "semantic_plane": plane
        }))
        .unwrap()
    }

    fn attribution(id: &str, timestamp: &str, actor: &str) -> RevisionAttribution {
        RevisionAttribution {
            revision_id: identity(id),
            recorded_at: identity(timestamp),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: identity(actor),
                authority_witness: None,
            },
        }
    }

    fn review() -> ReviewAttribution {
        ReviewAttribution {
            actor: identity("user:reviewer"),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            rationale: identity("Reviewed and approved"),
        }
    }

    fn work_refs() -> Vec<V6RealizationWorkReference> {
        serde_json::from_value(serde_json::json!([{
            "bead_ref": {
                "reference_version": "4.0",
                "provider": "beads",
                "record_kind": "issue",
                "native_id": "work:api"
            },
            "role": "realize",
            "rationale": "Implement the API",
            "provenance": {
                "kind": "declared",
                "actor": "user:planner"
            },
            "recorded_at": "2026-07-27T11:59:00Z"
        }]))
        .unwrap()
    }

    fn proposal(assertion_id: &str, name: &str) -> AssertionProposal {
        AssertionProposal {
            assertion_id: identity(assertion_id),
            project_id: ProjectId::new("project:test").unwrap(),
            applicability: context("semantic"),
            rationale: "One direct counterpart, with open-world constituents".into(),
            target: serde_json::from_value(serde_json::json!({
                "kind": "node",
                "name": name,
                "element_kind": "semantic/package",
                "direct_realization": "required"
            }))
            .unwrap(),
            realization_work_refs: work_refs(),
        }
    }

    #[test]
    fn dry_run_is_complete_and_mutation_free() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        let preview = preview_proposal(
            &path,
            attribution(
                "assertion-revision:dry-run:1",
                "2026-07-27T12:00:00Z",
                "user:planner",
            ),
            proposal("assertion:dry-run", "Dry run"),
        )
        .unwrap();

        let response = apply_preview_with_options(&path, &preview, true).unwrap();
        assert_eq!(response.status, "dry_run");
        assert!(response.dry_run);
        assert_ne!(
            response.source_content_witness_before,
            response.source_content_witness_after
        );
        assert!(!path.exists());

        let applied = apply_preview_with_options(&path, &preview, false).unwrap();
        assert_eq!(applied.status, "applied");
        assert!(!applied.dry_run);
        let bytes = fs::read(&path).unwrap();
        let retry = apply_preview_with_options(&path, &preview, false).unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn concurrent_exact_application_is_single_append() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        let preview = std::sync::Arc::new(
            preview_proposal(
                &path,
                attribution(
                    "assertion-revision:concurrent:1",
                    "2026-07-27T12:00:00Z",
                    "user:planner",
                ),
                proposal("assertion:concurrent", "Concurrent"),
            )
            .unwrap(),
        );
        let first_path = path.clone();
        let first_preview = std::sync::Arc::clone(&preview);
        let first = std::thread::spawn(move || {
            apply_preview_with_options(&first_path, &first_preview, false)
        });
        let second_path = path.clone();
        let second_preview = std::sync::Arc::clone(&preview);
        let second = std::thread::spawn(move || {
            apply_preview_with_options(&second_path, &second_preview, false)
        });
        let statuses = [
            first.join().unwrap().unwrap(),
            second.join().unwrap().unwrap(),
        ]
        .map(|response| response.status)
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();

        assert_eq!(
            statuses,
            ["already_applied", "applied"].into_iter().collect()
        );
        assert_eq!(current(&path).unwrap().records.len(), 1);
    }

    #[test]
    fn retained_previews_reconstruct_exactly_after_later_appends() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        let proposal_attribution = attribution(
            "assertion-revision:reconstruct:1",
            "2026-07-27T12:00:00Z",
            "user:planner",
        );
        let original = preview_proposal(
            &path,
            proposal_attribution.clone(),
            proposal("assertion:reconstruct", "Reconstruct"),
        )
        .unwrap();
        let original_application = apply_preview(&path, &original).unwrap();
        assert_eq!(
            preview_proposal(
                &path,
                proposal_attribution.clone(),
                proposal("assertion:reconstruct", "Reconstruct"),
            )
            .unwrap(),
            original
        );

        let acceptance_attribution = attribution(
            "assertion-revision:reconstruct:2",
            "2026-07-27T12:01:00Z",
            "user:reviewer",
        );
        let accepted = preview_transition(
            &path,
            "assertion:reconstruct",
            acceptance_attribution.clone(),
            AssertionTransition::Accept(review()),
        )
        .unwrap();
        apply_preview(&path, &accepted).unwrap();
        assert_eq!(
            preview_transition(
                &path,
                "assertion:reconstruct",
                acceptance_attribution.clone(),
                AssertionTransition::Accept(review()),
            )
            .unwrap(),
            accepted
        );

        let later = preview_proposal(
            &path,
            attribution(
                "assertion-revision:later:1",
                "2026-07-27T12:02:00Z",
                "user:planner",
            ),
            proposal("assertion:later", "Later"),
        )
        .unwrap();
        apply_preview(&path, &later).unwrap();
        assert_eq!(
            preview_proposal(
                &path,
                proposal_attribution.clone(),
                proposal("assertion:reconstruct", "Reconstruct"),
            )
            .unwrap(),
            original
        );
        assert_eq!(
            preview_transition(
                &path,
                "assertion:reconstruct",
                acceptance_attribution,
                AssertionTransition::Accept(review()),
            )
            .unwrap(),
            accepted
        );
        let reconstructed_application = apply_preview_with_options(&path, &original, true).unwrap();
        assert_eq!(
            reconstructed_application.source_content_witness_after,
            original_application.source_content_witness_after
        );

        let conflict = preview_proposal(
            &path,
            proposal_attribution,
            proposal("assertion:reconstruct", "Changed"),
        )
        .unwrap_err();
        assert_eq!(conflict.kind, ErrorKind::Conflict);
        assert_eq!(
            conflict.details["revision_id"],
            "assertion-revision:reconstruct:1"
        );
    }

    #[test]
    fn mixed_storage_preserves_v5_bytes_and_retry_is_byte_identical() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        fs::write(&path, V5.as_bytes()).unwrap();
        let v5_before = fs::read(&path).unwrap();
        assert!(
            elements_core::intent::read(V5.as_bytes())
                .unwrap()
                .is_valid()
        );

        let preview = preview_proposal(
            &path,
            attribution(
                "assertion-revision:api:1",
                "2026-07-27T12:00:00Z",
                "user:planner",
            ),
            proposal("plan:api", "API"),
        )
        .unwrap();
        let repeated = preview_proposal(
            &path,
            attribution(
                "assertion-revision:api:1",
                "2026-07-27T12:00:00Z",
                "user:planner",
            ),
            proposal("plan:api", "API"),
        )
        .unwrap();
        assert_eq!(repeated, preview);
        assert_eq!(preview.record.realization_work_refs, work_refs());

        let mut tampered = preview.clone();
        tampered.append_jsonl =
            "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"foreign\"}\n".into();
        tampered.proposal_digest = preview_digest(&tampered).unwrap();
        let error = apply_preview(&path, &tampered).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(fs::read(&path).unwrap(), v5_before);

        let applied = apply_preview(&path, &preview).unwrap();
        assert_eq!(applied.status, "applied");
        let after_first = fs::read(&path).unwrap();
        assert_eq!(&after_first[..v5_before.len()], v5_before.as_slice());
        assert_eq!(after_first[v5_before.len()], b'\n');
        assert_eq!(
            &after_first[v5_before.len() + 1..],
            preview.append_jsonl.as_bytes()
        );

        let retry = apply_preview(&path, &preview).unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(fs::read(&path).unwrap(), after_first);
    }

    #[test]
    fn accepted_applicable_query_and_stale_or_colliding_previews_are_safe() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.intent.jsonl");
        fs::write(&path, V5.as_bytes()).unwrap();
        let proposed = preview_proposal(
            &path,
            attribution(
                "assertion-revision:api:1",
                "2026-07-27T12:00:00Z",
                "user:planner",
            ),
            proposal("plan:api", "API"),
        )
        .unwrap();
        apply_preview(&path, &proposed).unwrap();
        assert!(
            normative_current(&path, &context("semantic"))
                .unwrap()
                .records
                .is_empty()
        );

        let deferred = preview_transition(
            &path,
            "plan:api",
            attribution(
                "assertion-revision:api:deferred",
                "2026-07-27T12:01:00Z",
                "user:reviewer",
            ),
            AssertionTransition::Defer {
                rationale: "Await interface review".into(),
            },
        )
        .unwrap();
        let accepted = preview_transition(
            &path,
            "plan:api",
            attribution(
                "assertion-revision:api:2",
                "2026-07-27T12:01:00Z",
                "user:reviewer",
            ),
            AssertionTransition::Accept(review()),
        )
        .unwrap();
        apply_preview(&path, &accepted).unwrap();
        let normative = normative_current(&path, &context("semantic")).unwrap();
        assert_eq!(normative.records.len(), 1);
        assert_eq!(normative.records[0].id.as_str(), "assertion-revision:api:2");
        assert!(
            normative_current(&path, &context("runtime"))
                .unwrap()
                .records
                .is_empty()
        );
        let stale = apply_preview(&path, &deferred).unwrap_err();
        assert_eq!(stale.kind, ErrorKind::StaleState);

        let other = root.path().join("other.intent.jsonl");
        fs::write(&other, V5.as_bytes()).unwrap();
        let collision = preview_proposal(
            &other,
            attribution(
                "assertion-revision:api:1",
                "2026-07-27T12:00:00Z",
                "user:planner",
            ),
            proposal("plan:other", "Other"),
        )
        .unwrap();
        let error = apply_preview(&path, &collision).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
    }
}
