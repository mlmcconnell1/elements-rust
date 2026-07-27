//! Read-only native v6 correspondence and retained v5 binding resolution.

use std::{collections::BTreeMap, fs, io, path::Path};

use elements_core::correspondence::{
    CorrespondencePage, CorrespondenceResolution, RetainedCorrespondences,
};
use elements_schema::{
    ApplicabilityContext, IntentLifecycle, IntentRecord, PrimaryRealizationDeclaration, ProjectId,
    Provenance, V5_INTENT_SCHEMA_VERSION, decode_v6_record,
};
use serde::Serialize;
use serde_json::Value;

use crate::{ErrorKind, MachineError};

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

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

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
