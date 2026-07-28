//! Durable append-only Element-change storage and application operations.

use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
};

use elements_core::change_ledger::{EffectiveElementChange, ElementChangeLedger};
use elements_schema::{
    AffectedObservedTarget, ChangeAmendmentAction, ElementChangeAnchor, ElementChangeId,
    ElementChangeLedgerRecord, ElementId,
};
use serde::Serialize;

use crate::{ErrorKind, MachineError};

/// Default authoritative project change ledger.
pub const DEFAULT_CHANGE_LEDGER: &str = ".elements/elements.changes.jsonl";
/// Stable advisory code for callers that may need to update Goals evidence.
pub const GOALS_EVIDENCE_REVIEW_ADVISORY: &str = "goals_evidence_review";

/// Bounded follow-up guidance attached to a successful durable change mutation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeAdvisory {
    /// Stable machine-readable identity for the advisory meaning.
    pub code: &'static str,
    /// Exact immutable Element-change identity that Goals evidence may cite.
    pub change_id: ElementChangeId,
}

/// Result of one validated append operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AppendResponse {
    /// Stable native identity appended or proposed.
    pub native_id: String,
    /// One-based position in authoritative ledger order.
    pub sequence: usize,
    /// Whether validation ran without a durable write.
    pub dry_run: bool,
    /// Immutable canonical record.
    pub record: ElementChangeLedgerRecord,
    /// Optional cross-system follow-up guidance; never emitted for dry runs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<ChangeAdvisory>,
}

/// Original and effective history returned by inspection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InspectResponse {
    /// Original records and amendments in append order.
    pub records: Vec<ElementChangeLedgerRecord>,
    /// Effective changes in original change-entry order.
    pub effective_changes: Vec<EffectiveElementChange>,
    /// Stable Element identities retained as tombstones.
    pub tombstoned_element_ids: Vec<ElementId>,
    /// Exact witnessed Specification 5.0 observed states retained as tombstones.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tombstoned_observed_anchors: Vec<ElementChangeAnchor>,
    /// Exact witnessed Specification 6 observed targets retained as tombstones.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tombstoned_observed_targets: Vec<AffectedObservedTarget>,
    /// Total record count before filters.
    pub total_records: usize,
    /// Total original change count before filters.
    pub total_changes: usize,
}

/// Parses one canonical Element change or amendment object.
///
/// # Errors
///
/// Returns a typed invalid-input failure for empty, malformed, or multi-record input.
pub fn parse_record(input: &[u8]) -> Result<ElementChangeLedgerRecord, MachineError> {
    let value: serde_json::Value = serde_json::from_slice(input)
        .map_err(|error| invalid(format!("invalid Element change input: {error}")))?;
    if !value.is_object() {
        return Err(invalid("Element change input must be one JSON object"));
    }
    serde_json::from_value(value)
        .map_err(|error| invalid(format!("invalid Element change record: {error}")))
}

/// Loads and fully replays an authoritative change ledger.
///
/// # Errors
///
/// Returns a typed failure for I/O, syntax, schema, or replay invariant errors.
pub fn load(path: &Path) -> Result<ElementChangeLedger, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ElementChangeLedger::new());
        }
        Err(error) => return Err(io_error("read Element change ledger", path, &error)),
    };
    load_snapshot(path, &bytes)
}

pub(crate) fn load_snapshot(
    path: &Path,
    bytes: &[u8],
) -> Result<ElementChangeLedger, MachineError> {
    let mut records = Vec::new();
    for (index, line) in BufReader::new(bytes).split(b'\n').enumerate() {
        let bytes = line.map_err(|error| io_error("read Element change ledger", path, &error))?;
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            invalid(format!(
                "{}:{}: Element change ledger is not valid UTF-8: {error}",
                path.display(),
                index + 1
            ))
        })?;
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        records.push(serde_json::from_str(trimmed).map_err(|error| {
            invalid(format!(
                "{}:{}: invalid Element change record: {error}",
                path.display(),
                index + 1
            ))
        })?);
    }
    ElementChangeLedger::replay(records).map_err(|error| {
        invalid(format!(
            "invalid Element change ledger {}: {error}",
            path.display()
        ))
    })
}

/// Appends one immutable implementation change after replaying all existing history.
///
/// External Bead targets are not contacted. The locally valid v4 envelope is
/// preserved exactly.
///
/// # Errors
///
/// Returns a typed failure without writing when validation or persistence fails.
pub fn append_change(
    path: &Path,
    record: ElementChangeLedgerRecord,
    dry_run: bool,
) -> Result<AppendResponse, MachineError> {
    if !matches!(record, ElementChangeLedgerRecord::Change(_)) {
        return Err(invalid("change append requires an element_change record"));
    }
    append_validated(path, record, dry_run)
}

/// Appends a correction after replaying and validating its effective target state.
///
/// # Errors
///
/// Returns a typed failure without writing for the wrong action or invalid history.
pub fn correct(
    path: &Path,
    record: ElementChangeLedgerRecord,
    dry_run: bool,
) -> Result<AppendResponse, MachineError> {
    expect_amendment_action(&record, "correction", |action| {
        matches!(action, ChangeAmendmentAction::Correction { .. })
    })?;
    append_validated(path, record, dry_run)
}

/// Appends an invalidation while retaining the original change and earlier amendments.
///
/// # Errors
///
/// Returns a typed failure without writing for the wrong action or invalid history.
pub fn invalidate(
    path: &Path,
    record: ElementChangeLedgerRecord,
    dry_run: bool,
) -> Result<AppendResponse, MachineError> {
    expect_amendment_action(&record, "invalidation", |action| {
        matches!(action, ChangeAmendmentAction::Invalidation)
    })?;
    append_validated(path, record, dry_run)
}

/// Appends one immutable staleness amendment after validating full history.
///
/// # Errors
///
/// Returns a typed failure without writing when the record is not a staleness
/// amendment or when replay validation fails.
pub fn mark_stale(
    path: &Path,
    record: ElementChangeLedgerRecord,
    dry_run: bool,
) -> Result<AppendResponse, MachineError> {
    expect_amendment_action(&record, "staleness", |action| {
        matches!(action, ChangeAmendmentAction::Staleness)
    })?;
    append_validated(path, record, dry_run)
}

/// Appends a supersession while retaining predecessor changes and amendments.
///
/// # Errors
///
/// Returns a typed failure without writing for the wrong action or invalid history.
pub fn supersede(
    path: &Path,
    record: ElementChangeLedgerRecord,
    dry_run: bool,
) -> Result<AppendResponse, MachineError> {
    expect_amendment_action(&record, "supersession", |action| {
        matches!(action, ChangeAmendmentAction::Supersession { .. })
    })?;
    append_validated(path, record, dry_run)
}

fn expect_amendment_action(
    record: &ElementChangeLedgerRecord,
    expected: &str,
    predicate: impl FnOnce(&ChangeAmendmentAction) -> bool,
) -> Result<(), MachineError> {
    let ElementChangeLedgerRecord::Amendment(amendment) = record else {
        return Err(invalid(format!(
            "change {expected} requires a change_amendment record"
        )));
    };
    if !predicate(amendment.action()) {
        return Err(invalid(format!(
            "change {expected} received the wrong amendment action"
        )));
    }
    Ok(())
}

fn append_validated(
    path: &Path,
    record: ElementChangeLedgerRecord,
    dry_run: bool,
) -> Result<AppendResponse, MachineError> {
    let mut ledger = load(path)?;
    ledger
        .append_record(record.clone())
        .map_err(|error| invalid(format!("cannot append Element change: {error}")))?;
    let change_id = match &record {
        ElementChangeLedgerRecord::Change(change) => change.change_id().clone(),
        ElementChangeLedgerRecord::Amendment(amendment) => amendment.target_change_id().clone(),
    };
    let response = AppendResponse {
        native_id: record.native_id().to_owned(),
        sequence: ledger.records().len(),
        dry_run,
        record,
        advisories: if dry_run {
            Vec::new()
        } else {
            vec![ChangeAdvisory {
                code: GOALS_EVIDENCE_REVIEW_ADVISORY,
                change_id,
            }]
        },
    };
    if !dry_run {
        append_durable(path, &response.record)?;
    }
    Ok(response)
}

fn append_durable(path: &Path, record: &ElementChangeLedgerRecord) -> Result<(), MachineError> {
    let mut encoded = serde_json::to_vec(record).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize Element change record: {error}"),
            true,
        )
    })?;
    encoded.push(b'\n');
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| io_error("create Element change ledger directory", parent, &error))?;
    let existed = path.exists();
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .map_err(|error| io_error("open Element change ledger", path, &error))?;
    let length = file
        .metadata()
        .map_err(|error| io_error("inspect Element change ledger", path, &error))?
        .len();
    if length > 0 {
        file.seek(SeekFrom::End(-1))
            .map_err(|error| io_error("inspect Element change ledger", path, &error))?;
        let mut tail = [0_u8; 1];
        file.read_exact(&mut tail)
            .map_err(|error| io_error("inspect Element change ledger", path, &error))?;
        if tail[0] != b'\n' {
            file.write_all(b"\n")
                .map_err(|error| io_error("append Element change ledger", path, &error))?;
        }
    }
    file.write_all(&encoded)
        .map_err(|error| io_error("append Element change ledger", path, &error))?;
    file.sync_all()
        .map_err(|error| io_error("synchronize Element change ledger", path, &error))?;
    if !existed && let Ok(directory) = fs::File::open(parent) {
        directory.sync_all().map_err(|error| {
            io_error(
                "synchronize Element change ledger directory",
                parent,
                &error,
            )
        })?;
    }
    Ok(())
}

/// Inspects immutable and effective history with optional exact filters.
///
/// # Errors
///
/// Returns a typed failure for an unreadable or invalid ledger, unknown exact
/// change identity, or malformed replay state.
pub fn inspect(
    path: &Path,
    change_id: Option<&ElementChangeId>,
    element_id: Option<&ElementId>,
) -> Result<InspectResponse, MachineError> {
    let ledger = load(path)?;
    let total_records = ledger.records().len();
    let all_effective = ledger
        .effective_history()
        .map_err(|error| invalid(format!("invalid Element change history: {error}")))?;
    let total_changes = all_effective.len();
    if let Some(id) = change_id
        && ledger.change(id).is_none()
    {
        return Err(MachineError::new(
            ErrorKind::NotFound,
            format!("Element change does not exist: {id}"),
            true,
        )
        .with_detail("change_id", id.as_str()));
    }
    let selected_ids = all_effective
        .iter()
        .filter(|change| {
            change_id.is_none_or(|id| change.original.change_id() == id)
                && element_id.is_none_or(|id| {
                    change.effective.element_ids().contains(id)
                        || change.effective.prior_element_ids().contains(id)
                        || change.effective.replacement_element_ids().contains(id)
                })
        })
        .map(|change| change.original.change_id().clone())
        .collect::<std::collections::BTreeSet<_>>();
    let effective_changes = all_effective
        .into_iter()
        .filter(|change| selected_ids.contains(change.original.change_id()))
        .collect::<Vec<_>>();
    let records = ledger
        .records()
        .iter()
        .filter(|record| match record {
            ElementChangeLedgerRecord::Change(change) => selected_ids.contains(change.change_id()),
            ElementChangeLedgerRecord::Amendment(amendment) => {
                selected_ids.contains(amendment.target_change_id())
            }
        })
        .cloned()
        .collect();
    let tombstoned_element_ids = ledger
        .tombstoned_element_ids()
        .map_err(|error| invalid(format!("invalid Element tombstone history: {error}")))?
        .into_iter()
        .filter(|id| element_id.is_none_or(|selected| id == selected))
        .collect();
    let tombstoned_observed_anchors = ledger
        .tombstoned_observed_anchors()
        .map_err(|error| {
            invalid(format!(
                "invalid witnessed Element tombstone history: {error}"
            ))
        })?
        .into_iter()
        .filter(|anchor| element_id.is_none_or(|selected| anchor.observed_element_id() == selected))
        .collect();
    let tombstoned_observed_targets = ledger
        .tombstoned_observed_targets()
        .map_err(|error| {
            invalid(format!(
                "invalid witnessed Specification 6 tombstone history: {error}"
            ))
        })?
        .into_iter()
        .filter(|target| {
            element_id.is_none_or(|selected| target.observed_element_id() == Some(selected))
        })
        .collect();
    Ok(InspectResponse {
        records,
        effective_changes,
        tombstoned_element_ids,
        tombstoned_observed_anchors,
        tombstoned_observed_targets,
        total_records,
        total_changes,
    })
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn io_error(operation: &str, path: &Path, error: &std::io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{operation} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> ElementChangeLedgerRecord {
        parse_record(json.as_bytes()).unwrap()
    }

    fn change(id: &str, action_fields: &str) -> ElementChangeLedgerRecord {
        parse(&format!(
            r#"{{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"{id}","revision":1,{action_fields},"reason":"fixture","element_ids":["el:api"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{{}},"outcome":"completed"}}"#
        ))
    }

    fn v2_change(id: &str, action_fields: &str) -> ElementChangeLedgerRecord {
        parse(&format!(
            r#"{{"schema_version":"elements.change/2.0","record_type":"element_change","change_id":"{id}","revision":1,{action_fields},"reason":"v2 fixture","element_ids":["el:api"],"anchors":[{{"observed_element_id":"el:api","observed_state_witness":"scaffold:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","planned_element_id":"plan:api","planned_element_revision_id":"plan-revision:api:4","realization_binding_revision_id":"binding:api:2"}}],"provenance":"imported","producer":"test","recorded_at":"2026-07-23T00:00:00Z","applicability":{{"project_id":"project:test","commit":"abc123"}},"outcome":"completed"}}"#
        ))
    }

    fn amendment(id: &str, target: &str, action: &str) -> ElementChangeLedgerRecord {
        parse(&format!(
            r#"{{"schema_version":"elements.change_amendment/1.0","record_type":"change_amendment","amendment_id":"{id}","target_change_id":"{target}","revision":1,"action":{action},"reason":"fixture amendment","producer":"test","recorded_at":"2026-07-20T01:00:00Z"}}"#
        ))
    }

    #[test]
    fn append_correct_invalidate_and_supersede_are_durable_and_ordered() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nested/elements.changes.jsonl");
        let appended =
            append_change(&path, change("change:a", r#""action":"modify""#), false).unwrap();
        assert_eq!(appended.advisories.len(), 1);
        assert_eq!(appended.advisories[0].code, GOALS_EVIDENCE_REVIEW_ADVISORY);
        assert_eq!(appended.advisories[0].change_id.as_str(), "change:a");
        append_change(&path, change("change:b", r#""action":"extend""#), false).unwrap();
        let corrected = correct(
            &path,
            amendment(
                "amendment:correct",
                "change:a",
                r#"{"kind":"correction","fields":{"outcome":"partial"}}"#,
            ),
            false,
        )
        .unwrap();
        assert_eq!(corrected.advisories[0].change_id.as_str(), "change:a");
        invalidate(
            &path,
            amendment(
                "amendment:invalid",
                "change:a",
                r#"{"kind":"invalidation"}"#,
            ),
            false,
        )
        .unwrap();
        supersede(
            &path,
            amendment(
                "amendment:supersede",
                "change:a",
                r#"{"kind":"supersession","replacement_change_ids":["change:b"]}"#,
            ),
            false,
        )
        .unwrap();
        let disk = fs::read_to_string(&path).unwrap();
        assert_eq!(disk.lines().count(), 5);
        let view = inspect(
            &path,
            Some(&ElementChangeId::new("change:a").unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(view.total_records, 5);
        assert_eq!(view.records.len(), 4);
        assert_eq!(
            view.effective_changes[0].superseded_by[0].as_str(),
            "change:b"
        );
        assert!(view.effective_changes[0].invalidated);
    }

    #[test]
    fn complete_action_matrix_is_durable_stable_and_addressable() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.changes.jsonl");
        let records = [
            change("change:create", r#""action":"create""#),
            change("change:extend", r#""action":"extend""#),
            change("change:modify", r#""action":"modify""#),
            change("change:delete", r#""action":"delete""#),
            change(
                "change:revert",
                r#""action":"revert","reverts_change_ids":["change:modify"]"#,
            ),
            parse(
                r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:replacement","revision":1,"action":"create","reason":"replacement","element_ids":["el:new"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed"}"#,
            ),
            parse(
                r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:supersede","revision":1,"action":"supersede","reason":"replace old API","element_ids":["el:api","el:new"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed","prior_element_ids":["el:api"],"replacement_element_ids":["el:new"]}"#,
            ),
            parse(
                r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:managed","revision":1,"action":"modify","reason":"managed change","element_ids":["el:api"],"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work/opaque:v4"}],"provenance":"managed","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed"}"#,
            ),
        ];
        for record in records {
            append_change(&path, record, false).unwrap();
        }

        let first = inspect(&path, None, None).unwrap();
        let second = inspect(&path, None, None).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.total_records, 8);
        assert_eq!(first.total_changes, 8);
        assert_eq!(first.records.len(), 8);
        assert_eq!(
            first
                .effective_changes
                .iter()
                .map(|change| change.original.change_id().as_str())
                .collect::<Vec<_>>(),
            [
                "change:create",
                "change:extend",
                "change:modify",
                "change:delete",
                "change:revert",
                "change:replacement",
                "change:supersede",
                "change:managed",
            ]
        );
        assert!(
            first
                .tombstoned_element_ids
                .iter()
                .any(|id| id.as_str() == "el:api")
        );
        let managed = first
            .effective_changes
            .iter()
            .find(|change| change.original.change_id().as_str() == "change:managed")
            .unwrap();
        assert_eq!(
            managed.original.bead_refs()[0]
                .as_external()
                .native_id()
                .as_str(),
            "work/opaque:v4"
        );
    }

    #[test]
    fn dry_run_and_invalid_append_leave_bytes_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.changes.jsonl");
        append_change(&path, change("change:a", r#""action":"modify""#), false).unwrap();
        let original = fs::read(&path).unwrap();
        let dry_run =
            append_change(&path, change("change:b", r#""action":"modify""#), true).unwrap();
        assert!(dry_run.advisories.is_empty());
        assert_eq!(fs::read(&path).unwrap(), original);
        let result = invalidate(
            &path,
            amendment(
                "amendment:missing",
                "change:missing",
                r#"{"kind":"invalidation"}"#,
            ),
            false,
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[test]
    fn malformed_existing_history_blocks_append_without_rewrite() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.changes.jsonl");
        fs::write(&path, b"{broken\n").unwrap();
        let result = append_change(&path, change("change:a", r#""action":"modify""#), false);
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{broken\n");
    }

    #[test]
    fn local_append_preserves_unresolved_cross_project_bead_reference() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.changes.jsonl");
        let record = parse(
            r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:managed","revision":1,"action":"create","reason":"managed fixture","element_ids":["el:api"],"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"unknown.issue/with:punctuation","project_id":"remote project/v4"}],"provenance":"managed","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed"}"#,
        );
        append_change(&path, record, false).unwrap();
        assert!(
            fs::read_to_string(path)
                .unwrap()
                .contains("unknown.issue/with:punctuation")
        );
    }

    #[test]
    fn offline_reference_envelopes_survive_append_correction_inspect_and_reload() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.changes.jsonl");
        let original = parse(
            r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:offline-references","revision":1,"action":"modify","reason":"offline reference fixture","element_ids":["el:api"],"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"same/project?opaque=yes#v4"},{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"cross:project/opaque+id","project_id":"project:remote/v4"}],"provenance":"managed","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed"}"#,
        );
        append_change(&path, original.clone(), false).unwrap();
        correct(
            &path,
            amendment(
                "amendment:offline-references",
                "change:offline-references",
                r#"{"kind":"correction","fields":{"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"same/project?opaque=updated#v4"},{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"cross:project/opaque+updated","project_id":"project:remote/v4"}]}}"#,
            ),
            false,
        )
        .unwrap();

        let first = inspect(&path, None, None).unwrap();
        let second = inspect(&path, None, None).unwrap();
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&second).unwrap()
        );
        assert_eq!(first.records[0], original);
        let effective_refs = first.effective_changes[0].effective.bead_refs();
        assert_eq!(
            effective_refs[0].as_external().native_id().as_str(),
            "same/project?opaque=updated#v4"
        );
        assert_eq!(
            effective_refs[1]
                .as_external()
                .project_id()
                .map(elements_schema::ProjectId::as_str),
            Some("project:remote/v4")
        );
        assert_eq!(
            effective_refs[1].as_external().native_id().as_str(),
            "cross:project/opaque+updated"
        );

        let reloaded = load_snapshot(&path, &fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            reloaded.effective_history().unwrap(),
            first.effective_changes
        );
    }

    #[test]
    fn v2_anchors_are_durable_filterable_and_tombstone_addressable() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.changes.jsonl");
        append_change(
            &path,
            v2_change("change:v2-delete", r#""action":"delete""#),
            false,
        )
        .unwrap();
        correct(
            &path,
            amendment(
                "amendment:v2-outcome",
                "change:v2-delete",
                r#"{"kind":"correction","fields":{"outcome":"no_longer_current"}}"#,
            ),
            false,
        )
        .unwrap();

        let bytes = fs::read_to_string(&path).unwrap();
        assert!(bytes.contains(r#""schema_version":"elements.change/2.0""#));
        assert!(bytes.contains(r#""planned_element_revision_id":"plan-revision:api:4""#));
        assert!(bytes.contains(r#""realization_binding_revision_id":"binding:api:2""#));

        let selected = inspect(&path, None, Some(&ElementId::new("el:api").unwrap())).unwrap();
        assert_eq!(selected.records.len(), 2);
        assert_eq!(selected.tombstoned_observed_anchors.len(), 1);
        let anchor = &selected.tombstoned_observed_anchors[0];
        assert_eq!(anchor.observed_element_id().as_str(), "el:api");
        assert_eq!(
            anchor.observed_state_witness().as_str(),
            "scaffold:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            selected.effective_changes[0].original.anchors(),
            selected.effective_changes[0].effective.anchors()
        );

        let reloaded = load(&path).unwrap();
        assert_eq!(
            reloaded
                .change(&ElementChangeId::new("change:v2-delete").unwrap())
                .unwrap()
                .anchors(),
            selected.effective_changes[0].original.anchors()
        );
    }

    #[test]
    fn invalid_v2_anchor_input_fails_before_any_durable_write() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("elements.changes.jsonl");
        let partial = br#"{"schema_version":"elements.change/2.0","record_type":"element_change","change_id":"change:partial","revision":1,"action":"modify","reason":"partial anchor","element_ids":["el:api"],"anchors":[{"observed_element_id":"el:api","observed_state_witness":"sha256:abc","planned_element_id":"plan:api"}],"provenance":"imported","producer":"test","recorded_at":"2026-07-23T00:00:00Z","applicability":{},"outcome":"completed"}"#;
        assert!(parse_record(partial).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn v3_fixture_replays_all_anchor_kinds_transitions_and_amendments() {
        let bytes = include_bytes!("../../../testdata/specification-v6/change-anchors.jsonl");
        let ledger = load_snapshot(Path::new("change-anchors.jsonl"), bytes).unwrap();
        assert_eq!(ledger.records().len(), 12);
        let history = ledger.effective_history().unwrap();
        assert_eq!(history.len(), 8);

        let kinds = history
            .iter()
            .flat_map(|change| change.original.planned_assertion_anchors())
            .map(|anchor| anchor.assertion_kind)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            kinds,
            [
                elements_schema::PlannedAssertionAnchorKind::Node,
                elements_schema::PlannedAssertionAnchorKind::Relationship,
                elements_schema::PlannedAssertionAnchorKind::Placement,
                elements_schema::PlannedAssertionAnchorKind::Cardinality,
            ]
            .into_iter()
            .collect()
        );

        let move_change = history
            .iter()
            .find(|change| change.original.change_id().as_str() == "change:v6-move")
            .unwrap();
        assert!(move_change.stale);
        assert_eq!(
            move_change.original.affected_observed_targets(),
            move_change.effective.affected_observed_targets()
        );
        let cardinality = history
            .iter()
            .find(|change| change.original.change_id().as_str() == "change:v6-cardinality")
            .unwrap();
        assert_eq!(
            cardinality.original.outcome(),
            elements_schema::ElementChangeOutcome::Partial
        );
        assert_eq!(
            cardinality.effective.outcome(),
            elements_schema::ElementChangeOutcome::Completed
        );
        assert_eq!(
            cardinality.original.planned_assertion_anchors(),
            cardinality.effective.planned_assertion_anchors()
        );
        assert!(
            history
                .iter()
                .find(|change| change.original.change_id().as_str() == "change:v6-relationship")
                .unwrap()
                .invalidated
        );
        assert_eq!(
            history
                .iter()
                .find(|change| change.original.change_id().as_str() == "change:v6-node")
                .unwrap()
                .superseded_by[0]
                .as_str(),
            "change:v6-rename"
        );

        let tombstones = ledger.tombstoned_observed_targets().unwrap();
        let tombstone_ids = tombstones
            .iter()
            .map(AffectedObservedTarget::identity)
            .collect::<std::collections::BTreeSet<_>>();
        for expected in ["el:deleted", "el:split-old", "el:merge-a", "el:merge-b"] {
            assert!(tombstone_ids.contains(expected), "missing {expected}");
        }
        assert!(
            history
                .iter()
                .find(|change| change.original.change_id().as_str() == "change:v6-rename")
                .unwrap()
                .original
                .planned_assertion_anchors()
                .is_empty()
        );
    }
}
