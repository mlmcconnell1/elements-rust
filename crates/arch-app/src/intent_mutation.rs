//! Validated, deterministic mutations of the canonical architecture-intent sidecar.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use arch_schema::{
    IntentRecord, IntentSelector, MappingCardinality, MappingRequirement, ObservedMapping,
    validate_intent_records,
};
use serde::Serialize;
use serde_json::Value;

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
            element.kind == arch_schema::ElementKind::File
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
    let report = arch_core::intent::read(input);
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
    let report = match arch_core::intent::read_file(path) {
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
        .unwrap_or("arch.intent.jsonl");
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
        let dataset = root.path().join("arch.scaffold.jsonl");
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
        let path = root.path().join("arch.intent.jsonl");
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
        let path = root.path().join("arch.intent.jsonl");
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
        let path = root.path().join("arch.intent.jsonl");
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
        let path = root.path().join("arch.intent.jsonl");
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
}
