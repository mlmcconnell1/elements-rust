//! Validated, deterministic, atomic annotation mutations.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use elements_schema::{Annotation, validate_annotation_tag};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::{DatasetContext, ErrorKind, MachineError};

#[derive(Clone, Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // mirrors explicit Go set/clear patch flags
pub struct AnnotationPatch {
    pub id: String,
    pub summary: Option<String>,
    pub responsibilities: Option<Vec<String>>,
    pub layer: Option<String>,
    pub entry_point_score: Option<f64>,
    pub risk_score: Option<f64>,
    pub confidence: Option<f64>,
    pub notes: Option<String>,
    pub tags: Option<Vec<String>>,
    pub owners: Option<Vec<String>>,
    pub last_analyzed_at: Option<String>,
    pub clear_summary: bool,
    pub clear_responsibilities: bool,
    pub clear_layer: bool,
    pub clear_entry_point_score: bool,
    pub clear_risk_score: bool,
    pub clear_confidence: bool,
    pub clear_notes: bool,
    pub clear_tags: bool,
    pub clear_owners: bool,
    pub clear_last_analyzed_at: bool,
}

#[derive(Clone, Debug, Default)]
pub struct MutationOptions {
    pub strict: bool,
    pub dry_run: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MutationDiagnostic {
    pub index: usize,
    pub id: String,
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct MutationSummary {
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub rejected: usize,
    pub dry_run: bool,
    pub changed_ids: Vec<String>,
    pub diagnostics: Vec<MutationDiagnostic>,
}

/// Parse one object, an array, or JSONL annotation records.
///
/// # Errors
/// Returns typed invalid input without mutating the sidecar.
pub fn parse_annotation_input(input: &[u8]) -> Result<Vec<Annotation>, MachineError> {
    let text = std::str::from_utf8(input).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!("annotation input is not UTF-8: {error}"),
            false,
        )
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "no annotation records found",
            false,
        ));
    }
    if trimmed.starts_with('[') {
        let values: Vec<Value> = serde_json::from_str(trimmed).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("invalid annotation array: {error}"),
                false,
            )
        })?;
        return values.into_iter().map(decode_annotation).collect();
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed)
        && value.is_object()
    {
        return decode_annotation(value).map(|annotation| vec![annotation]);
    }
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            let value = serde_json::from_str(line).map_err(|error| {
                MachineError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid annotation at line {}: {error}", index + 1),
                    false,
                )
            })?;
            decode_annotation(value).map_err(|error| {
                MachineError::new(
                    error.kind,
                    format!(
                        "invalid annotation at line {}: {}",
                        index + 1,
                        error.message
                    ),
                    false,
                )
            })
        })
        .collect()
}

#[allow(clippy::needless_pass_by_value)] // consumes iterator values at parsing boundary
fn decode_annotation(value: Value) -> Result<Annotation, MachineError> {
    let mut object = value.as_object().cloned().ok_or_else(|| {
        MachineError::new(
            ErrorKind::InvalidInput,
            "annotation must be a JSON object",
            false,
        )
    })?;
    let mut ai = match object.remove("ai") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(ai)) => ai,
        Some(_) => {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                "annotation field \"ai\" must be a JSON object",
                false,
            ));
        }
    };
    for (alias, target) in [
        ("architectural_layer", "architectural_layer"),
        ("layer", "architectural_layer"),
        ("entry_point_score", "entry_point_score"),
        ("entrypoint_score", "entry_point_score"),
        ("risk_score", "risk_score"),
        ("risk", "risk_score"),
        ("confidence", "confidence"),
        ("notes", "notes"),
    ] {
        let Some(alias_value) = object.remove(alias) else {
            continue;
        };
        if let Some(existing) = ai.get(target)
            && existing != &alias_value
        {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                format!("annotation: conflicting {alias:?} and ai.{target} fields"),
                false,
            ));
        }
        ai.insert(target.into(), alias_value);
    }
    if !ai.is_empty() {
        object.insert("ai".into(), Value::Object(ai));
    }
    serde_json::from_value(Value::Object(object)).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!("invalid annotation: {error}"),
            false,
        )
    })
}

/// Apply a full-record import with deterministic duplicate/conflict diagnostics.
///
/// # Errors
/// Returns typed read/write failures; validation rejections are represented in the summary.
pub fn import_annotations(
    context: &DatasetContext,
    records: Vec<Annotation>,
    options: &MutationOptions,
) -> Result<MutationSummary, MachineError> {
    let mut existing = read_sidecar(&context.annotation_path)?;
    let mut positions = existing
        .iter()
        .enumerate()
        .map(|(index, value)| (value.id.clone(), index))
        .collect::<BTreeMap<_, _>>();
    let mut seen = BTreeSet::new();
    let mut summary = MutationSummary {
        dry_run: options.dry_run,
        ..MutationSummary::default()
    };
    for (index, mut annotation) in records.into_iter().enumerate() {
        annotation.id = resolve_id(context, &annotation.id);
        if !seen.insert(annotation.id.clone()) {
            reject(
                &mut summary,
                index,
                &annotation.id,
                "duplicate_id",
                "duplicate annotation id in import batch",
            );
            continue;
        }
        if let Err(message) = validate(context, &annotation, options.strict) {
            reject(&mut summary, index, &annotation.id, "validation", &message);
            continue;
        }
        if let Some(position) = positions.get(&annotation.id).copied() {
            if existing[position] == annotation {
                summary.unchanged += 1;
                continue;
            }
            existing[position] = annotation.clone();
            summary.updated += 1;
        } else {
            positions.insert(annotation.id.clone(), existing.len());
            existing.push(annotation.clone());
            summary.created += 1;
        }
        summary.changed_ids.push(annotation.id);
    }
    if !options.dry_run && !summary.changed_ids.is_empty() {
        write_sidecar(&context.annotation_path, &existing)?;
    }
    Ok(summary)
}

/// Apply a sparse patch while preserving every unspecified annotation field.
///
/// # Errors
/// Returns typed validation, read, or atomic-write failures.
pub fn upsert_patch(
    context: &DatasetContext,
    patch: &AnnotationPatch,
    options: &MutationOptions,
) -> Result<(Annotation, MutationSummary), MachineError> {
    if patch.id.is_empty() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "annotation record requires an id",
            false,
        ));
    }
    let id = resolve_id(context, &patch.id);
    let existing = context.overlay.annotation_for(&id).cloned();
    let mut annotation = existing.clone().unwrap_or_else(|| Annotation {
        id,
        ..Annotation::default()
    });
    apply_patch(&mut annotation, patch);
    validate(context, &annotation, options.strict)
        .map_err(|message| MachineError::new(ErrorKind::InvalidInput, message, false))?;
    let unchanged = existing.as_ref() == Some(&annotation);
    let mut summary = MutationSummary {
        dry_run: options.dry_run,
        ..MutationSummary::default()
    };
    if unchanged {
        summary.unchanged = 1;
    } else {
        if existing.is_some() {
            summary.updated = 1;
        } else {
            summary.created = 1;
        }
        summary.changed_ids.push(annotation.id.clone());
        if !options.dry_run {
            import_annotations(context, vec![annotation.clone()], options)?;
        }
    }
    Ok((annotation, summary))
}

fn resolve_id(context: &DatasetContext, raw: &str) -> String {
    if context.model.element(raw).is_some() {
        return raw.to_owned();
    }
    let path = raw
        .strip_prefix("file:")
        .or_else(|| raw.strip_prefix("package:"))
        .or_else(|| raw.strip_prefix("symbol:"))
        .unwrap_or(raw);
    context
        .model
        .element_by_path(path)
        .ok()
        .map_or_else(|| raw.to_owned(), |element| element.common.id.clone())
}

fn validate(context: &DatasetContext, annotation: &Annotation, strict: bool) -> Result<(), String> {
    if annotation.id.trim().is_empty() {
        return Err("annotation id is required".into());
    }
    if strict && context.model.element(&annotation.id).is_none() {
        return Err(format!("strict: {} not found in scaffold", annotation.id));
    }
    for (name, value) in [
        ("entry_point_score", annotation.ai.entry_point_score),
        ("risk_score", annotation.ai.risk_score),
        ("confidence", annotation.ai.confidence),
    ] {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return Err(format!("ai.{name} must be between 0 and 1"));
        }
    }
    for (name, values) in [
        ("responsibilities", &annotation.responsibilities),
        ("tags", &annotation.tags),
        ("owners", &annotation.owners),
    ] {
        if values.iter().any(|value| value.trim().is_empty()) {
            return Err(format!("{name} must not contain blank entries"));
        }
    }
    for tag in &annotation.tags {
        validate_annotation_tag(tag)
            .map_err(|message| format!("invalid tag {tag:?}: {message}"))?;
    }
    Ok(())
}

fn apply_patch(a: &mut Annotation, p: &AnnotationPatch) {
    scalar(&mut a.summary, p.summary.as_ref(), p.clear_summary);
    list(
        &mut a.responsibilities,
        p.responsibilities.as_ref(),
        p.clear_responsibilities,
    );
    scalar(
        &mut a.ai.architectural_layer,
        p.layer.as_ref(),
        p.clear_layer,
    );
    number(
        &mut a.ai.entry_point_score,
        p.entry_point_score,
        p.clear_entry_point_score,
    );
    number(&mut a.ai.risk_score, p.risk_score, p.clear_risk_score);
    number(&mut a.ai.confidence, p.confidence, p.clear_confidence);
    scalar(&mut a.ai.notes, p.notes.as_ref(), p.clear_notes);
    list(&mut a.tags, p.tags.as_ref(), p.clear_tags);
    list(&mut a.owners, p.owners.as_ref(), p.clear_owners);
    scalar(
        &mut a.last_analyzed_at,
        p.last_analyzed_at.as_ref(),
        p.clear_last_analyzed_at,
    );
}
fn scalar(target: &mut String, value: Option<&String>, clear: bool) {
    if clear {
        target.clear();
    } else if let Some(value) = value {
        target.clone_from(value);
    }
}
fn number(target: &mut f64, value: Option<f64>, clear: bool) {
    if clear {
        *target = 0.0;
    } else if let Some(value) = value {
        *target = value;
    }
}
fn list(target: &mut Vec<String>, value: Option<&Vec<String>>, clear: bool) {
    if clear {
        target.clear();
    } else if let Some(values) = value {
        for value in values {
            if !target.contains(value) {
                target.push(value.clone());
            }
        }
    }
}
fn reject(
    summary: &mut MutationSummary,
    index: usize,
    id: &str,
    code: &'static str,
    message: &str,
) {
    summary.rejected += 1;
    summary.diagnostics.push(MutationDiagnostic {
        index,
        id: id.into(),
        code,
        message: message.into(),
    });
}

fn read_sidecar(path: &Path) -> Result<Vec<Annotation>, MachineError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(error) => return Err(io_error("read annotation sidecar", path, error)),
    };
    BufReader::new(file)
        .lines()
        .enumerate()
        .filter_map(|(index, line)| match line {
            Ok(line) if line.trim().is_empty() => None,
            value => Some((index, value)),
        })
        .map(|(index, line)| {
            let line = line.map_err(|error| io_error("read annotation sidecar", path, error))?;
            serde_json::from_str(&line).map_err(|error| {
                MachineError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "{}:{}: invalid annotation: {error}",
                        path.display(),
                        index + 1
                    ),
                    false,
                )
            })
        })
        .collect()
}

fn write_sidecar(path: &Path, annotations: &[Annotation]) -> Result<(), MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| io_error("create annotation directory", parent, error))?;
    let temporary = temporary_path(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| io_error("create annotation temporary", &temporary, error))?;
    let result = (|| -> Result<(), MachineError> {
        for annotation in annotations {
            serde_json::to_writer(&mut file, annotation).map_err(|error| {
                MachineError::new(
                    ErrorKind::Internal,
                    format!("serialize annotation: {error}"),
                    false,
                )
            })?;
            file.write_all(b"\n")
                .map_err(|error| io_error("write annotation temporary", &temporary, error))?;
        }
        file.sync_all()
            .map_err(|error| io_error("sync annotation temporary", &temporary, error))?;
        fs::rename(&temporary, path)
            .map_err(|error| io_error("replace annotation sidecar", path, error))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
fn temporary_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("annotations.jsonl");
    path.with_file_name(format!(".{name}.{}.tmp", std::process::id()))
}
#[allow(clippy::needless_pass_by_value)] // keeps map_err call sites direct
fn io_error(action: &str, path: &Path, error: std::io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{action} {}: {error}", path.display()),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    fn fixture() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        let scaffold = root.path().join("elements.scaffold.jsonl");
        fs::write(&scaffold, "{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n").unwrap();
        fs::write(
            root.path().join("elements.annotations.jsonl"),
            "{\"id\":\"a\",\"summary\":\"old\",\"tags\":[\"keep\"]}\n",
        )
        .unwrap();
        let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
        (root, context)
    }
    #[test]
    fn patch_preserves_and_dry_run_does_not_write() {
        let (root, context) = fixture();
        let (a, summary) = upsert_patch(
            &context,
            &AnnotationPatch {
                id: "a".into(),
                layer: Some("domain".into()),
                tags: Some(vec!["new".into(), "keep".into()]),
                ..AnnotationPatch::default()
            },
            &MutationOptions {
                dry_run: true,
                ..MutationOptions::default()
            },
        )
        .unwrap();
        assert_eq!(a.summary, "old");
        assert_eq!(a.tags, ["keep", "new"]);
        assert_eq!(summary.updated, 1);
        assert!(
            !fs::read_to_string(root.path().join("elements.annotations.jsonl"))
                .unwrap()
                .contains("domain")
        );
    }
    #[test]
    fn rejects_malformed_or_unknown_semantic_tag_namespaces() {
        let (_root, context) = fixture();
        for tag in ["role:Public", "subsystem:core"] {
            let error = upsert_patch(
                &context,
                &AnnotationPatch {
                    id: "a".into(),
                    tags: Some(vec![tag.into()]),
                    ..AnnotationPatch::default()
                },
                &MutationOptions::default(),
            )
            .unwrap_err();
            assert!(error.message.contains("invalid tag"), "{}", error.message);
        }
    }
    #[test]
    fn batch_is_atomic_ordered_and_reports_duplicates_and_strict_orphans() {
        let (root, context) = fixture();
        let result = import_annotations(
            &context,
            vec![
                Annotation {
                    id: "a.rs".into(),
                    summary: "new".into(),
                    ..Annotation::default()
                },
                Annotation {
                    id: "a".into(),
                    summary: "conflict".into(),
                    ..Annotation::default()
                },
                Annotation {
                    id: "orphan".into(),
                    ..Annotation::default()
                },
            ],
            &MutationOptions {
                strict: true,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!((result.updated, result.rejected), (1, 2));
        assert_eq!(result.diagnostics[0].code, "duplicate_id");
        assert_eq!(result.diagnostics[1].code, "validation");
        let disk = fs::read_to_string(root.path().join("elements.annotations.jsonl")).unwrap();
        assert!(disk.contains("new"));
        assert!(!disk.contains("conflict"));
    }
    #[test]
    fn input_accepts_object_array_and_jsonl_but_rejects_malformed() {
        assert_eq!(parse_annotation_input(b"{\"id\":\"a\"}").unwrap().len(), 1);
        assert_eq!(
            parse_annotation_input(b"[{\"id\":\"a\"}]").unwrap().len(),
            1
        );
        assert_eq!(
            parse_annotation_input(b"{\"id\":\"a\"}\n{\"id\":\"b\"}\n")
                .unwrap()
                .len(),
            2
        );
        assert!(parse_annotation_input(b"{bad").is_err());
    }
}
