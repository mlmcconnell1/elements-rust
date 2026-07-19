//! Canonical presentation-export service for CCSM elements and annotations.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use elements_core::{ArchitectureModel, OrphanMode, Overlay, adjacent_annotation_path, jsonl};
use elements_schema::{Annotation, Element};
use serde::{Deserialize, Serialize};

use crate::{ErrorKind, MachineError};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Presentation-only pairing. Keeping the two source records separate makes
/// provenance explicit and prevents this artifact from masquerading as CCSM.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PresentationRecord {
    pub id: String,
    pub element: Element,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<Annotation>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExportResult {
    pub record_count: usize,
    pub warnings: Vec<String>,
    pub orphan_ids: Vec<String>,
}

/// Load, validate, and encode a presentation artifact in element-ID order.
/// Missing annotation files are treated as an empty sidecar.
///
/// # Errors
///
/// Returns a typed error for scaffold I/O/schema/model failures, malformed or
/// duplicate annotations, overlay validation, or serialization failure.
pub fn export(
    scaffold_path: &Path,
    annotation_path: Option<&Path>,
) -> Result<(Vec<u8>, ExportResult), MachineError> {
    let report = jsonl::read_file(scaffold_path)
        .map_err(|error| machine_io("read scaffold", scaffold_path, &error))?;
    if let Some(diagnostic) = report.diagnostics.first() {
        return Err(
            MachineError::new(ErrorKind::InvalidInput, diagnostic.to_string(), false)
                .with_detail("path", scaffold_path.display().to_string())
                .with_detail("diagnostic_count", report.diagnostics.len().to_string()),
        );
    }
    let model = ArchitectureModel::from_records(report.records).map_err(|error| {
        MachineError::new(ErrorKind::InvalidInput, error.to_string(), false)
            .with_detail("path", scaffold_path.display().to_string())
    })?;
    let annotations_path = annotation_path.map_or_else(
        || adjacent_annotation_path(scaffold_path),
        Path::to_path_buf,
    );
    let annotations = read_annotations(&annotations_path)?;
    let overlay = Overlay::build(&model, annotations, OrphanMode::Warn).map_err(|error| {
        MachineError::new(ErrorKind::InvalidInput, error.to_string(), false)
            .with_detail("path", annotations_path.display().to_string())
    })?;

    let records = model
        .elements()
        .map(|element| PresentationRecord {
            id: element.common.id.clone(),
            element: element.clone(),
            annotation: overlay.annotation_for(&element.common.id).cloned(),
        })
        .collect::<Vec<_>>();
    let mut bytes = Vec::new();
    for record in &records {
        let mut serializer = serde_json::Serializer::with_formatter(&mut bytes, GoNumberFormatter);
        record
            .serialize(&mut serializer)
            .map_err(|error| MachineError::new(ErrorKind::Internal, error.to_string(), false))?;
        bytes.push(b'\n');
    }
    Ok((
        bytes,
        ExportResult {
            record_count: records.len(),
            warnings: overlay.warnings().to_vec(),
            orphan_ids: overlay.orphan_ids().to_vec(),
        },
    ))
}

/// Go's JSON encoder renders integral floating-point values without a decimal
/// suffix. Matching that detail keeps the presentation fixture byte-compatible.
struct GoNumberFormatter;

impl serde_json::ser::Formatter for GoNumberFormatter {
    fn write_f64<W>(&mut self, writer: &mut W, value: f64) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        if value.is_finite() && value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_991.0 {
            write!(writer, "{value:.0}")
        } else {
            serde_json::ser::CompactFormatter.write_f64(writer, value)
        }
    }
}

/// Atomically write an already validated presentation payload.
///
/// # Errors
///
/// Returns an error without replacing the destination when directory creation,
/// temporary-file writing, synchronization, or rename fails.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<(), MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| machine_io("create output directory", parent, &error))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("elements.merged.jsonl");
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| machine_io("create temporary export", &temporary, &error))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| machine_io("write temporary export", &temporary, &error))?;
    drop(file);
    fs::rename(&temporary, path).map_err(|error| machine_io("replace export", path, &error))?;
    if let Ok(directory) = fs::File::open(parent) {
        directory
            .sync_all()
            .map_err(|error| machine_io("sync output directory", parent, &error))?;
    }
    Ok(())
}

fn read_annotations(path: &Path) -> Result<Vec<Annotation>, MachineError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(machine_io("read annotations", path, &error)),
    };
    let mut annotations = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        annotations.push(serde_json::from_str(trimmed).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!(
                    "{}:{}: invalid annotation: {error}",
                    path.display(),
                    index + 1
                ),
                false,
            )
            .with_detail("path", path.display().to_string())
            .with_detail("line", (index + 1).to_string())
        })?);
    }
    Ok(annotations)
}

fn machine_io(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        if error.kind() == io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        },
        format!("{operation} {}: {error}", path.display()),
        false,
    )
    .with_detail("path", path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new("../../testdata").join(name)
    }

    #[test]
    fn parity_fixture_is_stable_ordered_and_preserves_provenance() {
        let (first, result) = export(
            &fixture("ccsm/minimal.jsonl"),
            Some(&fixture("merge/annotations.jsonl")),
        )
        .unwrap();
        let (second, _) = export(
            &fixture("ccsm/minimal.jsonl"),
            Some(&fixture("merge/annotations.jsonl")),
        )
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first,
            include_bytes!("../../../testdata/merge/expected.jsonl")
        );
        assert_eq!(result.record_count, 5);
        assert_eq!(result.orphan_ids, ["missing:file"]);
        assert_eq!(result.warnings.len(), 1);
    }

    #[test]
    fn malformed_input_does_not_replace_existing_output() {
        let directory = tempfile::tempdir().unwrap();
        let bad = directory.path().join("bad.jsonl");
        fs::write(&bad, "{bad\n").unwrap();
        let output = directory.path().join("merged.jsonl");
        fs::write(&output, "keep\n").unwrap();
        assert!(export(&bad, None).is_err());
        assert_eq!(fs::read_to_string(output).unwrap(), "keep\n");
    }

    #[test]
    fn file_write_is_atomic_and_missing_annotations_are_empty() {
        let (bytes, result) =
            export(&fixture("ccsm/minimal.jsonl"), Some(Path::new("missing"))).unwrap();
        assert_eq!(result.record_count, 5);
        assert!(!String::from_utf8_lossy(&bytes).contains("\"annotation\""));
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("nested/merged.jsonl");
        write_file(&output, &bytes).unwrap();
        assert_eq!(fs::read(output).unwrap(), bytes);
    }
}
