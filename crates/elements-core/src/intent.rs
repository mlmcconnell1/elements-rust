//! Streaming architecture-intent input with source-located diagnostics.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
};

use elements_schema::{IntentRecord, Severity, validate_intent_records};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentDiagnostic {
    pub path: Option<PathBuf>,
    pub line: usize,
    pub column: usize,
    pub record_id: Option<String>,
    pub field: Option<String>,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct IntentReadReport {
    pub records: Vec<IntentRecord>,
    pub diagnostics: Vec<IntentDiagnostic>,
}

impl IntentReadReport {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

/// Read a language-neutral intent JSONL stream and accumulate diagnostics.
///
/// # Errors
/// Returns an error only when the underlying stream cannot be read.
pub fn read<R: Read>(reader: R) -> io::Result<IntentReadReport> {
    read_named(reader, None)
}

/// Read an intent artifact and attach its path to every diagnostic.
///
/// # Errors
/// Returns an error when the file cannot be opened or read.
pub fn read_file(path: impl AsRef<Path>) -> io::Result<IntentReadReport> {
    let path = path.as_ref();
    read_named(fs::File::open(path)?, Some(path))
}

fn read_named<R: Read>(reader: R, path: Option<&Path>) -> io::Result<IntentReadReport> {
    let mut report = IntentReadReport::default();
    let mut lines_by_id = std::collections::BTreeMap::new();
    for (index, bytes) in BufReader::new(reader).split(b'\n').enumerate() {
        let line = index + 1;
        let bytes = bytes?;
        let text = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(error) => {
                report.diagnostics.push(IntentDiagnostic {
                    path: path.map(Path::to_path_buf),
                    line,
                    column: error.valid_up_to() + 1,
                    record_id: None,
                    field: None,
                    message: "input is not valid UTF-8".into(),
                });
                continue;
            }
        };
        if line == 1 && text.starts_with('\u{feff}') {
            report.diagnostics.push(IntentDiagnostic {
                path: path.map(Path::to_path_buf),
                line,
                column: 1,
                record_id: None,
                field: None,
                message: "UTF-8 BOM is not permitted".into(),
            });
            continue;
        }
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        match serde_json::from_str::<IntentRecord>(text) {
            Ok(record) => {
                let validation = record.validate();
                let mut invalid = false;
                for issue in validation.issues {
                    if issue.severity == Severity::Error {
                        invalid = true;
                        report.diagnostics.push(IntentDiagnostic {
                            path: path.map(Path::to_path_buf),
                            line,
                            column: 1,
                            record_id: Some(issue.record_id),
                            field: Some(issue.field),
                            message: issue.message,
                        });
                    }
                }
                if !invalid {
                    lines_by_id.insert(record.common().id.clone(), line);
                    report.records.push(record);
                }
            }
            Err(error) => report.diagnostics.push(IntentDiagnostic {
                path: path.map(Path::to_path_buf),
                line,
                column: error.column().max(1),
                record_id: None,
                field: None,
                message: format!("invalid intent record: {error}"),
            }),
        }
    }

    let validation = validate_intent_records(&report.records);
    for issue in validation.issues {
        if issue.severity == Severity::Error {
            report.diagnostics.push(IntentDiagnostic {
                path: path.map(Path::to_path_buf),
                line: lines_by_id.get(&issue.record_id).copied().unwrap_or(0),
                column: 1,
                record_id: Some(issue.record_id),
                field: Some(issue.field),
                message: issue.message,
            });
        }
    }
    report.diagnostics.sort_by(|left, right| {
        left.line
            .cmp(&right.line)
            .then_with(|| left.column.cmp(&right.column))
            .then_with(|| left.field.cmp(&right.field))
    });
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulates_syntax_record_and_cross_record_diagnostics() {
        let input = br#"
{broken
{"schema_version":"99","record_type":"ownership","id":"bad","provenance":"declared","subject":{},"owners":[]}
{"schema_version":"1.0","record_type":"applicability","id":"apply","provenance":"declared","intent_ids":["missing"]}
"#;
        let report = read(input.as_slice()).unwrap();
        assert_eq!(report.records.len(), 1);
        assert!(report.diagnostics.iter().any(|item| item.line == 2));
        assert!(
            report
                .diagnostics
                .iter()
                .any(|item| item.field.as_deref() == Some("schema_version"))
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|item| item.message.contains("unknown intent"))
        );
    }
}
