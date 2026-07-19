//! Deterministic, streaming CCSM JSONL input and atomic output.

use std::{
    fmt,
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use elements_schema::{Record, Severity};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    pub path: Option<PathBuf>,
    pub line: usize,
    pub column: usize,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(path) = &self.path {
            write!(f, "{}:", path.display())?;
        }
        write!(f, "{}:{}: {}", self.line, self.column, self.message)
    }
}

#[derive(Debug, Default)]
pub struct ReadReport {
    pub records: Vec<Record>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ReadReport {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

/// Read records one line at a time. Blank and comment lines match the Go loader.
/// A UTF-8 BOM is rejected, matching the canonical Go artifacts' no-BOM policy.
///
/// # Errors
///
/// Returns an I/O error when reading the stream fails. Record-level decoding
/// and validation failures are accumulated in the returned report.
pub fn read<R: Read>(reader: R) -> io::Result<ReadReport> {
    read_named(reader, None)
}

/// Read a named JSONL file, attaching its path to every diagnostic.
///
/// # Errors
///
/// Returns an I/O error when the file cannot be opened or read.
pub fn read_file(path: impl AsRef<Path>) -> io::Result<ReadReport> {
    let path = path.as_ref();
    let file = fs::File::open(path)?;
    read_named(file, Some(path))
}

fn read_named<R: Read>(reader: R, path: Option<&Path>) -> io::Result<ReadReport> {
    let mut report = ReadReport::default();
    for (index, bytes) in BufReader::new(reader).split(b'\n').enumerate() {
        let line_number = index + 1;
        let bytes = bytes?;
        let text = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(error) => {
                report.diagnostics.push(Diagnostic {
                    path: path.map(Path::to_path_buf),
                    line: line_number,
                    column: error.valid_up_to() + 1,
                    message: "input is not valid UTF-8".into(),
                });
                continue;
            }
        };
        if line_number == 1 && text.starts_with('\u{feff}') {
            report.diagnostics.push(Diagnostic {
                path: path.map(Path::to_path_buf),
                line: 1,
                column: 1,
                message: "UTF-8 BOM is not permitted".into(),
            });
            continue;
        }
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        match serde_json::from_str::<Record>(text) {
            Ok(record) => {
                let validation = record.validate();
                let mut invalid = false;
                for issue in validation.issues {
                    if issue.severity == Severity::Error {
                        invalid = true;
                        report.diagnostics.push(Diagnostic {
                            path: path.map(Path::to_path_buf),
                            line: line_number,
                            column: 1,
                            message: issue.to_string(),
                        });
                    }
                }
                if !invalid {
                    report.records.push(record);
                }
            }
            Err(error) => report.diagnostics.push(Diagnostic {
                path: path.map(Path::to_path_buf),
                line: line_number,
                column: error.column().max(1),
                message: format!("invalid JSON record: {error}"),
            }),
        }
    }
    Ok(report)
}

/// Serialize every record before writing anything, preventing partial output on
/// serialization failure and producing exactly one compact JSON value per line.
///
/// # Errors
///
/// Returns an I/O error when serialization or writing fails.
pub fn write<W: Write>(mut writer: W, records: &[Record]) -> io::Result<()> {
    let bytes = encode(records)?;
    writer.write_all(&bytes)
}

fn encode(records: &[Record]) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for record in records {
        serde_json::to_writer(&mut bytes, record).map_err(io::Error::other)?;
        bytes.push(b'\n');
    }
    Ok(bytes)
}

/// Atomically replace a file in its existing directory. The complete payload
/// is buffered before the temporary sibling is created.
///
/// # Errors
///
/// Returns an I/O error when serialization, temporary-file creation, writing,
/// synchronization, or the atomic rename fails.
pub fn write_file(path: impl AsRef<Path>, records: &[Record]) -> io::Result<()> {
    let path = path.as_ref();
    let bytes = encode(records)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("records.jsonl");
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    if let Ok(directory) = fs::File::open(parent) {
        directory.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(name: &str) -> Record {
        serde_json::from_str(&format!(
            r#"{{"record_type":"model","id":"m-{name}","name":"{name}","version":"{}"}}"#,
            elements_schema::CCSM_VERSION
        ))
        .unwrap()
    }

    #[test]
    fn streams_past_errors_and_rejects_bom_while_accepting_blanks_and_comments() {
        let input = format!(
            "\u{feff}# heading\n\n{{broken\n{}\n",
            serde_json::to_string(&model("valid")).unwrap()
        );
        let report = read(input.as_bytes()).unwrap();
        assert_eq!(report.records, vec![model("valid")]);
        assert_eq!(report.diagnostics.len(), 2);
        assert_eq!(report.diagnostics[0].line, 1);
        assert_eq!(report.diagnostics[0].column, 1);
        assert_eq!(report.diagnostics[1].line, 3);
        assert!(report.diagnostics[1].column > 0);
    }

    #[test]
    fn reports_utf8_and_validation_with_file_location() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad.jsonl");
        fs::write(&path, b"{\"record_type\":\"dependency\",\"id\":\"d\",\"source\":\"\",\"target\":\"\",\"kind\":\"call\"}\n\xff\n").unwrap();
        let report = read_file(&path).unwrap();
        assert!(report.records.is_empty());
        assert!(report.diagnostics.len() >= 3);
        assert!(
            report
                .diagnostics
                .iter()
                .all(|d| d.path.as_deref() == Some(path.as_path()))
        );
        assert_eq!(report.diagnostics.last().unwrap().line, 2);
    }

    #[test]
    fn stable_round_trip_and_atomic_replacement() {
        let records = vec![model("first"), model("second")];
        let mut first = Vec::new();
        write(&mut first, &records).unwrap();
        let mut second = Vec::new();
        write(&mut second, &records).unwrap();
        assert_eq!(first, second);
        assert!(first.ends_with(b"\n"));

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("records.jsonl");
        fs::write(&path, b"old contents").unwrap();
        write_file(&path, &records).unwrap();
        assert_eq!(fs::read(&path).unwrap(), first);
        assert!(read_file(&path).unwrap().is_valid());
    }

    #[test]
    fn writer_does_not_touch_destination_when_parent_is_missing() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing/records.jsonl");
        assert!(write_file(&missing, &[model("x")]).is_err());
        assert!(!missing.exists());
    }
}
