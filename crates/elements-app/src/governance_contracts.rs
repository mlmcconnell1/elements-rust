//! Application-boundary decoding and canonical encoding for automation governance records.

use elements_schema::{
    AutomationDecodeError, AutomationDecodeErrorCode, AutomationGovernanceRecord,
    AutomationValidationIssue, encode_automation_governance_record,
    validate_automation_governance_records,
};

use crate::{ErrorKind, MachineError};

const RECORD_FAMILY: &str = "automation_governance";

/// Strictly decodes an automation-governance JSONL stream and validates its
/// complete immutable revision history.
///
/// Blank lines and lines beginning with `#` or `//` are ignored. Every other
/// line must contain exactly one supported governance record.
///
/// # Errors
///
/// Returns a stable application error for malformed JSON, unsupported
/// discriminators, invalid record-local fields, or invalid cross-record
/// revision history.
pub fn decode_automation_governance_jsonl(
    input: &str,
) -> Result<Vec<AutomationGovernanceRecord>, MachineError> {
    let mut records = Vec::new();
    let mut source_lines = Vec::new();
    for (line_index, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let record_index = records.len();
        let record = elements_schema::decode_automation_governance_record(trimmed)
            .map_err(|error| map_decode_error(error, record_index, line_index + 1))?;
        records.push(record);
        source_lines.push(line_index + 1);
    }

    let validation = validate_automation_governance_records(&records);
    if let Some(issue) = validation.issues.first() {
        let record_index = records
            .iter()
            .position(|record| {
                record.stable_id() == issue.record_id
                    && record.revision().revision_id.as_str() == issue.revision_id
            })
            .unwrap_or(0);
        let line = source_lines.get(record_index).copied().unwrap_or(0);
        return Err(map_validation_issue(
            issue,
            validation.issues.len(),
            record_index,
            line,
            "automation governance history failed validation",
        ));
    }

    Ok(records)
}

/// Encodes a validated automation-governance history as compact canonical
/// JSONL with one record per line and a final newline for a non-empty stream.
///
/// # Errors
///
/// Returns `InvalidInput` when the supplied history fails record-local or
/// cross-record validation, and `Internal` if a validated record cannot be
/// serialized.
pub fn encode_automation_governance_jsonl(
    records: &[AutomationGovernanceRecord],
) -> Result<String, MachineError> {
    let validation = validate_automation_governance_records(records);
    if let Some(issue) = validation.issues.first() {
        let record_index = records
            .iter()
            .position(|record| {
                record.stable_id() == issue.record_id
                    && record.revision().revision_id.as_str() == issue.revision_id
            })
            .unwrap_or(0);
        return Err(map_validation_issue(
            issue,
            validation.issues.len(),
            record_index,
            0,
            "cannot encode invalid automation governance history",
        ));
    }

    let mut output = String::new();
    for (record_index, record) in records.iter().enumerate() {
        let encoded = encode_automation_governance_record(record).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("serialize automation governance record: {error}"),
                false,
            )
            .with_detail("record_family", RECORD_FAMILY)
            .with_detail("record_index", record_index.to_string())
            .with_detail("record_id", record.stable_id())
            .with_detail("revision_id", record.revision().revision_id.to_string())
        })?;
        output.push_str(&encoded);
        output.push('\n');
    }
    Ok(output)
}

fn map_decode_error(
    error: AutomationDecodeError,
    record_index: usize,
    line: usize,
) -> MachineError {
    let kind = match error.code {
        AutomationDecodeErrorCode::UnsupportedSchemaVersion
        | AutomationDecodeErrorCode::UnsupportedRecordType => ErrorKind::Unsupported,
        AutomationDecodeErrorCode::RecordTooLarge
        | AutomationDecodeErrorCode::MalformedJson
        | AutomationDecodeErrorCode::MalformedRecord
        | AutomationDecodeErrorCode::ValidationFailed => ErrorKind::InvalidInput,
    };
    let mut machine = MachineError::new(
        kind,
        format!("automation governance record at line {line}: {error}"),
        false,
    )
    .with_detail("record_family", RECORD_FAMILY)
    .with_detail("record_index", record_index.to_string())
    .with_detail("line", line.to_string())
    .with_detail("decode_code", serialized_name(error.code));
    if let Some(record_type) = error.record_type {
        machine = machine.with_detail("record_type", record_type);
    }
    if let Some(schema_version) = error.schema_version {
        machine = machine.with_detail("schema_version", schema_version);
    }
    if let Some(issue) = error.issues.first() {
        machine = with_validation_details(machine, issue, error.issues.len());
    }
    machine
}

fn map_validation_issue(
    issue: &AutomationValidationIssue,
    issue_count: usize,
    record_index: usize,
    line: usize,
    message: &str,
) -> MachineError {
    let mut machine = MachineError::new(ErrorKind::InvalidInput, message, false)
        .with_detail("record_family", RECORD_FAMILY)
        .with_detail("record_index", record_index.to_string());
    if line != 0 {
        machine = machine.with_detail("line", line.to_string());
    }
    with_validation_details(machine, issue, issue_count)
}

fn with_validation_details(
    machine: MachineError,
    issue: &AutomationValidationIssue,
    issue_count: usize,
) -> MachineError {
    machine
        .with_detail("issue_count", issue_count.to_string())
        .with_detail("validation_code", serialized_name(issue.code))
        .with_detail("field", &issue.field)
        .with_detail("record_id", &issue.record_id)
        .with_detail("revision_id", &issue.revision_id)
}

fn serialized_name(value: impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_json_has_stable_location_and_decode_details() {
        let error =
            decode_automation_governance_jsonl("# comment\n\n{\"schema_version\":").unwrap_err();

        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(error.details["record_family"], RECORD_FAMILY);
        assert_eq!(error.details["record_index"], "0");
        assert_eq!(error.details["line"], "3");
        assert_eq!(error.details["decode_code"], "malformed_json");
    }

    #[test]
    fn unsupported_discriminators_preserve_the_envelope() {
        let error = decode_automation_governance_jsonl(
            r#"{"schema_version":"elements.future/1.0","record_type":"future_governance"}"#,
        )
        .unwrap_err();

        assert_eq!(error.kind, ErrorKind::Unsupported);
        assert_eq!(error.details["decode_code"], "unsupported_record_type");
        assert_eq!(error.details["record_type"], "future_governance");
        assert_eq!(error.details["schema_version"], "elements.future/1.0");
    }

    #[test]
    fn empty_and_comment_only_streams_are_canonical_empty_histories() {
        let records = decode_automation_governance_jsonl("\n# comment\n// comment\n").unwrap();
        assert!(records.is_empty());
        assert_eq!(encode_automation_governance_jsonl(&records).unwrap(), "");
    }
}
