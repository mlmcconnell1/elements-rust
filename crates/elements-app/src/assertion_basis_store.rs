//! Append-only storage for independently versioned Specification 7.2 bases.
//!
//! This authority is intentionally not the v6 record stream: adding a basis
//! profile must not modify legacy bytes or their content witnesses.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use elements_schema::{AssertionBasisRecord, decode_assertion_basis_record};

use crate::{ErrorKind, MachineError};

/// Canonical append-only v7.2 assertion-basis authority.
pub const DEFAULT_ASSERTION_BASIS_STORE: &str = ".elements/elements.assertion-bases.jsonl";

/// Loads every retained v7.2 basis attachment. A missing authority is an
/// honest empty collection; malformed existing data is an error.
///
/// # Errors
///
/// Returns a machine error when the authority cannot be read or decoded.
pub fn load_assertion_bases(
    repository_root: &Path,
) -> Result<Vec<AssertionBasisRecord>, MachineError> {
    read_records(&read_optional(&store_path(repository_root))?)
}

/// Appends one immutable basis attachment, rejecting replacement of an
/// existing attachment for either the same basis ID or assertion revision.
/// Repeating the exact record is idempotent.
///
/// # Errors
///
/// Returns a machine error for invalid provenance, a conflicting immutable
/// attachment, or an authority I/O failure.
pub fn append_assertion_basis(
    repository_root: &Path,
    record: &AssertionBasisRecord,
) -> Result<&'static str, MachineError> {
    record.validate().map_err(invalid)?;
    let path = store_path(repository_root);
    let existing = read_records(&read_optional(&path)?)?;
    if let Some(candidate) = existing.iter().find(|candidate| candidate.id == record.id) {
        return if candidate == record {
            Ok("already_retained")
        } else {
            Err(invalid("assertion basis ID is immutable"))
        };
    }
    if existing
        .iter()
        .any(|candidate| candidate.assertion_revision_id == record.assertion_revision_id)
    {
        return Err(invalid(
            "assertion revision already has immutable basis provenance",
        ));
    }
    append_line(&path, record)?;
    Ok("appended")
}

fn store_path(root: &Path) -> PathBuf {
    root.join(DEFAULT_ASSERTION_BASIS_STORE)
}

fn read_optional(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io_error("read assertion-basis authority", path, &error)),
    }
}

fn read_records(bytes: &[u8]) -> Result<Vec<AssertionBasisRecord>, MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("assertion-basis authority is not UTF-8: {error}")))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| decode_assertion_basis_record(line).map_err(invalid))
        .collect()
}

fn append_line(path: &Path, record: &AssertionBasisRecord) -> Result<(), MachineError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| io_error("create assertion-basis directory", parent, &error))?;
    }
    let mut line = serde_json::to_vec(record).map_err(|error| invalid(error.to_string()))?;
    line.push(b'\n');
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| io_error("open assertion-basis authority", path, &error))?;
    file.write_all(&line)
        .map_err(|error| io_error("append assertion-basis authority", path, &error))?;
    file.sync_data()
        .map_err(|error| io_error("sync assertion-basis authority", path, &error))
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{operation} {}: {error}", path.display()),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        ASSERTION_BASIS_SCHEMA_VERSION, AsBuiltAssertionBasis, AssertionBasis, AssertionBasisScope,
        ContentWitness, SnapshotWitness, V6Identity, compute_assertion_basis_witness,
    };

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }
    fn witness(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }
    fn record() -> AssertionBasisRecord {
        let mut value = AssertionBasisRecord {
            schema_version: ASSERTION_BASIS_SCHEMA_VERSION.into(),
            record_type: "assertion_basis".into(),
            id: id("basis:one"),
            assertion_id: id("assertion:one"),
            assertion_revision_id: id("revision:one"),
            content_witness: witness('0'),
            recorded_at: id("2026-08-13T00:00:00Z"),
            basis: AssertionBasis::AsBuilt(Box::new(AsBuiltAssertionBasis {
                scaffold_snapshot: SnapshotWitness {
                    snapshot_id: id("snapshot:one"),
                    content_witness: witness('a'),
                    observed_at: id("2026-08-13T00:00:00Z"),
                    provider_id: id("provider:one"),
                    input_witnesses: vec![],
                },
                derivation_policy_id: id("policy:one"),
                derivation_policy_version: id("1.0"),
                source_scope: AssertionBasisScope {
                    scope_id: id("scope:one"),
                    production_sources: id("include"),
                    tests: id("exclude"),
                    generated_code: id("exclude"),
                    third_party_code: id("exclude"),
                    unsupported_languages: id("omit"),
                    path_patterns: vec![],
                },
                observed_element_ids: vec![id("element:one")],
            })),
        };
        value.content_witness = compute_assertion_basis_witness(&value).unwrap();
        value
    }

    #[test]
    fn storage_is_append_only_and_idempotent() {
        let root = tempfile::tempdir().unwrap();
        let value = record();
        assert_eq!(
            append_assertion_basis(root.path(), &value).unwrap(),
            "appended"
        );
        assert_eq!(
            append_assertion_basis(root.path(), &value).unwrap(),
            "already_retained"
        );
        assert_eq!(load_assertion_bases(root.path()).unwrap(), vec![value]);
    }

    #[test]
    fn storage_rejects_a_rewritten_basis_for_one_assertion_revision() {
        let root = tempfile::tempdir().unwrap();
        let value = record();
        append_assertion_basis(root.path(), &value).unwrap();
        let mut replacement = value.clone();
        replacement.id = id("basis:replacement");
        replacement.content_witness = compute_assertion_basis_witness(&replacement).unwrap();
        assert!(
            append_assertion_basis(root.path(), &replacement)
                .unwrap_err()
                .message
                .contains("immutable basis")
        );
    }
}
