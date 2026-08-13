//! Read-only projection of accepted assertion basis against current observations.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use elements_schema::{
    AssertionBasis, AssertionBasisKind, AssertionBasisRecord, AssertionLifecycle, ContentWitness,
    SnapshotWitness, V6Record, decode_v6_record,
};
use serde::Serialize;

use crate::{
    ErrorKind, MachineError, assertion_basis_store::load_assertion_bases,
    intent_set_transaction_gate::DEFAULT_V6_AUTHORITY, scaffold::DEFAULT_OBSERVATIONS_OUTPUT,
};

/// Whether the observed identities pinned by an as-built basis remain visible
/// in the selected current scaffold. This is evidence only; it never mutates
/// the assertion or basis authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AsBuiltDivergence {
    Current,
    Diverged,
    Indeterminate,
}

/// Bounded provenance shown for an accepted current assertion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AsBuiltProjectionRow {
    pub assertion_id: String,
    pub assertion_revision_id: String,
    pub lifecycle: AssertionLifecycle,
    pub basis_kind: AssertionBasisKind,
    pub basis_id: String,
    pub basis_witness: ContentWitness,
    pub baseline_snapshot: Option<SnapshotWitness>,
    pub observed_element_ids: Vec<String>,
    pub divergence: AsBuiltDivergence,
}

/// Read-only current-state projection. It joins independently retained v6
/// assertion heads, basis records, and scaffold observations by exact IDs.
///
/// # Errors
///
/// Returns a machine error when a present v6 authority or observation stream
/// is malformed, or when the independent basis store cannot be read.
pub fn project_as_built_baselines(
    repository_root: &Path,
) -> Result<Vec<AsBuiltProjectionRow>, MachineError> {
    let authority = decode_optional(&repository_root.join(DEFAULT_V6_AUTHORITY))?;
    let observations = decode_optional(&repository_root.join(DEFAULT_OBSERVATIONS_OUTPUT))?;
    let basis_records = load_assertion_bases(repository_root)?;
    let observed_ids = observations
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value) => Some(value.id.to_string()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let current = current_assertion_heads(&authority);
    let by_revision = basis_records
        .into_iter()
        .map(|basis| (basis.assertion_revision_id.to_string(), basis))
        .collect::<BTreeMap<_, _>>();
    let mut rows = current
        .into_iter()
        .filter_map(|assertion| {
            let basis = by_revision.get(assertion.id.as_str())?;
            Some(project_row(assertion, basis, &observed_ids))
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| left.assertion_id.cmp(&right.assertion_id));
    Ok(rows)
}

fn project_row(
    assertion: &elements_schema::PlannedArchitectureAssertion,
    basis: &AssertionBasisRecord,
    observed_ids: &BTreeSet<String>,
) -> AsBuiltProjectionRow {
    let (baseline_snapshot, observed_element_ids, divergence) = match &basis.basis {
        AssertionBasis::AsBuilt(value) => {
            let ids = value
                .observed_element_ids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            let divergence = if observed_ids.is_empty() {
                AsBuiltDivergence::Indeterminate
            } else if ids.iter().all(|id| observed_ids.contains(id)) {
                AsBuiltDivergence::Current
            } else {
                AsBuiltDivergence::Diverged
            };
            (Some(value.scaffold_snapshot.clone()), ids, divergence)
        }
        AssertionBasis::Authored(_) | AssertionBasis::Imported(_) => {
            (None, vec![], AsBuiltDivergence::Indeterminate)
        }
    };
    AsBuiltProjectionRow {
        assertion_id: assertion.assertion_id.to_string(),
        assertion_revision_id: assertion.id.to_string(),
        lifecycle: assertion.lifecycle,
        basis_kind: basis.basis.kind(),
        basis_id: basis.id.to_string(),
        basis_witness: basis.content_witness.clone(),
        baseline_snapshot,
        observed_element_ids,
        divergence,
    }
}

fn current_assertion_heads(
    records: &[V6Record],
) -> Vec<&elements_schema::PlannedArchitectureAssertion> {
    let mut heads = BTreeMap::new();
    for assertion in records.iter().filter_map(|record| match record {
        V6Record::PlannedAssertion(value) => Some(value),
        _ => None,
    }) {
        heads
            .entry(assertion.assertion_id.as_str())
            .and_modify(
                |current: &mut &elements_schema::PlannedArchitectureAssertion| {
                    if assertion.revision > current.revision {
                        *current = assertion;
                    }
                },
            )
            .or_insert(assertion);
    }
    heads
        .into_values()
        .filter(|assertion| assertion.lifecycle == AssertionLifecycle::Accepted)
        .collect()
}

fn decode_optional(path: &Path) -> Result<Vec<V6Record>, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(error) => {
            return Err(crate::io_machine_error(
                "read as-built projection input",
                path,
                &error,
            ));
        }
    };
    std::str::from_utf8(&bytes)
        .map_err(|error| invalid(error.to_string()))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            decode_v6_record(line)
                .map_err(|error| invalid(format!("decode {}: {error}", path.display())))
        })
        .collect()
}
fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}
