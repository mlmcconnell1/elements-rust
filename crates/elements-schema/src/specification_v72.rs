//! Additive Specification 7.2 assertion-basis contracts.
//!
//! Basis answers how an assertion entered an authority; lifecycle answers
//! whether that assertion is currently normative.  These deliberately live in
//! a separate record family so v6 authority bytes and their witnesses are not
//! rewritten when a repository adopts the v7.2 profile.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ContentWitness, SnapshotWitness, V6Identity};

pub const V72_SYSTEM_SPEC_VERSION: &str = "7.2";
pub const ASSERTION_BASIS_SCHEMA_VERSION: &str = "elements.assertion-basis/1.0";

/// Independently negotiable v7.2 schema discovery.  This is intentionally
/// separate from the v6 capability manifest, whose retained bytes remain
/// unchanged for compatibility consumers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionBasisSchemaManifest {
    pub system_spec_version: &'static str,
    pub record_schema_version: &'static str,
    pub record_type: &'static str,
    pub basis_kinds: Vec<&'static str>,
    pub retained_compatibility_versions: Vec<&'static str>,
}

/// Returns the deterministic v7.2 assertion-basis discovery surface.
#[must_use]
pub fn assertion_basis_schema_manifest() -> AssertionBasisSchemaManifest {
    AssertionBasisSchemaManifest {
        system_spec_version: V72_SYSTEM_SPEC_VERSION,
        record_schema_version: ASSERTION_BASIS_SCHEMA_VERSION,
        record_type: "assertion_basis",
        basis_kinds: vec!["as_built", "authored", "imported"],
        retained_compatibility_versions: vec!["6.0", "7.1"],
    }
}

/// The independent source of a durable architecture assertion.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionBasisKind {
    AsBuilt,
    Authored,
    Imported,
}

/// Explicit inclusion treatment for the source categories used by an as-built
/// derivation.  These are policy bytes, not inferred defaults.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionBasisScope {
    pub scope_id: V6Identity,
    pub production_sources: V6Identity,
    pub tests: V6Identity,
    pub generated_code: V6Identity,
    pub third_party_code: V6Identity,
    pub unsupported_languages: V6Identity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_patterns: Vec<V6Identity>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AsBuiltAssertionBasis {
    pub scaffold_snapshot: SnapshotWitness,
    pub derivation_policy_id: V6Identity,
    pub derivation_policy_version: V6Identity,
    pub source_scope: AssertionBasisScope,
    pub observed_element_ids: Vec<V6Identity>,
}

/// The reviewed decision that introduced an authored assertion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoredAssertionBasis {
    pub decision_id: V6Identity,
    pub decision_witness: ContentWitness,
    pub decided_at: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<AssertionBasisPredecessor>,
}

/// A read-only link to a predecessor basis.  Adaptation creates a new authored
/// record; it never changes an as-built or imported record in place.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionBasisPredecessor {
    pub basis_id: V6Identity,
    pub basis_witness: ContentWitness,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedAssertionBasis {
    pub upstream_repository: V6Identity,
    pub upstream_revision: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_identity: Option<V6Identity>,
    pub import_policy_id: V6Identity,
    pub imported_at: V6Identity,
}

/// Immutable typed details for one assertion basis.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AssertionBasis {
    AsBuilt(Box<AsBuiltAssertionBasis>),
    Authored(AuthoredAssertionBasis),
    Imported(ImportedAssertionBasis),
}

impl AssertionBasis {
    #[must_use]
    pub const fn kind(&self) -> AssertionBasisKind {
        match self {
            Self::AsBuilt(_) => AssertionBasisKind::AsBuilt,
            Self::Authored(_) => AssertionBasisKind::Authored,
            Self::Imported(_) => AssertionBasisKind::Imported,
        }
    }
}

/// One append-only v7.2 attachment of immutable basis provenance to an exact
/// assertion revision.  It intentionally contains no lifecycle field.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionBasisRecord {
    pub schema_version: String,
    pub record_type: String,
    pub id: V6Identity,
    pub assertion_id: V6Identity,
    pub assertion_revision_id: V6Identity,
    pub content_witness: ContentWitness,
    pub recorded_at: V6Identity,
    pub basis: AssertionBasis,
}

impl AssertionBasisRecord {
    /// Validates intrinsic v7.2 invariants without consulting a v6 authority.
    ///
    /// # Errors
    ///
    /// Returns an explanation when the schema, basis shape, ordering, or
    /// canonical content witness is invalid.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != ASSERTION_BASIS_SCHEMA_VERSION {
            return Err(format!(
                "schema_version must be {ASSERTION_BASIS_SCHEMA_VERSION:?}"
            ));
        }
        if self.record_type != "assertion_basis" {
            return Err("record_type must be \"assertion_basis\"".into());
        }
        match &self.basis {
            AssertionBasis::AsBuilt(value) => {
                if value.observed_element_ids.is_empty() {
                    return Err("as_built basis requires observed_element_ids".into());
                }
                if !is_unique(&value.observed_element_ids)
                    || !is_sorted(&value.observed_element_ids)
                {
                    return Err("as_built observed_element_ids must be sorted and unique".into());
                }
            }
            AssertionBasis::Authored(_) | AssertionBasis::Imported(_) => {}
        }
        let expected = compute_assertion_basis_witness(self)?;
        if expected != self.content_witness {
            return Err(format!(
                "content_witness does not match canonical content; expected {expected}"
            ));
        }
        Ok(())
    }
}

fn is_unique(values: &[V6Identity]) -> bool {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>()
        .len()
        == values.len()
}

fn is_sorted(values: &[V6Identity]) -> bool {
    values.windows(2).all(|pair| pair[0] <= pair[1])
}

/// Computes the v7.2 canonical witness with its own domain separator.
///
/// # Errors
///
/// Returns an explanation when the record cannot be canonically serialized.
pub fn compute_assertion_basis_witness(
    record: &AssertionBasisRecord,
) -> Result<ContentWitness, String> {
    let mut value = serde_json::to_value(record).map_err(|error| error.to_string())?;
    if let serde_json::Value::Object(object) = &mut value {
        object.remove("content_witness");
    }
    let bytes = serde_json::to_vec(&value).map_err(|error| error.to_string())?;
    ContentWitness::new(format!(
        "sha256:{:x}",
        Sha256::digest(
            [
                b"elements.specification-v7.2.assertion-basis/1\\0".as_slice(),
                bytes.as_slice(),
            ]
            .concat()
        )
    ))
    .map_err(|error| error.to_string())
}

/// Strictly decodes one independently versioned v7.2 record.
///
/// # Errors
///
/// Returns an explanation when JSON decoding or intrinsic validation fails.
pub fn decode_assertion_basis_record(input: &str) -> Result<AssertionBasisRecord, String> {
    let record: AssertionBasisRecord =
        serde_json::from_str(input).map_err(|error| error.to_string())?;
    record.validate()?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }
    fn witness(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }

    fn as_built() -> AssertionBasisRecord {
        let mut record = AssertionBasisRecord {
            schema_version: ASSERTION_BASIS_SCHEMA_VERSION.into(),
            record_type: "assertion_basis".into(),
            id: id("basis:1"),
            assertion_id: id("assertion:1"),
            assertion_revision_id: id("assertion-revision:1"),
            content_witness: witness('0'),
            recorded_at: id("2026-08-13T00:00:00Z"),
            basis: AssertionBasis::AsBuilt(Box::new(AsBuiltAssertionBasis {
                scaffold_snapshot: SnapshotWitness {
                    snapshot_id: id("snapshot:1"),
                    content_witness: witness('a'),
                    observed_at: id("2026-08-13T00:00:00Z"),
                    provider_id: id("provider:scaffold"),
                    input_witnesses: vec![],
                },
                derivation_policy_id: id("policy:default"),
                derivation_policy_version: id("1.0"),
                source_scope: AssertionBasisScope {
                    scope_id: id("scope:repo"),
                    production_sources: id("include"),
                    tests: id("exclude"),
                    generated_code: id("exclude"),
                    third_party_code: id("exclude"),
                    unsupported_languages: id("omit"),
                    path_patterns: vec![id("src/**")],
                },
                observed_element_ids: vec![id("element:a"), id("element:b")],
            })),
        };
        record.content_witness = compute_assertion_basis_witness(&record).unwrap();
        record
    }

    #[test]
    fn basis_is_lifecycle_independent_and_round_trips() {
        let record = as_built();
        assert_eq!(record.basis.kind(), AssertionBasisKind::AsBuilt);
        let bytes = serde_json::to_string(&record).unwrap();
        assert_eq!(decode_assertion_basis_record(&bytes).unwrap(), record);
        assert!(!bytes.contains("lifecycle"));
    }

    #[test]
    fn schema_is_advertised_without_reinterpreting_legacy_records() {
        assert_eq!(
            assertion_basis_schema_manifest(),
            AssertionBasisSchemaManifest {
                system_spec_version: "7.2",
                record_schema_version: ASSERTION_BASIS_SCHEMA_VERSION,
                record_type: "assertion_basis",
                basis_kinds: vec!["as_built", "authored", "imported"],
                retained_compatibility_versions: vec!["6.0", "7.1"],
            }
        );
    }

    #[test]
    fn tampering_provenance_invalidates_the_witness() {
        let mut record = as_built();
        let AssertionBasis::AsBuilt(value) = &mut record.basis else {
            unreachable!()
        };
        value.derivation_policy_version = id("2.0");
        assert!(record.validate().unwrap_err().contains("content_witness"));
    }

    #[test]
    fn as_built_observed_identities_are_canonical() {
        let mut record = as_built();
        let AssertionBasis::AsBuilt(value) = &mut record.basis else {
            unreachable!()
        };
        value.observed_element_ids.reverse();
        record.content_witness = compute_assertion_basis_witness(&record).unwrap();
        assert!(record.validate().unwrap_err().contains("sorted and unique"));
    }
}
