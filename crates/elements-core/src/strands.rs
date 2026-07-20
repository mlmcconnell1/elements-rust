//! Versioned architecture-local evidence strands.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};

use crate::{ArchitectureElementCatalog, ArchitectureProvenance};

pub const ARCHITECTURE_STRAND_CONTRACT_VERSION: &str = "elements.architecture-strand/1.0";

/// Architecture-local meaning of one evidence strand.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureStrandKind {
    DependencyEvidence,
    ReconciliationEvidence,
    PolicyEvidence,
    ChangeEvidence,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureStrandRole {
    Subject,
    Dependency,
    Evidence,
    Replacement,
}

/// One participant in a strand. `position` expresses semantic sequence; it is
/// not inferred from input array order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureStrandMember {
    pub element_id: String,
    pub position: u64,
    pub role: ArchitectureStrandRole,
    pub provenance: ArchitectureProvenance,
}

/// A transport-neutral thread connecting architecture Elements only.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureStrand {
    #[serde(deserialize_with = "deserialize_strand_version")]
    pub contract_version: String,
    pub id: String,
    pub kind: ArchitectureStrandKind,
    pub members: Vec<ArchitectureStrandMember>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StrandError {
    UnsupportedVersion(String),
    EmptyField(&'static str),
    EmptyMembers,
    DuplicateElement(String),
    DuplicatePosition(u64),
    UnknownArchitectureElement(String),
}

impl std::fmt::Display for StrandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported architecture-strand version {version:?}")
            }
            Self::EmptyField(field) => write!(f, "{field} must not be empty"),
            Self::EmptyMembers => write!(f, "members must not be empty"),
            Self::DuplicateElement(id) => write!(f, "duplicate strand Element {id:?}"),
            Self::DuplicatePosition(position) => {
                write!(f, "duplicate strand position {position}")
            }
            Self::UnknownArchitectureElement(id) => {
                write!(f, "unknown architecture element {id:?}")
            }
        }
    }
}

impl std::error::Error for StrandError {}

impl ArchitectureStrand {
    /// Validates Element references and returns canonical member order.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported version, empty required value,
    /// duplicate Element or position, or an unknown architecture Element.
    pub fn validate_and_canonicalize(
        &mut self,
        elements: &dyn ArchitectureElementCatalog,
    ) -> Result<(), StrandError> {
        if self.contract_version != ARCHITECTURE_STRAND_CONTRACT_VERSION {
            return Err(StrandError::UnsupportedVersion(
                self.contract_version.clone(),
            ));
        }
        nonempty("id", &self.id)?;
        if self.members.is_empty() {
            return Err(StrandError::EmptyMembers);
        }

        let mut element_ids = BTreeSet::new();
        let mut positions = BTreeSet::new();
        for member in &self.members {
            nonempty("member.element_id", &member.element_id)?;
            nonempty("member.provenance.producer", &member.provenance.producer)?;
            if !element_ids.insert(member.element_id.clone()) {
                return Err(StrandError::DuplicateElement(member.element_id.clone()));
            }
            if !positions.insert(member.position) {
                return Err(StrandError::DuplicatePosition(member.position));
            }
            if !elements.contains_element(&member.element_id) {
                return Err(StrandError::UnknownArchitectureElement(
                    member.element_id.clone(),
                ));
            }
        }
        self.members.sort_by(|left, right| {
            left.position
                .cmp(&right.position)
                .then(left.element_id.cmp(&right.element_id))
        });
        Ok(())
    }
}

fn nonempty(field: &'static str, value: &str) -> Result<(), StrandError> {
    if value.trim().is_empty() {
        Err(StrandError::EmptyField(field))
    } else {
        Ok(())
    }
}

fn deserialize_strand_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let version = String::deserialize(deserializer)?;
    if version != ARCHITECTURE_STRAND_CONTRACT_VERSION {
        return Err(serde::de::Error::custom(format!(
            "unsupported architecture-strand version {version:?}"
        )));
    }
    Ok(version)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::ArchitectureProvenanceKind;

    #[derive(Default)]
    struct Elements(BTreeSet<String>);
    impl ArchitectureElementCatalog for Elements {
        fn contains_element(&self, id: &str) -> bool {
            self.0.contains(id)
        }
    }

    fn member(id: &str, position: u64, role: ArchitectureStrandRole) -> ArchitectureStrandMember {
        ArchitectureStrandMember {
            element_id: id.into(),
            position,
            role,
            provenance: ArchitectureProvenance {
                kind: ArchitectureProvenanceKind::Deterministic,
                producer: "elements-rust".into(),
            },
        }
    }

    fn elements() -> Elements {
        Elements(["file:src/lib.rs".into(), "file:src/api.rs".into()].into())
    }

    #[test]
    fn fixture_is_compatible_and_canonical() {
        let elements = elements();
        let fixture = include_str!("../testdata/strands/v1/shared-strand.json");
        let mut strand: ArchitectureStrand = serde_json::from_str(fixture).unwrap();
        strand.validate_and_canonicalize(&elements).unwrap();
        assert_eq!(strand.members[0].element_id, "file:src/lib.rs");
        assert_eq!(strand.members[1].element_id, "file:src/api.rs");
        let decoded: ArchitectureStrand =
            serde_json::from_str(&serde_json::to_string(&strand).unwrap()).unwrap();
        assert_eq!(decoded, strand);
    }

    #[test]
    fn rejects_unknown_elements_and_duplicates() {
        let elements = elements();
        let mut strand = ArchitectureStrand {
            contract_version: ARCHITECTURE_STRAND_CONTRACT_VERSION.into(),
            id: "strand:x".into(),
            kind: ArchitectureStrandKind::DependencyEvidence,
            members: vec![member("missing", 1, ArchitectureStrandRole::Subject)],
        };
        assert!(matches!(
            strand.validate_and_canonicalize(&elements),
            Err(StrandError::UnknownArchitectureElement(_))
        ));
        strand.members = vec![
            member("file:src/lib.rs", 1, ArchitectureStrandRole::Subject),
            member("file:src/lib.rs", 2, ArchitectureStrandRole::Evidence),
        ];
        assert!(matches!(
            strand.validate_and_canonicalize(&elements),
            Err(StrandError::DuplicateElement(_))
        ));
    }

    #[test]
    fn rejects_bad_version_empty_values_and_duplicate_positions() {
        let elements = elements();
        let mut strand = ArchitectureStrand {
            contract_version: "2.0".into(),
            id: "strand:x".into(),
            kind: ArchitectureStrandKind::ReconciliationEvidence,
            members: vec![member(
                "file:src/lib.rs",
                1,
                ArchitectureStrandRole::Subject,
            )],
        };
        assert!(matches!(
            strand.validate_and_canonicalize(&elements),
            Err(StrandError::UnsupportedVersion(_))
        ));
        strand.contract_version = ARCHITECTURE_STRAND_CONTRACT_VERSION.into();
        strand.members.push(member(
            "file:src/api.rs",
            1,
            ArchitectureStrandRole::Evidence,
        ));
        assert!(matches!(
            strand.validate_and_canonicalize(&elements),
            Err(StrandError::DuplicatePosition(1))
        ));
    }

    #[test]
    fn rejects_legacy_cross_domain_and_authoritative_link_shapes() {
        for forbidden in [
            r#"{"contract_version":"elements.architecture-strand/1.0","id":"strand:x","kind":"dependency_evidence","members":[],"goal_refs":[]}"#,
            r#"{"contract_version":"elements.architecture-strand/1.0","id":"strand:x","kind":"dependency_evidence","members":[],"predicate":"achieves"}"#,
            r#"{"contract_version":"elements.architecture-strand/1.0","id":"strand:x","kind":"dependency_evidence","members":[],"reverse_links":[]}"#,
            r#"{"contract_version":"elements.architecture-strand/1.0","id":"strand:x","kind":"dependency_evidence","members":[{"reference":{"kind":"execution","id":"exec:1"},"position":1,"role":"evidence","provenance":{"kind":"deterministic","producer":"test"}}]}"#,
        ] {
            assert!(serde_json::from_str::<ArchitectureStrand>(forbidden).is_err());
        }
    }
}
