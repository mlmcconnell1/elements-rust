//! Versioned shared-strand contracts spanning architecture, lineage, context,
//! and client-owned references.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{ArchitectureElementCatalog, ExecutionLineageStore};

pub const SHARED_STRAND_CONTRACT_VERSION: &str = "1.0";

/// Namespace of a reference carried by a shared strand.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrandReferenceKind {
    ArchitectureElement,
    Execution,
    ContextFragment,
    Client,
}

/// Stable typed identity. The referenced object remains owned by its subsystem.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct StrandReference {
    pub kind: StrandReferenceKind,
    pub id: String,
}

/// How a strand membership became known.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrandProvenanceKind {
    Declared,
    Derived,
    Imported,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct StrandProvenance {
    pub kind: StrandProvenanceKind,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One participant in a strand. `position` expresses semantic sequence; it is
/// not inferred from input array order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StrandMember {
    pub reference: StrandReference,
    pub position: u64,
    pub role: String,
    pub provenance: StrandProvenance,
}

/// A transport-neutral thread connecting objects owned by multiple subsystems.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SharedStrand {
    pub contract_version: String,
    pub id: String,
    pub purpose: String,
    pub members: Vec<StrandMember>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StrandError {
    UnsupportedVersion(String),
    EmptyField(&'static str),
    EmptyMembers,
    DuplicateReference(StrandReference),
    DuplicatePosition(u64),
    UnknownArchitectureElement(String),
    UnknownExecution(String),
}

impl std::fmt::Display for StrandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported shared-strand version {version:?}")
            }
            Self::EmptyField(field) => write!(f, "{field} must not be empty"),
            Self::EmptyMembers => write!(f, "members must not be empty"),
            Self::DuplicateReference(reference) => write!(
                f,
                "duplicate strand reference {:?}:{:?}",
                reference.kind, reference.id
            ),
            Self::DuplicatePosition(position) => {
                write!(f, "duplicate strand position {position}")
            }
            Self::UnknownArchitectureElement(id) => {
                write!(f, "unknown architecture element {id:?}")
            }
            Self::UnknownExecution(id) => write!(f, "unknown execution {id:?}"),
        }
    }
}

impl std::error::Error for StrandError {}

impl SharedStrand {
    /// Validates cross-subsystem references and returns canonical member order.
    /// Client and context-fragment references are intentionally opaque because
    /// their lifecycle belongs to their provider or client.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported version, empty required value,
    /// duplicate reference or position, or an unknown engine-owned reference.
    pub fn validate_and_canonicalize(
        &mut self,
        elements: &dyn ArchitectureElementCatalog,
        lineage: &dyn ExecutionLineageStore,
    ) -> Result<(), StrandError> {
        if self.contract_version != SHARED_STRAND_CONTRACT_VERSION {
            return Err(StrandError::UnsupportedVersion(
                self.contract_version.clone(),
            ));
        }
        nonempty("id", &self.id)?;
        nonempty("purpose", &self.purpose)?;
        if self.members.is_empty() {
            return Err(StrandError::EmptyMembers);
        }

        let mut references = BTreeSet::new();
        let mut positions = BTreeSet::new();
        for member in &self.members {
            nonempty("member.reference.id", &member.reference.id)?;
            nonempty("member.role", &member.role)?;
            nonempty("member.provenance.source", &member.provenance.source)?;
            if !references.insert(member.reference.clone()) {
                return Err(StrandError::DuplicateReference(member.reference.clone()));
            }
            if !positions.insert(member.position) {
                return Err(StrandError::DuplicatePosition(member.position));
            }
            match member.reference.kind {
                StrandReferenceKind::ArchitectureElement => {
                    if !elements.contains_element(&member.reference.id) {
                        return Err(StrandError::UnknownArchitectureElement(
                            member.reference.id.clone(),
                        ));
                    }
                }
                StrandReferenceKind::Execution => {
                    if lineage.execution(&member.reference.id).is_none() {
                        return Err(StrandError::UnknownExecution(member.reference.id.clone()));
                    }
                }
                StrandReferenceKind::ContextFragment | StrandReferenceKind::Client => {}
            }
        }
        self.members.sort_by(|left, right| {
            left.position
                .cmp(&right.position)
                .then(left.reference.cmp(&right.reference))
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::{
        ExecutionLineageRecord, ExecutionStatus, InMemoryExecutionLineage,
        LINEAGE_CONTEXT_CONTRACT_VERSION,
    };

    #[derive(Default)]
    struct Elements(BTreeSet<String>);
    impl ArchitectureElementCatalog for Elements {
        fn contains_element(&self, id: &str) -> bool {
            self.0.contains(id)
        }
    }

    fn member(kind: StrandReferenceKind, id: &str, position: u64) -> StrandMember {
        StrandMember {
            reference: StrandReference {
                kind,
                id: id.into(),
            },
            position,
            role: "evidence".into(),
            provenance: StrandProvenance {
                kind: StrandProvenanceKind::Derived,
                source: "test".into(),
                detail: None,
            },
        }
    }

    fn dependencies() -> (Elements, InMemoryExecutionLineage) {
        let elements = Elements(["file:src/lib.rs".into()].into());
        let mut lineage = InMemoryExecutionLineage::default();
        lineage
            .append(
                ExecutionLineageRecord {
                    contract_version: LINEAGE_CONTEXT_CONTRACT_VERSION.into(),
                    execution_id: "exec:1".into(),
                    parent_execution_id: None,
                    sequence: 1,
                    operation: "inspect".into(),
                    status: ExecutionStatus::Succeeded,
                    element_ids: vec!["file:src/lib.rs".into()],
                    inputs: vec![],
                    outputs: vec![],
                    attributes: BTreeMap::new(),
                },
                &elements,
            )
            .unwrap();
        (elements, lineage)
    }

    #[test]
    fn fixture_is_compatible_and_canonical() {
        let (elements, lineage) = dependencies();
        let fixture = include_str!("../testdata/strands/v1/shared-strand.json");
        let mut strand: SharedStrand = serde_json::from_str(fixture).unwrap();
        strand
            .validate_and_canonicalize(&elements, &lineage)
            .unwrap();
        assert_eq!(strand.members[0].reference.id, "file:src/lib.rs");
        assert_eq!(strand.members[1].reference.id, "exec:1");
        assert_eq!(strand.members[2].reference.id, "fragment:summary");
        assert_eq!(strand.members[3].reference.id, "client:viewer");
        let decoded: SharedStrand =
            serde_json::from_str(&serde_json::to_string(&strand).unwrap()).unwrap();
        assert_eq!(decoded, strand);
    }

    #[test]
    fn rejects_unknown_engine_references_and_duplicates() {
        let (elements, lineage) = dependencies();
        let mut strand = SharedStrand {
            contract_version: "1.0".into(),
            id: "strand:x".into(),
            purpose: "agent handoff".into(),
            members: vec![member(StrandReferenceKind::Execution, "missing", 1)],
        };
        assert!(matches!(
            strand.validate_and_canonicalize(&elements, &lineage),
            Err(StrandError::UnknownExecution(_))
        ));
        strand.members = vec![
            member(
                StrandReferenceKind::ArchitectureElement,
                "file:src/lib.rs",
                1,
            ),
            member(
                StrandReferenceKind::ArchitectureElement,
                "file:src/lib.rs",
                2,
            ),
        ];
        assert!(matches!(
            strand.validate_and_canonicalize(&elements, &lineage),
            Err(StrandError::DuplicateReference(_))
        ));
    }

    #[test]
    fn rejects_bad_version_empty_values_and_duplicate_positions() {
        let (elements, lineage) = dependencies();
        let mut strand = SharedStrand {
            contract_version: "2.0".into(),
            id: "strand:x".into(),
            purpose: "handoff".into(),
            members: vec![member(StrandReferenceKind::Client, "client:a", 1)],
        };
        assert!(matches!(
            strand.validate_and_canonicalize(&elements, &lineage),
            Err(StrandError::UnsupportedVersion(_))
        ));
        strand.contract_version = "1.0".into();
        strand.members.push(member(
            StrandReferenceKind::ContextFragment,
            "fragment:a",
            1,
        ));
        assert!(matches!(
            strand.validate_and_canonicalize(&elements, &lineage),
            Err(StrandError::DuplicatePosition(1))
        ));
    }
}
