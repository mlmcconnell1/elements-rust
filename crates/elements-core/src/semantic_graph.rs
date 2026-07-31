//! Order-independent composition and lens projections for v6 observations.
//!
//! The v6 schema owns the retained wire records. This module owns the read
//! model which composes those records without letting provider iteration order
//! select one observation as truth.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    ContentWitness, CoverageState, ObservationCoverageRecord, ObservedElementRecord,
    ObservedRelationshipRecord, RelationshipTypeDefinition, RelationshipTypeId,
    V6_LENS_REGISTRY_SCHEMA_VERSION, V6Identity, V6Provenance, V6ProvenanceKind, V6Record,
    compute_v6_content_witness,
};
use serde::{Deserialize, Serialize};

pub use elements_schema::LensDefinition;

/// The built-in, deterministic v6 lens registry.
///
/// # Panics
///
/// Panics only if compile-time built-in identities or serialization contracts
/// are invalid.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn core_lenses() -> Vec<LensDefinition> {
    let mut definitions = [
        (
            "elements.lens/source",
            "Source containment and lexical declarations",
            &["elements.family/source"][..],
            &[
                "elements.core/source_contains",
                "elements.core/lexically_declares",
            ][..],
            &[
                "codebase",
                "package",
                "file",
                "type",
                "interface",
                "class",
                "function",
                "const",
                "var",
                "method",
                "field",
            ][..],
        ),
        (
            "elements.lens/semantic",
            "Language-level semantic membership and definition",
            &["elements.family/semantic"][..],
            &["elements.core/semantic_member_of", "elements.core/defines"][..],
            &[
                "package",
                "module",
                "type",
                "interface",
                "class",
                "function",
                "method",
                "field",
                "const",
                "var",
            ][..],
        ),
        (
            "elements.lens/build",
            "Build inclusion, generation, and compilation",
            &["elements.family/build"][..],
            &[
                "elements.core/included_in_build",
                "elements.core/generated_from",
                "elements.core/compiled_into",
            ][..],
            &["codebase", "package", "file", "crate_target", "module"][..],
        ),
        (
            "elements.lens/dependency",
            "Static dependency and export relationships",
            &["elements.family/dependency"][..],
            &["elements.core/depends_on", "elements.core/exports"][..],
            &[][..],
        ),
        (
            "elements.lens/runtime",
            "Runtime instantiation",
            &["elements.family/runtime"][..],
            &["elements.core/instantiates"][..],
            &[][..],
        ),
        (
            "elements.lens/deployment",
            "Deployment provisioning",
            &["elements.family/deployment"][..],
            &["elements.core/provisions"][..],
            &[][..],
        ),
        (
            "elements.lens/ownership",
            "Ownership relationships",
            &["elements.family/ownership"][..],
            &["elements.core/owned_by"][..],
            &[][..],
        ),
    ]
    .into_iter()
    .map(
        |(id, description, family_ids, relationship_type_ids, element_kinds)| {
            let mut definition = LensDefinition {
                schema_version: V6_LENS_REGISTRY_SCHEMA_VERSION.into(),
                record_type: "lens_definition".into(),
                id: v6_id(format!("lens-definition:{id}:1")),
                lens_id: v6_id(id),
                revision: 1,
                content_witness: zero_witness(),
                description: description.into(),
                relationship_family_ids: family_ids
                    .iter()
                    .map(|value| relationship_type_id(*value))
                    .collect(),
                relationship_type_ids: relationship_type_ids
                    .iter()
                    .map(|value| relationship_type_id(*value))
                    .collect(),
                element_kinds: element_kinds.iter().map(|value| v6_id(*value)).collect(),
                compatibility_version: v6_id("1.0"),
                provider_id: v6_id("elements"),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: v6_id("elements"),
                    authority_witness: None,
                },
                recorded_at: v6_id("content-addressed"),
            };
            definition.content_witness =
                compute_v6_content_witness(&V6Record::LensDefinition(definition.clone()))
                    .expect("built-in lens definition serializes");
            definition
        },
    )
    .collect::<Vec<_>>();
    let mut source = definitions
        .iter()
        .find(|definition| definition.lens_id.as_str() == "elements.lens/source")
        .expect("built-in source lens exists")
        .clone();
    source.id = v6_id("lens-definition:elements.lens/source:2");
    source.revision = 2;
    source.content_witness = zero_witness();
    source.element_kinds.insert(1, v6_id("directory"));
    source.compatibility_version = v6_id("2.0");
    source.content_witness = compute_v6_content_witness(&V6Record::LensDefinition(source.clone()))
        .expect("built-in source lens definition serializes");
    definitions.push(source);
    definitions
}

/// A composition condition which consumers must not silently discard.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticGraphDiagnostic {
    /// A type revision has multiple distinct witnessed definitions.
    ConflictingRelationshipDefinition {
        relationship_type_id: String,
        revision: u64,
        witnesses: Vec<String>,
    },
    /// Compatible providers described one logical Element differently.
    ConflictingElementObservation {
        element_id: String,
        snapshot_id: String,
        revision_ids: Vec<String>,
    },
    /// One logical Element was observed from incompatible snapshots.
    IncompatibleElementSnapshots {
        element_id: String,
        snapshot_ids: Vec<String>,
    },
    /// Multiple retained records reuse an exact revision identity.
    DuplicateRevisionIdentity { revision_id: String },
    /// The relationship type has no unambiguous registered definition.
    UnknownRelationshipType {
        relationship_revision_id: String,
        relationship_type_id: String,
    },
    /// A retained relationship references an Element absent from this view.
    SparseRelationshipEndpoint {
        relationship_revision_id: String,
        missing_element_ids: Vec<String>,
    },
    /// Compatible coverage reports disagree and all remain visible.
    ConflictingCoverage {
        coverage_subject: String,
        snapshot_id: String,
        states: Vec<String>,
    },
    /// A pinned definition revision or witness cannot be resolved exactly.
    BrokenRelationshipDefinitionReference {
        record_revision_id: String,
        relationship_type_id: String,
        definition_revision_id: String,
    },
}

/// One lens projection. Nodes retain every compatible observation.
#[derive(Clone, Debug, Default)]
pub struct SemanticLens {
    pub definition: Option<LensDefinition>,
    pub elements: BTreeMap<String, Vec<ObservedElementRecord>>,
    pub relationships: Vec<ObservedRelationshipRecord>,
    pub coverage: Vec<ObservationCoverageRecord>,
    pub diagnostics: Vec<SemanticGraphDiagnostic>,
}

/// Canonical v6 semantic read model.
#[derive(Clone, Debug, Default)]
pub struct SemanticGraph {
    definitions: BTreeMap<String, Vec<RelationshipTypeDefinition>>,
    elements: BTreeMap<String, Vec<ObservedElementRecord>>,
    relationships: Vec<ObservedRelationshipRecord>,
    coverage: Vec<ObservationCoverageRecord>,
    diagnostics: Vec<SemanticGraphDiagnostic>,
}

impl SemanticGraph {
    /// Composes observations in canonical value order and reports ambiguity.
    #[must_use]
    pub fn from_records<'a>(records: impl IntoIterator<Item = &'a V6Record>) -> Self {
        let mut graph = Self::default();
        let mut revision_ids = BTreeSet::new();
        for record in records {
            if let Some(revision_id) = record.revision_id()
                && !revision_ids.insert(revision_id.to_owned())
            {
                graph
                    .diagnostics
                    .push(SemanticGraphDiagnostic::DuplicateRevisionIdentity {
                        revision_id: revision_id.into(),
                    });
            }
            match record {
                V6Record::RelationshipType(value) => graph
                    .definitions
                    .entry(value.relationship_type_id.to_string())
                    .or_default()
                    .push(value.clone()),
                V6Record::ObservedElement(value) => graph
                    .elements
                    .entry(value.id.to_string())
                    .or_default()
                    .push(value.clone()),
                V6Record::ObservedRelationship(value) => {
                    graph.relationships.push(value.clone());
                }
                V6Record::ObservationCoverage(value) => graph.coverage.push(value.clone()),
                V6Record::LensDefinition(_)
                | V6Record::PlannedAssertion(_)
                | V6Record::Correspondence(_)
                | V6Record::Reconciliation(_) => {}
            }
        }
        graph.canonicalize();
        graph.diagnose();
        graph
    }

    fn canonicalize(&mut self) {
        for definitions in self.definitions.values_mut() {
            definitions.sort_by_key(canonical_definition_key);
        }
        for observations in self.elements.values_mut() {
            observations.sort_by_key(canonical_element_key);
        }
        self.relationships.sort_by_key(canonical_relationship_key);
        self.coverage.sort_by_key(canonical_coverage_key);
        self.diagnostics.sort();
        self.diagnostics.dedup();
    }

    #[allow(clippy::too_many_lines)]
    fn diagnose(&mut self) {
        for (type_id, definitions) in &self.definitions {
            let mut by_revision = BTreeMap::<u64, BTreeSet<String>>::new();
            for definition in definitions {
                by_revision
                    .entry(definition.revision)
                    .or_default()
                    .insert(definition.content_witness.to_string());
            }
            for (revision, witnesses) in by_revision {
                if witnesses.len() > 1 {
                    self.diagnostics.push(
                        SemanticGraphDiagnostic::ConflictingRelationshipDefinition {
                            relationship_type_id: type_id.clone(),
                            revision,
                            witnesses: witnesses.into_iter().collect(),
                        },
                    );
                }
            }
        }

        for (element_id, observations) in &self.elements {
            let snapshot_keys = observations
                .iter()
                .map(|observation| snapshot_compatibility_key(&observation.snapshot))
                .collect::<BTreeSet<_>>();
            if snapshot_keys.len() > 1 {
                self.diagnostics
                    .push(SemanticGraphDiagnostic::IncompatibleElementSnapshots {
                        element_id: element_id.clone(),
                        snapshot_ids: observations
                            .iter()
                            .map(|observation| observation.snapshot.snapshot_id.to_string())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect(),
                    });
            }
            let by_context = observations.iter().fold(
                BTreeMap::<String, Vec<&ObservedElementRecord>>::new(),
                |mut result, observation| {
                    result
                        .entry(observation_compatibility_key(
                            &observation.snapshot,
                            &observation.applicability,
                        ))
                        .or_default()
                        .push(observation);
                    result
                },
            );
            for (_compatibility_key, compatible) in by_context {
                let snapshot_id = compatible[0].snapshot.snapshot_id.to_string();
                let meanings = compatible
                    .iter()
                    .map(|record| element_meaning_key(record))
                    .collect::<BTreeSet<_>>();
                if meanings.len() > 1 {
                    self.diagnostics
                        .push(SemanticGraphDiagnostic::ConflictingElementObservation {
                            element_id: element_id.clone(),
                            snapshot_id,
                            revision_ids: compatible
                                .iter()
                                .map(|record| record.revision_id.to_string())
                                .collect(),
                        });
                }
            }
        }

        for relationship in &self.relationships {
            if self
                .unique_relationship_definition(relationship.relationship_type_id.as_str())
                .is_none()
            {
                self.diagnostics
                    .push(SemanticGraphDiagnostic::UnknownRelationshipType {
                        relationship_revision_id: relationship.revision_id.to_string(),
                        relationship_type_id: relationship.relationship_type_id.to_string(),
                    });
            }
            let missing = [
                relationship.source_element_id.as_str(),
                relationship.target_element_id.as_str(),
            ]
            .into_iter()
            .filter(|id| !self.elements.contains_key(*id))
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
            if !missing.is_empty() {
                self.diagnostics
                    .push(SemanticGraphDiagnostic::SparseRelationshipEndpoint {
                        relationship_revision_id: relationship.revision_id.to_string(),
                        missing_element_ids: missing,
                    });
            }
            if let Some(definition_revision_id) =
                relationship.relationship_definition_revision_id.as_ref()
                && self
                    .definition_by_exact_reference(
                        relationship.relationship_type_id.as_str(),
                        definition_revision_id.as_str(),
                        relationship.relationship_definition_witness.as_ref(),
                    )
                    .is_none()
            {
                self.diagnostics.push(
                    SemanticGraphDiagnostic::BrokenRelationshipDefinitionReference {
                        record_revision_id: relationship.revision_id.to_string(),
                        relationship_type_id: relationship.relationship_type_id.to_string(),
                        definition_revision_id: definition_revision_id.to_string(),
                    },
                );
            }
        }

        for coverage in &self.coverage {
            for definition_revision_id in &coverage.relationship_definition_revision_ids {
                let resolved = self.definitions.values().flatten().any(|definition| {
                    definition.id == *definition_revision_id
                        && coverage
                            .relationship_type_id
                            .as_ref()
                            .is_none_or(|type_id| definition.relationship_type_id == *type_id)
                });
                if !resolved {
                    self.diagnostics.push(
                        SemanticGraphDiagnostic::BrokenRelationshipDefinitionReference {
                            record_revision_id: coverage.revision_id.to_string(),
                            relationship_type_id: coverage
                                .relationship_type_id
                                .as_ref()
                                .or(coverage.relationship_family_id.as_ref())
                                .map_or_else(|| "<invalid>".into(), ToString::to_string),
                            definition_revision_id: definition_revision_id.to_string(),
                        },
                    );
                }
            }
        }

        let coverage_groups = self.coverage.iter().fold(
            BTreeMap::<(String, String), BTreeSet<String>>::new(),
            |mut result, coverage| {
                let subject = coverage
                    .relationship_type_id
                    .as_ref()
                    .or(coverage.relationship_family_id.as_ref())
                    .map_or_else(|| "<invalid>".into(), ToString::to_string);
                result
                    .entry((
                        subject,
                        observation_compatibility_key(&coverage.snapshot, &coverage.applicability),
                    ))
                    .or_default()
                    .insert(coverage_state_name(coverage.state).into());
                result
            },
        );
        for ((coverage_subject, compatibility_key), states) in coverage_groups {
            if states.len() > 1 {
                let snapshot_id = self
                    .coverage
                    .iter()
                    .find(|coverage| {
                        observation_compatibility_key(&coverage.snapshot, &coverage.applicability)
                            == compatibility_key
                    })
                    .map_or_else(
                        || "<unknown>".into(),
                        |coverage| coverage.snapshot.snapshot_id.to_string(),
                    );
                self.diagnostics
                    .push(SemanticGraphDiagnostic::ConflictingCoverage {
                        coverage_subject,
                        snapshot_id,
                        states: states.into_iter().collect(),
                    });
            }
        }
        self.diagnostics.sort();
        self.diagnostics.dedup();
    }

    /// All retained definitions, including conflicting provider observations.
    #[must_use]
    pub fn relationship_definitions(
        &self,
        relationship_type_id: &str,
    ) -> &[RelationshipTypeDefinition] {
        self.definitions
            .get(relationship_type_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Returns the latest definition only when that revision is unambiguous.
    ///
    /// This deliberately never uses provider order as a tie breaker.
    #[must_use]
    pub fn unique_relationship_definition(
        &self,
        relationship_type_id: &str,
    ) -> Option<&RelationshipTypeDefinition> {
        let definitions = self.definitions.get(relationship_type_id)?;
        let latest = definitions.iter().map(|value| value.revision).max()?;
        let candidates = definitions
            .iter()
            .filter(|value| value.revision == latest)
            .collect::<Vec<_>>();
        let witnesses = candidates
            .iter()
            .map(|value| value.content_witness.as_str())
            .collect::<BTreeSet<_>>();
        (witnesses.len() == 1).then(|| candidates[0])
    }

    fn definition_by_exact_reference(
        &self,
        relationship_type_id: &str,
        revision_id: &str,
        witness: Option<&ContentWitness>,
    ) -> Option<&RelationshipTypeDefinition> {
        self.definitions
            .get(relationship_type_id)?
            .iter()
            .find(|definition| {
                definition.id.as_str() == revision_id
                    && witness.is_none_or(|value| value == &definition.content_witness)
            })
    }

    fn definition_for_relationship(
        &self,
        relationship: &ObservedRelationshipRecord,
    ) -> Option<&RelationshipTypeDefinition> {
        match (
            relationship.relationship_definition_revision_id.as_ref(),
            relationship.relationship_definition_witness.as_ref(),
        ) {
            (Some(revision_id), witness) => self.definition_by_exact_reference(
                relationship.relationship_type_id.as_str(),
                revision_id.as_str(),
                witness,
            ),
            (None, None) => {
                self.unique_relationship_definition(relationship.relationship_type_id.as_str())
            }
            (None, Some(_)) => None,
        }
    }

    #[must_use]
    pub fn element_observations(&self, element_id: &str) -> &[ObservedElementRecord] {
        self.elements.get(element_id).map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn relationships(&self) -> &[ObservedRelationshipRecord] {
        &self.relationships
    }

    #[must_use]
    pub fn coverage(&self) -> &[ObservationCoverageRecord] {
        &self.coverage
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[SemanticGraphDiagnostic] {
        &self.diagnostics
    }

    /// Projects one registered lens while retaining sparse participating nodes.
    #[must_use]
    pub fn project(&self, lens: &LensDefinition) -> SemanticLens {
        let mut relationships = self
            .relationships
            .iter()
            .filter(|relationship| {
                let definition = self.definition_for_relationship(relationship);
                let invalid_pinned_reference =
                    relationship.relationship_definition_revision_id.is_some()
                        && definition.is_none();
                !invalid_pinned_reference
                    && (lens
                        .relationship_type_ids
                        .contains(&relationship.relationship_type_id)
                        || definition.is_some_and(|definition| {
                            lens.relationship_family_ids.contains(&definition.family_id)
                                || definition.default_lens == lens.lens_id
                        }))
            })
            .cloned()
            .collect::<Vec<_>>();
        relationships.sort_by_key(canonical_relationship_key);

        let endpoint_ids = relationships
            .iter()
            .flat_map(|relationship| {
                [
                    relationship.source_element_id.to_string(),
                    relationship.target_element_id.to_string(),
                ]
            })
            .collect::<BTreeSet<_>>();
        let elements = self
            .elements
            .iter()
            .filter(|(id, observations)| {
                endpoint_ids.contains(*id)
                    || observations
                        .iter()
                        .any(|observation| lens.element_kinds.contains(&observation.element_kind))
            })
            .map(|(id, observations)| (id.clone(), observations.clone()))
            .collect();
        let mut coverage = self
            .coverage
            .iter()
            .filter(|record| {
                record
                    .relationship_type_id
                    .as_ref()
                    .is_some_and(|id| lens.relationship_type_ids.contains(id))
                    || record
                        .relationship_family_id
                        .as_ref()
                        .is_some_and(|id| lens.relationship_family_ids.contains(id))
            })
            .cloned()
            .collect::<Vec<_>>();
        coverage.sort_by_key(canonical_coverage_key);
        SemanticLens {
            definition: Some(lens.clone()),
            elements,
            relationships,
            coverage,
            diagnostics: self.diagnostics.clone(),
        }
    }
}

fn canonical_definition_key(record: &RelationshipTypeDefinition) -> (u64, String, String) {
    (
        record.revision,
        record.content_witness.to_string(),
        record.id.to_string(),
    )
}

fn canonical_element_key(record: &ObservedElementRecord) -> (String, String) {
    (
        record.snapshot.snapshot_id.to_string(),
        record.revision_id.to_string(),
    )
}

fn canonical_relationship_key(record: &ObservedRelationshipRecord) -> (String, String) {
    (record.id.to_string(), record.revision_id.to_string())
}

fn canonical_coverage_key(record: &ObservationCoverageRecord) -> (String, String) {
    (
        record.coverage_id.to_string(),
        record.revision_id.to_string(),
    )
}

fn coverage_state_name(state: CoverageState) -> &'static str {
    match state {
        CoverageState::Complete => "complete",
        CoverageState::Partial => "partial",
        CoverageState::Indeterminate => "indeterminate",
        CoverageState::NotObserved => "not_observed",
        CoverageState::NotApplicable => "not_applicable",
    }
}

fn element_meaning_key(record: &ObservedElementRecord) -> String {
    serde_json::to_string(&(
        &record.element_kind,
        &record.name,
        &record.semantic_locator,
        &record.source_fragments,
    ))
    .expect("v6 observed Element meaning is serializable")
}

fn v6_id(value: impl Into<String>) -> V6Identity {
    V6Identity::new(value).expect("built-in identity is non-blank and printable")
}

fn relationship_type_id(value: impl Into<String>) -> RelationshipTypeId {
    RelationshipTypeId::new(value).expect("built-in relationship identity is namespaced")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("fixed placeholder is a valid content witness")
}

fn observation_compatibility_key(
    snapshot: &elements_schema::SnapshotWitness,
    applicability: &elements_schema::ApplicabilityContext,
) -> String {
    // Analyzer/provider identity is provenance rather than applicability:
    // compatible analyzers may enrich the same witnessed semantic context.
    let mut semantic_context = applicability.clone();
    semantic_context.analyzer_id = None;
    semantic_context.analyzer_version = None;
    serde_json::to_string(&(
        snapshot.snapshot_id.as_str(),
        snapshot.content_witness.as_str(),
        &snapshot.input_witnesses,
        semantic_context,
    ))
    .expect("v6 observation compatibility fields are serializable")
}

fn snapshot_compatibility_key(snapshot: &elements_schema::SnapshotWitness) -> String {
    serde_json::to_string(&(
        snapshot.snapshot_id.as_str(),
        snapshot.content_witness.as_str(),
        &snapshot.input_witnesses,
    ))
    .expect("v6 snapshot compatibility fields are serializable")
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: &str = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");

    fn record(line: usize) -> V6Record {
        serde_json::from_str(GOLDEN.lines().nth(line).unwrap()).unwrap()
    }

    fn definition() -> RelationshipTypeDefinition {
        match record(4) {
            V6Record::RelationshipType(value) => value,
            _ => unreachable!(),
        }
    }

    fn element() -> ObservedElementRecord {
        match record(5) {
            V6Record::ObservedElement(value) => value,
            _ => unreachable!(),
        }
    }

    #[test]
    fn conflicting_definitions_are_visible_and_order_independent() {
        let first = definition();
        let mut second = first.clone();
        second.id = v6_id("relationship-definition:depends-on:conflict");
        second.content_witness = ContentWitness::new(format!("sha256:{}", "f".repeat(64))).unwrap();
        let left = [
            V6Record::RelationshipType(first.clone()),
            V6Record::RelationshipType(second.clone()),
        ];
        let right = [
            V6Record::RelationshipType(second),
            V6Record::RelationshipType(first),
        ];
        let left = SemanticGraph::from_records(&left);
        let right = SemanticGraph::from_records(&right);
        assert_eq!(left.diagnostics(), right.diagnostics());
        assert!(
            left.unique_relationship_definition("elements.core/depends_on")
                .is_none()
        );
        assert!(left.diagnostics().iter().any(|diagnostic| matches!(
            diagnostic,
            SemanticGraphDiagnostic::ConflictingRelationshipDefinition { .. }
        )));
    }

    #[test]
    fn provider_provenance_and_disjoint_scopes_do_not_create_false_conflicts() {
        let first = element();
        let mut other_provider = first.clone();
        other_provider.revision_id = v6_id("observed-element:api:provider-two");
        other_provider.snapshot.provider_id = v6_id("provider:two");
        other_provider.provenance.actor = v6_id("analyzer:two");
        other_provider.content_witness =
            ContentWitness::new(format!("sha256:{}", "e".repeat(64))).unwrap();
        let mut other_scope = first.clone();
        other_scope.revision_id = v6_id("observed-element:api:other-scope");
        other_scope.applicability.scope_element_ids = vec![v6_id("el:other-scope")];
        let records = [
            V6Record::ObservedElement(first),
            V6Record::ObservedElement(other_provider),
            V6Record::ObservedElement(other_scope),
        ];
        let graph = SemanticGraph::from_records(&records);
        assert!(!graph.diagnostics().iter().any(|diagnostic| matches!(
            diagnostic,
            SemanticGraphDiagnostic::ConflictingElementObservation { .. }
                | SemanticGraphDiagnostic::IncompatibleElementSnapshots { .. }
        )));
        assert_eq!(graph.element_observations("el:api").len(), 3);
    }

    #[test]
    fn incompatible_snapshots_and_unknown_types_remain_visible() {
        let first = element();
        let mut stale = first.clone();
        stale.revision_id = v6_id("observed-element:api:stale");
        stale.snapshot.snapshot_id = v6_id("snapshot:other");
        stale.snapshot.content_witness =
            ContentWitness::new(format!("sha256:{}", "d".repeat(64))).unwrap();
        let records = [
            V6Record::ObservedElement(first),
            V6Record::ObservedElement(stale),
            record(6),
        ];
        let graph = SemanticGraph::from_records(&records);
        assert!(graph.diagnostics().iter().any(|diagnostic| matches!(
            diagnostic,
            SemanticGraphDiagnostic::IncompatibleElementSnapshots { .. }
        )));
        assert!(graph.diagnostics().iter().any(|diagnostic| matches!(
            diagnostic,
            SemanticGraphDiagnostic::UnknownRelationshipType { .. }
        )));
    }

    #[test]
    fn mismatched_pinned_definition_is_visible_and_not_projected() {
        let definition = definition();
        let mut element = element();
        element.element_kind = v6_id("package");
        let V6Record::ObservedRelationship(mut dependency) = record(6) else {
            unreachable!()
        };
        dependency.relationship_type_id = relationship_type_id("elements.core/depends_on");
        dependency.source_element_id = element.id.clone();
        dependency.target_element_id = element.id.clone();
        dependency.relationship_definition_revision_id = Some(definition.id.clone());
        dependency.relationship_definition_witness =
            Some(ContentWitness::new(format!("sha256:{}", "c".repeat(64))).unwrap());
        let records = [
            V6Record::RelationshipType(definition),
            V6Record::ObservedElement(element),
            V6Record::ObservedRelationship(dependency),
        ];
        let graph = SemanticGraph::from_records(&records);
        assert!(graph.diagnostics().iter().any(|diagnostic| matches!(
            diagnostic,
            SemanticGraphDiagnostic::BrokenRelationshipDefinitionReference { .. }
        )));
        let dependency_lens = core_lenses()
            .into_iter()
            .find(|lens| lens.lens_id.as_str() == "elements.lens/dependency")
            .unwrap();
        assert!(graph.project(&dependency_lens).relationships.is_empty());
    }

    #[test]
    fn source_semantic_build_and_dependency_lenses_preserve_shared_identity() {
        let definition = definition();
        let mut element = element();
        element.element_kind = v6_id("package");
        let V6Record::ObservedRelationship(mut dependency) = record(6) else {
            unreachable!()
        };
        dependency.relationship_type_id = relationship_type_id("elements.core/depends_on");
        dependency.source_element_id = element.id.clone();
        dependency.target_element_id = element.id.clone();
        let records = [
            V6Record::RelationshipType(definition),
            V6Record::ObservedElement(element),
            V6Record::ObservedRelationship(dependency),
        ];
        let graph = SemanticGraph::from_records(&records);
        let lenses = core_lenses();
        for lens_id in [
            "elements.lens/source",
            "elements.lens/semantic",
            "elements.lens/build",
            "elements.lens/dependency",
        ] {
            let lens = lenses
                .iter()
                .find(|definition| definition.lens_id.as_str() == lens_id)
                .unwrap();
            assert!(
                graph.project(lens).elements.contains_key("el:api"),
                "{lens_id} corrupted or omitted a compatible shared identity"
            );
        }
    }

    #[test]
    fn sparse_lens_participation_is_not_an_error() {
        let record = V6Record::ObservedElement(element());
        let graph = SemanticGraph::from_records([&record]);
        let runtime = core_lenses()
            .into_iter()
            .find(|lens| lens.lens_id.as_str() == "elements.lens/runtime")
            .unwrap();
        let projection = graph.project(&runtime);
        assert!(projection.elements.is_empty());
        assert!(projection.relationships.is_empty());
        assert!(projection.diagnostics.is_empty());
    }

    #[test]
    fn source_lens_directory_membership_is_a_new_witnessed_revision() {
        let source = core_lenses()
            .into_iter()
            .filter(|lens| lens.lens_id.as_str() == "elements.lens/source")
            .max_by_key(|lens| lens.revision)
            .unwrap();
        assert_eq!(source.id.as_str(), "lens-definition:elements.lens/source:2");
        assert_eq!(source.revision, 2);
        assert_eq!(source.compatibility_version.as_str(), "2.0");
        assert!(
            source
                .element_kinds
                .iter()
                .any(|kind| kind.as_str() == "directory")
        );
        assert_eq!(
            source.content_witness,
            compute_v6_content_witness(&V6Record::LensDefinition(source.clone())).unwrap()
        );
        assert_eq!(
            core_lenses()
                .into_iter()
                .filter(|lens| lens.lens_id.as_str() == "elements.lens/source")
                .map(|lens| lens.revision)
                .collect::<Vec<_>>(),
            [1, 2]
        );

        for lens in core_lenses()
            .into_iter()
            .filter(|lens| lens.lens_id.as_str() != "elements.lens/source")
        {
            assert_eq!(lens.revision, 1, "{}", lens.lens_id);
            assert!(
                lens.element_kinds
                    .iter()
                    .all(|kind| kind.as_str() != "directory"),
                "{} fabricated directory participation",
                lens.lens_id
            );
        }

        let mut directory = element();
        directory.element_kind = v6_id("directory");
        let record = V6Record::ObservedElement(directory);
        let graph = SemanticGraph::from_records([&record]);
        let lenses = core_lenses();
        let source = lenses
            .iter()
            .filter(|lens| lens.lens_id.as_str() == "elements.lens/source")
            .max_by_key(|lens| lens.revision)
            .unwrap();
        assert!(graph.project(source).elements.contains_key("el:api"));
        for lens in lenses
            .iter()
            .filter(|lens| lens.lens_id.as_str() != "elements.lens/source")
        {
            assert!(
                graph.project(lens).elements.is_empty(),
                "{} fabricated directory participation",
                lens.lens_id
            );
        }
    }
}
