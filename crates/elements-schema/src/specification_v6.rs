//! Strict wire contracts owned by Elements for system specification 6.0.
//!
//! These records deliberately do not extend the Specification 5.0
//! `elements.intent/3.0` types. Retained v5 bytes are compatibility inputs;
//! v6 records have independent schemas, identities, and capability discovery.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{BeadReference, ProjectId, RealizationWorkRole, SemanticLocator};

/// Multi-application system specification implemented by these contracts.
pub const V6_SYSTEM_SPEC_VERSION: &str = "6.0";
/// Retained planned-architecture assertion schema.
pub const V6_PLANNED_ASSERTION_SCHEMA_VERSION: &str = "elements.intent/4.0";
/// Observed semantic graph schema.
pub const V6_SEMANTIC_GRAPH_SCHEMA_VERSION: &str = "elements.graph/2.0";
/// Relationship-type definition schema.
pub const V6_RELATIONSHIP_REGISTRY_SCHEMA_VERSION: &str = "elements.relationship_registry/1.0";
/// Relationship-lens definition schema.
pub const V6_LENS_REGISTRY_SCHEMA_VERSION: &str = "elements.lens_registry/1.0";
/// Observation-coverage schema.
pub const V6_OBSERVATION_COVERAGE_SCHEMA_VERSION: &str = "elements.observation_coverage/1.0";
/// Planned-to-observed correspondence schema.
pub const V6_CORRESPONDENCE_SCHEMA_VERSION: &str = "elements.correspondence/2.0";
/// Architecture reconciliation schema.
pub const V6_RECONCILIATION_SCHEMA_VERSION: &str = "elements.reconciliation/2.0";
/// Provider capability-document schema that can advertise v6 contracts.
pub const V6_CAPABILITIES_SCHEMA_VERSION: &str = "elements.capabilities/2.0";

/// Reserved namespace for relationship types whose meaning is owned by Elements.
pub const CORE_RELATIONSHIP_NAMESPACE: &str = "elements.core/";

/// Stable core relationship vocabulary. No member is implicitly transitive.
pub const CORE_RELATIONSHIP_TYPES: &[&str] = &[
    "elements.core/source_contains",
    "elements.core/lexically_declares",
    "elements.core/semantic_member_of",
    "elements.core/defines",
    "elements.core/included_in_build",
    "elements.core/depends_on",
    "elements.core/exports",
    "elements.core/generated_from",
    "elements.core/compiled_into",
    "elements.core/instantiates",
    "elements.core/provisions",
    "elements.core/owned_by",
];

/// A non-empty opaque v6 identity.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct V6Identity(String);

impl V6Identity {
    /// Validates an identity without normalizing provider-issued bytes.
    ///
    /// # Errors
    ///
    /// Returns [`V6IdentityError`] when the value is blank or contains control
    /// characters.
    pub fn new(value: impl Into<String>) -> Result<Self, V6IdentityError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(V6IdentityError::Blank);
        }
        if let Some((index, _)) = value
            .chars()
            .enumerate()
            .find(|(_, character)| character.is_control())
        {
            return Err(V6IdentityError::ControlCharacter { index });
        }
        Ok(Self(value))
    }

    /// Returns the retained identity.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for V6Identity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for V6Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Why a v6 identity is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V6IdentityError {
    /// Empty or whitespace-only identity.
    Blank,
    /// Identity contains a control character.
    ControlCharacter {
        /// Zero-based character index.
        index: usize,
    },
}

impl fmt::Display for V6IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blank => formatter.write_str("identity must not be blank"),
            Self::ControlCharacter { index } => {
                write!(
                    formatter,
                    "identity contains a control character at index {index}"
                )
            }
        }
    }
}

impl std::error::Error for V6IdentityError {}

/// Stable namespaced relationship type or family identity.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct RelationshipTypeId(String);

impl RelationshipTypeId {
    /// Validates `[a-z][a-z0-9._-]*/[a-z][a-z0-9._-]*`.
    ///
    /// # Errors
    ///
    /// Returns [`RelationshipTypeIdError`] for an unnamespaced or malformed ID.
    pub fn new(value: impl Into<String>) -> Result<Self, RelationshipTypeIdError> {
        let value = value.into();
        let Some((namespace, name)) = value.split_once('/') else {
            return Err(RelationshipTypeIdError);
        };
        if !valid_name(namespace) || !valid_name(name) || name.contains('/') {
            return Err(RelationshipTypeIdError);
        }
        Ok(Self(value))
    }

    /// Returns the exact retained type ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Reports whether this identity claims the Elements core namespace.
    #[must_use]
    pub fn is_core(&self) -> bool {
        self.0.starts_with(CORE_RELATIONSHIP_NAMESPACE)
    }
}

impl<'de> Deserialize<'de> for RelationshipTypeId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for RelationshipTypeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A relationship identity is not syntactically namespaced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelationshipTypeIdError;

impl fmt::Display for RelationshipTypeIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("relationship identity must match [a-z][a-z0-9._-]*/[a-z][a-z0-9._-]*")
    }
}

impl std::error::Error for RelationshipTypeIdError {}

fn valid_name(value: &str) -> bool {
    let Some((first, rest)) = value.as_bytes().split_first() else {
        return false;
    };
    first.is_ascii_lowercase()
        && rest.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

/// A lowercase SHA-256 content witness.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ContentWitness(String);

impl ContentWitness {
    /// Validates a lowercase `sha256:` digest.
    ///
    /// # Errors
    ///
    /// Returns [`ContentWitnessError`] when the digest is malformed.
    pub fn new(value: impl Into<String>) -> Result<Self, ContentWitnessError> {
        let value = value.into();
        if value.len() != 71
            || !value.starts_with("sha256:")
            || !value[7..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ContentWitnessError);
        }
        Ok(Self(value))
    }

    /// Returns the exact digest.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ContentWitness {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for ContentWitness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A content witness is not a lowercase SHA-256 digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentWitnessError;

impl fmt::Display for ContentWitnessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("content witness must be sha256 followed by 64 lowercase hex digits")
    }
}

impl std::error::Error for ContentWitnessError {}

/// Origin and accountable actor for an Elements-owned record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V6Provenance {
    /// How the record originated.
    pub kind: V6ProvenanceKind,
    /// User, reviewed service, analyzer, or importer responsible for the record.
    pub actor: V6Identity,
    /// Optional exact authority or acquisition witness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_witness: Option<ContentWitness>,
}

/// Permitted v6 provenance classes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V6ProvenanceKind {
    /// Human or authorized service declaration.
    Declared,
    /// Analyzer observation.
    Observed,
    /// Deterministic Elements derivation.
    Derived,
    /// Audited migration or import.
    Imported,
}

/// Shared applicability axes used for compatibility decisions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicabilityContext {
    /// Stable Elements project.
    pub project_id: ProjectId,
    /// Semantic observation plane when the context describes observations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_plane: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_element_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_path_patterns: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyzer_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyzer_version: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_profile: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_features: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_target: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_resolution_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_target: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_interval: Option<ObservationInterval>,
    /// Explicit namespaced relationship-specific dimensions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Value>,
}

/// Bounded runtime or validity interval.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationInterval {
    pub start: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<V6Identity>,
}

/// Exact source snapshot used by observations and derived records.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotWitness {
    pub snapshot_id: V6Identity,
    pub content_witness: ContentWitness,
    pub observed_at: V6Identity,
    pub provider_id: V6Identity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_witnesses: Vec<ContentWitness>,
}

/// Lifecycle of a retained planned assertion.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionLifecycle {
    Proposed,
    Accepted,
    Deferred,
    Withdrawn,
    NotApplicable,
    Superseded,
}

/// Explicit terminal or acceptance decision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionLifecycleDecision {
    pub kind: AssertionLifecycleDecisionKind,
    pub actor: V6Identity,
    pub authority_witness: ContentWitness,
    pub decided_at: V6Identity,
    pub rationale: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_assertion_id: Option<V6Identity>,
}

/// Kind of an attributable assertion lifecycle decision.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionLifecycleDecisionKind {
    Acceptance,
    Withdrawal,
    NotApplicable,
    Replacement,
    Supersession,
}

/// Typed prospective Bead breadcrumb. It grants no Bead lifecycle authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V6RealizationWorkReference {
    pub bead_ref: BeadReference,
    pub role: RealizationWorkRole,
    pub rationale: V6Identity,
    pub provenance: V6Provenance,
    pub recorded_at: V6Identity,
}

/// A deterministic selector over planned or observed semantic Elements.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V6ElementSelector {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_kinds: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub semantic_locators: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_patterns: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<V6Identity>,
}

impl V6ElementSelector {
    fn is_empty(&self) -> bool {
        self.element_kinds.is_empty()
            && self.semantic_locators.is_empty()
            && self.path_patterns.is_empty()
            && self.tags.is_empty()
    }
}

/// Planned assertion endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum AssertionEndpoint {
    /// Stable planned node identity.
    PlannedElement(PlannedElementEndpoint),
    /// Typed, witnessed selection.
    Selector(SelectorEndpoint),
}

/// Strict stable-node endpoint shape.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedElementEndpoint {
    pub planned_element_id: V6Identity,
}

/// Strict selector endpoint shape.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorEndpoint {
    pub selector: V6ElementSelector,
}

/// Whether a node assertion constrains direct realization.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectRealization {
    /// No local-counterpart assertion.
    Unasserted,
    /// A direct correspondence is allowed but not required.
    Permitted,
    /// Exactly one compatible primary counterpart is required.
    Required,
}

/// Normative relationship strength. `preferred` is deliberately absent.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionStrength {
    Required,
    Prohibited,
}

/// Direct edge or bounded path semantics.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelationshipMatch {
    Direct,
    Path {
        #[serde(default = "one_u32")]
        minimum_hops: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        maximum_hops: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        relationship_type_ids: Vec<RelationshipTypeId>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_intermediate_kinds: Vec<V6Identity>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        prohibited_intermediate_kinds: Vec<V6Identity>,
    },
}

const fn one_u32() -> u32 {
    1
}

/// Placement semantics; descendant paths persist no placeholder Elements.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementMatch {
    Direct,
    DescendantPath,
}

/// Direction in which a cardinality assertion counts relationships.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CardinalityDirection {
    Outgoing,
    Incoming,
}

/// Whether membership remains open-world.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipMode {
    Open,
    Exhaustive,
}

/// Optional bounded maximum.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum CardinalityMaximum {
    Bounded(u64),
    Unbounded(CardinalityUnbounded),
}

/// Literal sentinel used for an unbounded maximum.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CardinalityUnbounded {
    #[serde(rename = "unbounded")]
    Unbounded,
}

/// One of the four normative planned-architecture assertion targets.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlannedAssertionTarget {
    Node {
        name: V6Identity,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        element_kind: V6Identity,
        direct_realization: DirectRealization,
    },
    Relationship {
        source: AssertionEndpoint,
        target: AssertionEndpoint,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relationship_type_id: Option<RelationshipTypeId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relationship_family_id: Option<RelationshipTypeId>,
        strength: AssertionStrength,
        #[serde(rename = "match")]
        match_semantics: RelationshipMatch,
    },
    Placement {
        ancestor: AssertionEndpoint,
        descendant: AssertionEndpoint,
        #[serde(rename = "match")]
        match_semantics: PlacementMatch,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        composition_type_ids: Vec<RelationshipTypeId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        composition_family_id: Option<RelationshipTypeId>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_intermediate_kinds: Vec<V6Identity>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        prohibited_intermediate_kinds: Vec<V6Identity>,
    },
    Cardinality {
        subject: AssertionEndpoint,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relationship_type_id: Option<RelationshipTypeId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relationship_family_id: Option<RelationshipTypeId>,
        direction: CardinalityDirection,
        minimum: u64,
        maximum: CardinalityMaximum,
        membership: MembershipMode,
    },
}

/// One immutable revision of a stable planned-architecture assertion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedArchitectureAssertion {
    pub schema_version: String,
    pub record_type: String,
    /// Exact retained revision identity.
    pub id: V6Identity,
    /// Stable living assertion identity.
    pub assertion_id: V6Identity,
    pub revision: u64,
    pub content_witness: ContentWitness,
    pub recorded_at: V6Identity,
    pub project_id: ProjectId,
    pub lifecycle: AssertionLifecycle,
    pub applicability: ApplicabilityContext,
    pub provenance: V6Provenance,
    pub rationale: String,
    pub target: PlannedAssertionTarget,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub realization_work_refs: Vec<V6RealizationWorkReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_decision: Option<AssertionLifecycleDecision>,
}

/// Direction of a registered relationship.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipDirection {
    Directed,
    Bidirectional,
}

/// Edge and traversal behavior owned by a relationship definition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipSemantics {
    DirectOnly,
    Transitive,
    PathCapable,
}

/// Whether cardinality is meaningful at either endpoint.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipCardinalitySemantics {
    None,
    Source,
    Target,
    Both,
}

/// Provider/analyzer class permitted to issue observations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationAuthority {
    pub provider_id: V6Identity,
    pub analyzer_class: V6Identity,
    pub provenance: V6ProvenanceKind,
}

/// One immutable relationship-type definition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelationshipTypeDefinition {
    pub schema_version: String,
    pub record_type: String,
    pub id: V6Identity,
    pub relationship_type_id: RelationshipTypeId,
    pub revision: u64,
    pub content_witness: ContentWitness,
    pub family_id: RelationshipTypeId,
    pub default_lens: V6Identity,
    pub valid_source_kinds: Vec<V6Identity>,
    pub valid_target_kinds: Vec<V6Identity>,
    pub direction: RelationshipDirection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inverse_relationship_type_id: Option<RelationshipTypeId>,
    pub semantics: RelationshipSemantics,
    pub cardinality_semantics: RelationshipCardinalitySemantics,
    pub applicability_rules: Vec<V6Identity>,
    pub observation_authorities: Vec<ObservationAuthority>,
    pub provenance_requirements: Vec<V6Identity>,
    pub compatibility_version: V6Identity,
    pub provider_id: V6Identity,
    pub recorded_at: V6Identity,
}

/// One immutable, discoverable relationship-lens definition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LensDefinition {
    pub schema_version: String,
    pub record_type: String,
    pub id: V6Identity,
    pub lens_id: V6Identity,
    pub revision: u64,
    pub content_witness: ContentWitness,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationship_family_ids: Vec<RelationshipTypeId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationship_type_ids: Vec<RelationshipTypeId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_kinds: Vec<V6Identity>,
    pub compatibility_version: V6Identity,
    pub provider_id: V6Identity,
    pub provenance: V6Provenance,
    pub recorded_at: V6Identity,
}

/// Exact source evidence which contributed to one observed Element.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedSourceFragment {
    pub repo_relative_path: V6Identity,
    pub language: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_start: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_end: Option<usize>,
    pub input_witness: ContentWitness,
}

/// Source-population facts recorded by the observation provider for policy
/// selection. An empty classification denotes ordinary production source.
#[allow(clippy::struct_excessive_bools)] // Categories are independent and may overlap.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedSourceScope {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub generated_code: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub third_party_code: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsupported_language: bool,
}

/// Observed semantic Element record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedElementRecord {
    pub schema_version: String,
    pub record_type: String,
    pub id: V6Identity,
    pub revision_id: V6Identity,
    pub element_kind: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_locator: Option<SemanticLocator>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_fragments: Vec<ObservedSourceFragment>,
    #[serde(default, skip_serializing_if = "ObservedSourceScope::is_empty")]
    pub source_scope: ObservedSourceScope,
    pub content_witness: ContentWitness,
    pub snapshot: SnapshotWitness,
    pub applicability: ApplicabilityContext,
    pub provenance: V6Provenance,
    pub recorded_at: V6Identity,
}

impl ObservedSourceScope {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.test && !self.generated_code && !self.third_party_code && !self.unsupported_language
    }
}

/// Observed typed semantic relationship record.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedRelationshipRecord {
    pub schema_version: String,
    pub record_type: String,
    pub id: V6Identity,
    pub revision_id: V6Identity,
    pub source_element_id: V6Identity,
    pub target_element_id: V6Identity,
    pub relationship_type_id: RelationshipTypeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_definition_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_definition_witness: Option<ContentWitness>,
    pub content_witness: ContentWitness,
    pub snapshot: SnapshotWitness,
    pub applicability: ApplicabilityContext,
    pub provenance: V6Provenance,
    pub recorded_at: V6Identity,
    /// Explicit provider-owned extension payload for an extensible type.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Value>,
}

/// Observation coverage state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    Complete,
    Partial,
    Indeterminate,
    NotObserved,
    NotApplicable,
}

/// Bounded claim about relationship observation completeness.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationCoverageRecord {
    pub schema_version: String,
    pub record_type: String,
    pub coverage_id: V6Identity,
    pub revision_id: V6Identity,
    pub revision: u64,
    pub content_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_type_id: Option<RelationshipTypeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_family_id: Option<RelationshipTypeId>,
    pub state: CoverageState,
    pub applicability: ApplicabilityContext,
    pub snapshot: SnapshotWitness,
    pub provider_id: V6Identity,
    pub analyzer_id: V6Identity,
    pub analyzer_version: V6Identity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationship_definition_revision_ids: Vec<V6Identity>,
    pub input_witnesses: Vec<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitations: Option<String>,
    pub provenance: V6Provenance,
    pub recorded_at: V6Identity,
}

/// A candidate observed counterpart retained in correspondence evidence.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CorrespondenceCandidate {
    pub observed_element_id: V6Identity,
    pub observed_state_witness: ContentWitness,
    pub disposition: CorrespondenceCandidateDisposition,
    pub confidence: f64,
    pub rationale: V6Identity,
}

/// Evidence-backed disposition of one retained correspondence candidate.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrespondenceCandidateDisposition {
    Compatible,
    Stale,
    Incompatible,
    Conflicting,
}

/// Supporting or cross-plane evidence that is not a primary counterpart.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CorrespondenceSupportingEvidence {
    pub observed_element_id: V6Identity,
    pub observed_state_witness: ContentWitness,
    pub semantic_plane: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_type_id: Option<RelationshipTypeId>,
    pub rationale: V6Identity,
}

/// How correspondence candidates were obtained.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrespondenceMechanism {
    Declared,
    ElementId,
    SemanticLocator,
    Selector,
    Migration,
    Analyzer,
}

/// Exact predecessor evidence retained by a correspondence replacement.
///
/// The predecessor is never rewritten. A replacement revision carries this
/// anchor so consumers can verify that the same planned assertion and stable
/// observed Element identity were reviewed against a refreshed observation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CorrespondenceSupersessionAnchor {
    pub predecessor_correspondence_id: V6Identity,
    pub predecessor_revision_id: V6Identity,
    pub predecessor_content_witness: ContentWitness,
    pub predecessor_selected_primary_element_id: V6Identity,
    pub predecessor_observed_state_witness: ContentWitness,
    pub predecessor_snapshot: SnapshotWitness,
}

/// One exact planned-to-observed correspondence revision.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CorrespondenceRevision {
    pub schema_version: String,
    pub record_type: String,
    pub correspondence_id: V6Identity,
    pub revision_id: V6Identity,
    pub revision: u64,
    pub content_witness: ContentWitness,
    pub planned_assertion_id: V6Identity,
    pub planned_assertion_revision_id: V6Identity,
    pub planned_assertion_witness: ContentWitness,
    pub semantic_plane: V6Identity,
    pub mechanism: CorrespondenceMechanism,
    /// Exact retained declaration, locator, selector, migration source, or analyzer expression.
    pub mechanism_evidence: V6Identity,
    pub candidates: Vec<CorrespondenceCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supporting_evidence: Vec<CorrespondenceSupportingEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_primary_element_id: Option<V6Identity>,
    pub ambiguous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub analyzer_versions: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationship_definition_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationship_definition_witnesses: Vec<ContentWitness>,
    pub input_witnesses: Vec<ContentWitness>,
    pub snapshot: SnapshotWitness,
    pub applicability: ApplicabilityContext,
    /// Optional append-only replacement link to an earlier revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<CorrespondenceSupersessionAnchor>,
    pub provenance: V6Provenance,
    pub recorded_at: V6Identity,
}

/// Normative Specification 6 reconciliation state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationState {
    Satisfied,
    Missing,
    Violated,
    Ambiguous,
    Indeterminate,
    Stale,
    NotApplicable,
    Superseded,
}

/// Local direct realization or aggregate architecture conformance.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationAspect {
    Local,
    Aggregate,
}

/// Auditable reconciliation result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationRecord {
    pub schema_version: String,
    pub record_type: String,
    pub reconciliation_id: V6Identity,
    pub revision_id: V6Identity,
    pub revision: u64,
    pub content_witness: ContentWitness,
    pub planned_assertion_revision_id: V6Identity,
    pub aspect: ReconciliationAspect,
    pub state: ReconciliationState,
    pub subcode: V6Identity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_correspondence_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_record_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationship_definition_revision_ids: Vec<V6Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_revision_ids: Vec<V6Identity>,
    pub input_witnesses: Vec<ContentWitness>,
    pub snapshot: SnapshotWitness,
    pub applicability: ApplicabilityContext,
    pub producer_version: V6Identity,
    pub evaluated_at: V6Identity,
    pub message: String,
}

/// Every strict v6 record defined by this foundation contract.
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum V6Record {
    PlannedAssertion(PlannedArchitectureAssertion),
    RelationshipType(RelationshipTypeDefinition),
    LensDefinition(LensDefinition),
    ObservedElement(ObservedElementRecord),
    ObservedRelationship(ObservedRelationshipRecord),
    ObservationCoverage(ObservationCoverageRecord),
    Correspondence(CorrespondenceRevision),
    Reconciliation(ReconciliationRecord),
}

#[derive(Deserialize)]
struct RecordEnvelope {
    schema_version: String,
    record_type: String,
}

impl<'de> Deserialize<'de> for V6Record {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let value = Value::deserialize(deserializer)?;
        let envelope: RecordEnvelope =
            serde_json::from_value(value.clone()).map_err(D::Error::custom)?;
        macro_rules! decode {
            ($variant:ident, $ty:ty) => {
                Self::$variant(serde_json::from_value::<$ty>(value).map_err(D::Error::custom)?)
            };
        }
        Ok(match envelope.record_type.as_str() {
            "planned_architecture_assertion" => {
                decode!(PlannedAssertion, PlannedArchitectureAssertion)
            }
            "relationship_type_definition" => {
                decode!(RelationshipType, RelationshipTypeDefinition)
            }
            "lens_definition" => decode!(LensDefinition, LensDefinition),
            "observed_element" => decode!(ObservedElement, ObservedElementRecord),
            "observed_relationship" => {
                decode!(ObservedRelationship, ObservedRelationshipRecord)
            }
            "observation_coverage" => {
                decode!(ObservationCoverage, ObservationCoverageRecord)
            }
            "correspondence_revision" => decode!(Correspondence, CorrespondenceRevision),
            "reconciliation" => decode!(Reconciliation, ReconciliationRecord),
            _ => {
                return Err(D::Error::custom(format!(
                    "unsupported v6 record type {:?} for schema {:?}",
                    envelope.record_type, envelope.schema_version
                )));
            }
        })
    }
}

impl Serialize for V6Record {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::PlannedAssertion(record) => record.serialize(serializer),
            Self::RelationshipType(record) => record.serialize(serializer),
            Self::LensDefinition(record) => record.serialize(serializer),
            Self::ObservedElement(record) => record.serialize(serializer),
            Self::ObservedRelationship(record) => record.serialize(serializer),
            Self::ObservationCoverage(record) => record.serialize(serializer),
            Self::Correspondence(record) => record.serialize(serializer),
            Self::Reconciliation(record) => record.serialize(serializer),
        }
    }
}

/// Stable machine-readable validation codes for v6 records.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V6ValidationCode {
    UnsupportedSchemaVersion,
    WrongRecordType,
    BlankRequiredField,
    InvalidRevision,
    InvalidContentWitness,
    InvalidLifecycleDecision,
    InvalidApplicability,
    InvalidSelector,
    InvalidRelationshipConstraint,
    InvalidPathConstraint,
    InvalidCardinality,
    InvalidCoverage,
    InvalidCorrespondence,
    InvalidReconciliation,
    DuplicateIdentity,
    RevisionGap,
    BrokenReference,
    ForeignAuthorityField,
    UnknownCoreRelationshipType,
    UnresolvedRelationshipType,
}

/// One deterministic field-level validation issue.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V6ValidationIssue {
    pub code: V6ValidationCode,
    pub record_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_id: Option<String>,
    pub field: String,
    pub message: String,
}

/// Deterministically ordered validation result.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V6ValidationResult {
    pub issues: Vec<V6ValidationIssue>,
}

impl V6ValidationResult {
    /// True when validation found any malformed or unresolved core condition.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.issues.is_empty()
    }

    fn error(
        &mut self,
        record: &V6Record,
        code: V6ValidationCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.issues.push(V6ValidationIssue {
            code,
            record_id: record.record_id().to_owned(),
            revision_id: record.revision_id().map(ToOwned::to_owned),
            field: field.into(),
            message: message.into(),
        });
    }

    fn sort(&mut self) {
        self.issues.sort_by(|left, right| {
            (
                &left.record_id,
                &left.revision_id,
                &left.field,
                left.code,
                &left.message,
            )
                .cmp(&(
                    &right.record_id,
                    &right.revision_id,
                    &right.field,
                    right.code,
                    &right.message,
                ))
        });
    }
}

impl V6Record {
    /// Stable logical record identity.
    #[must_use]
    pub fn record_id(&self) -> &str {
        match self {
            Self::PlannedAssertion(record) => record.assertion_id.as_str(),
            Self::RelationshipType(record) => record.relationship_type_id.as_str(),
            Self::LensDefinition(record) => record.lens_id.as_str(),
            Self::ObservedElement(record) => record.id.as_str(),
            Self::ObservedRelationship(record) => record.id.as_str(),
            Self::ObservationCoverage(record) => record.coverage_id.as_str(),
            Self::Correspondence(record) => record.correspondence_id.as_str(),
            Self::Reconciliation(record) => record.reconciliation_id.as_str(),
        }
    }

    /// Exact immutable revision identity when the record family is revisioned.
    #[must_use]
    pub fn revision_id(&self) -> Option<&str> {
        match self {
            Self::PlannedAssertion(record) => Some(record.id.as_str()),
            Self::RelationshipType(record) => Some(record.id.as_str()),
            Self::LensDefinition(record) => Some(record.id.as_str()),
            Self::ObservedElement(record) => Some(record.revision_id.as_str()),
            Self::ObservedRelationship(record) => Some(record.revision_id.as_str()),
            Self::ObservationCoverage(record) => Some(record.revision_id.as_str()),
            Self::Correspondence(record) => Some(record.revision_id.as_str()),
            Self::Reconciliation(record) => Some(record.revision_id.as_str()),
        }
    }

    /// Declared native schema.
    #[must_use]
    pub fn schema_version(&self) -> &str {
        match self {
            Self::PlannedAssertion(record) => &record.schema_version,
            Self::RelationshipType(record) => &record.schema_version,
            Self::LensDefinition(record) => &record.schema_version,
            Self::ObservedElement(record) => &record.schema_version,
            Self::ObservedRelationship(record) => &record.schema_version,
            Self::ObservationCoverage(record) => &record.schema_version,
            Self::Correspondence(record) => &record.schema_version,
            Self::Reconciliation(record) => &record.schema_version,
        }
    }

    /// Top-level content witness.
    #[must_use]
    pub const fn content_witness(&self) -> &ContentWitness {
        match self {
            Self::PlannedAssertion(record) => &record.content_witness,
            Self::RelationshipType(record) => &record.content_witness,
            Self::LensDefinition(record) => &record.content_witness,
            Self::ObservedElement(record) => &record.content_witness,
            Self::ObservedRelationship(record) => &record.content_witness,
            Self::ObservationCoverage(record) => &record.content_witness,
            Self::Correspondence(record) => &record.content_witness,
            Self::Reconciliation(record) => &record.content_witness,
        }
    }

    /// Validates record-local invariants and its deterministic content witness.
    #[must_use]
    pub fn validate(&self) -> V6ValidationResult {
        let mut result = V6ValidationResult::default();
        validate_version_and_type(&mut result, self);
        validate_witness(&mut result, self);
        match self {
            Self::PlannedAssertion(record) => validate_assertion(&mut result, self, record),
            Self::RelationshipType(record) => {
                validate_relationship_definition(&mut result, self, record);
            }
            Self::LensDefinition(record) => {
                validate_lens_definition(&mut result, self, record);
            }
            Self::ObservedElement(record) => {
                validate_observation_common(
                    &mut result,
                    self,
                    &record.snapshot,
                    &record.applicability,
                );
            }
            Self::ObservedRelationship(record) => {
                validate_observation_common(
                    &mut result,
                    self,
                    &record.snapshot,
                    &record.applicability,
                );
                validate_relationship_identity(
                    &mut result,
                    self,
                    "relationship_type_id",
                    &record.relationship_type_id,
                );
                if record.relationship_definition_revision_id.is_some()
                    != record.relationship_definition_witness.is_some()
                {
                    result.error(
                        self,
                        V6ValidationCode::InvalidRelationshipConstraint,
                        "relationship_definition_revision_id",
                        "definition revision and witness must be present together",
                    );
                }
                validate_extensions(&mut result, self, "extensions", &record.extensions);
            }
            Self::ObservationCoverage(record) => {
                validate_coverage(&mut result, self, record);
            }
            Self::Correspondence(record) => {
                validate_correspondence(&mut result, self, record);
            }
            Self::Reconciliation(record) => {
                validate_reconciliation(&mut result, self, record);
            }
        }
        result.sort();
        result
    }
}

fn validate_version_and_type(result: &mut V6ValidationResult, record: &V6Record) {
    let (expected_schema, actual_type, expected_type) = match record {
        V6Record::PlannedAssertion(value) => (
            V6_PLANNED_ASSERTION_SCHEMA_VERSION,
            value.record_type.as_str(),
            "planned_architecture_assertion",
        ),
        V6Record::RelationshipType(value) => (
            V6_RELATIONSHIP_REGISTRY_SCHEMA_VERSION,
            value.record_type.as_str(),
            "relationship_type_definition",
        ),
        V6Record::LensDefinition(value) => (
            V6_LENS_REGISTRY_SCHEMA_VERSION,
            value.record_type.as_str(),
            "lens_definition",
        ),
        V6Record::ObservedElement(value) => (
            V6_SEMANTIC_GRAPH_SCHEMA_VERSION,
            value.record_type.as_str(),
            "observed_element",
        ),
        V6Record::ObservedRelationship(value) => (
            V6_SEMANTIC_GRAPH_SCHEMA_VERSION,
            value.record_type.as_str(),
            "observed_relationship",
        ),
        V6Record::ObservationCoverage(value) => (
            V6_OBSERVATION_COVERAGE_SCHEMA_VERSION,
            value.record_type.as_str(),
            "observation_coverage",
        ),
        V6Record::Correspondence(value) => (
            V6_CORRESPONDENCE_SCHEMA_VERSION,
            value.record_type.as_str(),
            "correspondence_revision",
        ),
        V6Record::Reconciliation(value) => (
            V6_RECONCILIATION_SCHEMA_VERSION,
            value.record_type.as_str(),
            "reconciliation",
        ),
    };
    if record.schema_version() != expected_schema {
        result.error(
            record,
            V6ValidationCode::UnsupportedSchemaVersion,
            "schema_version",
            format!("must be {expected_schema:?}"),
        );
    }
    if actual_type != expected_type {
        result.error(
            record,
            V6ValidationCode::WrongRecordType,
            "record_type",
            format!("must be {expected_type:?}"),
        );
    }
}

fn validate_witness(result: &mut V6ValidationResult, record: &V6Record) {
    match compute_v6_content_witness(record) {
        Ok(expected) if &expected == record.content_witness() => {}
        Ok(expected) => result.error(
            record,
            V6ValidationCode::InvalidContentWitness,
            "content_witness",
            format!("does not match canonical content; expected {expected}"),
        ),
        Err(error) => result.error(
            record,
            V6ValidationCode::InvalidContentWitness,
            "content_witness",
            error.to_string(),
        ),
    }
}

#[allow(clippy::too_many_lines)]
fn validate_assertion(
    result: &mut V6ValidationResult,
    whole: &V6Record,
    record: &PlannedArchitectureAssertion,
) {
    validate_positive_revision(result, whole, record.revision);
    if record.project_id != record.applicability.project_id {
        result.error(
            whole,
            V6ValidationCode::InvalidApplicability,
            "applicability.project_id",
            "must equal the assertion project_id",
        );
    }
    validate_applicability(result, whole, &record.applicability);
    if matches!(record.lifecycle, AssertionLifecycle::Accepted)
        && record.rationale.trim().is_empty()
    {
        result.error(
            whole,
            V6ValidationCode::BlankRequiredField,
            "rationale",
            "accepted assertions require rationale",
        );
    }
    let decision_required = matches!(
        record.lifecycle,
        AssertionLifecycle::Accepted
            | AssertionLifecycle::Withdrawn
            | AssertionLifecycle::NotApplicable
            | AssertionLifecycle::Superseded
    );
    if decision_required != record.lifecycle_decision.is_some() {
        result.error(
            whole,
            V6ValidationCode::InvalidLifecycleDecision,
            "lifecycle_decision",
            "accepted and terminal lifecycle states require exactly one explicit decision",
        );
    }
    if let Some(decision) = &record.lifecycle_decision {
        let kind_matches_lifecycle = matches!(
            (record.lifecycle, decision.kind),
            (
                AssertionLifecycle::Accepted,
                AssertionLifecycleDecisionKind::Acceptance
            ) | (
                AssertionLifecycle::Withdrawn,
                AssertionLifecycleDecisionKind::Withdrawal
                    | AssertionLifecycleDecisionKind::Replacement
            ) | (
                AssertionLifecycle::NotApplicable,
                AssertionLifecycleDecisionKind::NotApplicable
            ) | (
                AssertionLifecycle::Superseded,
                AssertionLifecycleDecisionKind::Supersession
            )
        );
        if !kind_matches_lifecycle {
            result.error(
                whole,
                V6ValidationCode::InvalidLifecycleDecision,
                "lifecycle_decision.kind",
                "decision kind must match the retained lifecycle",
            );
        }
        let needs_replacement = matches!(
            decision.kind,
            AssertionLifecycleDecisionKind::Replacement
                | AssertionLifecycleDecisionKind::Supersession
        );
        if needs_replacement != decision.replacement_assertion_id.is_some() {
            result.error(
                whole,
                V6ValidationCode::InvalidLifecycleDecision,
                "lifecycle_decision.replacement_assertion_id",
                "replacement identity is required only for replacement or supersession",
            );
        }
    }
    let mut bead_ids = BTreeSet::new();
    for (index, work_ref) in record.realization_work_refs.iter().enumerate() {
        let native_id = work_ref.bead_ref.as_external().native_id().as_str();
        if !bead_ids.insert(native_id) {
            result.error(
                whole,
                V6ValidationCode::DuplicateIdentity,
                format!("realization_work_refs[{index}].bead_ref"),
                "duplicate Bead reference",
            );
        }
    }
    match &record.target {
        PlannedAssertionTarget::Node { .. } => {}
        PlannedAssertionTarget::Relationship {
            source,
            target,
            relationship_type_id,
            relationship_family_id,
            match_semantics,
            ..
        } => {
            validate_endpoint(result, whole, "target.source", source);
            validate_endpoint(result, whole, "target.target", target);
            validate_exclusive_relationship_selector(
                result,
                whole,
                "target",
                relationship_type_id.as_ref(),
                relationship_family_id.as_ref(),
            );
            validate_match(result, whole, match_semantics);
        }
        PlannedAssertionTarget::Placement {
            ancestor,
            descendant,
            match_semantics,
            composition_type_ids,
            composition_family_id,
            allowed_intermediate_kinds,
            prohibited_intermediate_kinds,
        } => {
            validate_endpoint(result, whole, "target.ancestor", ancestor);
            validate_endpoint(result, whole, "target.descendant", descendant);
            if composition_type_ids.is_empty() == composition_family_id.is_none() {
                result.error(
                    whole,
                    V6ValidationCode::InvalidRelationshipConstraint,
                    "target.composition_type_ids",
                    "specify either composition type IDs or one composition family",
                );
            }
            if *match_semantics == PlacementMatch::Direct
                && (!allowed_intermediate_kinds.is_empty()
                    || !prohibited_intermediate_kinds.is_empty())
            {
                result.error(
                    whole,
                    V6ValidationCode::InvalidPathConstraint,
                    "target.allowed_intermediate_kinds",
                    "direct placement cannot constrain intermediate kinds",
                );
            }
            validate_disjoint(
                result,
                whole,
                "target.allowed_intermediate_kinds",
                allowed_intermediate_kinds,
                prohibited_intermediate_kinds,
            );
        }
        PlannedAssertionTarget::Cardinality {
            subject,
            relationship_type_id,
            relationship_family_id,
            minimum,
            maximum,
            membership,
            ..
        } => {
            validate_endpoint(result, whole, "target.subject", subject);
            validate_exclusive_relationship_selector(
                result,
                whole,
                "target",
                relationship_type_id.as_ref(),
                relationship_family_id.as_ref(),
            );
            if let CardinalityMaximum::Bounded(maximum) = maximum
                && minimum > maximum
            {
                result.error(
                    whole,
                    V6ValidationCode::InvalidCardinality,
                    "target.maximum",
                    "must be greater than or equal to minimum",
                );
            }
            if *minimum == 0
                && matches!(maximum, CardinalityMaximum::Unbounded(_))
                && *membership == MembershipMode::Open
            {
                result.error(
                    whole,
                    V6ValidationCode::InvalidCardinality,
                    "target",
                    "vacuous open cardinality assertions are not persisted",
                );
            }
        }
    }
}

fn validate_endpoint(
    result: &mut V6ValidationResult,
    record: &V6Record,
    field: &str,
    endpoint: &AssertionEndpoint,
) {
    if let AssertionEndpoint::Selector(SelectorEndpoint { selector }) = endpoint
        && selector.is_empty()
    {
        result.error(
            record,
            V6ValidationCode::InvalidSelector,
            field,
            "selector must constrain at least one dimension",
        );
    }
}

fn validate_exclusive_relationship_selector(
    result: &mut V6ValidationResult,
    record: &V6Record,
    field: &str,
    relationship_type_id: Option<&RelationshipTypeId>,
    relationship_family_id: Option<&RelationshipTypeId>,
) {
    if relationship_type_id.is_some() == relationship_family_id.is_some() {
        result.error(
            record,
            V6ValidationCode::InvalidRelationshipConstraint,
            field,
            "specify exactly one relationship type or family",
        );
    }
    if let Some(value) = relationship_type_id {
        validate_relationship_identity(result, record, field, value);
    }
}

fn validate_match(
    result: &mut V6ValidationResult,
    record: &V6Record,
    match_semantics: &RelationshipMatch,
) {
    if let RelationshipMatch::Path {
        minimum_hops,
        maximum_hops,
        allowed_intermediate_kinds,
        prohibited_intermediate_kinds,
        ..
    } = match_semantics
    {
        if *minimum_hops == 0 || maximum_hops.is_some_and(|maximum| maximum < *minimum_hops) {
            result.error(
                record,
                V6ValidationCode::InvalidPathConstraint,
                "target.match",
                "path hops require minimum >= 1 and maximum >= minimum",
            );
        }
        validate_disjoint(
            result,
            record,
            "target.match.allowed_intermediate_kinds",
            allowed_intermediate_kinds,
            prohibited_intermediate_kinds,
        );
    }
}

fn validate_disjoint(
    result: &mut V6ValidationResult,
    record: &V6Record,
    field: &str,
    left: &[V6Identity],
    right: &[V6Identity],
) {
    let right = right.iter().collect::<BTreeSet<_>>();
    if left.iter().any(|value| right.contains(value)) {
        result.error(
            record,
            V6ValidationCode::InvalidPathConstraint,
            field,
            "allowed and prohibited kinds must be disjoint",
        );
    }
}

fn validate_relationship_definition(
    result: &mut V6ValidationResult,
    whole: &V6Record,
    record: &RelationshipTypeDefinition,
) {
    validate_positive_revision(result, whole, record.revision);
    validate_relationship_identity(
        result,
        whole,
        "relationship_type_id",
        &record.relationship_type_id,
    );
    if record.valid_source_kinds.is_empty()
        || record.valid_target_kinds.is_empty()
        || record.applicability_rules.is_empty()
        || record.observation_authorities.is_empty()
        || record.provenance_requirements.is_empty()
    {
        result.error(
            whole,
            V6ValidationCode::BlankRequiredField,
            "relationship_type_definition",
            "source/target kinds, applicability, authority, and provenance are required",
        );
    }
}

fn validate_lens_definition(
    result: &mut V6ValidationResult,
    whole: &V6Record,
    record: &LensDefinition,
) {
    validate_positive_revision(result, whole, record.revision);
    if record.relationship_family_ids.is_empty() && record.relationship_type_ids.is_empty() {
        result.error(
            whole,
            V6ValidationCode::BlankRequiredField,
            "lens_definition",
            "at least one relationship family or type is required",
        );
    }
    for relationship_type_id in record
        .relationship_family_ids
        .iter()
        .chain(record.relationship_type_ids.iter())
    {
        validate_relationship_identity(
            result,
            whole,
            "relationship_type_ids",
            relationship_type_id,
        );
    }
}

fn validate_observation_common(
    result: &mut V6ValidationResult,
    record: &V6Record,
    snapshot: &SnapshotWitness,
    applicability: &ApplicabilityContext,
) {
    validate_snapshot(result, record, snapshot);
    validate_applicability(result, record, applicability);
    if applicability.semantic_plane.is_none() {
        result.error(
            record,
            V6ValidationCode::InvalidApplicability,
            "applicability.semantic_plane",
            "observations require a semantic plane",
        );
    }
}

fn validate_coverage(
    result: &mut V6ValidationResult,
    whole: &V6Record,
    record: &ObservationCoverageRecord,
) {
    validate_positive_revision(result, whole, record.revision);
    validate_exclusive_relationship_selector(
        result,
        whole,
        "coverage_subject",
        record.relationship_type_id.as_ref(),
        record.relationship_family_id.as_ref(),
    );
    validate_observation_common(result, whole, &record.snapshot, &record.applicability);
    if record.applicability.scope_element_ids.is_empty()
        && record.applicability.scope_path_patterns.is_empty()
    {
        result.error(
            whole,
            V6ValidationCode::InvalidCoverage,
            "applicability",
            "coverage requires an explicitly bounded scope",
        );
    }
    if record.input_witnesses.is_empty() {
        result.error(
            whole,
            V6ValidationCode::InvalidCoverage,
            "input_witnesses",
            "coverage requires witnessed analyzer inputs",
        );
    }
    if matches!(
        record.state,
        CoverageState::Partial | CoverageState::Indeterminate | CoverageState::NotObserved
    ) && record
        .limitations
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        result.error(
            whole,
            V6ValidationCode::InvalidCoverage,
            "limitations",
            "non-complete coverage requires an explicit limitation",
        );
    }
}

fn validate_correspondence(
    result: &mut V6ValidationResult,
    whole: &V6Record,
    record: &CorrespondenceRevision,
) {
    validate_positive_revision(result, whole, record.revision);
    validate_observation_common(result, whole, &record.snapshot, &record.applicability);
    if record.input_witnesses.is_empty() {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "input_witnesses",
            "correspondence requires witnessed inputs even when no candidates were found",
        );
    }
    if record.analyzer_versions.is_empty() {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "analyzer_versions",
            "correspondence requires at least one exact analyzer version",
        );
    }
    if record.relationship_definition_revision_ids.len()
        != record.relationship_definition_witnesses.len()
    {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "relationship_definition_witnesses",
            "relationship definition revisions and witnesses must be paired",
        );
    }
    if record.applicability.semantic_plane.as_ref() != Some(&record.semantic_plane) {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "semantic_plane",
            "must equal applicability.semantic_plane",
        );
    }
    if let Some(anchor) = &record.supersedes {
        if anchor.predecessor_correspondence_id == record.correspondence_id
            && anchor.predecessor_revision_id == record.revision_id
        {
            result.error(
                whole,
                V6ValidationCode::InvalidCorrespondence,
                "supersedes",
                "a correspondence revision cannot supersede itself",
            );
        }
        if record.selected_primary_element_id.as_ref()
            != Some(&anchor.predecessor_selected_primary_element_id)
        {
            result.error(
                whole,
                V6ValidationCode::InvalidCorrespondence,
                "supersedes.predecessor_selected_primary_element_id",
                "replacement must preserve the predecessor stable observed Element identity",
            );
        }
    }
    validate_correspondence_candidates(result, whole, record);
}

fn validate_correspondence_candidates(
    result: &mut V6ValidationResult,
    whole: &V6Record,
    record: &CorrespondenceRevision,
) {
    let mut candidate_ids = BTreeSet::new();
    if record.candidates.windows(2).any(|pair| {
        (
            &pair[0].observed_element_id,
            &pair[0].observed_state_witness,
        ) > (
            &pair[1].observed_element_id,
            &pair[1].observed_state_witness,
        )
    }) {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "candidates",
            "candidates must use canonical observed identity and witness order",
        );
    }
    for (index, candidate) in record.candidates.iter().enumerate() {
        if !candidate_ids.insert(candidate.observed_element_id.as_str()) {
            result.error(
                whole,
                V6ValidationCode::InvalidCorrespondence,
                format!("candidates[{index}].observed_element_id"),
                "candidate observed Element identities must be unique",
            );
        }
        if !valid_confidence(candidate.confidence) {
            result.error(
                whole,
                V6ValidationCode::InvalidCorrespondence,
                format!("candidates[{index}].confidence"),
                "must be finite and in [0, 1]",
            );
        }
    }
    if record
        .confidence
        .is_some_and(|value| !valid_confidence(value))
    {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "confidence",
            "must be finite and in [0, 1]",
        );
    }
    if let Some(selected) = &record.selected_primary_element_id
        && !record.candidates.iter().any(|candidate| {
            &candidate.observed_element_id == selected
                && candidate.disposition == CorrespondenceCandidateDisposition::Compatible
        })
    {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "selected_primary_element_id",
            "must identify a retained compatible candidate",
        );
    }
    if record.ambiguous && record.selected_primary_element_id.is_some() {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "selected_primary_element_id",
            "ambiguous correspondence cannot select a primary counterpart",
        );
    }
    let compatible_count = record
        .candidates
        .iter()
        .filter(|candidate| candidate.disposition == CorrespondenceCandidateDisposition::Compatible)
        .count();
    let has_conflict = record
        .candidates
        .iter()
        .any(|candidate| candidate.disposition == CorrespondenceCandidateDisposition::Conflicting);
    if (compatible_count > 1 || has_conflict) && !record.ambiguous {
        result.error(
            whole,
            V6ValidationCode::InvalidCorrespondence,
            "ambiguous",
            "multiple compatible or conflicting candidates require explicit ambiguity",
        );
    }
}

const fn valid_confidence(value: f64) -> bool {
    value.is_finite() && value >= 0.0 && value <= 1.0
}

fn validate_reconciliation(
    result: &mut V6ValidationResult,
    whole: &V6Record,
    record: &ReconciliationRecord,
) {
    validate_positive_revision(result, whole, record.revision);
    validate_observation_common(result, whole, &record.snapshot, &record.applicability);
    if record.input_witnesses.is_empty() {
        result.error(
            whole,
            V6ValidationCode::InvalidReconciliation,
            "input_witnesses",
            "reconciliation requires exact input witnesses",
        );
    }
    if record.message.trim().is_empty() {
        result.error(
            whole,
            V6ValidationCode::BlankRequiredField,
            "message",
            "is required",
        );
    }
    if matches!(record.state, ReconciliationState::Missing)
        && record.coverage_revision_ids.is_empty()
    {
        result.error(
            whole,
            V6ValidationCode::InvalidReconciliation,
            "coverage_revision_ids",
            "missing requires sufficient coverage evidence",
        );
    }
}

fn validate_positive_revision(result: &mut V6ValidationResult, record: &V6Record, revision: u64) {
    if revision == 0 {
        result.error(
            record,
            V6ValidationCode::InvalidRevision,
            "revision",
            "must be greater than zero",
        );
    }
}

fn validate_snapshot(
    result: &mut V6ValidationResult,
    record: &V6Record,
    snapshot: &SnapshotWitness,
) {
    if snapshot.input_witnesses.is_empty() {
        result.error(
            record,
            V6ValidationCode::InvalidContentWitness,
            "snapshot.input_witnesses",
            "snapshot requires at least one input witness",
        );
    }
}

fn validate_applicability(
    result: &mut V6ValidationResult,
    record: &V6Record,
    applicability: &ApplicabilityContext,
) {
    if let Some(interval) = &applicability.runtime_interval
        && interval
            .end
            .as_ref()
            .is_some_and(|end| end < &interval.start)
    {
        result.error(
            record,
            V6ValidationCode::InvalidApplicability,
            "applicability.runtime_interval.end",
            "must not precede start",
        );
    }
    validate_extensions(
        result,
        record,
        "applicability.extensions",
        &applicability.extensions,
    );
}

fn validate_relationship_identity(
    result: &mut V6ValidationResult,
    record: &V6Record,
    field: &str,
    relationship_type_id: &RelationshipTypeId,
) {
    if relationship_type_id.is_core()
        && !CORE_RELATIONSHIP_TYPES.contains(&relationship_type_id.as_str())
    {
        result.error(
            record,
            V6ValidationCode::UnknownCoreRelationshipType,
            field,
            format!(
                "unrecognized reserved core relationship {:?}",
                relationship_type_id.as_str()
            ),
        );
    }
}

fn validate_extensions(
    result: &mut V6ValidationResult,
    record: &V6Record,
    field: &str,
    extensions: &BTreeMap<String, Value>,
) {
    const FOREIGN_FIELDS: &[&str] = &[
        "goal_id",
        "goal_status",
        "goal_evidence",
        "fulfillment",
        "fulfilled",
        "bead_status",
        "bead_priority",
        "bead_dependencies",
        "bead_readiness",
        "execution_id",
        "scheduler",
    ];
    for (key, value) in extensions {
        if RelationshipTypeId::new(key.clone()).is_err() {
            result.error(
                record,
                V6ValidationCode::InvalidApplicability,
                format!("{field}.{key}"),
                "extension keys must be namespaced",
            );
        }
        visit_extension_value(
            result,
            record,
            &format!("{field}.{key}"),
            value,
            FOREIGN_FIELDS,
        );
    }
}

fn visit_extension_value(
    result: &mut V6ValidationResult,
    record: &V6Record,
    field: &str,
    value: &Value,
    forbidden: &[&str],
) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                let nested = format!("{field}.{key}");
                if forbidden.contains(&key.as_str()) {
                    result.error(
                        record,
                        V6ValidationCode::ForeignAuthorityField,
                        &nested,
                        "foreign Goal, Bead lifecycle, or execution authority is forbidden",
                    );
                }
                visit_extension_value(result, record, &nested, value, forbidden);
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                visit_extension_value(
                    result,
                    record,
                    &format!("{field}[{index}]"),
                    value,
                    forbidden,
                );
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Computes the canonical top-level record witness.
///
/// Canonical input is the lexicographically keyed JSON object with the
/// top-level `content_witness` field omitted, prefixed by a domain separator.
///
/// # Errors
///
/// Returns a JSON serialization error if the typed record cannot be encoded.
pub fn compute_v6_content_witness(record: &V6Record) -> Result<ContentWitness, serde_json::Error> {
    let mut value = serde_json::to_value(record)?;
    if let Value::Object(object) = &mut value {
        object.remove("content_witness");
    }
    let canonical = serde_json::to_vec(&value)?;
    let mut digest = Sha256::new();
    digest.update(b"elements.specification-v6.content-witness/1\0");
    digest.update(canonical);
    let encoded = format!("sha256:{:x}", digest.finalize());
    // The formatter above is structurally guaranteed to satisfy the constructor.
    Ok(ContentWitness(encoded))
}

/// Structured decode error independent from human-readable serde wording.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V6DecodeError {
    pub code: V6DecodeErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<V6ValidationIssue>,
}

/// Stable categories for malformed v6 input.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V6DecodeErrorCode {
    MalformedJson,
    MalformedCoreRecord,
    UnsupportedSchemaVersion,
    UnsupportedRecordType,
    ValidationFailed,
}

impl fmt::Display for V6DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for V6DecodeError {}

/// Strictly decodes and validates one v6 JSON record.
///
/// # Errors
///
/// Returns a stable structured error for syntax, discriminator, schema, shape,
/// or invariant failures.
pub fn decode_v6_record(input: &str) -> Result<V6Record, V6DecodeError> {
    let value: Value = serde_json::from_str(input).map_err(|error| V6DecodeError {
        code: V6DecodeErrorCode::MalformedJson,
        message: error.to_string(),
        record_type: None,
        schema_version: None,
        issues: Vec::new(),
    })?;
    decode_v6_value(value)
}

/// Strictly decodes and validates one already-parsed v6 JSON value.
///
/// This preserves the same discriminator, schema, shape, and invariant checks
/// as [`decode_v6_record`] while avoiding a serialize-and-parse round trip for
/// JSONL readers that must inspect the envelope before decoding it.
///
/// # Errors
///
/// Returns a stable structured error for discriminator, schema, shape, or
/// invariant failures.
pub fn decode_v6_value(value: Value) -> Result<V6Record, V6DecodeError> {
    let envelope: RecordEnvelope =
        serde_json::from_value(value.clone()).map_err(|error| V6DecodeError {
            code: V6DecodeErrorCode::MalformedCoreRecord,
            message: error.to_string(),
            record_type: None,
            schema_version: None,
            issues: Vec::new(),
        })?;
    let expected =
        expected_schema_for_type(&envelope.record_type).ok_or_else(|| V6DecodeError {
            code: V6DecodeErrorCode::UnsupportedRecordType,
            message: format!("unsupported v6 record type {:?}", envelope.record_type),
            record_type: Some(envelope.record_type.clone()),
            schema_version: Some(envelope.schema_version.clone()),
            issues: Vec::new(),
        })?;
    if envelope.schema_version != expected {
        return Err(V6DecodeError {
            code: V6DecodeErrorCode::UnsupportedSchemaVersion,
            message: format!(
                "record type {:?} requires schema {expected:?}",
                envelope.record_type
            ),
            record_type: Some(envelope.record_type),
            schema_version: Some(envelope.schema_version),
            issues: Vec::new(),
        });
    }
    let record: V6Record = serde_json::from_value(value).map_err(|error| V6DecodeError {
        code: V6DecodeErrorCode::MalformedCoreRecord,
        message: error.to_string(),
        record_type: Some(envelope.record_type.clone()),
        schema_version: Some(envelope.schema_version.clone()),
        issues: Vec::new(),
    })?;
    let validation = record.validate();
    if validation.has_errors() {
        return Err(V6DecodeError {
            code: V6DecodeErrorCode::ValidationFailed,
            message: "v6 record failed invariant validation".into(),
            record_type: Some(envelope.record_type),
            schema_version: Some(envelope.schema_version),
            issues: validation.issues,
        });
    }
    Ok(record)
}

fn expected_schema_for_type(record_type: &str) -> Option<&'static str> {
    match record_type {
        "planned_architecture_assertion" => Some(V6_PLANNED_ASSERTION_SCHEMA_VERSION),
        "relationship_type_definition" => Some(V6_RELATIONSHIP_REGISTRY_SCHEMA_VERSION),
        "lens_definition" => Some(V6_LENS_REGISTRY_SCHEMA_VERSION),
        "observed_element" | "observed_relationship" => Some(V6_SEMANTIC_GRAPH_SCHEMA_VERSION),
        "observation_coverage" => Some(V6_OBSERVATION_COVERAGE_SCHEMA_VERSION),
        "correspondence_revision" => Some(V6_CORRESPONDENCE_SCHEMA_VERSION),
        "reconciliation" => Some(V6_RECONCILIATION_SCHEMA_VERSION),
        _ => None,
    }
}

/// Resolution of an extensible relationship identity against one registry view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RelationshipTypeResolution<'a> {
    /// Exact matching retained definition.
    Known(&'a RelationshipTypeDefinition),
    /// Syntactically valid extension type with no active definition.
    UnresolvedExtension,
    /// Invalid claim in the reserved Elements core namespace.
    UnknownCore,
}

/// Resolves a type without suffix guessing or provider-order fallbacks.
#[must_use]
pub fn resolve_relationship_type<'a>(
    relationship_type_id: &RelationshipTypeId,
    definitions: &'a [RelationshipTypeDefinition],
) -> RelationshipTypeResolution<'a> {
    if let Some(definition) = definitions
        .iter()
        .find(|definition| &definition.relationship_type_id == relationship_type_id)
    {
        RelationshipTypeResolution::Known(definition)
    } else if relationship_type_id.is_core() {
        RelationshipTypeResolution::UnknownCore
    } else {
        RelationshipTypeResolution::UnresolvedExtension
    }
}

/// Validates a complete mixed v6 record stream, including retained revision and
/// exact-reference invariants.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn validate_v6_records<'a>(
    records: impl IntoIterator<Item = &'a V6Record>,
) -> V6ValidationResult {
    let records = records.into_iter().collect::<Vec<_>>();
    let mut result = V6ValidationResult::default();
    let mut revision_ids = BTreeSet::new();
    let mut histories: BTreeMap<(String, &'static str), Vec<(u64, &V6Record)>> = BTreeMap::new();
    let mut assertion_revision_ids = BTreeSet::new();
    let mut relationship_definition_revisions = BTreeMap::new();
    let mut coverage_revision_ids = BTreeSet::new();
    let mut correspondence_revision_ids = BTreeSet::new();

    for record in &records {
        result.issues.extend(record.validate().issues);
        if let Some(revision_id) = record.revision_id()
            && !revision_ids.insert(revision_id)
        {
            result.error(
                record,
                V6ValidationCode::DuplicateIdentity,
                "revision_id",
                "exact revision identity duplicates another v6 record",
            );
        }
        match record {
            V6Record::PlannedAssertion(value) => {
                histories
                    .entry((value.assertion_id.to_string(), "assertion"))
                    .or_default()
                    .push((value.revision, record));
                assertion_revision_ids.insert(value.id.as_str());
            }
            V6Record::RelationshipType(value) => {
                histories
                    .entry((value.relationship_type_id.to_string(), "relationship_type"))
                    .or_default()
                    .push((value.revision, record));
                relationship_definition_revisions.insert(
                    value.id.as_str(),
                    (
                        value.relationship_type_id.as_str(),
                        value.content_witness.as_str(),
                    ),
                );
            }
            V6Record::LensDefinition(value) => {
                histories
                    .entry((value.lens_id.to_string(), "lens_definition"))
                    .or_default()
                    .push((value.revision, record));
            }
            V6Record::ObservationCoverage(value) => {
                histories
                    .entry((value.coverage_id.to_string(), "coverage"))
                    .or_default()
                    .push((value.revision, record));
                coverage_revision_ids.insert(value.revision_id.as_str());
            }
            V6Record::Correspondence(value) => {
                histories
                    .entry((value.correspondence_id.to_string(), "correspondence"))
                    .or_default()
                    .push((value.revision, record));
                correspondence_revision_ids.insert(value.revision_id.as_str());
            }
            V6Record::Reconciliation(value) => {
                histories
                    .entry((value.reconciliation_id.to_string(), "reconciliation"))
                    .or_default()
                    .push((value.revision, record));
            }
            V6Record::ObservedElement(_) | V6Record::ObservedRelationship(_) => {}
        }
    }

    for history in histories.values_mut() {
        history.sort_by_key(|(revision, _)| *revision);
        for (expected, (revision, record)) in (1_u64..).zip(history.iter()) {
            if *revision != expected {
                result.error(
                    record,
                    V6ValidationCode::RevisionGap,
                    "revision",
                    format!("expected contiguous revision {expected}"),
                );
            }
        }
    }

    for record in &records {
        match record {
            V6Record::ObservedRelationship(value) => {
                if let Some(revision_id) = &value.relationship_definition_revision_id {
                    let resolved = relationship_definition_revisions
                        .get(revision_id.as_str())
                        .is_some_and(|(relationship_type_id, witness)| {
                            *relationship_type_id == value.relationship_type_id.as_str()
                                && value
                                    .relationship_definition_witness
                                    .as_ref()
                                    .is_some_and(|value| value.as_str() == *witness)
                        });
                    if !resolved {
                        result.error(
                            record,
                            V6ValidationCode::BrokenReference,
                            "relationship_definition_revision_id",
                            "does not resolve to the exact typed definition and witness",
                        );
                    }
                }
            }
            V6Record::ObservationCoverage(value) => {
                for revision_id in &value.relationship_definition_revision_ids {
                    let resolved = relationship_definition_revisions
                        .get(revision_id.as_str())
                        .is_some_and(|(relationship_type_id, _)| {
                            value
                                .relationship_type_id
                                .as_ref()
                                .is_none_or(|value| value.as_str() == *relationship_type_id)
                        });
                    if !resolved {
                        result.error(
                            record,
                            V6ValidationCode::BrokenReference,
                            "relationship_definition_revision_ids",
                            "contains an unknown or differently typed definition revision",
                        );
                    }
                }
            }
            V6Record::Correspondence(value) => {
                if !assertion_revision_ids.contains(value.planned_assertion_revision_id.as_str()) {
                    result.error(
                        record,
                        V6ValidationCode::BrokenReference,
                        "planned_assertion_revision_id",
                        "does not resolve to an exact assertion revision",
                    );
                }
            }
            V6Record::Reconciliation(value) => {
                if !assertion_revision_ids.contains(value.planned_assertion_revision_id.as_str()) {
                    result.error(
                        record,
                        V6ValidationCode::BrokenReference,
                        "planned_assertion_revision_id",
                        "does not resolve to an exact assertion revision",
                    );
                }
                for correspondence in &value.endpoint_correspondence_revision_ids {
                    if !correspondence_revision_ids.contains(correspondence.as_str()) {
                        result.error(
                            record,
                            V6ValidationCode::BrokenReference,
                            "endpoint_correspondence_revision_ids",
                            "contains an unknown exact correspondence revision",
                        );
                    }
                }
                for coverage in &value.coverage_revision_ids {
                    if !coverage_revision_ids.contains(coverage.as_str()) {
                        result.error(
                            record,
                            V6ValidationCode::BrokenReference,
                            "coverage_revision_ids",
                            "contains an unknown exact coverage revision",
                        );
                    }
                }
            }
            V6Record::PlannedAssertion(_)
            | V6Record::RelationshipType(_)
            | V6Record::LensDefinition(_)
            | V6Record::ObservedElement(_) => {}
        }
    }
    result.sort();
    result
}

/// Returns the retained correspondence revision heads.
///
/// Correspondence history is append-only. A replacement explicitly names its
/// predecessor, while older streams may only provide contiguous revisions for
/// one stable correspondence identity. In both cases, active consumers must
/// evaluate the latest non-superseded revision for each correspondence rather
/// than treating every retained historical revision as current evidence.
#[must_use]
pub fn current_correspondence_revision_ids(records: &[V6Record]) -> BTreeSet<String> {
    let superseded = records
        .iter()
        .filter_map(|record| match record {
            V6Record::Correspondence(value) => value
                .supersedes
                .as_ref()
                .map(|anchor| anchor.predecessor_revision_id.to_string()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut heads = BTreeMap::<String, &CorrespondenceRevision>::new();
    for value in records.iter().filter_map(|record| match record {
        V6Record::Correspondence(value) => Some(value),
        _ => None,
    }) {
        if superseded.contains(value.revision_id.as_str()) {
            continue;
        }
        heads
            .entry(value.correspondence_id.to_string())
            .and_modify(|head| {
                if (
                    value.revision,
                    value.recorded_at.as_str(),
                    value.revision_id.as_str(),
                    value.content_witness.as_str(),
                ) > (
                    head.revision,
                    head.recorded_at.as_str(),
                    head.revision_id.as_str(),
                    head.content_witness.as_str(),
                ) {
                    *head = value;
                }
            })
            .or_insert(value);
    }
    heads
        .into_values()
        .map(|value| value.revision_id.to_string())
        .collect()
}

/// Machine-readable public manifest for schema and capability discovery.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V6SchemaManifest {
    pub system_spec_version: &'static str,
    pub capability_schema_version: &'static str,
    pub record_schema_versions: BTreeMap<&'static str, &'static str>,
    pub assertion_target_kinds: Vec<&'static str>,
    pub coverage_states: Vec<&'static str>,
    pub reconciliation_states: Vec<&'static str>,
    pub core_relationship_types: Vec<&'static str>,
    pub retained_compatibility_versions: Vec<&'static str>,
}

/// Returns the deterministic v6 schema manifest.
#[must_use]
pub fn v6_schema_manifest() -> V6SchemaManifest {
    V6SchemaManifest {
        system_spec_version: V6_SYSTEM_SPEC_VERSION,
        capability_schema_version: V6_CAPABILITIES_SCHEMA_VERSION,
        record_schema_versions: BTreeMap::from([
            (
                "observation_coverage",
                V6_OBSERVATION_COVERAGE_SCHEMA_VERSION,
            ),
            ("observed_graph", V6_SEMANTIC_GRAPH_SCHEMA_VERSION),
            ("planned_assertion", V6_PLANNED_ASSERTION_SCHEMA_VERSION),
            ("correspondence", V6_CORRESPONDENCE_SCHEMA_VERSION),
            ("reconciliation", V6_RECONCILIATION_SCHEMA_VERSION),
            (
                "relationship_registry",
                V6_RELATIONSHIP_REGISTRY_SCHEMA_VERSION,
            ),
            ("lens_registry", V6_LENS_REGISTRY_SCHEMA_VERSION),
        ]),
        assertion_target_kinds: vec!["node", "relationship", "placement", "cardinality"],
        coverage_states: vec![
            "complete",
            "partial",
            "indeterminate",
            "not_observed",
            "not_applicable",
        ],
        reconciliation_states: vec![
            "satisfied",
            "missing",
            "violated",
            "ambiguous",
            "indeterminate",
            "stale",
            "not_applicable",
            "superseded",
        ],
        core_relationship_types: CORE_RELATIONSHIP_TYPES.to_vec(),
        retained_compatibility_versions: vec![
            "elements.intent/3.0",
            "elements.change/2.0",
            "protocol/1.1",
            "reference/4.0",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IntentRecord, V5_INTENT_SCHEMA_VERSION};

    const GOLDEN: &str = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");

    fn raw_records() -> Vec<V6Record> {
        GOLDEN
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn golden_witnesses_and_jsonl_round_trip_deterministically() {
        let records = raw_records();
        let witness_mismatches = records
            .iter()
            .filter_map(|record| {
                let expected = compute_v6_content_witness(record).unwrap();
                (expected != *record.content_witness())
                    .then(|| (record.record_id().to_owned(), expected.to_string()))
            })
            .collect::<Vec<_>>();
        assert!(witness_mismatches.is_empty(), "{witness_mismatches:#?}");
        for record in &records {
            assert!(!record.validate().has_errors(), "{:?}", record.validate());
        }
        assert!(
            !validate_v6_records(&records).has_errors(),
            "{:?}",
            validate_v6_records(&records)
        );

        let encoded = records
            .iter()
            .map(|record| serde_json::to_string(record).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let decoded = encoded
            .lines()
            .map(decode_v6_record)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let decoded_values = encoded
            .lines()
            .map(|line| decode_v6_value(serde_json::from_str(line).unwrap()))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(decoded_values, decoded);
        let encoded_again = decoded
            .iter()
            .map(|record| serde_json::to_string(record).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(encoded_again, encoded);
    }

    #[test]
    fn golden_exercises_every_normative_assertion_kind() {
        let kinds = raw_records()
            .into_iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(assertion) => Some(match assertion.target {
                    PlannedAssertionTarget::Node { .. } => "node",
                    PlannedAssertionTarget::Relationship { .. } => "relationship",
                    PlannedAssertionTarget::Placement { .. } => "placement",
                    PlannedAssertionTarget::Cardinality { .. } => "cardinality",
                }),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            kinds,
            BTreeSet::from(["cardinality", "node", "placement", "relationship"])
        );
    }

    #[test]
    fn schema_capability_protocol_and_reference_versions_are_independent() {
        let manifest = v6_schema_manifest();
        assert_eq!(manifest.system_spec_version, "6.0");
        assert_eq!(
            manifest.capability_schema_version,
            "elements.capabilities/2.0"
        );
        assert!(
            !manifest
                .record_schema_versions
                .values()
                .any(|version| matches!(*version, "elements.change/2.0" | "protocol/1.1"))
        );
        assert_eq!(crate::REFERENCE_VERSION, "4.0");
        assert_eq!(V5_INTENT_SCHEMA_VERSION, "elements.intent/3.0");
    }

    #[test]
    fn retained_v5_record_remains_readable_without_v6_reinterpretation() {
        let v5 = r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:1","planned_element_id":"plan:api","revision":1,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"package","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"el:api"},"realization_binding_revision_id":"binding:api:1"}"#;
        let decoded: IntentRecord = serde_json::from_str(v5).unwrap();
        assert!(matches!(&decoded, IntentRecord::PlannedElement(_)));
        let encoded = serde_json::to_string(&decoded).unwrap();
        assert_eq!(
            serde_json::from_str::<IntentRecord>(&encoded).unwrap(),
            decoded
        );
        assert!(v5.contains("\"schema_version\":\"elements.intent/3.0\""));
    }

    #[test]
    fn unknown_extension_relationship_is_retained_and_reported() {
        let relationship = raw_records()
            .into_iter()
            .find_map(|record| match record {
                V6Record::ObservedRelationship(record)
                    if record.relationship_type_id.as_str()
                        == "vendor.runtime/communicates_with" =>
                {
                    Some(record)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            resolve_relationship_type(&relationship.relationship_type_id, &[]),
            RelationshipTypeResolution::UnresolvedExtension
        );
        let encoded = serde_json::to_string(&V6Record::ObservedRelationship(relationship)).unwrap();
        assert!(encoded.contains("\"vendor.runtime/communicates_with\""));
        assert!(encoded.contains("\"vendor.runtime/payload\""));
    }

    #[test]
    fn malformed_core_and_reserved_unknown_relationships_fail_stably() {
        let unknown_field = GOLDEN
            .lines()
            .next()
            .unwrap()
            .replace("\"target\":", "\"goal_status\":\"fulfilled\",\"target\":");
        let error = decode_v6_record(&unknown_field).unwrap_err();
        assert_eq!(error.code, V6DecodeErrorCode::MalformedCoreRecord);

        let unknown_core = GOLDEN
            .lines()
            .nth(1)
            .unwrap()
            .replace("elements.core/depends_on", "elements.core/invented");
        let error = decode_v6_record(&unknown_core).unwrap_err();
        assert_eq!(error.code, V6DecodeErrorCode::ValidationFailed);
        assert!(
            error
                .issues
                .iter()
                .any(|issue| issue.code == V6ValidationCode::UnknownCoreRelationshipType)
        );
    }

    #[test]
    fn foreign_authority_is_rejected_even_inside_namespaced_extensions() {
        let line = GOLDEN.lines().nth(6).unwrap().replace(
            "\"transport\":\"local\"",
            "\"transport\":\"local\",\"bead_status\":\"closed\",\"fulfillment\":\"fulfilled\"",
        );
        let error = decode_v6_record(&line).unwrap_err();
        assert_eq!(error.code, V6DecodeErrorCode::ValidationFailed);
        assert_eq!(
            error
                .issues
                .iter()
                .filter(|issue| issue.code == V6ValidationCode::ForeignAuthorityField)
                .count(),
            2
        );
    }

    #[test]
    fn absent_relationship_needs_coverage_before_missing() {
        let line = GOLDEN
            .lines()
            .last()
            .unwrap()
            .replace("\"state\":\"satisfied\"", "\"state\":\"missing\"");
        let error = decode_v6_record(&line).unwrap_err();
        assert!(error.issues.iter().any(|issue| {
            issue.code == V6ValidationCode::InvalidReconciliation
                && issue.field == "coverage_revision_ids"
        }));
    }
}
