//! Immutable Element-change records and non-destructive amendment contracts.

use core::fmt;
use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};

use crate::{BeadReference, ChangeAmendmentId, ElementChangeId, ElementId, ProjectId};

/// Wire version for immutable Element changes.
pub const ELEMENT_CHANGE_SCHEMA_VERSION: &str = "elements.change/1.0";
/// Wire version for amendments to Element changes.
pub const CHANGE_AMENDMENT_SCHEMA_VERSION: &str = "elements.change_amendment/1.0";

/// Non-empty text retained exactly as supplied.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct NonBlankText(String);

impl NonBlankText {
    /// Validates text without normalizing its content.
    ///
    /// # Errors
    ///
    /// Returns [`ChangeValidationError::BlankText`] for empty or whitespace-only text.
    pub fn new(value: impl Into<String>) -> Result<Self, ChangeValidationError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(ChangeValidationError::BlankText);
        }
        Ok(Self(value))
    }

    /// Returns the exact validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for NonBlankText {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Architecture or implementation operation represented by a change entry.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElementChangeAction {
    /// Introduced the represented implementation.
    Create,
    /// Added behavior or structure without replacing the represented implementation.
    Extend,
    /// Changed existing represented implementation.
    Modify,
    /// Removed represented implementation while retaining its identity as a tombstone.
    Delete,
    /// Reversed one or more earlier changes.
    Revert,
    /// Replaced prior Elements with one or more successor Elements.
    Supersede,
}

/// Original result asserted by an immutable Element change.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElementChangeOutcome {
    /// The recorded action completed for its stated applicability.
    Completed,
    /// Only part of the recorded action completed.
    Partial,
    /// The implementation effect was later reversed.
    Reverted,
    /// A later change replaced this implementation state.
    Superseded,
    /// Observation conflicts with the asserted implementation state.
    Contradicted,
    /// The implementation state is retained historically but is no longer current.
    NoLongerCurrent,
}

/// Why a change may or may not have causal Bead references.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeProvenance {
    /// Deliberate managed work coordinated through generated Beads.
    Managed,
    /// State imported from an earlier authoritative source.
    Imported,
    /// Change made by automation outside the managed workflow.
    External,
    /// Explicit emergency or operator intervention.
    Manual,
    /// Legacy or discovered state whose origin cannot be established.
    Unknown,
}

/// Durable provider-issued or content-addressed implementation artifact.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImplementationArtifact {
    /// Artifact class, such as source tree, generated output, binary, or deployment.
    pub kind: NonBlankText,
    /// Stable provider-issued identity, path, URI, or content handle.
    pub identity: NonBlankText,
    /// Exact implementation revision when the identity alone is not revision-specific.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<NonBlankText>,
    /// Optional content digest retained exactly as produced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<NonBlankText>,
}

/// Context in which an Element change applies.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeApplicabilityStatus {
    /// The change applies under the recorded conditions.
    Applicable,
    /// The change does not apply under the recorded conditions.
    Inapplicable,
    /// The producer could not determine applicability.
    Indeterminate,
}

/// Context in which an Element change applies, plus any explicit assessment.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeApplicability {
    /// Explicit provider-owned applicability assessment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<ChangeApplicabilityStatus>,
    /// Stable logical project identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    /// Repository or other implementation location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<NonBlankText>,
    /// Runtime or deployment environment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<NonBlankText>,
    /// Software or artifact version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<NonBlankText>,
    /// Exact commit identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<NonBlankText>,
    /// Configuration, feature, or evaluation profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<NonBlankText>,
    /// Earliest time or boundary at which the change applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<NonBlankText>,
    /// Boundary after which the change no longer applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<NonBlankText>,
}

/// Validated fields used to construct an immutable [`ElementChange`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ElementChangeParts {
    /// Stable addressable Elements-issued change identity.
    pub change_id: ElementChangeId,
    /// Positive immutable revision; newly issued records use revision 1.
    pub revision: u64,
    /// Implementation action performed.
    pub action: ElementChangeAction,
    /// Why the action was performed.
    pub reason: NonBlankText,
    /// Stable affected Element identities.
    pub element_ids: Vec<ElementId>,
    /// Implementation artifacts or revisions affected by the action.
    pub artifacts: Vec<ImplementationArtifact>,
    /// Causal or materially contributing Beads.
    pub bead_refs: Vec<BeadReference>,
    /// Origin class controlling the managed-Bead invariant.
    pub provenance: ChangeProvenance,
    /// Identified producer of the record.
    pub producer: NonBlankText,
    /// Exact timestamp retained as supplied by the producer.
    pub recorded_at: NonBlankText,
    /// Commit, version, environment, project, and other applicability.
    pub applicability: ChangeApplicability,
    /// Original implementation outcome.
    pub outcome: ElementChangeOutcome,
    /// Earlier changes reversed by a `revert` action.
    pub reverts_change_ids: Vec<ElementChangeId>,
    /// Prior Element identities replaced by a `supersede` action.
    pub prior_element_ids: Vec<ElementId>,
    /// Replacement Element identities introduced by a `supersede` action.
    pub replacement_element_ids: Vec<ElementId>,
}

/// Canonical immutable entry in the Element change ledger.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ElementChange {
    schema_version: &'static str,
    record_type: &'static str,
    change_id: ElementChangeId,
    revision: u64,
    action: ElementChangeAction,
    reason: NonBlankText,
    element_ids: Vec<ElementId>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    artifacts: Vec<ImplementationArtifact>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    bead_refs: Vec<BeadReference>,
    provenance: ChangeProvenance,
    producer: NonBlankText,
    recorded_at: NonBlankText,
    applicability: ChangeApplicability,
    outcome: ElementChangeOutcome,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reverts_change_ids: Vec<ElementChangeId>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prior_element_ids: Vec<ElementId>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    replacement_element_ids: Vec<ElementId>,
}

impl ElementChange {
    /// Constructs and validates an immutable Element change.
    ///
    /// # Errors
    ///
    /// Rejects zero revisions, duplicate identities, managed changes without a
    /// causal Bead, and invalid revert or Element-supersession shapes.
    pub fn new(parts: ElementChangeParts) -> Result<Self, ChangeValidationError> {
        if parts.revision == 0 {
            return Err(ChangeValidationError::ZeroRevision);
        }
        if parts.element_ids.is_empty() {
            return Err(ChangeValidationError::EmptyElements);
        }
        if has_duplicates(&parts.element_ids)
            || has_duplicates(&parts.reverts_change_ids)
            || has_duplicates(&parts.prior_element_ids)
            || has_duplicates(&parts.replacement_element_ids)
            || has_duplicate_bead_refs(&parts.bead_refs)
        {
            return Err(ChangeValidationError::DuplicateIdentity);
        }
        if parts.provenance == ChangeProvenance::Managed && parts.bead_refs.is_empty() {
            return Err(ChangeValidationError::ManagedChangeWithoutBead);
        }
        match parts.action {
            ElementChangeAction::Revert if parts.reverts_change_ids.is_empty() => {
                return Err(ChangeValidationError::EmptyRevert);
            }
            ElementChangeAction::Revert => {}
            _ if !parts.reverts_change_ids.is_empty() => {
                return Err(ChangeValidationError::UnexpectedRevertTargets);
            }
            _ => {}
        }
        match parts.action {
            ElementChangeAction::Supersede
                if parts.prior_element_ids.is_empty()
                    || parts.replacement_element_ids.is_empty() =>
            {
                return Err(ChangeValidationError::EmptyElementSupersession);
            }
            ElementChangeAction::Supersede => {}
            _ if !parts.prior_element_ids.is_empty()
                || !parts.replacement_element_ids.is_empty() =>
            {
                return Err(ChangeValidationError::UnexpectedElementSupersession);
            }
            _ => {}
        }
        Ok(Self {
            schema_version: ELEMENT_CHANGE_SCHEMA_VERSION,
            record_type: "element_change",
            change_id: parts.change_id,
            revision: parts.revision,
            action: parts.action,
            reason: parts.reason,
            element_ids: parts.element_ids,
            artifacts: parts.artifacts,
            bead_refs: parts.bead_refs,
            provenance: parts.provenance,
            producer: parts.producer,
            recorded_at: parts.recorded_at,
            applicability: parts.applicability,
            outcome: parts.outcome,
            reverts_change_ids: parts.reverts_change_ids,
            prior_element_ids: parts.prior_element_ids,
            replacement_element_ids: parts.replacement_element_ids,
        })
    }

    /// Returns the stable addressable change identity.
    #[must_use]
    pub const fn change_id(&self) -> &ElementChangeId {
        &self.change_id
    }

    /// Returns the immutable record revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the implementation action.
    #[must_use]
    pub const fn action(&self) -> ElementChangeAction {
        self.action
    }

    /// Returns why the action was performed.
    #[must_use]
    pub const fn reason(&self) -> &NonBlankText {
        &self.reason
    }

    /// Returns affected Element identities.
    #[must_use]
    pub fn element_ids(&self) -> &[ElementId] {
        &self.element_ids
    }

    /// Returns exact causal Bead references. An empty slice is valid for non-managed provenance.
    #[must_use]
    pub fn bead_refs(&self) -> &[BeadReference] {
        &self.bead_refs
    }

    /// Returns durable implementation artifacts or revisions.
    #[must_use]
    pub fn artifacts(&self) -> &[ImplementationArtifact] {
        &self.artifacts
    }

    /// Returns the recorded provenance class.
    #[must_use]
    pub const fn provenance(&self) -> ChangeProvenance {
        self.provenance
    }

    /// Returns the identified producer.
    #[must_use]
    pub const fn producer(&self) -> &NonBlankText {
        &self.producer
    }

    /// Returns the exact original record timestamp.
    #[must_use]
    pub const fn recorded_at(&self) -> &NonBlankText {
        &self.recorded_at
    }

    /// Returns commit, version, environment, project, and other applicability.
    #[must_use]
    pub const fn applicability(&self) -> &ChangeApplicability {
        &self.applicability
    }

    /// Returns the original outcome.
    #[must_use]
    pub const fn outcome(&self) -> ElementChangeOutcome {
        self.outcome
    }

    /// Returns earlier changes reversed by this change.
    #[must_use]
    pub fn reverts_change_ids(&self) -> &[ElementChangeId] {
        &self.reverts_change_ids
    }

    /// Returns prior Elements replaced by this change.
    #[must_use]
    pub fn prior_element_ids(&self) -> &[ElementId] {
        &self.prior_element_ids
    }

    /// Returns replacement Elements introduced by this change.
    #[must_use]
    pub fn replacement_element_ids(&self) -> &[ElementId] {
        &self.replacement_element_ids
    }

    /// Copies validated fields for deterministic amendment projection.
    #[must_use]
    pub fn to_parts(&self) -> ElementChangeParts {
        ElementChangeParts {
            change_id: self.change_id.clone(),
            revision: self.revision,
            action: self.action,
            reason: self.reason.clone(),
            element_ids: self.element_ids.clone(),
            artifacts: self.artifacts.clone(),
            bead_refs: self.bead_refs.clone(),
            provenance: self.provenance,
            producer: self.producer.clone(),
            recorded_at: self.recorded_at.clone(),
            applicability: self.applicability.clone(),
            outcome: self.outcome,
            reverts_change_ids: self.reverts_change_ids.clone(),
            prior_element_ids: self.prior_element_ids.clone(),
            replacement_element_ids: self.replacement_element_ids.clone(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ElementChangeWire {
    schema_version: String,
    record_type: String,
    change_id: ElementChangeId,
    revision: u64,
    action: ElementChangeAction,
    reason: NonBlankText,
    element_ids: Vec<ElementId>,
    #[serde(default)]
    artifacts: Vec<ImplementationArtifact>,
    #[serde(default)]
    bead_refs: Vec<BeadReference>,
    provenance: ChangeProvenance,
    producer: NonBlankText,
    recorded_at: NonBlankText,
    applicability: ChangeApplicability,
    outcome: ElementChangeOutcome,
    #[serde(default)]
    reverts_change_ids: Vec<ElementChangeId>,
    #[serde(default)]
    prior_element_ids: Vec<ElementId>,
    #[serde(default)]
    replacement_element_ids: Vec<ElementId>,
}

impl<'de> Deserialize<'de> for ElementChange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ElementChangeWire::deserialize(deserializer)?;
        if wire.schema_version != ELEMENT_CHANGE_SCHEMA_VERSION {
            return Err(serde::de::Error::custom(
                ChangeValidationError::UnsupportedVersion(wire.schema_version),
            ));
        }
        if wire.record_type != "element_change" {
            return Err(serde::de::Error::custom(
                ChangeValidationError::WrongRecordType(wire.record_type),
            ));
        }
        Self::new(ElementChangeParts {
            change_id: wire.change_id,
            revision: wire.revision,
            action: wire.action,
            reason: wire.reason,
            element_ids: wire.element_ids,
            artifacts: wire.artifacts,
            bead_refs: wire.bead_refs,
            provenance: wire.provenance,
            producer: wire.producer,
            recorded_at: wire.recorded_at,
            applicability: wire.applicability,
            outcome: wire.outcome,
            reverts_change_ids: wire.reverts_change_ids,
            prior_element_ids: wire.prior_element_ids,
            replacement_element_ids: wire.replacement_element_ids,
        })
        .map_err(serde::de::Error::custom)
    }
}

/// Correctable assertions. Change identity, producer, and original timestamp are immutable.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeCorrection {
    /// Corrected action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<ElementChangeAction>,
    /// Corrected rationale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<NonBlankText>,
    /// Replacement affected Element list, including an explicit empty list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_ids: Option<Vec<ElementId>>,
    /// Replacement implementation artifact list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<Vec<ImplementationArtifact>>,
    /// Replacement causal Bead list; local validation never resolves the references.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bead_refs: Option<Vec<BeadReference>>,
    /// Corrected origin class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ChangeProvenance>,
    /// Corrected applicability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applicability: Option<ChangeApplicability>,
    /// Corrected original outcome assertion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ElementChangeOutcome>,
    /// Replacement revert targets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reverts_change_ids: Option<Vec<ElementChangeId>>,
    /// Replacement prior Elements for native supersession.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prior_element_ids: Option<Vec<ElementId>>,
    /// Replacement successor Elements for native supersession.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement_element_ids: Option<Vec<ElementId>>,
}

impl ChangeCorrection {
    fn is_empty(&self) -> bool {
        self.action.is_none()
            && self.reason.is_none()
            && self.element_ids.is_none()
            && self.artifacts.is_none()
            && self.bead_refs.is_none()
            && self.provenance.is_none()
            && self.applicability.is_none()
            && self.outcome.is_none()
            && self.reverts_change_ids.is_none()
            && self.prior_element_ids.is_none()
            && self.replacement_element_ids.is_none()
    }
}

/// Non-destructive interpretation appended after an immutable change.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeAmendmentAction {
    /// Supplies corrected assertions while preserving the original record.
    Correction {
        /// Corrected fields used by effective views.
        fields: Box<ChangeCorrection>,
    },
    /// Excludes the target from current architectural claims.
    Invalidation,
    /// Identifies later change entries replacing the target's implementation role.
    Supersession {
        /// Stable identities of replacement changes already in the ledger.
        replacement_change_ids: Vec<ElementChangeId>,
    },
}

/// Validated fields used to construct an immutable [`ElementChangeAmendment`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangeAmendmentParts {
    /// Stable Elements-issued amendment identity.
    pub amendment_id: ChangeAmendmentId,
    /// Immutable change being interpreted.
    pub target_change_id: ElementChangeId,
    /// Positive immutable revision; newly issued amendments use revision 1.
    pub revision: u64,
    /// Correction, invalidation, or supersession.
    pub action: ChangeAmendmentAction,
    /// Required rationale for the amendment.
    pub reason: NonBlankText,
    /// Identified amendment producer.
    pub producer: NonBlankText,
    /// Exact amendment timestamp retained as supplied.
    pub recorded_at: NonBlankText,
}

/// Immutable append-only correction, invalidation, or supersession.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ElementChangeAmendment {
    schema_version: &'static str,
    record_type: &'static str,
    amendment_id: ChangeAmendmentId,
    target_change_id: ElementChangeId,
    revision: u64,
    action: ChangeAmendmentAction,
    reason: NonBlankText,
    producer: NonBlankText,
    recorded_at: NonBlankText,
}

impl ElementChangeAmendment {
    /// Constructs and validates an immutable change amendment.
    ///
    /// # Errors
    ///
    /// Rejects zero revisions, empty corrections, and invalid replacement sets.
    pub fn new(parts: ChangeAmendmentParts) -> Result<Self, ChangeValidationError> {
        if parts.revision == 0 {
            return Err(ChangeValidationError::ZeroRevision);
        }
        match &parts.action {
            ChangeAmendmentAction::Correction { fields } if fields.is_empty() => {
                return Err(ChangeValidationError::EmptyCorrection);
            }
            ChangeAmendmentAction::Supersession {
                replacement_change_ids,
            } => {
                if replacement_change_ids.is_empty() {
                    return Err(ChangeValidationError::EmptyChangeSupersession);
                }
                if has_duplicates(replacement_change_ids) {
                    return Err(ChangeValidationError::DuplicateIdentity);
                }
                if replacement_change_ids.contains(&parts.target_change_id) {
                    return Err(ChangeValidationError::SelfSupersession);
                }
            }
            ChangeAmendmentAction::Correction { .. } | ChangeAmendmentAction::Invalidation => {}
        }
        Ok(Self {
            schema_version: CHANGE_AMENDMENT_SCHEMA_VERSION,
            record_type: "change_amendment",
            amendment_id: parts.amendment_id,
            target_change_id: parts.target_change_id,
            revision: parts.revision,
            action: parts.action,
            reason: parts.reason,
            producer: parts.producer,
            recorded_at: parts.recorded_at,
        })
    }

    /// Returns the stable amendment identity.
    #[must_use]
    pub const fn amendment_id(&self) -> &ChangeAmendmentId {
        &self.amendment_id
    }

    /// Returns the immutable target change identity.
    #[must_use]
    pub const fn target_change_id(&self) -> &ElementChangeId {
        &self.target_change_id
    }

    /// Returns the amendment action.
    #[must_use]
    pub const fn action(&self) -> &ChangeAmendmentAction {
        &self.action
    }

    /// Returns the immutable record revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ElementChangeAmendmentWire {
    schema_version: String,
    record_type: String,
    amendment_id: ChangeAmendmentId,
    target_change_id: ElementChangeId,
    revision: u64,
    action: ChangeAmendmentAction,
    reason: NonBlankText,
    producer: NonBlankText,
    recorded_at: NonBlankText,
}

impl<'de> Deserialize<'de> for ElementChangeAmendment {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ElementChangeAmendmentWire::deserialize(deserializer)?;
        if wire.schema_version != CHANGE_AMENDMENT_SCHEMA_VERSION {
            return Err(serde::de::Error::custom(
                ChangeValidationError::UnsupportedVersion(wire.schema_version),
            ));
        }
        if wire.record_type != "change_amendment" {
            return Err(serde::de::Error::custom(
                ChangeValidationError::WrongRecordType(wire.record_type),
            ));
        }
        Self::new(ChangeAmendmentParts {
            amendment_id: wire.amendment_id,
            target_change_id: wire.target_change_id,
            revision: wire.revision,
            action: wire.action,
            reason: wire.reason,
            producer: wire.producer,
            recorded_at: wire.recorded_at,
        })
        .map_err(serde::de::Error::custom)
    }
}

/// One immutable record in append order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ElementChangeLedgerRecord {
    /// Original implementation change.
    Change(Box<ElementChange>),
    /// Later non-destructive interpretation.
    Amendment(Box<ElementChangeAmendment>),
}

impl ElementChangeLedgerRecord {
    /// Returns this record's globally unique native identity.
    #[must_use]
    pub fn native_id(&self) -> &str {
        match self {
            Self::Change(change) => change.change_id().as_str(),
            Self::Amendment(amendment) => amendment.amendment_id().as_str(),
        }
    }
}

impl<'de> Deserialize<'de> for ElementChangeLedgerRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value.get("record_type").and_then(serde_json::Value::as_str) {
            Some("element_change") => serde_json::from_value(value)
                .map(|record| Self::Change(Box::new(record)))
                .map_err(serde::de::Error::custom),
            Some("change_amendment") => serde_json::from_value(value)
                .map(|record| Self::Amendment(Box::new(record)))
                .map_err(serde::de::Error::custom),
            Some(other) => Err(serde::de::Error::custom(
                ChangeValidationError::WrongRecordType(other.to_owned()),
            )),
            None => Err(serde::de::Error::custom(
                ChangeValidationError::MissingRecordType,
            )),
        }
    }
}

fn has_duplicates<T: Ord>(values: &[T]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() != values.len()
}

fn has_duplicate_bead_refs(values: &[BeadReference]) -> bool {
    let keys = values
        .iter()
        .map(|reference| serde_json::to_string(reference).unwrap_or_default())
        .collect::<Vec<_>>();
    has_duplicates(&keys)
}

/// Stable validation failures for Element-change contracts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChangeValidationError {
    /// Required text is empty or only whitespace.
    BlankText,
    /// An unsupported schema version was supplied.
    UnsupportedVersion(String),
    /// The record discriminator is missing.
    MissingRecordType,
    /// The record discriminator is unsupported.
    WrongRecordType(String),
    /// Immutable records require a positive revision.
    ZeroRevision,
    /// A change must affect at least one Element.
    EmptyElements,
    /// A repeated Element, change, replacement, or Bead identity was supplied.
    DuplicateIdentity,
    /// Managed changes must cite at least one causal Bead.
    ManagedChangeWithoutBead,
    /// A revert action must name at least one earlier change.
    EmptyRevert,
    /// Only a revert action may carry revert targets.
    UnexpectedRevertTargets,
    /// An Element supersession requires non-empty predecessor and replacement sets.
    EmptyElementSupersession,
    /// Only an Element supersession action may carry predecessor or replacement sets.
    UnexpectedElementSupersession,
    /// A correction must replace at least one assertion.
    EmptyCorrection,
    /// A change supersession amendment must name at least one replacement.
    EmptyChangeSupersession,
    /// A change cannot supersede itself.
    SelfSupersession,
}

impl fmt::Display for ChangeValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlankText => formatter.write_str("text must not be blank"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported change schema version {version:?}")
            }
            Self::MissingRecordType => formatter.write_str("change record_type is required"),
            Self::WrongRecordType(kind) => {
                write!(formatter, "unsupported change record_type {kind:?}")
            }
            Self::ZeroRevision => formatter.write_str("revision must be positive"),
            Self::EmptyElements => formatter.write_str("element_ids must not be empty"),
            Self::DuplicateIdentity => {
                formatter.write_str("identity lists must not contain duplicates")
            }
            Self::ManagedChangeWithoutBead => {
                formatter.write_str("managed changes must cite at least one bead_ref")
            }
            Self::EmptyRevert => formatter.write_str("revert changes must cite reverts_change_ids"),
            Self::UnexpectedRevertTargets => {
                formatter.write_str("only revert changes may cite reverts_change_ids")
            }
            Self::EmptyElementSupersession => formatter.write_str(
                "supersede changes require prior_element_ids and replacement_element_ids",
            ),
            Self::UnexpectedElementSupersession => formatter
                .write_str("only supersede changes may carry prior or replacement element ids"),
            Self::EmptyCorrection => formatter.write_str("correction fields must not be empty"),
            Self::EmptyChangeSupersession => {
                formatter.write_str("supersession must name replacement_change_ids")
            }
            Self::SelfSupersession => formatter.write_str("a change cannot supersede itself"),
        }
    }
}

impl std::error::Error for ChangeValidationError {}

#[cfg(test)]
mod tests {
    use super::*;

    const MANAGED: &str = r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:api:v1","revision":1,"action":"modify","reason":"Add exact references","element_ids":["el:file-api"],"artifacts":[{"kind":"source","identity":"src/api.rs","revision":"abc123"}],"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work.v4/42","project_id":"project:widgets"}],"provenance":"managed","producer":"agent:codex","recorded_at":"2026-07-20T12:00:00Z","applicability":{"project_id":"project:widgets","environment":"production","version":"1.2.0","commit":"abc123"},"outcome":"completed"}"#;

    #[test]
    fn managed_change_round_trips_exact_bead_and_applicability() {
        let change: ElementChange = serde_json::from_str(MANAGED).unwrap();
        assert_eq!(change.change_id().as_str(), "change:api:v1");
        assert_eq!(
            change.bead_refs()[0].as_external().native_id().as_str(),
            "work.v4/42"
        );
        let encoded = serde_json::to_string(&change).unwrap();
        let decoded: ElementChange = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, change);
    }

    #[test]
    fn every_change_action_and_outcome_round_trips() {
        let actions = [
            ("create", ""),
            ("extend", ""),
            ("modify", ""),
            ("delete", ""),
            ("revert", r#","reverts_change_ids":["change:old"]"#),
            (
                "supersede",
                r#","prior_element_ids":["el:old"],"replacement_element_ids":["el:new"]"#,
            ),
        ];
        for (action, action_fields) in actions {
            let json = MANAGED.replace(
                r#""action":"modify""#,
                &format!(r#""action":"{action}"{action_fields}"#),
            );
            let change: ElementChange = serde_json::from_str(&json).unwrap();
            assert_eq!(
                serde_json::from_str::<ElementChange>(&serde_json::to_string(&change).unwrap())
                    .unwrap(),
                change
            );
        }

        for outcome in [
            "completed",
            "partial",
            "reverted",
            "superseded",
            "contradicted",
            "no_longer_current",
        ] {
            let json = MANAGED.replace(
                r#""outcome":"completed""#,
                &format!(r#""outcome":"{outcome}""#),
            );
            let change: ElementChange = serde_json::from_str(&json).unwrap();
            assert_eq!(change.change_id().as_str(), "change:api:v1");
            assert_eq!(change.bead_refs().len(), 1);
            assert_eq!(
                serde_json::from_str::<ElementChange>(&serde_json::to_string(&change).unwrap())
                    .unwrap(),
                change
            );
        }
    }

    #[test]
    fn unmanaged_change_may_omit_beads_but_managed_change_may_not() {
        let imported = MANAGED
            .replace(r#""bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"work.v4/42","project_id":"project:widgets"}],"#, "")
            .replace(r#""provenance":"managed""#, r#""provenance":"imported""#);
        assert!(serde_json::from_str::<ElementChange>(&imported).is_ok());
        let managed = imported.replace(r#""provenance":"imported""#, r#""provenance":"managed""#);
        assert!(serde_json::from_str::<ElementChange>(&managed).is_err());
    }

    #[test]
    fn revert_and_many_to_many_element_supersession_are_explicit() {
        let revert = MANAGED
            .replace(r#""action":"modify""#, r#""action":"revert""#)
            .replace(
                r#""outcome":"completed""#,
                r#""reverts_change_ids":["change:old"],"outcome":"completed""#,
            );
        assert!(serde_json::from_str::<ElementChange>(&revert).is_ok());
        let supersede = MANAGED
            .replace(r#""action":"modify""#, r#""action":"supersede""#)
            .replace(
                r#""outcome":"completed""#,
                r#""prior_element_ids":["el:old-a","el:old-b"],"replacement_element_ids":["el:new"],"outcome":"completed""#,
            );
        assert!(serde_json::from_str::<ElementChange>(&supersede).is_ok());
    }

    #[test]
    fn amendments_are_strict_immutable_and_addressable() {
        let correction: ElementChangeLedgerRecord = serde_json::from_str(
            r#"{"schema_version":"elements.change_amendment/1.0","record_type":"change_amendment","amendment_id":"amendment:fix-1","target_change_id":"change:api:v1","revision":1,"action":{"kind":"correction","fields":{"outcome":"partial","bead_refs":[]}},"reason":"Original scope was overstated","producer":"human:reviewer","recorded_at":"2026-07-20T13:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(correction.native_id(), "amendment:fix-1");
        let invalidation: ElementChangeLedgerRecord = serde_json::from_str(
            r#"{"schema_version":"elements.change_amendment/1.0","record_type":"change_amendment","amendment_id":"amendment:invalid-1","target_change_id":"change:api:v1","revision":1,"action":{"kind":"invalidation"},"reason":"Artifact digest was incorrect","producer":"human:reviewer","recorded_at":"2026-07-20T14:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(invalidation.native_id(), "amendment:invalid-1");
    }

    #[test]
    fn rejects_unknown_fields_wrong_versions_and_invalid_action_shapes() {
        let unknown = MANAGED.replace(
            r#""outcome":"completed""#,
            r#""outcome":"completed","goal_refs":[]"#,
        );
        assert!(serde_json::from_str::<ElementChange>(&unknown).is_err());
        assert!(
            serde_json::from_str::<ElementChange>(&MANAGED.replace("elements.change/1.0", "9"))
                .is_err()
        );
        let malformed = MANAGED.replace(
            r#""action":"modify""#,
            r#""action":"modify","reverts_change_ids":["change:old"]"#,
        );
        assert!(serde_json::from_str::<ElementChange>(&malformed).is_err());
    }
}
