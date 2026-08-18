//! Discoverable read-only provider contracts for exact Element changes.

use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    ElementChangeId, ElementId, IntentLifecycle, NonBlankText, PlannedElementKind, ProjectId,
    V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION, V8_INTENT_ELEMENT_SCHEMA_VERSION,
    V8_INTENT_VIEW_SCHEMA_VERSION, V8_LEGACY_PROJECTION_SCHEMA_VERSION,
    V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION,
};

/// Exact capability document version consumed by Goals v0.1.
pub const CHANGE_RESOLUTION_CONTRACT: &str = "elements.change-resolution/1.0";
/// Exact planned-Element resolution contract consumed by cross-provider clients.
pub const PLANNED_ELEMENT_RESOLUTION_CONTRACT: &str = "elements.planned-element-resolution/1.0";
/// Elements provider discovery document version.
pub const ELEMENTS_CAPABILITIES_SCHEMA_VERSION: &str = "elements.capabilities/1.0";

/// Whether exact change resolution is advertised by a response.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeResolutionAvailability {
    /// The read-only exact-change capability is available.
    Available,
    /// This provider instance does not support the capability.
    Unsupported,
}

/// Provider-owned lifecycle of one exact change entry.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedChangeLifecycle {
    /// The exact change remains a current addressable provider record.
    Resolved,
    /// The exact identity is retained but cannot support current claims.
    Tombstoned,
}

/// Elements-owned applicability conclusion for one exact change.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedChangeApplicability {
    /// The recorded change applies under its provider-owned conditions.
    Applicable,
    /// The recorded change no longer applies under its provider-owned conditions.
    Inapplicable,
    /// Elements cannot determine applicability from current observations.
    Indeterminate,
}

/// Provider-assessed freshness of an exact-change snapshot.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeResolutionFreshness {
    /// The provider generated the response from its current durable ledger.
    #[default]
    Current,
    /// The provider knows the response is older than authoritative state.
    Stale,
    /// The provider cannot establish whether the response is current.
    Indeterminate,
}

/// Acquisition availability of an exact planned-Element resolution.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedElementAvailability {
    /// The authoritative intent and observed-architecture inputs were readable.
    Available,
    /// One or more authoritative provider inputs could not be acquired.
    Unavailable,
}

/// Provider-assessed freshness of planned-Element realization inputs.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedElementFreshness {
    /// The resolver used current provider inputs.
    #[default]
    Current,
    /// The provider knows one or more realization inputs are stale.
    Stale,
    /// The provider cannot establish whether all realization inputs are current.
    Indeterminate,
}

/// Stable outcome of resolving one planned-Element identity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedElementResolutionStatus {
    /// The exact stable identity resolved to its current retained v5 revision.
    Resolved,
    /// No retained planned Element has the requested stable identity.
    Missing,
    /// Authoritative provider inputs could not be acquired.
    Unavailable,
    /// The request or authoritative input was malformed.
    Malformed,
    /// The identity or requested project is outside this operation's contract.
    Incompatible,
}

/// Elements-owned applicability conclusion for one current planned revision.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedElementApplicability {
    /// The current revision applies in the requested Elements context.
    Applicable,
    /// The current revision explicitly does not apply in that context.
    NotApplicable,
    /// Elements cannot determine applicability from the supplied context.
    Indeterminate,
}

/// Singular realization state of one current planned revision.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedElementRealizationState {
    /// The plan deliberately has no evaluated primary declaration.
    Unspecified,
    /// A concrete primary declaration matched no observed Element.
    Missing,
    /// A concrete primary declaration matched exactly one observed Element.
    Realized,
    /// A concrete primary declaration matched multiple observed Elements.
    Ambiguous,
    /// Another concrete plan claims the same primary observed Element.
    Overlap,
    /// A composed plan is realized through its planned children.
    Composed,
    /// A prior singular match is retained but its observed input is stale.
    Stale,
    /// Current inputs do not support a determinate singular conclusion.
    Indeterminate,
    /// Lifecycle or applicability explicitly prevents a current realization.
    NotApplicable,
    /// A non-accepted current revision is intentionally not evaluated.
    NotEvaluated,
}

/// Exact identity and content witness of the current retained revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedPlannedElementRevision {
    /// Provider-issued immutable revision identity.
    pub id: NonBlankText,
    /// Monotonic revision number under the stable planned identity.
    pub revision: u64,
    /// Exact content witness retained on the revision.
    pub content_witness: NonBlankText,
}

/// Provider-owned current fact for one stable planned-Element identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedPlannedElement {
    /// Stable living planned-Element identity.
    pub native_id: NonBlankText,
    /// Current retained revision and exact content witness.
    pub current_revision: ResolvedPlannedElementRevision,
    /// Provider-owned lifecycle of the current revision.
    pub lifecycle: IntentLifecycle,
    /// Applicability in the explicit resolver context.
    pub applicability: PlannedElementApplicability,
    /// Concrete or composed v5 plan kind.
    pub plan_kind: PlannedElementKind,
    /// One typed realization conclusion, never a copied Goal or Bead status.
    pub realization_state: PlannedElementRealizationState,
    /// Exact observed counterpart only for a singular realized conclusion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_element_id: Option<ElementId>,
    /// Exact realization-binding revision when the plan declares one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realization_binding_revision_id: Option<NonBlankText>,
}

/// Versioned read-only exact planned-Element provider response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedElementResolutionDocument {
    contract_version: &'static str,
    provider: &'static str,
    provider_version: NonBlankText,
    project_id: ProjectId,
    requested_native_id: String,
    availability: PlannedElementAvailability,
    freshness: PlannedElementFreshness,
    resolution: PlannedElementResolutionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    planned_element: Option<ResolvedPlannedElement>,
}

impl PlannedElementResolutionDocument {
    /// Constructs one exact provider result or typed degradation.
    #[must_use]
    pub const fn new(
        provider_version: NonBlankText,
        project_id: ProjectId,
        requested_native_id: String,
        availability: PlannedElementAvailability,
        freshness: PlannedElementFreshness,
        resolution: PlannedElementResolutionStatus,
        planned_element: Option<ResolvedPlannedElement>,
    ) -> Self {
        Self {
            contract_version: PLANNED_ELEMENT_RESOLUTION_CONTRACT,
            provider: "elements",
            provider_version,
            project_id,
            requested_native_id,
            availability,
            freshness,
            resolution,
            planned_element,
        }
    }

    /// Returns the stable resolution status.
    #[must_use]
    pub const fn resolution(&self) -> PlannedElementResolutionStatus {
        self.resolution
    }

    /// Returns the acquisition availability of authoritative inputs.
    #[must_use]
    pub const fn availability(&self) -> PlannedElementAvailability {
        self.availability
    }

    /// Returns the current resolved provider fact when resolution succeeded.
    #[must_use]
    pub const fn planned_element(&self) -> Option<&ResolvedPlannedElement> {
        self.planned_element.as_ref()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedElementResolutionDocumentWire {
    contract_version: String,
    provider: String,
    provider_version: NonBlankText,
    project_id: ProjectId,
    requested_native_id: String,
    availability: PlannedElementAvailability,
    freshness: PlannedElementFreshness,
    resolution: PlannedElementResolutionStatus,
    planned_element: Option<ResolvedPlannedElement>,
}

impl<'de> Deserialize<'de> for PlannedElementResolutionDocument {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = PlannedElementResolutionDocumentWire::deserialize(deserializer)?;
        if wire.contract_version != PLANNED_ELEMENT_RESOLUTION_CONTRACT {
            return Err(serde::de::Error::custom(format!(
                "unsupported planned-element resolution contract {:?}",
                wire.contract_version
            )));
        }
        if wire.provider != "elements" {
            return Err(serde::de::Error::custom(format!(
                "wrong planned-element provider {:?}",
                wire.provider
            )));
        }
        if (wire.resolution == PlannedElementResolutionStatus::Resolved)
            != wire.planned_element.is_some()
        {
            return Err(serde::de::Error::custom(
                "resolved status requires exactly one planned_element fact",
            ));
        }
        if wire.availability == PlannedElementAvailability::Unavailable
            && wire.resolution != PlannedElementResolutionStatus::Unavailable
        {
            return Err(serde::de::Error::custom(
                "unavailable acquisition requires unavailable resolution",
            ));
        }
        Ok(Self::new(
            wire.provider_version,
            wire.project_id,
            wire.requested_native_id,
            wire.availability,
            wire.freshness,
            wire.resolution,
            wire.planned_element,
        ))
    }
}

/// Exact provider fact understood by the Goals change resolver.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedElementChange {
    /// Opaque Elements-issued native change identity.
    pub native_id: ElementChangeId,
    /// Explicit target project, or the response project when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    /// Active or tombstoned provider lifecycle.
    pub lifecycle: ResolvedChangeLifecycle,
    /// Provider-owned applicability, when determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applicability: Option<ResolvedChangeApplicability>,
}

/// Versioned read-only snapshot consumed directly by Goals.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ElementChangeResolutionDocument {
    contract_version: &'static str,
    capability: ChangeResolutionAvailability,
    project_id: ProjectId,
    provider_version: NonBlankText,
    content_version: NonBlankText,
    freshness: ChangeResolutionFreshness,
    changes: Vec<ResolvedElementChange>,
}

impl ElementChangeResolutionDocument {
    /// Constructs an available exact-change snapshot.
    #[must_use]
    pub const fn available(
        project_id: ProjectId,
        provider_version: NonBlankText,
        content_version: NonBlankText,
        freshness: ChangeResolutionFreshness,
        changes: Vec<ResolvedElementChange>,
    ) -> Self {
        Self {
            contract_version: CHANGE_RESOLUTION_CONTRACT,
            capability: ChangeResolutionAvailability::Available,
            project_id,
            provider_version,
            content_version,
            freshness,
            changes,
        }
    }

    /// Returns the stable project represented by unqualified facts.
    #[must_use]
    pub const fn project_id(&self) -> &ProjectId {
        &self.project_id
    }

    /// Returns exact change facts in provider-defined deterministic order.
    #[must_use]
    pub fn changes(&self) -> &[ResolvedElementChange] {
        &self.changes
    }

    /// Returns provider-assessed snapshot freshness.
    #[must_use]
    pub const fn freshness(&self) -> ChangeResolutionFreshness {
        self.freshness
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ElementChangeResolutionDocumentWire {
    contract_version: String,
    capability: ChangeResolutionAvailability,
    project_id: ProjectId,
    provider_version: NonBlankText,
    content_version: NonBlankText,
    freshness: ChangeResolutionFreshness,
    #[serde(default)]
    changes: Vec<ResolvedElementChange>,
}

impl<'de> Deserialize<'de> for ElementChangeResolutionDocument {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ElementChangeResolutionDocumentWire::deserialize(deserializer)?;
        if wire.contract_version != CHANGE_RESOLUTION_CONTRACT {
            return Err(serde::de::Error::custom(format!(
                "unsupported change-resolution contract {:?}",
                wire.contract_version
            )));
        }
        if wire.capability != ChangeResolutionAvailability::Available {
            return Err(serde::de::Error::custom(
                "available resolution documents must advertise capability available",
            ));
        }
        Ok(Self::available(
            wire.project_id,
            wire.provider_version,
            wire.content_version,
            wire.freshness,
            wire.changes,
        ))
    }
}

/// Availability advertised for one Elements provider operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderOperationAvailability {
    /// Operation is installed and usable.
    Available,
    /// Operation is understood but cannot currently be used.
    Unavailable,
    /// Operation is not implemented by this provider.
    Unsupported,
}

/// One discoverable Elements operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ElementsProviderCapability {
    /// Stable operation name.
    pub operation: NonBlankText,
    /// Exact response contract version.
    pub contract_version: NonBlankText,
    /// Current provider availability.
    pub availability: ProviderOperationAvailability,
    /// True when the operation has no provider mutation authority.
    pub read_only: bool,
    /// Stable command suffix after the provider executable.
    pub command: Vec<NonBlankText>,
}

/// Elements provider discovery response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ElementsCapabilitiesDocument {
    schema_version: &'static str,
    provider: &'static str,
    provider_version: NonBlankText,
    project_id: ProjectId,
    reference_versions: Vec<NonBlankText>,
    record_schema_versions: Vec<NonBlankText>,
    capabilities: Vec<ElementsProviderCapability>,
}

impl ElementsCapabilitiesDocument {
    /// Builds the current Elements provider advertisement.
    ///
    /// # Panics
    ///
    /// Panics only if a compile-time provider contract constant is blank.
    #[must_use]
    pub fn baseline(provider_version: NonBlankText, project_id: ProjectId) -> Self {
        let text =
            |value: &str| NonBlankText::new(value).expect("provider constants are non-blank");
        Self {
            schema_version: ELEMENTS_CAPABILITIES_SCHEMA_VERSION,
            provider: "elements",
            provider_version,
            project_id,
            reference_versions: vec![text("4.0")],
            record_schema_versions: vec![
                text("elements.change/1.0"),
                text("elements.change/2.0"),
                text("elements.change_amendment/1.0"),
                text("elements.project/1.0"),
                text(V8_INTENT_ELEMENT_SCHEMA_VERSION),
                text(V8_INTENT_VIEW_SCHEMA_VERSION),
                text(V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION),
                text(V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION),
                text(V8_LEGACY_PROJECTION_SCHEMA_VERSION),
            ],
            capabilities: vec![ElementsProviderCapability {
                operation: text("change.resolve"),
                contract_version: text(CHANGE_RESOLUTION_CONTRACT),
                availability: ProviderOperationAvailability::Available,
                read_only: true,
                command: vec![text("change"), text("resolve")],
            }],
        }
    }

    /// Returns discoverable operations in stable order.
    #[must_use]
    pub fn capabilities(&self) -> &[ElementsProviderCapability] {
        &self.capabilities
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ElementsCapabilitiesDocumentWire {
    schema_version: String,
    provider: String,
    provider_version: NonBlankText,
    project_id: ProjectId,
    reference_versions: Vec<NonBlankText>,
    record_schema_versions: Vec<NonBlankText>,
    capabilities: Vec<ElementsProviderCapability>,
}

impl<'de> Deserialize<'de> for ElementsCapabilitiesDocument {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ElementsCapabilitiesDocumentWire::deserialize(deserializer)?;
        if wire.schema_version != ELEMENTS_CAPABILITIES_SCHEMA_VERSION {
            return Err(serde::de::Error::custom(format!(
                "unsupported Elements capabilities version {:?}",
                wire.schema_version
            )));
        }
        if wire.provider != "elements" {
            return Err(serde::de::Error::custom(format!(
                "wrong capabilities provider {:?}",
                wire.provider
            )));
        }
        Ok(Self {
            schema_version: ELEMENTS_CAPABILITIES_SCHEMA_VERSION,
            provider: "elements",
            provider_version: wire.provider_version,
            project_id: wire.project_id,
            reference_versions: wire.reference_versions,
            record_schema_versions: wire.record_schema_versions,
            capabilities: wire.capabilities,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOALS_FIXTURE: &str = r#"{"contract_version":"elements.change-resolution/1.0","capability":"available","project_id":"project:current","provider_version":"elements-test-v4","content_version":"sha256:5afad48d","freshness":"current","changes":[{"native_id":"element-change:active","lifecycle":"resolved","applicability":"applicable"},{"native_id":"element-change:tombstone","lifecycle":"tombstoned"},{"native_id":"element-change:other","project_id":"project:other","lifecycle":"resolved","applicability":"inapplicable"}]}"#;

    #[test]
    fn goals_v1_resolution_fixture_round_trips_losslessly() {
        let document: ElementChangeResolutionDocument =
            serde_json::from_str(GOALS_FIXTURE).unwrap();
        assert_eq!(document.changes().len(), 3);
        assert_eq!(document.freshness(), ChangeResolutionFreshness::Current);
        assert_eq!(serde_json::to_string(&document).unwrap(), GOALS_FIXTURE);
    }

    #[test]
    fn capability_discovery_is_read_only_and_exactly_versioned() {
        let document = ElementsCapabilitiesDocument::baseline(
            NonBlankText::new("elements-rust/0.1.3").unwrap(),
            ProjectId::new("project:elements-rust").unwrap(),
        );
        let value = serde_json::to_value(&document).unwrap();
        assert_eq!(value["provider"], "elements");
        assert_eq!(value["capabilities"][0]["read_only"], true);
        assert_eq!(
            value["capabilities"][0]["contract_version"],
            CHANGE_RESOLUTION_CONTRACT
        );
        assert!(
            !value["record_schema_versions"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("elements.intent/3.0"))
        );
        assert!(
            value["record_schema_versions"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("elements.change/2.0"))
        );
        for version in [
            V8_INTENT_ELEMENT_SCHEMA_VERSION,
            V8_INTENT_VIEW_SCHEMA_VERSION,
            V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION,
            V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION,
            V8_LEGACY_PROJECTION_SCHEMA_VERSION,
        ] {
            assert!(
                value["record_schema_versions"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!(version)),
                "missing advertised v8 schema {version}"
            );
        }
        assert_eq!(
            serde_json::from_value::<ElementsCapabilitiesDocument>(value).unwrap(),
            document
        );
    }

    #[test]
    fn planned_element_resolution_round_trips_exact_current_fact() {
        let document = PlannedElementResolutionDocument::new(
            NonBlankText::new("elements-rust/0.1.3").unwrap(),
            ProjectId::new("project:elements-rust").unwrap(),
            "plan:api".into(),
            PlannedElementAvailability::Available,
            PlannedElementFreshness::Current,
            PlannedElementResolutionStatus::Resolved,
            Some(ResolvedPlannedElement {
                native_id: NonBlankText::new("plan:api").unwrap(),
                current_revision: ResolvedPlannedElementRevision {
                    id: NonBlankText::new("plan-revision:api:2").unwrap(),
                    revision: 2,
                    content_witness: NonBlankText::new(
                        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    )
                    .unwrap(),
                },
                lifecycle: IntentLifecycle::Accepted,
                applicability: PlannedElementApplicability::Applicable,
                plan_kind: PlannedElementKind::Concrete,
                realization_state: PlannedElementRealizationState::Realized,
                observed_element_id: Some(ElementId::new("el:api").unwrap()),
                realization_binding_revision_id: Some(NonBlankText::new("binding:api:2").unwrap()),
            }),
        );
        let bytes = serde_json::to_vec(&document).unwrap();
        assert_eq!(
            serde_json::from_slice::<PlannedElementResolutionDocument>(&bytes).unwrap(),
            document
        );
    }

    #[test]
    fn planned_element_resolution_rejects_incompatible_wire_shapes() {
        let resolved_without_fact = r#"{"contract_version":"elements.planned-element-resolution/1.0","provider":"elements","provider_version":"elements-rust/0.1.3","project_id":"project:test","requested_native_id":"plan:missing","availability":"available","freshness":"current","resolution":"resolved"}"#;
        assert!(
            serde_json::from_str::<PlannedElementResolutionDocument>(resolved_without_fact)
                .is_err()
        );
        let unavailable_but_missing = resolved_without_fact
            .replace(
                r#""availability":"available""#,
                r#""availability":"unavailable""#,
            )
            .replace(r#""resolution":"resolved""#, r#""resolution":"missing""#);
        assert!(
            serde_json::from_str::<PlannedElementResolutionDocument>(&unavailable_but_missing)
                .is_err()
        );
        assert!(
            serde_json::from_str::<PlannedElementResolutionDocument>(
                &resolved_without_fact.replace(
                    PLANNED_ELEMENT_RESOLUTION_CONTRACT,
                    "elements.planned-element-resolution/9.0"
                )
            )
            .is_err()
        );
    }

    #[test]
    fn planned_element_cross_provider_reference_remains_version_4() {
        let fixture = r#"{"reference_version":"4.0","provider":"elements","record_kind":"planned_element","native_id":"plan:api","project_id":"project:elements-rust"}"#;
        let reference: crate::ExternalReference = serde_json::from_str(fixture).unwrap();
        assert_eq!(reference.reference_version(), "4.0");
        assert_eq!(reference.provider().as_str(), "elements");
        assert_eq!(reference.record_kind().as_str(), "planned_element");
        assert_eq!(reference.native_id().as_str(), "plan:api");
        assert_eq!(
            reference.project_id().unwrap().as_str(),
            "project:elements-rust"
        );
        assert_eq!(serde_json::to_string(&reference).unwrap(), fixture);
    }

    #[test]
    fn provider_documents_reject_wrong_versions_providers_and_extra_fields() {
        assert!(
            serde_json::from_str::<ElementChangeResolutionDocument>(
                &GOALS_FIXTURE
                    .replace(CHANGE_RESOLUTION_CONTRACT, "elements.change-resolution/9.0")
            )
            .is_err()
        );
        let capabilities = serde_json::to_string(&ElementsCapabilitiesDocument::baseline(
            NonBlankText::new("elements-rust/0.1.3").unwrap(),
            ProjectId::new("project:elements-rust").unwrap(),
        ))
        .unwrap();
        assert!(
            serde_json::from_str::<ElementsCapabilitiesDocument>(
                &capabilities.replace(r#""provider":"elements""#, r#""provider":"goals""#)
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ElementsCapabilitiesDocument>(&format!(
                "{}{}",
                capabilities.trim_end_matches('}'),
                r#",\"goal_refs\":[]}"#
            ))
            .is_err()
        );
    }
}
