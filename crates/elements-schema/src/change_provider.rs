//! Discoverable read-only provider contracts for exact Element changes.

use serde::{Deserialize, Deserializer, Serialize};

use crate::{ElementChangeId, NonBlankText, ProjectId};

/// Exact capability document version consumed by Goals v0.1.
pub const CHANGE_RESOLUTION_CONTRACT: &str = "elements.change-resolution/1.0";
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
    /// Builds the baseline system-v4 Elements provider advertisement.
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
                text("elements.change_amendment/1.0"),
                text("elements.intent/2.0"),
                text("elements.intent-migration-report/1.0"),
                text("elements.project/1.0"),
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
        assert_eq!(
            serde_json::from_value::<ElementsCapabilitiesDocument>(value).unwrap(),
            document
        );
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
