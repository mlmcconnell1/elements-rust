//! System specification version 4 external references and project identity.

use core::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize};

/// Reference envelope version required by system specification version 4.
pub const REFERENCE_VERSION: &str = "4.0";
/// Stable provider identifier for the Elements domain.
pub const ELEMENTS_PROVIDER: &str = "elements";
/// Stable provider identifier for the Beads work domain.
pub const BEADS_PROVIDER: &str = "beads";
/// Beads' provider-owned work-item record kind.
///
/// Beads names its authoritative native record `Issue` in both its Rust model
/// and JSONL contract. This constant deliberately does not mirror the mutable
/// issue `type` field (`task`, `feature`, and so on).
pub const BEADS_ISSUE_KIND: &str = "issue";
/// Version of the persisted Elements project metadata record.
pub const PROJECT_METADATA_VERSION: &str = "elements.project/1.0";

/// Why an opaque provider-issued identity is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    /// The issued identity is empty.
    Empty,
    /// The issued identity contains a control character at this character index.
    ControlCharacter {
        /// Zero-based character index of the rejected value.
        index: usize,
    },
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("identity must not be empty"),
            Self::ControlCharacter { index } => {
                write!(
                    formatter,
                    "identity contains a control character at index {index}"
                )
            }
        }
    }
}

impl std::error::Error for IdentityError {}

fn validate_identity(value: &str) -> Result<(), IdentityError> {
    if value.is_empty() {
        return Err(IdentityError::Empty);
    }
    if let Some((index, _)) = value
        .chars()
        .enumerate()
        .find(|(_, character)| character.is_control())
    {
        return Err(IdentityError::ControlCharacter { index });
    }
    Ok(())
}

macro_rules! opaque_id {
    ($(#[$attribute:meta])* $name:ident) => {
        $(#[$attribute])*
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Validates and wraps an exact provider-issued identity.
            ///
            /// # Errors
            ///
            /// Returns [`IdentityError`] when the value is empty or contains a
            /// control character.
            pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
                let value = value.into();
                validate_identity(&value)?;
                Ok(Self(value))
            }

            /// Returns the exact opaque identity as issued.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consumes the wrapper without changing the opaque identity.
            #[must_use]
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdentityError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::new(value)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdentityError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(serde::de::Error::custom)
            }
        }
    };
}

opaque_id!(
    /// Exact opaque identity issued by an external provider.
    ExternalNativeId
);
opaque_id!(
    /// Stable opaque identity of a logical software project.
    ProjectId
);
opaque_id!(
    /// Stable Elements-issued identity of an observed or intended Element.
    ElementId
);
opaque_id!(
    /// Stable Elements-issued identity of an immutable Element change.
    ElementChangeId
);
opaque_id!(
    /// Stable Elements-issued identity of an immutable change amendment.
    ChangeAmendmentId
);

/// Why a provider identifier or record kind is syntactically invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceNameError {
    /// The value is empty or its first character is not a lower-case ASCII letter.
    InvalidFirstCharacter,
    /// A later character is outside the field's allowed ASCII alphabet.
    InvalidCharacter {
        /// Zero-based byte index of the rejected ASCII character.
        index: usize,
    },
}

impl fmt::Display for ReferenceNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFirstCharacter => {
                formatter.write_str("value must start with a lower-case ASCII letter")
            }
            Self::InvalidCharacter { index } => {
                write!(
                    formatter,
                    "value contains an invalid character at index {index}"
                )
            }
        }
    }
}

impl std::error::Error for ReferenceNameError {}

fn validate_name(
    value: &str,
    valid_remainder: impl Fn(u8) -> bool,
) -> Result<(), ReferenceNameError> {
    let Some((first, remainder)) = value.as_bytes().split_first() else {
        return Err(ReferenceNameError::InvalidFirstCharacter);
    };
    if !first.is_ascii_lowercase() {
        return Err(ReferenceNameError::InvalidFirstCharacter);
    }
    if let Some((offset, _)) = remainder
        .iter()
        .enumerate()
        .find(|(_, byte)| !valid_remainder(**byte))
    {
        return Err(ReferenceNameError::InvalidCharacter { index: offset + 1 });
    }
    Ok(())
}

/// Stable provider-domain identifier in a cross-domain reference.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ProviderId(String);

impl ProviderId {
    /// Validates a provider ID against `[a-z][a-z0-9._-]*`.
    ///
    /// # Errors
    ///
    /// Returns [`ReferenceNameError`] when the value does not match the grammar.
    pub fn new(value: impl Into<String>) -> Result<Self, ReferenceNameError> {
        let value = value.into();
        validate_name(&value, |byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })?;
        Ok(Self(value))
    }

    /// Returns the provider ID exactly as validated.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ProviderId {
    type Err = ReferenceNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for ProviderId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Provider-owned native record kind in a cross-domain reference.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct RecordKind(String);

impl RecordKind {
    /// Validates a record kind against `[a-z][a-z0-9_]*`.
    ///
    /// # Errors
    ///
    /// Returns [`ReferenceNameError`] when the value does not match the grammar.
    pub fn new(value: impl Into<String>) -> Result<Self, ReferenceNameError> {
        let value = value.into();
        validate_name(&value, |byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
        })?;
        Ok(Self(value))
    }

    /// Returns the record kind exactly as validated.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RecordKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for RecordKind {
    type Err = ReferenceNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for RecordKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// A syntactically valid system specification version 4 external reference.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExternalReference {
    reference_version: &'static str,
    provider: ProviderId,
    record_kind: RecordKind,
    native_id: ExternalNativeId,
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<ProjectId>,
}

impl ExternalReference {
    /// Creates a locally validated version 4 reference without provider contact.
    #[must_use]
    pub const fn new(
        provider: ProviderId,
        record_kind: RecordKind,
        native_id: ExternalNativeId,
        project_id: Option<ProjectId>,
    ) -> Self {
        Self {
            reference_version: REFERENCE_VERSION,
            provider,
            record_kind,
            native_id,
            project_id,
        }
    }

    /// Returns the reference contract version.
    #[must_use]
    pub const fn reference_version(&self) -> &str {
        self.reference_version
    }

    /// Returns the target provider domain.
    #[must_use]
    pub const fn provider(&self) -> &ProviderId {
        &self.provider
    }

    /// Returns the provider-owned target record kind.
    #[must_use]
    pub const fn record_kind(&self) -> &RecordKind {
        &self.record_kind
    }

    /// Returns the exact opaque target identity.
    #[must_use]
    pub const fn native_id(&self) -> &ExternalNativeId {
        &self.native_id
    }

    /// Returns the explicit target project, or `None` for the current project.
    #[must_use]
    pub const fn project_id(&self) -> Option<&ProjectId> {
        self.project_id.as_ref()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalReferenceWire {
    reference_version: String,
    provider: ProviderId,
    record_kind: RecordKind,
    native_id: ExternalNativeId,
    project_id: Option<ProjectId>,
}

impl<'de> Deserialize<'de> for ExternalReference {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ExternalReferenceWire::deserialize(deserializer)?;
        if wire.reference_version != REFERENCE_VERSION {
            return Err(serde::de::Error::custom(
                ReferenceError::UnsupportedVersion {
                    received: wire.reference_version,
                },
            ));
        }
        Ok(Self::new(
            wire.provider,
            wire.record_kind,
            wire.native_id,
            wire.project_id,
        ))
    }
}

/// An Element-change provenance reference restricted to a Beads issue.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct BeadReference(ExternalReference);

impl BeadReference {
    /// Creates a `beads` / `issue` reference without contacting Beads.
    #[must_use]
    pub fn new(native_id: ExternalNativeId, project_id: Option<ProjectId>) -> Self {
        Self(ExternalReference::new(
            ProviderId(BEADS_PROVIDER.to_owned()),
            RecordKind(BEADS_ISSUE_KIND.to_owned()),
            native_id,
            project_id,
        ))
    }

    /// Validates that a general reference has Element `bead_refs` semantics.
    ///
    /// # Errors
    ///
    /// Returns [`ReferenceError`] when the provider is not `beads` or the record
    /// kind is not Beads' authoritative `issue` kind.
    pub fn try_from_external(reference: ExternalReference) -> Result<Self, ReferenceError> {
        if reference.provider().as_str() != BEADS_PROVIDER {
            return Err(ReferenceError::WrongProvider {
                received: reference.provider().as_str().to_owned(),
            });
        }
        if reference.record_kind().as_str() != BEADS_ISSUE_KIND {
            return Err(ReferenceError::WrongRecordKind {
                received: reference.record_kind().as_str().to_owned(),
            });
        }
        Ok(Self(reference))
    }

    /// Returns the validated version 4 envelope.
    #[must_use]
    pub const fn as_external(&self) -> &ExternalReference {
        &self.0
    }

    /// Consumes the association wrapper and returns its envelope.
    #[must_use]
    pub fn into_external(self) -> ExternalReference {
        self.0
    }
}

impl<'de> Deserialize<'de> for BeadReference {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let reference = ExternalReference::deserialize(deserializer)?;
        Self::try_from_external(reference).map_err(serde::de::Error::custom)
    }
}

/// Local validation error for an external reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReferenceError {
    /// The reference envelope contract version is unsupported.
    UnsupportedVersion {
        /// Exact unsupported version supplied by the caller.
        received: String,
    },
    /// An Element `bead_refs` entry targets a provider other than Beads.
    WrongProvider {
        /// Exact syntactically valid provider supplied by the caller.
        received: String,
    },
    /// An Element `bead_refs` entry targets a kind other than a Beads issue.
    WrongRecordKind {
        /// Exact syntactically valid kind supplied by the caller.
        received: String,
    },
}

impl fmt::Display for ReferenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion { received } => write!(
                formatter,
                "reference version {received} is unsupported; expected {REFERENCE_VERSION}"
            ),
            Self::WrongProvider { received } => write!(
                formatter,
                "Element bead provenance requires provider {BEADS_PROVIDER}; received {received}"
            ),
            Self::WrongRecordKind { received } => write!(
                formatter,
                "Element bead provenance requires record kind {BEADS_ISSUE_KIND}; received {received}"
            ),
        }
    }
}

impl std::error::Error for ReferenceError {}

/// Stable metadata identifying the current logical Elements project.
///
/// The project identity is supplied explicitly at initialization. Repository,
/// checkout, worktree, branch, and remote values are deliberately absent so
/// callers cannot accidentally derive logical identity from mutable locations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProjectMetadata {
    schema_version: &'static str,
    provider: &'static str,
    project_id: ProjectId,
}

impl ProjectMetadata {
    /// Creates metadata for one logical Elements project.
    #[must_use]
    pub const fn new(project_id: ProjectId) -> Self {
        Self {
            schema_version: PROJECT_METADATA_VERSION,
            provider: ELEMENTS_PROVIDER,
            project_id,
        }
    }

    /// Returns the project metadata schema version.
    #[must_use]
    pub const fn schema_version(&self) -> &str {
        self.schema_version
    }

    /// Returns the stable provider identifier.
    #[must_use]
    pub const fn provider(&self) -> &str {
        self.provider
    }

    /// Returns the stable logical project identity.
    #[must_use]
    pub const fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectMetadataWire {
    schema_version: String,
    provider: String,
    project_id: ProjectId,
}

impl<'de> Deserialize<'de> for ProjectMetadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ProjectMetadataWire::deserialize(deserializer)?;
        if wire.schema_version != PROJECT_METADATA_VERSION {
            return Err(serde::de::Error::custom(
                ProjectMetadataError::UnsupportedVersion {
                    received: wire.schema_version,
                },
            ));
        }
        if wire.provider != ELEMENTS_PROVIDER {
            return Err(serde::de::Error::custom(
                ProjectMetadataError::WrongProvider {
                    received: wire.provider,
                },
            ));
        }
        Ok(Self::new(wire.project_id))
    }
}

/// Validation error for persisted Elements project metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProjectMetadataError {
    /// The metadata schema version is unsupported.
    UnsupportedVersion {
        /// Exact unsupported version supplied by the caller.
        received: String,
    },
    /// The metadata claims a provider other than Elements.
    WrongProvider {
        /// Exact provider supplied by the caller.
        received: String,
    },
}

impl fmt::Display for ProjectMetadataError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion { received } => write!(
                formatter,
                "project metadata version {received} is unsupported; expected {PROJECT_METADATA_VERSION}"
            ),
            Self::WrongProvider { received } => write!(
                formatter,
                "project metadata requires provider {ELEMENTS_PROVIDER}; received {received}"
            ),
        }
    }
}

impl std::error::Error for ProjectMetadataError {}

#[cfg(test)]
mod tests {
    use super::*;

    const SAME_PROJECT: &str = r#"{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"elements-rust-opaque/a+b?revision=4#result"}"#;
    const CROSS_PROJECT: &str = r#"{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"beads:shared/auth?rev=17","project_id":"project:shared-platform"}"#;
    const PROJECT_METADATA: &str = r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:elements-rust/a+b?stable=yes#identity"}"#;

    #[test]
    fn same_project_bead_reference_round_trips_exactly() -> Result<(), Box<dyn std::error::Error>> {
        let reference: BeadReference = serde_json::from_str(SAME_PROJECT)?;
        assert!(reference.as_external().project_id().is_none());
        assert_eq!(serde_json::to_string(&reference)?, SAME_PROJECT);
        Ok(())
    }

    #[test]
    fn cross_project_reference_preserves_opaque_identities()
    -> Result<(), Box<dyn std::error::Error>> {
        let reference: BeadReference = serde_json::from_str(CROSS_PROJECT)?;
        assert_eq!(
            reference.as_external().native_id().as_str(),
            "beads:shared/auth?rev=17"
        );
        assert_eq!(
            reference.as_external().project_id().map(ProjectId::as_str),
            Some("project:shared-platform")
        );
        assert_eq!(serde_json::to_string(&reference)?, CROSS_PROJECT);
        Ok(())
    }

    #[test]
    fn local_reference_does_not_require_target_resolution() -> Result<(), Box<dyn std::error::Error>>
    {
        let json = r#"{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"does:not:exist"}"#;
        let reference: BeadReference = serde_json::from_str(json)?;
        assert_eq!(
            reference.as_external().native_id().as_str(),
            "does:not:exist"
        );
        Ok(())
    }

    #[test]
    fn bead_reference_rejects_wrong_version_provider_kind_and_extra_fields() {
        let cases = [
            SAME_PROJECT.replace(r#""4.0""#, r#""3.0""#),
            SAME_PROJECT.replace(r#""beads""#, r#""elements""#),
            SAME_PROJECT.replace(r#""issue""#, r#""task""#),
            format!(
                "{}{}",
                SAME_PROJECT.trim_end_matches('}'),
                r#","predicate":"implements"}"#
            ),
        ];
        for json in cases {
            assert!(
                serde_json::from_str::<BeadReference>(&json).is_err(),
                "unexpectedly accepted {json}"
            );
        }
    }

    #[test]
    fn validates_reference_name_grammars_exactly() {
        assert!(ProviderId::new("elements.v4-provider_1").is_ok());
        assert!(ProviderId::new("Elements").is_err());
        assert!(ProviderId::new("4elements").is_err());
        assert!(RecordKind::new("element_change2").is_ok());
        assert!(RecordKind::new("element-change").is_err());
        assert!(RecordKind::new("ElementChange").is_err());
    }

    #[test]
    fn rejects_empty_or_control_character_identities() {
        let empty = SAME_PROJECT.replace("elements-rust-opaque/a+b?revision=4#result", "");
        assert!(serde_json::from_str::<BeadReference>(&empty).is_err());

        let control = SAME_PROJECT.replace(
            "elements-rust-opaque/a+b?revision=4#result",
            "elements-rust-id\\n",
        );
        assert!(serde_json::from_str::<BeadReference>(&control).is_err());

        let empty_project = CROSS_PROJECT.replace("project:shared-platform", "");
        assert!(serde_json::from_str::<BeadReference>(&empty_project).is_err());
    }

    #[test]
    fn stable_project_metadata_round_trips_exactly() -> Result<(), Box<dyn std::error::Error>> {
        let metadata: ProjectMetadata = serde_json::from_str(PROJECT_METADATA)?;
        assert_eq!(
            metadata.project_id().as_str(),
            "project:elements-rust/a+b?stable=yes#identity"
        );
        assert_eq!(serde_json::to_string(&metadata)?, PROJECT_METADATA);
        Ok(())
    }

    #[test]
    fn stable_project_metadata_rejects_invalid_contracts() {
        for json in [
            PROJECT_METADATA.replace("elements.project/1.0", "elements.project/2.0"),
            PROJECT_METADATA.replace(r#""elements""#, r#""goals""#),
            format!(
                "{}{}",
                PROJECT_METADATA.trim_end_matches('}'),
                r#","repository":"/tmp/checkout"}"#
            ),
        ] {
            assert!(
                serde_json::from_str::<ProjectMetadata>(&json).is_err(),
                "unexpectedly accepted {json}"
            );
        }
    }
}
