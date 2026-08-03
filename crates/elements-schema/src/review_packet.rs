//! Immutable architecture review packets and bounded role projections.
//!
//! A packet is a retained, digest-addressed subject for discussion.  The
//! packet owns the exact assertion membership that can later be approved, but
//! its ordinary projections intentionally expose only decision-relevant
//! summaries.  These contracts record attribution; they do not grant or
//! evaluate organizational authorization.

use std::{collections::BTreeSet, fmt};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ContentWitness, PlannedArchitectureAssertion, ProjectId, V6Identity,
    is_canonical_whole_second_utc_timestamp,
};

/// Wire schema for one retained packet revision.
pub const REVIEW_PACKET_SCHEMA_VERSION: &str = "elements.review_packet/1.0";
/// Wire schema for concise role-oriented packet projections.
pub const REVIEW_PACKET_PROJECTION_SCHEMA_VERSION: &str = "elements.review_packet_projection/1.0";
/// Maximum exact assertion members in one packet revision.
pub const REVIEW_PACKET_MAX_MEMBERS: usize = 32;
/// Maximum discussion references retained on one packet revision.
pub const REVIEW_PACKET_MAX_DISCUSSION_REFERENCES: usize = 16;
/// Maximum UTF-8 bytes for a packet title or summary.
pub const REVIEW_PACKET_MAX_TEXT_BYTES: usize = 4096;
/// Maximum encoded size of one complete retained packet revision.
pub const REVIEW_PACKET_MAX_BYTES: usize = 256 * 1024;
/// Maximum encoded size of one concise projection.
pub const REVIEW_PACKET_PROJECTION_MAX_BYTES: usize = 32 * 1024;

macro_rules! packet_handle {
    ($(#[$attribute:meta])* $name:ident) => {
        $(#[$attribute])*
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Validates and retains an opaque provider-issued handle.
            ///
            /// # Errors
            ///
            /// Returns [`ReviewPacketHandleError`] for blank handles or
            /// handles containing control characters.
            pub fn new(value: impl Into<String>) -> Result<Self, ReviewPacketHandleError> {
                let value = value.into();
                if value.trim().is_empty() {
                    return Err(ReviewPacketHandleError::Blank);
                }
                if let Some((index, _)) = value
                    .chars()
                    .enumerate()
                    .find(|(_, character)| character.is_control())
                {
                    return Err(ReviewPacketHandleError::ControlCharacter { index });
                }
                Ok(Self(value))
            }

            /// Returns the exact opaque handle.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
            }
        }
    };
}

/// Why an opaque packet handle is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewPacketHandleError {
    /// The handle was blank or whitespace-only.
    Blank,
    /// The handle contains a control character.
    ControlCharacter { index: usize },
}

impl fmt::Display for ReviewPacketHandleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blank => formatter.write_str("review packet handle must not be blank"),
            Self::ControlCharacter { index } => {
                write!(
                    formatter,
                    "review packet handle contains a control character at index {index}"
                )
            }
        }
    }
}

impl std::error::Error for ReviewPacketHandleError {}

packet_handle!(
    /// Opaque handle for a logical review packet across revisions.
    ReviewPacketHandle
);
packet_handle!(
    /// Opaque handle for one immutable review packet revision.
    ReviewPacketRevisionHandle
);

/// A typed principal retained for attribution only.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewPacketPrincipalKind {
    Human,
    Agent,
    Service,
    Importer,
}

/// An actor identity whose authorization is evaluated outside Elements.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketPrincipal {
    pub kind: ReviewPacketPrincipalKind,
    pub id: V6Identity,
}

/// Distinct proposal, approval, and execution attribution.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketAttribution {
    pub proposer: ReviewPacketPrincipal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<ReviewPacketPrincipal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor: Option<ReviewPacketPrincipal>,
}

/// Atomic disposition of the exact retained packet revision.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewPacketDisposition {
    Proposed,
    Accepted,
    Rejected,
    Deferred,
    Superseded,
}

/// Atomicity guarantee attached to a packet's eventual materialization.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewPacketAtomicity {
    AllMembersOrNone,
}

/// A packet revision's immutable lineage.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketLineage {
    pub packet_handle: ReviewPacketHandle,
    pub revision_handle: ReviewPacketRevisionHandle,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_revision_handle: Option<ReviewPacketRevisionHandle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<ContentWitness>,
}

/// Exact membership of one assertion revision in a packet.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketMember {
    pub assertion_id: V6Identity,
    pub assertion_revision_id: V6Identity,
    pub assertion_content_witness: ContentWitness,
    /// Digest of the complete mutation plan that proposed this member.
    pub plan_digest: ContentWitness,
    /// Canonical retained assertion record, never included in concise views.
    pub record: PlannedArchitectureAssertion,
    /// Exact one-record JSONL append unit for later atomic application.
    pub append_jsonl: String,
}

/// A retained, immutable architecture review packet revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacket {
    pub schema_version: String,
    pub lineage: ReviewPacketLineage,
    pub source_content_witness: ContentWitness,
    pub project_id: ProjectId,
    pub title: String,
    pub summary: String,
    pub atomicity: ReviewPacketAtomicity,
    pub disposition: ReviewPacketDisposition,
    pub attribution: ReviewPacketAttribution,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discussion_references: Vec<V6Identity>,
    pub members: Vec<ReviewPacketMember>,
    pub recorded_at: V6Identity,
    /// Digest of all packet fields except this witness.
    pub content_witness: ContentWitness,
}

/// Freshness of a packet relative to a source snapshot supplied by a caller.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewPacketStaleness {
    Current,
    Stale,
    Unknown,
}

impl ReviewPacket {
    /// Returns the packet's source freshness without inventing a missing
    /// source observation.
    #[must_use]
    pub fn staleness_against(&self, current: Option<&ContentWitness>) -> ReviewPacketStaleness {
        match current {
            Some(witness) if witness == &self.source_content_witness => {
                ReviewPacketStaleness::Current
            }
            Some(_) => ReviewPacketStaleness::Stale,
            None => ReviewPacketStaleness::Unknown,
        }
    }

    /// Builds a concise projection for one caller role.
    #[must_use]
    pub fn concise_projection(&self, role: ReviewPacketProjectionRole) -> ReviewPacketProjection {
        let next_actions = match (role, self.disposition) {
            (ReviewPacketProjectionRole::Proposer, ReviewPacketDisposition::Proposed) => {
                vec![ReviewPacketNextAction::RequestReview]
            }
            (ReviewPacketProjectionRole::Reviewer, ReviewPacketDisposition::Proposed) => {
                vec![ReviewPacketNextAction::InspectOrDecide]
            }
            (ReviewPacketProjectionRole::Executor, ReviewPacketDisposition::Accepted) => {
                vec![ReviewPacketNextAction::Materialize]
            }
            (_, ReviewPacketDisposition::Superseded) => {
                vec![ReviewPacketNextAction::UseReplacement]
            }
            _ => Vec::new(),
        };
        ReviewPacketProjection {
            schema_version: REVIEW_PACKET_PROJECTION_SCHEMA_VERSION.to_owned(),
            packet_handle: self.lineage.packet_handle.clone(),
            revision_handle: self.lineage.revision_handle.clone(),
            role,
            revision: self.lineage.revision,
            title: self.title.clone(),
            summary: self.summary.clone(),
            disposition: self.disposition,
            member_count: self.members.len(),
            staleness: ReviewPacketStaleness::Unknown,
            exact_evidence_available: true,
            next_actions,
        }
    }

    /// Builds a concise projection with an explicitly observed source state.
    #[must_use]
    pub fn concise_projection_against(
        &self,
        role: ReviewPacketProjectionRole,
        current_source_witness: Option<&ContentWitness>,
    ) -> ReviewPacketProjection {
        let mut projection = self.concise_projection(role);
        projection.staleness = self.staleness_against(current_source_witness);
        projection
    }

    /// Expands all canonical packet evidence for an expert caller.
    #[must_use]
    pub fn expert_detail(&self) -> ReviewPacketExpertDetail {
        ReviewPacketExpertDetail {
            schema_version: REVIEW_PACKET_SCHEMA_VERSION.to_owned(),
            packet_handle: self.lineage.packet_handle.clone(),
            revision_handle: self.lineage.revision_handle.clone(),
            source_content_witness: self.source_content_witness.clone(),
            content_witness: self.content_witness.clone(),
            lineage: self.lineage.clone(),
            attribution: self.attribution.clone(),
            atomicity: self.atomicity,
            disposition: self.disposition,
            discussion_references: self.discussion_references.clone(),
            members: self.members.clone(),
        }
    }

    /// Validates the complete retained packet and its exact append units.
    #[must_use]
    pub fn validate(&self) -> ReviewPacketValidationResult {
        validate_review_packet(self)
    }
}

/// Role receiving a concise packet projection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewPacketProjectionRole {
    Proposer,
    Reviewer,
    Executor,
}

/// A deliberately small action hint in a role projection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewPacketNextAction {
    RequestReview,
    InspectOrDecide,
    Materialize,
    UseReplacement,
}

/// Concise-by-default packet response. It contains no canonical records or
/// content witnesses.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketProjection {
    pub schema_version: String,
    pub packet_handle: ReviewPacketHandle,
    pub revision_handle: ReviewPacketRevisionHandle,
    pub role: ReviewPacketProjectionRole,
    pub revision: u64,
    pub title: String,
    pub summary: String,
    pub disposition: ReviewPacketDisposition,
    pub member_count: usize,
    pub staleness: ReviewPacketStaleness,
    pub exact_evidence_available: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_actions: Vec<ReviewPacketNextAction>,
}

impl ReviewPacketProjection {
    /// Validates the stable schema and encoded response bound.
    #[must_use]
    pub fn validate(&self) -> ReviewPacketProjectionValidationResult {
        let mut result = ReviewPacketProjectionValidationResult::default();
        if self.schema_version != REVIEW_PACKET_PROJECTION_SCHEMA_VERSION {
            result
                .issues
                .push("unsupported projection schema version".to_owned());
        }
        match serde_json::to_vec(self) {
            Ok(encoded) if encoded.len() <= REVIEW_PACKET_PROJECTION_MAX_BYTES => {}
            Ok(_) => result
                .issues
                .push("projection exceeds encoded byte bound".to_owned()),
            Err(error) => result.issues.push(error.to_string()),
        }
        result
    }
}

/// Validation result for a concise role projection.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketProjectionValidationResult {
    pub issues: Vec<String>,
}

impl ReviewPacketProjectionValidationResult {
    /// Returns true when the projection is outside its wire contract.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.issues.is_empty()
    }
}

/// Explicit expert-detail expansion of a retained packet.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketExpertDetail {
    pub schema_version: String,
    pub packet_handle: ReviewPacketHandle,
    pub revision_handle: ReviewPacketRevisionHandle,
    pub source_content_witness: ContentWitness,
    pub content_witness: ContentWitness,
    pub lineage: ReviewPacketLineage,
    pub attribution: ReviewPacketAttribution,
    pub atomicity: ReviewPacketAtomicity,
    pub disposition: ReviewPacketDisposition,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discussion_references: Vec<V6Identity>,
    pub members: Vec<ReviewPacketMember>,
}

/// Machine-readable selector for progressive evidence expansion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReviewPacketDetailSelector {
    Membership,
    Member { assertion_id: V6Identity },
    Lineage,
    Attribution,
    SourceWitness,
}

/// Targeted evidence returned without expanding unrelated packet fields.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::large_enum_variant)] // targeted member expansion intentionally carries one exact record
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReviewPacketTargetedDetail {
    Membership {
        members: Vec<ReviewPacketMemberSummary>,
    },
    Member {
        member: ReviewPacketMember,
    },
    Lineage {
        lineage: ReviewPacketLineage,
    },
    Attribution {
        attribution: ReviewPacketAttribution,
    },
    SourceWitness {
        source_content_witness: ContentWitness,
        content_witness: ContentWitness,
    },
}

/// Membership detail that keeps canonical assertion records out of a list.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketMemberSummary {
    pub assertion_id: V6Identity,
    pub assertion_revision_id: V6Identity,
    pub assertion_content_witness: ContentWitness,
    pub plan_digest: ContentWitness,
}

/// Error returned when a targeted selector cannot be resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReviewPacketDetailError {
    MemberNotFound { assertion_id: String },
}

impl fmt::Display for ReviewPacketDetailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberNotFound { assertion_id } => {
                write!(formatter, "review packet member not found: {assertion_id}")
            }
        }
    }
}

impl std::error::Error for ReviewPacketDetailError {}

impl ReviewPacket {
    /// Resolves exactly one progressive evidence selector.
    ///
    /// # Errors
    ///
    /// Returns [`ReviewPacketDetailError::MemberNotFound`] when a selected
    /// assertion identity is not an exact packet member.
    pub fn targeted_detail(
        &self,
        selector: &ReviewPacketDetailSelector,
    ) -> Result<ReviewPacketTargetedDetail, ReviewPacketDetailError> {
        Ok(match selector {
            ReviewPacketDetailSelector::Membership => ReviewPacketTargetedDetail::Membership {
                members: self
                    .members
                    .iter()
                    .map(|member| ReviewPacketMemberSummary {
                        assertion_id: member.assertion_id.clone(),
                        assertion_revision_id: member.assertion_revision_id.clone(),
                        assertion_content_witness: member.assertion_content_witness.clone(),
                        plan_digest: member.plan_digest.clone(),
                    })
                    .collect(),
            },
            ReviewPacketDetailSelector::Member { assertion_id } => {
                let member = self
                    .members
                    .iter()
                    .find(|member| member.assertion_id == *assertion_id)
                    .ok_or_else(|| ReviewPacketDetailError::MemberNotFound {
                        assertion_id: assertion_id.to_string(),
                    })?;
                ReviewPacketTargetedDetail::Member {
                    member: member.clone(),
                }
            }
            ReviewPacketDetailSelector::Lineage => ReviewPacketTargetedDetail::Lineage {
                lineage: self.lineage.clone(),
            },
            ReviewPacketDetailSelector::Attribution => ReviewPacketTargetedDetail::Attribution {
                attribution: self.attribution.clone(),
            },
            ReviewPacketDetailSelector::SourceWitness => {
                ReviewPacketTargetedDetail::SourceWitness {
                    source_content_witness: self.source_content_witness.clone(),
                    content_witness: self.content_witness.clone(),
                }
            }
        })
    }
}

/// Stable machine-readable packet validation code.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewPacketValidationCode {
    UnsupportedSchemaVersion,
    EmptyMembers,
    TooManyMembers,
    DuplicateMember,
    NonCanonicalMemberOrder,
    InvalidText,
    InvalidTimestamp,
    InvalidLineage,
    InvalidMemberIdentity,
    InvalidAppendPayload,
    InvalidDisposition,
    TooManyDiscussionReferences,
    InvalidContentWitness,
    PacketTooLarge,
}

/// One deterministic field-level packet validation issue.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketValidationIssue {
    pub code: ReviewPacketValidationCode,
    pub field: String,
    pub message: String,
}

/// Deterministically ordered packet validation result.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPacketValidationResult {
    pub issues: Vec<ReviewPacketValidationIssue>,
}

impl ReviewPacketValidationResult {
    /// Returns true when one or more contract violations were found.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.issues.is_empty()
    }

    fn error(
        &mut self,
        code: ReviewPacketValidationCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.issues.push(ReviewPacketValidationIssue {
            code,
            field: field.into(),
            message: message.into(),
        });
    }

    fn sort(&mut self) {
        self.issues.sort_by(|left, right| {
            (&left.field, left.code, &left.message).cmp(&(&right.field, right.code, &right.message))
        });
    }
}

/// Computes the packet witness after removing its self-referential field.
///
/// # Errors
///
/// Returns a serialization error when the packet cannot be represented as
/// JSON for hashing.
///
/// # Panics
///
/// Panics only if the standard SHA-256 hexadecimal representation is rejected
/// by [`ContentWitness`], which would indicate a programming error.
pub fn compute_review_packet_content_witness(
    packet: &ReviewPacket,
) -> Result<ContentWitness, serde_json::Error> {
    let mut value = serde_json::to_value(packet)?;
    if let Value::Object(object) = &mut value {
        object.remove("content_witness");
    }
    let mut digest = Sha256::new();
    digest.update(b"elements.review-packet.content-witness/1\0");
    digest.update(serde_json::to_vec(&value)?);
    Ok(
        ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
            .expect("SHA-256 formatting is a valid content witness"),
    )
}

/// Validates a complete retained packet and all exact member append units.
#[allow(clippy::too_many_lines)] // one validator keeps all packet invariants visible together
pub fn validate_review_packet(packet: &ReviewPacket) -> ReviewPacketValidationResult {
    let mut result = ReviewPacketValidationResult::default();
    if packet.schema_version != REVIEW_PACKET_SCHEMA_VERSION {
        result.error(
            ReviewPacketValidationCode::UnsupportedSchemaVersion,
            "schema_version",
            format!("must be {REVIEW_PACKET_SCHEMA_VERSION}"),
        );
    }
    if packet.members.is_empty() {
        result.error(
            ReviewPacketValidationCode::EmptyMembers,
            "members",
            "packet must retain at least one exact member",
        );
    }
    if packet.members.len() > REVIEW_PACKET_MAX_MEMBERS {
        result.error(
            ReviewPacketValidationCode::TooManyMembers,
            "members",
            format!("packet may contain at most {REVIEW_PACKET_MAX_MEMBERS} members"),
        );
    }
    for (field, value) in [("title", &packet.title), ("summary", &packet.summary)] {
        if value.trim().is_empty() || value.len() > REVIEW_PACKET_MAX_TEXT_BYTES {
            result.error(
                ReviewPacketValidationCode::InvalidText,
                field,
                format!("must be non-empty and at most {REVIEW_PACKET_MAX_TEXT_BYTES} bytes"),
            );
        }
    }
    if !is_canonical_whole_second_utc_timestamp(packet.recorded_at.as_str()) {
        result.error(
            ReviewPacketValidationCode::InvalidTimestamp,
            "recorded_at",
            "must be a canonical whole-second UTC timestamp",
        );
    }
    if packet.discussion_references.len() > REVIEW_PACKET_MAX_DISCUSSION_REFERENCES {
        result.error(
            ReviewPacketValidationCode::TooManyDiscussionReferences,
            "discussion_references",
            format!(
                "at most {REVIEW_PACKET_MAX_DISCUSSION_REFERENCES} discussion references are retained"
            ),
        );
    }
    if packet.lineage.revision == 0
        || (packet.lineage.revision == 1
            && (packet.lineage.previous_revision_handle.is_some()
                || packet.lineage.previous_content_witness.is_some()))
        || (packet.lineage.revision > 1
            && (packet.lineage.previous_revision_handle.is_none()
                || packet.lineage.previous_content_witness.is_none()))
    {
        result.error(
            ReviewPacketValidationCode::InvalidLineage,
            "lineage",
            "revision 1 has no predecessor; later revisions require both predecessor fields",
        );
    }
    let invalid_attribution = match packet.disposition {
        ReviewPacketDisposition::Proposed => {
            packet.attribution.approver.is_some() || packet.attribution.executor.is_some()
        }
        ReviewPacketDisposition::Accepted => packet.attribution.approver.is_none(),
        ReviewPacketDisposition::Rejected
        | ReviewPacketDisposition::Deferred
        | ReviewPacketDisposition::Superseded => {
            packet.attribution.approver.is_none() || packet.attribution.executor.is_some()
        }
    };
    if invalid_attribution {
        result.error(
            ReviewPacketValidationCode::InvalidDisposition,
            "attribution",
            "proposed packets have proposer-only attribution; decided packets require an approver, and only accepted packets may have an executor",
        );
    }
    let mut identities = BTreeSet::new();
    let mut previous_identity: Option<&str> = None;
    for (index, member) in packet.members.iter().enumerate() {
        let prefix = format!("members[{index}]");
        if !identities.insert(member.assertion_id.as_str()) {
            result.error(
                ReviewPacketValidationCode::DuplicateMember,
                format!("{prefix}.assertion_id"),
                "assertion identities must be unique",
            );
        }
        if previous_identity.is_some_and(|previous| previous >= member.assertion_id.as_str()) {
            result.error(
                ReviewPacketValidationCode::NonCanonicalMemberOrder,
                format!("{prefix}.assertion_id"),
                "members must be ordered by ascending assertion identity",
            );
        }
        previous_identity = Some(member.assertion_id.as_str());
        if member.assertion_id != member.record.assertion_id
            || member.assertion_revision_id != member.record.id
            || member.assertion_content_witness != member.record.content_witness
        {
            result.error(
                ReviewPacketValidationCode::InvalidMemberIdentity,
                prefix.clone(),
                "member identity and witness must match its retained assertion record",
            );
        }
        let expected_append =
            serde_json::to_string(&member.record).map(|encoded| format!("{encoded}\n"));
        if expected_append.as_ref().ok() != Some(&member.append_jsonl) {
            result.error(
                ReviewPacketValidationCode::InvalidAppendPayload,
                format!("{prefix}.append_jsonl"),
                "append payload must be exactly one canonical assertion JSONL record",
            );
        }
    }
    match compute_review_packet_content_witness(packet) {
        Ok(expected) if expected == packet.content_witness => {}
        Ok(expected) => result.error(
            ReviewPacketValidationCode::InvalidContentWitness,
            "content_witness",
            format!("must be {expected}"),
        ),
        Err(error) => result.error(
            ReviewPacketValidationCode::InvalidContentWitness,
            "content_witness",
            error.to_string(),
        ),
    }
    match serde_json::to_vec(packet) {
        Ok(encoded) if encoded.len() <= REVIEW_PACKET_MAX_BYTES => {}
        Ok(_) => result.error(
            ReviewPacketValidationCode::PacketTooLarge,
            "packet",
            format!("packet exceeds {REVIEW_PACKET_MAX_BYTES} bytes"),
        ),
        Err(error) => result.error(
            ReviewPacketValidationCode::PacketTooLarge,
            "packet",
            error.to_string(),
        ),
    }
    result.sort();
    result
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn witness(fill: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", fill.to_string().repeat(64))).unwrap()
    }

    fn record() -> PlannedArchitectureAssertion {
        serde_json::from_value(json!({
            "schema_version": "elements.intent/4.0",
            "record_type": "planned_architecture_assertion",
            "id": "assertion-revision:api:1",
            "assertion_id": "plan:api",
            "revision": 1,
            "content_witness": witness('3'),
            "recorded_at": "2026-08-03T20:00:00Z",
            "project_id": "project:test",
            "lifecycle": "proposed",
            "applicability": { "project_id": "project:test" },
            "provenance": { "kind": "declared", "actor": "agent:test" },
            "rationale": "review API placement",
            "target": {
                "kind": "node",
                "name": "API",
                "description": "public API",
                "element_kind": "file",
                "direct_realization": "required"
            }
        }))
        .unwrap()
    }

    fn packet() -> ReviewPacket {
        let record = record();
        let member = ReviewPacketMember {
            assertion_id: record.assertion_id.clone(),
            assertion_revision_id: record.id.clone(),
            assertion_content_witness: record.content_witness.clone(),
            plan_digest: witness('2'),
            append_jsonl: format!("{}\n", serde_json::to_string(&record).unwrap()),
            record,
        };
        let mut packet = ReviewPacket {
            schema_version: REVIEW_PACKET_SCHEMA_VERSION.to_owned(),
            lineage: ReviewPacketLineage {
                packet_handle: ReviewPacketHandle::new("packet:test").unwrap(),
                revision_handle: ReviewPacketRevisionHandle::new("packet-revision:test:1").unwrap(),
                revision: 1,
                previous_revision_handle: None,
                previous_content_witness: None,
            },
            source_content_witness: witness('1'),
            project_id: ProjectId::new("project:test").unwrap(),
            title: "API review".to_owned(),
            summary: "Review the API placement".to_owned(),
            atomicity: ReviewPacketAtomicity::AllMembersOrNone,
            disposition: ReviewPacketDisposition::Proposed,
            attribution: ReviewPacketAttribution {
                proposer: ReviewPacketPrincipal {
                    kind: ReviewPacketPrincipalKind::Agent,
                    id: V6Identity::new("agent:test").unwrap(),
                },
                approver: None,
                executor: None,
            },
            discussion_references: vec![V6Identity::new("discussion:123").unwrap()],
            members: vec![member],
            recorded_at: V6Identity::new("2026-08-03T20:01:00Z").unwrap(),
            content_witness: witness('0'),
        };
        packet.content_witness = compute_review_packet_content_witness(&packet).unwrap();
        packet
    }

    #[test]
    fn retained_packet_round_trips_and_validates_strictly() {
        let packet = packet();
        let encoded = serde_json::to_value(&packet).unwrap();
        let decoded: ReviewPacket = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded, packet);
        assert!(!decoded.validate().has_errors());
        assert!(
            serde_json::from_value::<ReviewPacket>({
                let mut value = encoded;
                value["unexpected"] = json!(true);
                value
            })
            .is_err()
        );
    }

    #[test]
    fn packet_witness_and_staleness_bind_exact_source_state() {
        let packet = packet();
        assert_eq!(
            packet.staleness_against(Some(&witness('1'))),
            ReviewPacketStaleness::Current
        );
        assert_eq!(
            packet.staleness_against(Some(&witness('f'))),
            ReviewPacketStaleness::Stale
        );
        assert_eq!(
            packet.staleness_against(None),
            ReviewPacketStaleness::Unknown
        );
        let mut changed = packet.clone();
        changed.summary.push_str(" changed");
        assert_ne!(
            compute_review_packet_content_witness(&packet).unwrap(),
            compute_review_packet_content_witness(&changed).unwrap()
        );
    }

    #[test]
    fn concise_projection_omits_canonical_evidence_until_selected() {
        let packet = packet();
        let projection = packet.concise_projection(ReviewPacketProjectionRole::Reviewer);
        let value = serde_json::to_value(&projection).unwrap();
        assert!(!projection.validate().has_errors());
        assert!(value.get("content_witness").is_none());
        assert!(value.get("source_content_witness").is_none());
        assert!(value.get("members").is_none());
        let detail = packet
            .targeted_detail(&ReviewPacketDetailSelector::Member {
                assertion_id: V6Identity::new("plan:api").unwrap(),
            })
            .unwrap();
        assert!(matches!(detail, ReviewPacketTargetedDetail::Member { .. }));
        assert!(
            packet
                .targeted_detail(&ReviewPacketDetailSelector::Member {
                    assertion_id: V6Identity::new("plan:missing").unwrap(),
                })
                .is_err()
        );
    }

    #[test]
    fn validation_rejects_mismatched_members_and_lineage() {
        let mut packet = packet();
        packet.members[0].assertion_id = V6Identity::new("plan:other").unwrap();
        packet.lineage.revision = 2;
        let validation = packet.validate();
        assert!(validation.has_errors());
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.code == ReviewPacketValidationCode::InvalidMemberIdentity)
        );
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.code == ReviewPacketValidationCode::InvalidLineage)
        );
    }

    #[test]
    fn validation_rejects_disposition_attribution_mismatches() {
        let cases = [
            (ReviewPacketDisposition::Proposed, true, false),
            (ReviewPacketDisposition::Proposed, false, true),
            (ReviewPacketDisposition::Accepted, false, false),
            (ReviewPacketDisposition::Rejected, true, true),
            (ReviewPacketDisposition::Deferred, false, false),
        ];
        for (disposition, with_approver, with_executor) in cases {
            let mut packet = packet();
            packet.disposition = disposition;
            let actor = ReviewPacketPrincipal {
                kind: ReviewPacketPrincipalKind::Human,
                id: V6Identity::new("user:reviewer").unwrap(),
            };
            packet.attribution.approver = with_approver.then(|| actor.clone());
            packet.attribution.executor = with_executor.then_some(actor);
            packet.content_witness = compute_review_packet_content_witness(&packet).unwrap();
            assert!(packet.validate().issues.iter().any(|issue| {
                issue.code == ReviewPacketValidationCode::InvalidDisposition
                    && issue.field == "attribution"
            }));
        }
    }
}
