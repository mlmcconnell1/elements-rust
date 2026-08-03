//! Transport-independent lifecycle service for retained architecture review packets.
//!
//! This service makes one immutable packet revision the subject of proposal,
//! discussion, decision, and application.  It intentionally keeps the
//! assertion decision gate and materializer behind this API: callers resolve a
//! packet handle and exact revision before any lower-level mechanics run.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use elements_core::planned_assertions::{ReviewAttribution, RevisionAttribution};
use elements_schema::{
    ContentWitness, ReviewPacket, ReviewPacketAttribution, ReviewPacketDetailError,
    ReviewPacketDetailSelector, ReviewPacketDisposition, ReviewPacketExpertDetail,
    ReviewPacketMember, ReviewPacketNextAction, ReviewPacketPrincipal, ReviewPacketProjection,
    ReviewPacketProjectionRole, ReviewPacketRevisionHandle, ReviewPacketTargetedDetail, V6Identity,
    compute_review_packet_content_witness,
};
use serde::Serialize;

use crate::{
    ErrorKind, MachineError,
    planned_assertion_workflow::{
        BatchAcceptanceSelection, DEFAULT_PLANNED_ASSERTION_STORE,
        apply_batch_acceptance_with_options, preview_batch_acceptance,
    },
};

/// Canonical append-only packet authority inside a repository.
pub const DEFAULT_REVIEW_PACKET_STORE: &str = ".elements/elements.review-packets.jsonl";
/// Maximum packet records loaded by one service query.
pub const MAX_REVIEW_PACKET_RECORDS: usize = 4096;

/// Exact input used to append a new packet revision.
#[derive(Clone, Debug)]
pub struct ReviewPacketProposal {
    pub packet: ReviewPacket,
}

/// Exact selector for one packet or one immutable packet revision.
#[derive(Clone, Debug)]
pub struct ReviewPacketSelector {
    pub packet_handle: elements_schema::ReviewPacketHandle,
    pub revision_handle: Option<ReviewPacketRevisionHandle>,
}

/// Actor and source compare-and-set evidence for a packet decision.
#[derive(Clone, Debug)]
pub struct ReviewPacketDecisionInput {
    pub actor: ReviewPacketPrincipal,
    pub decided_at: V6Identity,
    pub current_source_content_witness: ContentWitness,
    pub rationale: V6Identity,
}

/// Actor and source evidence for exact materialization.
#[derive(Clone, Debug)]
pub struct ReviewPacketApplyInput {
    pub actor: ReviewPacketPrincipal,
    pub applied_at: V6Identity,
    pub current_source_content_witness: ContentWitness,
}

/// Compact result returned by packet mutation operations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewPacketReceipt {
    pub status: &'static str,
    pub packet_handle: elements_schema::ReviewPacketHandle,
    pub revision_handle: ReviewPacketRevisionHandle,
    pub revision: u64,
    pub disposition: ReviewPacketDisposition,
    pub member_count: usize,
    pub source_content_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_actions: Vec<ReviewPacketNextAction>,
}

/// Result of exact packet materialization, with no canonical plan ceremony.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewPacketApplyReceipt {
    pub packet: ReviewPacketReceipt,
    pub materialization_status: &'static str,
    pub source_content_witness_after: ContentWitness,
    pub byte_count: usize,
}

/// Bounded impact summary over exact packet members.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewPacketImpact {
    pub packet_handle: elements_schema::ReviewPacketHandle,
    pub revision_handle: ReviewPacketRevisionHandle,
    pub member_count: usize,
    pub affected_assertion_ids: Vec<V6Identity>,
    pub atomic: bool,
}

/// Stable comparison of two exact packet revisions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewPacketComparison {
    pub from_revision_handle: ReviewPacketRevisionHandle,
    pub to_revision_handle: ReviewPacketRevisionHandle,
    pub source_changed: bool,
    pub summary_changed: bool,
    pub title_changed: bool,
    pub added_assertion_ids: Vec<V6Identity>,
    pub removed_assertion_ids: Vec<V6Identity>,
    pub changed_assertion_ids: Vec<V6Identity>,
}

/// Stateless packet application service. Durable state is the packet JSONL
/// stream and the existing native assertion authority.
pub struct ReviewPacketService;

impl ReviewPacketService {
    /// Retains a validated initial packet and returns its concise projection.
    ///
    /// # Errors
    ///
    /// Rejects invalid packets, malformed retained history, and persistence failures.
    #[allow(clippy::needless_pass_by_value)] // The proposal is consumed as the durable append candidate.
    pub fn propose(
        repository_root: &Path,
        proposal: ReviewPacketProposal,
        role: ReviewPacketProjectionRole,
    ) -> Result<ReviewPacketProjection, MachineError> {
        if proposal.packet.lineage.revision != 1
            || proposal.packet.lineage.previous_revision_handle.is_some()
            || proposal.packet.lineage.previous_content_witness.is_some()
            || proposal.packet.disposition != ReviewPacketDisposition::Proposed
            || proposal.packet.attribution.approver.is_some()
            || proposal.packet.attribution.executor.is_some()
        {
            return Err(invalid_packet(
                "a proposal must be revision 1 with no predecessor, proposed disposition, and proposer-only attribution"
                    .into(),
            ));
        }
        proposal.packet.validate().issues.first().map_or_else(
            || {
                retain_packet(repository_root, &proposal.packet).map(|status| {
                    let mut projection = proposal.packet.concise_projection(role);
                    if status == "already_retained" {
                        projection.next_actions = vec![ReviewPacketNextAction::InspectOrDecide];
                    }
                    projection
                })
            },
            |issue| Err(invalid_packet(issue.message.clone())),
        )
    }

    /// Returns a concise projection, rejecting an ambiguous packet-only lookup.
    ///
    /// # Errors
    ///
    /// Returns a typed not-found or ambiguity error when the selector is unresolved.
    pub fn summarize(
        repository_root: &Path,
        selector: &ReviewPacketSelector,
        role: ReviewPacketProjectionRole,
        current_source_content_witness: Option<&ContentWitness>,
    ) -> Result<ReviewPacketProjection, MachineError> {
        let packet = resolve_packet(repository_root, selector)?;
        Ok(packet.concise_projection_against(role, current_source_content_witness))
    }

    /// Returns one explicitly selected evidence expansion.
    ///
    /// # Errors
    ///
    /// Returns a typed not-found or ambiguity error when the selector or detail is unresolved.
    pub fn inspect(
        repository_root: &Path,
        selector: &ReviewPacketSelector,
        detail: &ReviewPacketDetailSelector,
    ) -> Result<ReviewPacketTargetedDetail, MachineError> {
        let packet = resolve_packet(repository_root, selector)?;
        packet
            .targeted_detail(detail)
            .map_err(|error| detail_error(&error))
    }

    /// Returns all canonical packet evidence only for an explicit expert call.
    ///
    /// # Errors
    ///
    /// Returns a typed not-found or ambiguity error when the selector is unresolved.
    pub fn expert(
        repository_root: &Path,
        selector: &ReviewPacketSelector,
    ) -> Result<ReviewPacketExpertDetail, MachineError> {
        Ok(resolve_packet(repository_root, selector)?.expert_detail())
    }

    /// Returns the exact member impact without exposing internal gate steps.
    ///
    /// # Errors
    ///
    /// Returns a typed not-found or ambiguity error when the selector is unresolved.
    pub fn impact(
        repository_root: &Path,
        selector: &ReviewPacketSelector,
    ) -> Result<ReviewPacketImpact, MachineError> {
        let packet = resolve_packet(repository_root, selector)?;
        Ok(ReviewPacketImpact {
            packet_handle: packet.lineage.packet_handle,
            revision_handle: packet.lineage.revision_handle,
            member_count: packet.members.len(),
            affected_assertion_ids: packet
                .members
                .iter()
                .map(|member| member.assertion_id.clone())
                .collect(),
            atomic: matches!(
                packet.atomicity,
                elements_schema::ReviewPacketAtomicity::AllMembersOrNone
            ),
        })
    }

    /// Compares two exact retained revisions from the same packet lineage.
    ///
    /// # Errors
    ///
    /// Rejects unresolved selectors and comparisons across different packet lineages.
    pub fn compare(
        repository_root: &Path,
        from: &ReviewPacketSelector,
        to: &ReviewPacketSelector,
    ) -> Result<ReviewPacketComparison, MachineError> {
        let from = resolve_packet(repository_root, from)?;
        let to = resolve_packet(repository_root, to)?;
        if from.lineage.packet_handle != to.lineage.packet_handle {
            return Err(MachineError::new(
                ErrorKind::Conflict,
                "packet comparison requires one logical packet lineage",
                false,
            ));
        }
        let from_members = member_map(&from.members);
        let to_members = member_map(&to.members);
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        for id in to_members.keys() {
            if !from_members.contains_key(id) {
                added.push((*id).clone());
            } else if from_members[id] != to_members[id] {
                changed.push((*id).clone());
            }
        }
        for id in from_members.keys() {
            if !to_members.contains_key(id) {
                removed.push((*id).clone());
            }
        }
        Ok(ReviewPacketComparison {
            from_revision_handle: from.lineage.revision_handle,
            to_revision_handle: to.lineage.revision_handle,
            source_changed: from.source_content_witness != to.source_content_witness,
            summary_changed: from.summary != to.summary,
            title_changed: from.title != to.title,
            added_assertion_ids: added,
            removed_assertion_ids: removed,
            changed_assertion_ids: changed,
        })
    }

    /// Appends a substantive new revision, superseding the selected revision
    /// by lineage rather than mutating its historical bytes.
    ///
    /// # Errors
    ///
    /// Rejects unresolved selectors, broken lineage, invalid revisions, and persistence failures.
    pub fn revise(
        repository_root: &Path,
        selector: &ReviewPacketSelector,
        mut replacement: ReviewPacket,
        role: ReviewPacketProjectionRole,
    ) -> Result<ReviewPacketReceipt, MachineError> {
        let previous = resolve_packet(repository_root, selector)?;
        if replacement.lineage.packet_handle != previous.lineage.packet_handle
            || replacement.lineage.revision != previous.lineage.revision + 1
        {
            return Err(MachineError::new(
                ErrorKind::Conflict,
                "revision must continue the selected packet lineage exactly",
                false,
            ));
        }
        replacement.lineage.previous_revision_handle =
            Some(previous.lineage.revision_handle.clone());
        replacement.lineage.previous_content_witness = Some(previous.content_witness.clone());
        replacement.disposition = ReviewPacketDisposition::Proposed;
        replacement.content_witness = compute_review_packet_content_witness(&replacement)
            .map_err(|error| serialization_error("compute packet revision witness", error))?;
        validate_packet(&replacement)?;
        let status = retain_packet(repository_root, &replacement)?;
        Ok(receipt(&replacement, status, role))
    }

    /// Records an exact accept, reject, or defer decision as a new immutable
    /// packet revision after a source compare-and-set check.
    ///
    /// # Errors
    ///
    /// Rejects stale source state, non-proposed revisions, invalid decisions,
    /// and persistence failures.
    pub fn decide(
        repository_root: &Path,
        selector: &ReviewPacketSelector,
        disposition: ReviewPacketDisposition,
        input: ReviewPacketDecisionInput,
    ) -> Result<ReviewPacketReceipt, MachineError> {
        if matches!(
            disposition,
            ReviewPacketDisposition::Proposed | ReviewPacketDisposition::Superseded
        ) {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                "packet decision must be accepted, rejected, or deferred",
                false,
            ));
        }
        let previous = resolve_packet(repository_root, selector)?;
        require_current_source(&previous, &input.current_source_content_witness)?;
        if previous.disposition != ReviewPacketDisposition::Proposed {
            return Err(MachineError::new(
                ErrorKind::Conflict,
                "only a proposed packet revision may receive a decision",
                false,
            ));
        }
        let mut next = next_revision(&previous, disposition, input.decided_at);
        next.attribution.approver = Some(input.actor);
        if !input.rationale.as_str().is_empty() {
            next.summary = format!("{} — {}", next.summary, input.rationale);
        }
        next.content_witness = compute_review_packet_content_witness(&next)
            .map_err(|error| serialization_error("compute packet decision witness", error))?;
        validate_packet(&next)?;
        let status = retain_packet(repository_root, &next)?;
        Ok(receipt(&next, status, ReviewPacketProjectionRole::Reviewer))
    }

    /// Materializes exactly one accepted packet through the native atomic
    /// assertion workflow and records executor attribution as a new revision.
    ///
    /// # Errors
    ///
    /// Rejects stale or unapproved packets, invalid native assertion batches,
    /// materialization failures, and persistence failures.
    pub fn apply(
        repository_root: &Path,
        selector: &ReviewPacketSelector,
        input: ReviewPacketApplyInput,
    ) -> Result<ReviewPacketApplyReceipt, MachineError> {
        let approved_packet = resolve_packet(repository_root, selector)?;
        require_current_source(&approved_packet, &input.current_source_content_witness)?;
        if approved_packet.disposition != ReviewPacketDisposition::Accepted {
            return Err(MachineError::new(
                ErrorKind::Conflict,
                "only an exactly accepted packet may be materialized",
                false,
            ));
        }
        let approver_principal = approved_packet
            .attribution
            .approver
            .clone()
            .ok_or_else(|| {
                MachineError::new(
                    ErrorKind::Conflict,
                    "accepted packet has no approver attribution",
                    false,
                )
            })?;
        let rationale = V6Identity::new("accepted review packet")
            .map_err(|error| invalid_packet(error.to_string()))?;
        let selections = approved_packet
            .members
            .iter()
            .map(|member| {
                let revision_id = V6Identity::new(format!(
                    "{}:review-packet:{}",
                    member.assertion_id, approved_packet.lineage.revision_handle
                ))
                .map_err(|error| invalid_packet(error.to_string()))?;
                Ok(BatchAcceptanceSelection {
                    assertion_id: member.assertion_id.clone(),
                    revision_id: member.assertion_revision_id.clone(),
                    content_witness: member.assertion_content_witness.clone(),
                    attribution: RevisionAttribution {
                        revision_id,
                        recorded_at: member.record.recorded_at.clone(),
                        provenance: member.record.provenance.clone(),
                    },
                    review: ReviewAttribution {
                        actor: approver_principal.id.clone(),
                        authority_witness: approved_packet.content_witness.clone(),
                        rationale: rationale.clone(),
                    },
                })
            })
            .collect::<Result<Vec<_>, MachineError>>()?;
        let preview = preview_batch_acceptance(
            &repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE),
            selections,
        )?;
        if preview.source_content_witness != approved_packet.source_content_witness.as_str() {
            return Err(MachineError::new(
                ErrorKind::StaleState,
                "review packet source stream changed after approval",
                true,
            )
            .with_detail(
                "expected_source_witness",
                approved_packet.source_content_witness.as_str(),
            )
            .with_detail("actual_source_witness", preview.source_content_witness));
        }
        let applied = apply_batch_acceptance_with_options(
            &repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE),
            &preview,
            false,
        )?;
        let mut completed = next_revision(
            &approved_packet,
            ReviewPacketDisposition::Accepted,
            input.applied_at,
        );
        completed.attribution.executor = Some(input.actor);
        completed.content_witness = compute_review_packet_content_witness(&completed)
            .map_err(|error| serialization_error("compute packet application witness", error))?;
        validate_packet(&completed)?;
        let status = retain_packet(repository_root, &completed)?;
        Ok(ReviewPacketApplyReceipt {
            packet: receipt(&completed, status, ReviewPacketProjectionRole::Executor),
            materialization_status: applied.status,
            source_content_witness_after: ContentWitness::new(applied.source_content_witness_after)
                .map_err(|error| invalid_packet(error.to_string()))?,
            byte_count: applied.byte_count,
        })
    }
}

fn next_revision(
    previous: &ReviewPacket,
    disposition: ReviewPacketDisposition,
    recorded_at: V6Identity,
) -> ReviewPacket {
    let revision = previous.lineage.revision + 1;
    ReviewPacket {
        schema_version: previous.schema_version.clone(),
        lineage: elements_schema::ReviewPacketLineage {
            packet_handle: previous.lineage.packet_handle.clone(),
            revision_handle: ReviewPacketRevisionHandle::new(format!(
                "{}:{revision}",
                previous.lineage.packet_handle
            ))
            .expect("packet revision handle derived from a valid packet handle"),
            revision,
            previous_revision_handle: Some(previous.lineage.revision_handle.clone()),
            previous_content_witness: Some(previous.content_witness.clone()),
        },
        source_content_witness: previous.source_content_witness.clone(),
        project_id: previous.project_id.clone(),
        title: previous.title.clone(),
        summary: previous.summary.clone(),
        atomicity: previous.atomicity,
        disposition,
        attribution: ReviewPacketAttribution {
            proposer: previous.attribution.proposer.clone(),
            approver: previous.attribution.approver.clone(),
            executor: previous.attribution.executor.clone(),
        },
        discussion_references: previous.discussion_references.clone(),
        members: previous.members.clone(),
        recorded_at,
        content_witness: previous.content_witness.clone(),
    }
}

fn receipt(
    packet: &ReviewPacket,
    status: &'static str,
    role: ReviewPacketProjectionRole,
) -> ReviewPacketReceipt {
    ReviewPacketReceipt {
        status,
        packet_handle: packet.lineage.packet_handle.clone(),
        revision_handle: packet.lineage.revision_handle.clone(),
        revision: packet.lineage.revision,
        disposition: packet.disposition,
        member_count: packet.members.len(),
        source_content_witness: packet.source_content_witness.clone(),
        warnings: Vec::new(),
        next_actions: packet.concise_projection(role).next_actions,
    }
}

fn member_map(
    members: &[ReviewPacketMember],
) -> std::collections::BTreeMap<&V6Identity, &ReviewPacketMember> {
    members
        .iter()
        .map(|member| (&member.assertion_id, member))
        .collect()
}

fn validate_packet(packet: &ReviewPacket) -> Result<(), MachineError> {
    packet
        .validate()
        .issues
        .first()
        .map_or(Ok(()), |issue| Err(invalid_packet(issue.message.clone())))
}

fn require_current_source(
    packet: &ReviewPacket,
    current: &ContentWitness,
) -> Result<(), MachineError> {
    if &packet.source_content_witness == current {
        Ok(())
    } else {
        Err(MachineError::new(
            ErrorKind::StaleState,
            "review packet source witness is stale",
            true,
        )
        .with_detail(
            "expected_source_witness",
            packet.source_content_witness.as_str(),
        )
        .with_detail("actual_source_witness", current.as_str()))
    }
}

fn packet_path(repository_root: &Path) -> PathBuf {
    repository_root.join(DEFAULT_REVIEW_PACKET_STORE)
}

fn retain_packet(
    repository_root: &Path,
    packet: &ReviewPacket,
) -> Result<&'static str, MachineError> {
    validate_packet(packet)?;
    let path = packet_path(repository_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| io_error("create packet store", parent, error))?;
    }
    let records = load_packets(&path)?;
    if let Some(existing) = records
        .iter()
        .find(|existing| existing.lineage.revision_handle == packet.lineage.revision_handle)
    {
        if existing == packet {
            return Ok("already_retained");
        }
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "packet revision handle is retained with different content",
            false,
        ));
    }
    let bytes = serde_json::to_vec(packet)
        .map_err(|error| serialization_error("encode packet revision", error))?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|error| io_error("open packet store", &path, error))?;
    if fs::metadata(&path).is_ok_and(|metadata| metadata.len() > 0) {
        file.write_all(b"\n")
            .map_err(|error| io_error("separate packet records", &path, error))?;
    }
    file.write_all(&bytes)
        .map_err(|error| io_error("append packet revision", &path, error))?;
    file.write_all(b"\n")
        .map_err(|error| io_error("terminate packet revision", &path, error))?;
    file.sync_all()
        .map_err(|error| io_error("sync packet store", &path, error))?;
    Ok("retained")
}

fn load_packets(path: &Path) -> Result<Vec<ReviewPacket>, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error("read packet store", path, error)),
    };
    let mut packets = Vec::new();
    for (line_number, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if packets.len() >= MAX_REVIEW_PACKET_RECORDS {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                "review packet store exceeds query bound",
                false,
            ));
        }
        let packet: ReviewPacket = serde_json::from_slice(line).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("invalid packet record at line {}: {error}", line_number + 1),
                false,
            )
        })?;
        validate_packet(&packet)?;
        packets.push(packet);
    }
    Ok(packets)
}

fn resolve_packet(
    repository_root: &Path,
    selector: &ReviewPacketSelector,
) -> Result<ReviewPacket, MachineError> {
    let records = load_packets(&packet_path(repository_root))?;
    let candidates = records
        .into_iter()
        .filter(|packet| packet.lineage.packet_handle == selector.packet_handle)
        .collect::<Vec<_>>();
    if let Some(revision) = &selector.revision_handle {
        return candidates
            .into_iter()
            .find(|packet| packet.lineage.revision_handle == *revision)
            .ok_or_else(|| not_found("review packet revision is not retained"));
    }
    match candidates.as_slice() {
        [] => Err(not_found("review packet is not retained")),
        [packet] => Ok(packet.clone()),
        _ => Err(MachineError::new(
            ErrorKind::Conflict,
            "packet handle is ambiguous; select an exact revision handle",
            true,
        )),
    }
}

fn detail_error(error: &ReviewPacketDetailError) -> MachineError {
    MachineError::new(ErrorKind::NotFound, error.to_string(), false)
}

fn invalid_packet(message: String) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn not_found(message: &str) -> MachineError {
    MachineError::new(ErrorKind::NotFound, message, true)
}

fn io_error(action: &str, path: &Path, error: impl std::fmt::Display) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{action} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}

fn serialization_error(action: &str, error: impl std::fmt::Display) -> MachineError {
    MachineError::new(ErrorKind::Internal, format!("{action}: {error}"), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        PlannedArchitectureAssertion, ReviewPacketAtomicity, ReviewPacketHandle,
        ReviewPacketPrincipalKind, V6Record, compute_v6_content_witness,
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};

    fn witness(fill: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", fill.to_string().repeat(64))).unwrap()
    }

    fn packet() -> ReviewPacket {
        let mut record: PlannedArchitectureAssertion = serde_json::from_value(json!({
            "schema_version": "elements.intent/4.0",
            "record_type": "planned_architecture_assertion",
            "id": "assertion-revision:service:1",
            "assertion_id": "plan:service",
            "revision": 1,
            "content_witness": witness('3'),
            "recorded_at": "2026-08-03T20:30:00Z",
            "project_id": "project:test",
            "lifecycle": "proposed",
            "applicability": {"project_id":"project:test"},
            "provenance": {"kind":"declared","actor":"agent:test"},
            "rationale": "review service",
            "target": {"kind":"node","name":"Service","description":"service","element_kind":"file","direct_realization":"required"}
        })).unwrap();
        record.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(record.clone())).unwrap();
        let member = ReviewPacketMember {
            assertion_id: record.assertion_id.clone(),
            assertion_revision_id: record.id.clone(),
            assertion_content_witness: record.content_witness.clone(),
            plan_digest: witness('2'),
            append_jsonl: format!("{}\n", serde_json::to_string(&record).unwrap()),
            record,
        };
        let mut packet = ReviewPacket {
            schema_version: elements_schema::REVIEW_PACKET_SCHEMA_VERSION.into(),
            lineage: elements_schema::ReviewPacketLineage {
                packet_handle: ReviewPacketHandle::new("packet:service").unwrap(),
                revision_handle: ReviewPacketRevisionHandle::new("packet:service:1").unwrap(),
                revision: 1,
                previous_revision_handle: None,
                previous_content_witness: None,
            },
            source_content_witness: witness('1'),
            project_id: elements_schema::ProjectId::new("project:test").unwrap(),
            title: "Service review".into(),
            summary: "Review service placement".into(),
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
            discussion_references: Vec::new(),
            members: vec![member],
            recorded_at: V6Identity::new("2026-08-03T20:30:00Z").unwrap(),
            content_witness: witness('0'),
        };
        packet.content_witness = compute_review_packet_content_witness(&packet).unwrap();
        packet
    }

    fn proposal() -> ReviewPacketProposal {
        ReviewPacketProposal { packet: packet() }
    }

    fn file_witness(bytes: &[u8]) -> ContentWitness {
        let mut digest = Sha256::new();
        digest.update(b"elements.intent/4.0-planned-assertion-source/1\0");
        digest.update(bytes);
        ContentWitness::new(format!("sha256:{:x}", digest.finalize())).unwrap()
    }

    #[test]
    fn service_retains_exact_revisions_and_rejects_ambiguous_shortcuts() {
        let root = tempfile::tempdir().unwrap();
        let first = ReviewPacketService::propose(
            root.path(),
            proposal(),
            ReviewPacketProjectionRole::Reviewer,
        )
        .unwrap();
        assert_eq!(first.member_count, 1);
        let selector = ReviewPacketSelector {
            packet_handle: ReviewPacketHandle::new("packet:service").unwrap(),
            revision_handle: None,
        };
        let mut replacement = packet();
        replacement.lineage.revision = 2;
        replacement.lineage.revision_handle =
            ReviewPacketRevisionHandle::new("packet:service:2").unwrap();
        ReviewPacketService::revise(
            root.path(),
            &selector,
            replacement,
            ReviewPacketProjectionRole::Reviewer,
        )
        .unwrap();
        assert!(
            ReviewPacketService::summarize(
                root.path(),
                &selector,
                ReviewPacketProjectionRole::Reviewer,
                None
            )
            .is_err()
        );
        let exact = ReviewPacketSelector {
            packet_handle: selector.packet_handle.clone(),
            revision_handle: Some(ReviewPacketRevisionHandle::new("packet:service:1").unwrap()),
        };
        let detail = ReviewPacketService::inspect(
            root.path(),
            &exact,
            &ReviewPacketDetailSelector::Membership,
        )
        .unwrap();
        assert!(matches!(
            detail,
            ReviewPacketTargetedDetail::Membership { .. }
        ));
        let impact = ReviewPacketService::impact(root.path(), &exact).unwrap();
        assert_eq!(
            impact.affected_assertion_ids,
            [V6Identity::new("plan:service").unwrap()]
        );
    }

    #[test]
    fn service_concise_projection_is_stable_and_does_not_expand_evidence() {
        let root = tempfile::tempdir().unwrap();
        let first = ReviewPacketService::propose(
            root.path(),
            proposal(),
            ReviewPacketProjectionRole::Reviewer,
        )
        .unwrap();
        let second = ReviewPacketService::propose(
            root.path(),
            proposal(),
            ReviewPacketProjectionRole::Reviewer,
        )
        .unwrap();
        let encoded = serde_json::to_vec(&first).unwrap();
        assert_eq!(first, second);
        assert!(!String::from_utf8_lossy(&encoded).contains("append_jsonl"));
        assert!(encoded.len() <= elements_schema::REVIEW_PACKET_PROJECTION_MAX_BYTES);
    }

    #[test]
    fn service_rejects_non_initial_or_predecided_proposals_without_writing() {
        let cases = [
            (2, ReviewPacketDisposition::Proposed, false, false),
            (1, ReviewPacketDisposition::Accepted, true, false),
            (1, ReviewPacketDisposition::Rejected, true, false),
            (1, ReviewPacketDisposition::Accepted, true, true),
        ];
        for (revision, disposition, with_approver, with_executor) in cases {
            let root = tempfile::tempdir().unwrap();
            let mut candidate = packet();
            candidate.lineage.revision = revision;
            if revision > 1 {
                candidate.lineage.revision_handle =
                    ReviewPacketRevisionHandle::new("packet:service:2").unwrap();
                candidate.lineage.previous_revision_handle =
                    Some(ReviewPacketRevisionHandle::new("packet:service:1").unwrap());
                candidate.lineage.previous_content_witness = Some(witness('9'));
            }
            candidate.disposition = disposition;
            let actor = ReviewPacketPrincipal {
                kind: ReviewPacketPrincipalKind::Human,
                id: V6Identity::new("user:reviewer").unwrap(),
            };
            candidate.attribution.approver = with_approver.then(|| actor.clone());
            candidate.attribution.executor = with_executor.then_some(actor);
            candidate.content_witness = compute_review_packet_content_witness(&candidate).unwrap();

            let error = ReviewPacketService::propose(
                root.path(),
                ReviewPacketProposal { packet: candidate },
                ReviewPacketProjectionRole::Reviewer,
            )
            .unwrap_err();
            assert_eq!(error.kind, ErrorKind::InvalidInput);
            assert!(!root.path().join(DEFAULT_REVIEW_PACKET_STORE).exists());
        }
    }

    #[test]
    fn service_rejects_stale_decisions_before_retaining_a_revision() {
        let root = tempfile::tempdir().unwrap();
        ReviewPacketService::propose(
            root.path(),
            proposal(),
            ReviewPacketProjectionRole::Reviewer,
        )
        .unwrap();
        let selector = ReviewPacketSelector {
            packet_handle: ReviewPacketHandle::new("packet:service").unwrap(),
            revision_handle: Some(ReviewPacketRevisionHandle::new("packet:service:1").unwrap()),
        };
        let error = ReviewPacketService::decide(
            root.path(),
            &selector,
            ReviewPacketDisposition::Accepted,
            ReviewPacketDecisionInput {
                actor: ReviewPacketPrincipal {
                    kind: ReviewPacketPrincipalKind::Human,
                    id: V6Identity::new("user:test").unwrap(),
                },
                decided_at: V6Identity::new("2026-08-03T20:31:00Z").unwrap(),
                current_source_content_witness: witness('f'),
                rationale: V6Identity::new("reviewed exact packet").unwrap(),
            },
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert!(
            !fs::read_to_string(root.path().join(DEFAULT_REVIEW_PACKET_STORE))
                .unwrap()
                .contains("accepted")
        );
    }

    #[test]
    fn service_decides_and_applies_one_exact_accepted_packet() {
        let root = tempfile::tempdir().unwrap();
        let initial = packet();
        let native_path = root.path().join(DEFAULT_PLANNED_ASSERTION_STORE);
        fs::create_dir_all(native_path.parent().unwrap()).unwrap();
        fs::write(&native_path, initial.members[0].append_jsonl.as_bytes()).unwrap();
        let source = file_witness(&fs::read(&native_path).unwrap());
        let mut proposal = initial;
        proposal.source_content_witness = source.clone();
        proposal.content_witness = compute_review_packet_content_witness(&proposal).unwrap();
        ReviewPacketService::propose(
            root.path(),
            ReviewPacketProposal { packet: proposal },
            ReviewPacketProjectionRole::Reviewer,
        )
        .unwrap();
        let first = ReviewPacketSelector {
            packet_handle: ReviewPacketHandle::new("packet:service").unwrap(),
            revision_handle: Some(ReviewPacketRevisionHandle::new("packet:service:1").unwrap()),
        };
        let accepted = ReviewPacketService::decide(
            root.path(),
            &first,
            ReviewPacketDisposition::Accepted,
            ReviewPacketDecisionInput {
                actor: ReviewPacketPrincipal {
                    kind: ReviewPacketPrincipalKind::Human,
                    id: V6Identity::new("user:test").unwrap(),
                },
                decided_at: V6Identity::new("2026-08-03T20:31:00Z").unwrap(),
                current_source_content_witness: source.clone(),
                rationale: V6Identity::new("reviewed exact packet").unwrap(),
            },
        )
        .unwrap();
        assert_eq!(accepted.disposition, ReviewPacketDisposition::Accepted);
        let accepted_selector = ReviewPacketSelector {
            packet_handle: first.packet_handle,
            revision_handle: Some(accepted.revision_handle),
        };
        let applied = ReviewPacketService::apply(
            root.path(),
            &accepted_selector,
            ReviewPacketApplyInput {
                actor: ReviewPacketPrincipal {
                    kind: ReviewPacketPrincipalKind::Agent,
                    id: V6Identity::new("agent:executor").unwrap(),
                },
                applied_at: V6Identity::new("2026-08-03T20:32:00Z").unwrap(),
                current_source_content_witness: source,
            },
        )
        .unwrap();
        assert_eq!(applied.materialization_status, "applied");
        assert_eq!(
            applied.source_content_witness_after,
            file_witness(&fs::read(native_path).unwrap())
        );
        assert_eq!(load_packets(&packet_path(root.path())).unwrap().len(), 3);
    }
}
