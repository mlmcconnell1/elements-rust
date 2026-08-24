//! Retained, revisioned planned-to-observed correspondence.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    ApplicabilityContext, AssertionLifecycle, ContentWitness, CorrespondenceCandidateDisposition,
    CorrespondenceRevision, ObservedElementRecord, PlannedArchitectureAssertion,
    PlannedAssertionTarget, RelationshipTypeDefinition, V6Record, compute_v6_content_witness,
};
use serde::Serialize;

use crate::{DomainError, DomainErrorKind};

/// Hard ceiling for one correspondence query.
pub const MAX_CORRESPONDENCE_QUERY_LIMIT: usize = 1_000;

/// Explicit current resolution state. Candidate ranking never selects a primary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrespondenceResolutionState {
    NoCandidates,
    OneCandidate,
    Resolved,
    Ambiguous,
    Stale,
    Incompatible,
    Conflicting,
    Superseded,
}

/// One current correspondence with its effective, conflict-aware resolution.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CorrespondenceResolution {
    pub record: CorrespondenceRevision,
    pub state: CorrespondenceResolutionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_primary_element_id: Option<String>,
    pub candidate_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superseded_by: Vec<String>,
}

/// Deterministic bounded query page.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CorrespondencePage<T> {
    pub records: Vec<T>,
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
    pub has_more: bool,
}

/// Validated immutable correspondence histories and exact authoritative inputs.
#[derive(Clone, Debug, Default)]
pub struct RetainedCorrespondences {
    histories: BTreeMap<String, Vec<CorrespondenceRevision>>,
    current_plan_revisions: BTreeSet<String>,
    accepted_current_nodes: BTreeSet<String>,
    supersession_successors: BTreeMap<String, String>,
}

impl RetainedCorrespondences {
    /// Builds histories and verifies exact planned, observed, and definition witnesses.
    ///
    /// # Errors
    /// Rejects malformed/gapped histories or unresolved and mismatched exact inputs.
    pub fn try_from_records(
        records: impl IntoIterator<Item = V6Record>,
    ) -> Result<Self, DomainError> {
        Self::try_from_records_with_policy(records, false)
    }

    /// Builds correspondence state for a digest-bound mutation plan.
    ///
    /// Existing revisions may refer to older observation snapshots, so their
    /// compatible candidates are treated as historical evidence during plan
    /// validation. The mutation workflow separately validates the new record
    /// against the exact current observation context before it is retained or
    /// applied.
    ///
    /// # Errors
    /// Rejects malformed/gapped histories, unresolved relationships, or
    /// invalid supersession lineage.
    pub fn try_from_records_allow_stale_compatible(
        records: impl IntoIterator<Item = V6Record>,
    ) -> Result<Self, DomainError> {
        Self::try_from_records_with_policy(records, true)
    }

    /// Validates one proposed correspondence against exact authoritative
    /// assertion, observation, and relationship-definition inputs.
    ///
    /// This deliberately does not validate unrelated historical
    /// correspondences; mutation callers use it to keep the requested record
    /// strict while allowing unrelated stale history to remain append-only.
    ///
    /// # Errors
    /// Rejects malformed inputs or any compatible candidate without an exact
    /// observed witness in the supplied context.
    pub fn validate_exact_correspondence_inputs(
        records: impl IntoIterator<Item = V6Record>,
        correspondence: &CorrespondenceRevision,
    ) -> Result<(), DomainError> {
        let records = records.into_iter().collect::<Vec<_>>();
        let validation = elements_schema::validate_v6_records(&records);
        if let Some(issue) = validation.issues.first() {
            return Err(invalid(format!(
                "{} {}: {}",
                issue.record_id, issue.field, issue.message
            )));
        }

        let assertions = records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        let observed = records
            .iter()
            .filter_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        let definitions = records
            .iter()
            .filter_map(|record| match record {
                V6Record::RelationshipType(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        verify_exact_inputs(
            correspondence,
            &assertions,
            &observed,
            &definitions,
            correspondence.selected_primary_element_id.is_none(),
        )
    }

    fn try_from_records_with_policy(
        records: impl IntoIterator<Item = V6Record>,
        allow_stale_compatible: bool,
    ) -> Result<Self, DomainError> {
        let records = records.into_iter().collect::<Vec<_>>();
        let validation = elements_schema::validate_v6_records(&records);
        if let Some(issue) = validation.issues.first() {
            return Err(invalid(format!(
                "{} {}: {}",
                issue.record_id, issue.field, issue.message
            )));
        }

        let assertions = records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        let observed = records
            .iter()
            .filter_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        let definitions = records
            .iter()
            .filter_map(|record| match record {
                V6Record::RelationshipType(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        let superseded_revision_ids = records
            .iter()
            .filter_map(|record| match record {
                V6Record::Correspondence(value) => value
                    .supersedes
                    .as_ref()
                    .map(|anchor| anchor.predecessor_revision_id.as_str()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();

        let current_assertions = current_assertion_revisions(&assertions);
        let current_plan_revisions = current_assertions
            .iter()
            .map(|record| record.id.to_string())
            .collect::<BTreeSet<_>>();
        let accepted_current_nodes = current_assertions
            .iter()
            .filter(|record| {
                record.lifecycle == AssertionLifecycle::Accepted
                    && matches!(record.target, PlannedAssertionTarget::Node { .. })
            })
            .map(|record| record.id.to_string())
            .collect::<BTreeSet<_>>();

        let mut histories = BTreeMap::<String, Vec<CorrespondenceRevision>>::new();
        for correspondence in records.iter().filter_map(|record| match record {
            V6Record::Correspondence(value) => Some(value.clone()),
            _ => None,
        }) {
            // A historical revision can retain the witness from the snapshot
            // against which it was reviewed even after a later revision has
            // made that observation stale.  Current heads, including a new
            // record being planned, remain strict: compatible candidates must
            // resolve to the exact observed witness in the current context.
            let has_later_revision = records.iter().any(|record| {
                matches!(record, V6Record::Correspondence(other)
                    if other.correspondence_id == correspondence.correspondence_id
                        && other.revision > correspondence.revision)
            });
            verify_exact_inputs(
                &correspondence,
                &assertions,
                &observed,
                &definitions,
                allow_stale_compatible
                    || has_later_revision
                    || superseded_revision_ids.contains(correspondence.revision_id.as_str()),
            )?;
            histories
                .entry(correspondence.correspondence_id.to_string())
                .or_default()
                .push(correspondence);
        }
        for history in histories.values_mut() {
            history.sort_by_key(|record| record.revision);
            validate_history(history)?;
        }
        let supersession_successors = validate_supersession_lineage(&histories)?;
        validate_terminal_primary_selections(&histories, &current_assertions)?;
        Ok(Self {
            histories,
            current_plan_revisions,
            accepted_current_nodes,
            supersession_successors,
        })
    }

    /// Immutable history in ascending revision order.
    #[must_use]
    pub fn history(&self, correspondence_id: &str) -> &[CorrespondenceRevision] {
        self.histories
            .get(correspondence_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Bounded immutable history page in ascending revision order.
    ///
    /// # Errors
    /// Rejects zero/oversized limits and offsets beyond the retained collection.
    pub fn history_page(
        &self,
        correspondence_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<CorrespondencePage<CorrespondenceRevision>, DomainError> {
        page(self.history(correspondence_id), offset, limit)
    }

    /// Bounded history with effective lifecycle state for every retained revision.
    ///
    /// Superseded predecessors remain queryable and are never rewritten or
    /// omitted from the underlying immutable history.
    ///
    /// # Errors
    /// Rejects zero/oversized limits and offsets beyond the retained collection.
    pub fn history_resolution_page(
        &self,
        correspondence_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<CorrespondencePage<CorrespondenceResolution>, DomainError> {
        let conflicts = self.primary_conflicts();
        let records = self
            .history(correspondence_id)
            .iter()
            .map(|record| self.resolve(record, &conflicts))
            .collect::<Vec<_>>();
        page(&records, offset, limit)
    }

    /// Current revisions in stable logical-identity order.
    ///
    /// # Errors
    /// Rejects an invalid bound or offset.
    pub fn current_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<CorrespondencePage<CorrespondenceResolution>, DomainError> {
        let conflicts = self.primary_conflicts();
        let records = self
            .histories
            .values()
            .filter_map(|history| history.last())
            .map(|record| self.resolve(record, &conflicts))
            .collect::<Vec<_>>();
        page(&records, offset, limit)
    }

    /// Canonicalizes and validates the next immutable revision without mutation.
    ///
    /// # Errors
    /// Rejects a revision gap, duplicate exact identity, or malformed evidence.
    pub fn preview_append(
        &self,
        record: CorrespondenceRevision,
    ) -> Result<CorrespondenceRevision, DomainError> {
        let history = self.history(record.correspondence_id.as_str());
        let expected = history
            .last()
            .map_or(1, |current| current.revision.saturating_add(1));
        if record.revision != expected {
            return Err(conflict(format!(
                "correspondence {:?} next revision must be {expected}, found {}",
                record.correspondence_id.as_str(),
                record.revision
            )));
        }
        if self
            .histories
            .values()
            .flatten()
            .any(|retained| retained.revision_id == record.revision_id)
        {
            return Err(conflict(format!(
                "correspondence revision identity {:?} is already retained",
                record.revision_id.as_str()
            )));
        }
        finalize_correspondence(record)
    }

    /// Current records for one stable planned assertion and exact context/plane.
    ///
    /// # Errors
    /// Rejects an invalid bound/offset or a context that cannot be encoded.
    pub fn current_for_planned(
        &self,
        planned_assertion_id: &str,
        applicability: &ApplicabilityContext,
        semantic_plane: &str,
        offset: usize,
        limit: usize,
    ) -> Result<CorrespondencePage<CorrespondenceResolution>, DomainError> {
        let expected_context = context_key(applicability)?;
        let conflicts = self.primary_conflicts();
        let records = self
            .histories
            .values()
            .filter_map(|history| history.last())
            .filter(|record| {
                record.planned_assertion_id.as_str() == planned_assertion_id
                    && record.semantic_plane.as_str() == semantic_plane
                    && context_key(&record.applicability).is_ok_and(|key| key == expected_context)
            })
            .map(|record| self.resolve(record, &conflicts))
            .collect::<Vec<_>>();
        page(&records, offset, limit)
    }

    /// Reverse lookup by observed Element, scoped to exact context and plane.
    ///
    /// # Errors
    /// Rejects an invalid bound/offset or a context that cannot be encoded.
    pub fn current_for_observed(
        &self,
        observed_element_id: &str,
        applicability: &ApplicabilityContext,
        semantic_plane: &str,
        offset: usize,
        limit: usize,
    ) -> Result<CorrespondencePage<CorrespondenceResolution>, DomainError> {
        let expected_context = context_key(applicability)?;
        let conflicts = self.primary_conflicts();
        let records = self
            .histories
            .values()
            .filter_map(|history| history.last())
            .filter(|record| {
                record.semantic_plane.as_str() == semantic_plane
                    && context_key(&record.applicability).is_ok_and(|key| key == expected_context)
                    && (record
                        .selected_primary_element_id
                        .as_ref()
                        .is_some_and(|element| element.as_str() == observed_element_id)
                        || record.candidates.iter().any(|candidate| {
                            candidate.observed_element_id.as_str() == observed_element_id
                        }))
            })
            .map(|record| self.resolve(record, &conflicts))
            .collect::<Vec<_>>();
        page(&records, offset, limit)
    }

    fn primary_conflicts(&self) -> BTreeSet<String> {
        let mut planned = BTreeMap::<(String, String, String), Vec<String>>::new();
        let mut observed = BTreeMap::<(String, String, String), Vec<String>>::new();
        for record in self.histories.values().filter_map(|history| history.last()) {
            if !self
                .accepted_current_nodes
                .contains(record.planned_assertion_revision_id.as_str())
            {
                continue;
            }
            let Some(primary) = &record.selected_primary_element_id else {
                continue;
            };
            let Ok(context) = context_key(&record.applicability) else {
                continue;
            };
            planned
                .entry((
                    context.clone(),
                    record.semantic_plane.to_string(),
                    record.planned_assertion_id.to_string(),
                ))
                .or_default()
                .push(record.correspondence_id.to_string());
            observed
                .entry((
                    context,
                    record.semantic_plane.to_string(),
                    primary.to_string(),
                ))
                .or_default()
                .push(record.correspondence_id.to_string());
        }
        planned
            .into_values()
            .chain(observed.into_values())
            .filter(|ids| ids.len() > 1)
            .flatten()
            .collect()
    }

    fn resolve(
        &self,
        record: &CorrespondenceRevision,
        conflicts: &BTreeSet<String>,
    ) -> CorrespondenceResolution {
        let current_plan = self
            .current_plan_revisions
            .contains(record.planned_assertion_revision_id.as_str());
        let conflicting = conflicts.contains(record.correspondence_id.as_str())
            || record.candidates.iter().any(|candidate| {
                candidate.disposition == CorrespondenceCandidateDisposition::Conflicting
            });
        let superseded_by = self
            .supersession_successors
            .get(record.revision_id.as_str())
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        let state = if !superseded_by.is_empty() {
            CorrespondenceResolutionState::Superseded
        } else if conflicting {
            CorrespondenceResolutionState::Conflicting
        } else if !current_plan
            || record
                .candidates
                .iter()
                .any(|candidate| candidate.disposition == CorrespondenceCandidateDisposition::Stale)
        {
            CorrespondenceResolutionState::Stale
        } else if record.candidates.iter().any(|candidate| {
            candidate.disposition == CorrespondenceCandidateDisposition::Incompatible
        }) && !record.candidates.iter().any(|candidate| {
            candidate.disposition == CorrespondenceCandidateDisposition::Compatible
        }) {
            CorrespondenceResolutionState::Incompatible
        } else if record.ambiguous
            || record
                .candidates
                .iter()
                .filter(|candidate| {
                    candidate.disposition == CorrespondenceCandidateDisposition::Compatible
                })
                .count()
                > 1
        {
            CorrespondenceResolutionState::Ambiguous
        } else if record.candidates.is_empty() {
            CorrespondenceResolutionState::NoCandidates
        } else if record.selected_primary_element_id.is_some() {
            CorrespondenceResolutionState::Resolved
        } else {
            CorrespondenceResolutionState::OneCandidate
        };
        let effective_primary_element_id = (state == CorrespondenceResolutionState::Resolved)
            .then(|| {
                record
                    .selected_primary_element_id
                    .as_ref()
                    .map(ToString::to_string)
            })
            .flatten();
        CorrespondenceResolution {
            record: record.clone(),
            state,
            effective_primary_element_id,
            candidate_count: record.candidates.len(),
            superseded_by,
        }
    }
}

/// Rejects a selected primary counterpart when the referenced assertion is a
/// terminal current node. Historical correspondence revisions remain valid;
/// only the current head is subject to this invariant.
fn validate_terminal_primary_selections(
    histories: &BTreeMap<String, Vec<CorrespondenceRevision>>,
    current_assertions: &[&PlannedArchitectureAssertion],
) -> Result<(), DomainError> {
    for record in histories.values().filter_map(|history| history.last()) {
        let Some(assertion) = current_assertions
            .iter()
            .find(|candidate| candidate.assertion_id == record.planned_assertion_id)
        else {
            continue;
        };
        if matches!(
            assertion.lifecycle,
            AssertionLifecycle::Withdrawn
                | AssertionLifecycle::NotApplicable
                | AssertionLifecycle::Superseded
        ) && matches!(assertion.target, PlannedAssertionTarget::Node { .. })
            && record.selected_primary_element_id.is_some()
        {
            return Err(conflict(format!(
                "current terminal node assertion {:?} cannot retain selected correspondence {:?}",
                assertion.assertion_id.as_str(),
                record.correspondence_id.as_str()
            )));
        }
    }
    Ok(())
}

fn current_assertion_revisions<'a>(
    assertions: &'a [&'a PlannedArchitectureAssertion],
) -> Vec<&'a PlannedArchitectureAssertion> {
    let mut current = BTreeMap::<&str, &PlannedArchitectureAssertion>::new();
    for assertion in assertions {
        current
            .entry(assertion.assertion_id.as_str())
            .and_modify(|retained| {
                if assertion.revision > retained.revision {
                    *retained = assertion;
                }
            })
            .or_insert(assertion);
    }
    current.into_values().collect()
}

fn verify_exact_inputs(
    record: &CorrespondenceRevision,
    assertions: &[&PlannedArchitectureAssertion],
    observed: &[&ObservedElementRecord],
    definitions: &[&RelationshipTypeDefinition],
    allow_stale_compatible: bool,
) -> Result<(), DomainError> {
    let planned = assertions
        .iter()
        .find(|candidate| candidate.id == record.planned_assertion_revision_id)
        .ok_or_else(|| {
            conflict(format!(
                "correspondence {:?} references unknown planned revision {:?}",
                record.correspondence_id.as_str(),
                record.planned_assertion_revision_id.as_str()
            ))
        })?;
    if planned.assertion_id != record.planned_assertion_id
        || planned.content_witness != record.planned_assertion_witness
    {
        return Err(conflict(format!(
            "correspondence {:?} planned identity or witness does not match exact revision",
            record.correspondence_id.as_str()
        )));
    }
    for candidate in &record.candidates {
        let exact = observed.iter().any(|observed| {
            observed.id == candidate.observed_element_id
                && observed.content_witness == candidate.observed_state_witness
                && observed.snapshot == record.snapshot
                && context_key(&observed.applicability).ok()
                    == context_key(&record.applicability).ok()
        });
        if !exact
            && candidate.disposition == CorrespondenceCandidateDisposition::Compatible
            && !allow_stale_compatible
        {
            return Err(conflict(format!(
                "compatible candidate {:?} lacks an exact observed witness in the correspondence snapshot/context",
                candidate.observed_element_id.as_str()
            )));
        }
    }
    for (revision_id, witness) in record
        .relationship_definition_revision_ids
        .iter()
        .zip(&record.relationship_definition_witnesses)
    {
        if !definitions.iter().any(|definition| {
            definition.id == *revision_id && definition.content_witness == *witness
        }) {
            return Err(conflict(format!(
                "relationship definition {:?} does not resolve with its exact witness",
                revision_id.as_str()
            )));
        }
    }
    Ok(())
}

fn validate_history(history: &[CorrespondenceRevision]) -> Result<(), DomainError> {
    let Some(first) = history.first() else {
        return Ok(());
    };
    for (expected, record) in (1_u64..).zip(history) {
        if record.revision != expected {
            return Err(conflict(format!(
                "correspondence {:?} expected contiguous revision {expected}, found {}",
                first.correspondence_id.as_str(),
                record.revision
            )));
        }
    }
    Ok(())
}

fn validate_supersession_lineage(
    histories: &BTreeMap<String, Vec<CorrespondenceRevision>>,
) -> Result<BTreeMap<String, String>, DomainError> {
    let mut successors = BTreeMap::new();
    for history in histories.values() {
        for (index, replacement) in history.iter().enumerate() {
            let Some(anchor) = &replacement.supersedes else {
                continue;
            };
            let predecessor = index
                .checked_sub(1)
                .and_then(|position| history.get(position))
                .ok_or_else(|| {
                    conflict(format!(
                        "correspondence {:?} replacement must supersede its current predecessor",
                        replacement.revision_id.as_str()
                    ))
                })?;
            let predecessor_selected = predecessor
                .selected_primary_element_id
                .as_ref()
                .ok_or_else(|| {
                    conflict(format!(
                        "correspondence {:?} predecessor has no selected primary counterpart",
                        predecessor.revision_id.as_str()
                    ))
                })?;
            if anchor.predecessor_correspondence_id != replacement.correspondence_id
                || anchor.predecessor_revision_id != predecessor.revision_id
                || anchor.predecessor_content_witness != predecessor.content_witness
                || predecessor_selected != &anchor.predecessor_selected_primary_element_id
                || anchor.predecessor_snapshot != predecessor.snapshot
            {
                return Err(conflict(format!(
                    "correspondence {:?} supersession anchor does not match its exact predecessor",
                    replacement.revision_id.as_str()
                )));
            }
            let predecessor_witness = predecessor
                .candidates
                .iter()
                .find(|candidate| {
                    candidate.observed_element_id == anchor.predecessor_selected_primary_element_id
                })
                .map(|candidate| &candidate.observed_state_witness)
                .ok_or_else(|| {
                    conflict(format!(
                        "correspondence {:?} predecessor anchor lacks its selected candidate",
                        predecessor.revision_id.as_str()
                    ))
                })?;
            if predecessor_witness != &anchor.predecessor_observed_state_witness {
                return Err(conflict(format!(
                    "correspondence {:?} predecessor observed-state witness does not match",
                    predecessor.revision_id.as_str()
                )));
            }
            if successors
                .insert(
                    predecessor.revision_id.to_string(),
                    replacement.revision_id.to_string(),
                )
                .is_some()
            {
                return Err(conflict(format!(
                    "correspondence {:?} has multiple superseding successors",
                    predecessor.revision_id.as_str()
                )));
            }
        }
    }
    Ok(successors)
}

fn context_key(context: &ApplicabilityContext) -> Result<String, DomainError> {
    let mut canonical = context.clone();
    canonical.scope_element_ids.sort();
    canonical.scope_element_ids.dedup();
    canonical.scope_path_patterns.sort();
    canonical.scope_path_patterns.dedup();
    canonical.build_features.sort();
    canonical.build_features.dedup();
    serde_json::to_string(&canonical).map_err(|error| {
        DomainError::new(
            DomainErrorKind::Internal,
            format!("encode correspondence applicability: {error}"),
            true,
        )
    })
}

fn page<T: Clone>(
    records: &[T],
    offset: usize,
    limit: usize,
) -> Result<CorrespondencePage<T>, DomainError> {
    if limit == 0 || limit > MAX_CORRESPONDENCE_QUERY_LIMIT {
        return Err(invalid(format!(
            "correspondence query limit must be in 1..={MAX_CORRESPONDENCE_QUERY_LIMIT}"
        )));
    }
    if offset > records.len() {
        return Err(invalid("correspondence query offset exceeds total"));
    }
    let end = offset.saturating_add(limit).min(records.len());
    Ok(CorrespondencePage {
        records: records[offset..end].to_vec(),
        offset,
        limit,
        total: records.len(),
        has_more: end < records.len(),
    })
}

/// Canonicalizes unordered correspondence evidence and computes its witness.
///
/// # Errors
/// Rejects duplicated candidates and malformed resulting records.
pub fn finalize_correspondence(
    mut record: CorrespondenceRevision,
) -> Result<CorrespondenceRevision, DomainError> {
    record.candidates.sort_by(|left, right| {
        left.observed_element_id
            .cmp(&right.observed_element_id)
            .then_with(|| {
                left.observed_state_witness
                    .cmp(&right.observed_state_witness)
            })
    });
    if record
        .candidates
        .windows(2)
        .any(|pair| pair[0].observed_element_id == pair[1].observed_element_id)
    {
        return Err(invalid("duplicate correspondence candidate identity"));
    }
    record.supporting_evidence.sort_by(|left, right| {
        left.semantic_plane
            .cmp(&right.semantic_plane)
            .then_with(|| left.observed_element_id.cmp(&right.observed_element_id))
            .then_with(|| left.relationship_type_id.cmp(&right.relationship_type_id))
    });
    record.analyzer_versions.sort();
    record.analyzer_versions.dedup();
    record.input_witnesses.sort();
    record.input_witnesses.dedup();
    let mut definitions = record
        .relationship_definition_revision_ids
        .into_iter()
        .zip(record.relationship_definition_witnesses)
        .collect::<Vec<_>>();
    definitions.sort();
    definitions.dedup();
    (
        record.relationship_definition_revision_ids,
        record.relationship_definition_witnesses,
    ) = definitions.into_iter().unzip();

    record.content_witness = zero_witness();
    record.content_witness = compute_v6_content_witness(&V6Record::Correspondence(record.clone()))
        .map_err(|error| {
            DomainError::new(
                DomainErrorKind::Internal,
                format!("compute correspondence content witness: {error}"),
                true,
            )
        })?;
    let validation = V6Record::Correspondence(record.clone()).validate();
    if let Some(issue) = validation.issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    Ok(record)
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("fixed zero SHA-256 witness is valid")
}

fn invalid(message: impl Into<String>) -> DomainError {
    DomainError::new(DomainErrorKind::InvalidInput, message, false)
}

fn conflict(message: impl Into<String>) -> DomainError {
    DomainError::new(DomainErrorKind::Conflict, message, false)
}

#[cfg(test)]
mod tests {
    use elements_schema::{
        CorrespondenceCandidate, CorrespondenceMechanism, CorrespondenceSupersessionAnchor,
        ProjectId, SnapshotWitness, V6_CORRESPONDENCE_SCHEMA_VERSION,
        V6_PLANNED_ASSERTION_SCHEMA_VERSION, V6_SEMANTIC_GRAPH_SCHEMA_VERSION, V6Identity,
        V6Provenance, V6ProvenanceKind,
    };
    use serde_json::json;

    use super::*;

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn witness(character: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", character.to_string().repeat(64))).unwrap()
    }

    fn context(plane: &str, reversed_scope: bool) -> ApplicabilityContext {
        serde_json::from_value(json!({
            "project_id": "project:test",
            "semantic_plane": plane,
            "scope_element_ids": if reversed_scope {
                vec!["el:z", "el:a"]
            } else {
                vec!["el:a", "el:z"]
            }
        }))
        .unwrap()
    }

    fn snapshot(plane: &str) -> SnapshotWitness {
        SnapshotWitness {
            snapshot_id: id(&format!("snapshot:{plane}")),
            content_witness: witness('1'),
            observed_at: id("2026-07-27T12:00:00Z"),
            provider_id: id("elements"),
            input_witnesses: vec![witness('2')],
        }
    }

    fn provenance() -> V6Provenance {
        V6Provenance {
            kind: V6ProvenanceKind::Declared,
            actor: id("user:reviewer"),
            authority_witness: Some(witness('3')),
        }
    }

    fn planned(stable: &str, revision_id: &str, lifecycle: AssertionLifecycle) -> V6Record {
        let mut record = PlannedArchitectureAssertion {
            schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
            record_type: "planned_architecture_assertion".into(),
            id: id(revision_id),
            assertion_id: id(stable),
            revision: 1,
            content_witness: witness('0'),
            recorded_at: id("2026-07-27T12:01:00Z"),
            project_id: ProjectId::new("project:test").unwrap(),
            lifecycle,
            applicability: context("semantic", false),
            provenance: provenance(),
            rationale: "Retained node".into(),
            target: serde_json::from_value(json!({
                "kind": "node",
                "element_kind": "package",
                "name": "API",
                "direct_realization": "required"
            }))
            .unwrap(),
            realization_work_refs: Vec::new(),
            lifecycle_decision: (lifecycle == AssertionLifecycle::Accepted).then(|| {
                serde_json::from_value(json!({
                    "kind": "acceptance",
                    "actor": "user:reviewer",
                    "authority_witness": witness('3'),
                    "decided_at": "2026-07-27T12:01:00Z",
                    "rationale": "Accepted"
                }))
                .unwrap()
            }),
        };
        record.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(record.clone())).unwrap();
        V6Record::PlannedAssertion(record)
    }

    fn observed(element_id: &str, plane: &str) -> V6Record {
        let mut record = ObservedElementRecord {
            schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            record_type: "observed_element".into(),
            id: id(element_id),
            revision_id: id(&format!("observed:{plane}:{element_id}")),
            element_kind: id("package"),
            name: Some("API".into()),
            semantic_locator: None,
            source_fragments: serde_json::from_value(json!([
                {
                    "repo_relative_path": "src/api.rs",
                    "language": "rust",
                    "line_start": 1,
                    "line_end": 10,
                    "input_witness": witness('4')
                },
                {
                    "repo_relative_path": "generated/api.rs",
                    "language": "rust",
                    "line_start": 1,
                    "line_end": 8,
                    "input_witness": witness('5')
                }
            ]))
            .unwrap(),
            source_scope: elements_schema::ObservedSourceScope::default(),
            content_witness: witness('0'),
            snapshot: snapshot(plane),
            applicability: context(plane, false),
            provenance: provenance(),
            recorded_at: id("2026-07-27T12:02:00Z"),
        };
        record.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(record.clone())).unwrap();
        V6Record::ObservedElement(record)
    }

    fn correspondence(
        stable: &str,
        revision_id: &str,
        planned: &PlannedArchitectureAssertion,
        observed: Option<&ObservedElementRecord>,
        plane: &str,
        reversed_context: bool,
    ) -> V6Record {
        let candidates = observed.map_or_else(Vec::new, |observed| {
            vec![CorrespondenceCandidate {
                observed_element_id: observed.id.clone(),
                observed_state_witness: observed.content_witness.clone(),
                disposition: CorrespondenceCandidateDisposition::Compatible,
                confidence: 1.0,
                rationale: id("Exact reviewed match"),
            }]
        });
        let selected_primary_element_id = observed.map(|record| record.id.clone());
        let record = CorrespondenceRevision {
            schema_version: V6_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "correspondence_revision".into(),
            correspondence_id: id(stable),
            revision_id: id(revision_id),
            revision: 1,
            content_witness: witness('0'),
            planned_assertion_id: planned.assertion_id.clone(),
            planned_assertion_revision_id: planned.id.clone(),
            planned_assertion_witness: planned.content_witness.clone(),
            semantic_plane: id(plane),
            mechanism: CorrespondenceMechanism::Declared,
            mechanism_evidence: id("review:correspondence"),
            candidates,
            supporting_evidence: serde_json::from_value(json!([
                {
                    "observed_element_id": "source-fragment:api",
                    "observed_state_witness": witness('4'),
                    "semantic_plane": "source",
                    "rationale": "Source fragment evidence"
                },
                {
                    "observed_element_id": "runtime:api:1",
                    "observed_state_witness": witness('5'),
                    "semantic_plane": "runtime",
                    "relationship_type_id": "elements.core/instantiates",
                    "rationale": "Legitimate cross-plane evidence"
                }
            ]))
            .unwrap(),
            selected_primary_element_id,
            ambiguous: false,
            confidence: observed.map(|_| 1.0),
            analyzer_versions: vec![id("analyzer:test/1.0")],
            relationship_definition_revision_ids: Vec::new(),
            relationship_definition_witnesses: Vec::new(),
            input_witnesses: vec![planned.content_witness.clone(), witness('2')],
            snapshot: snapshot(plane),
            applicability: context(plane, reversed_context),
            supersedes: None,
            provenance: provenance(),
            recorded_at: id("2026-07-27T12:03:00Z"),
        };
        V6Record::Correspondence(finalize_correspondence(record).unwrap())
    }

    fn as_planned(record: &V6Record) -> &PlannedArchitectureAssertion {
        let V6Record::PlannedAssertion(record) = record else {
            panic!("planned")
        };
        record
    }

    fn as_observed(record: &V6Record) -> &ObservedElementRecord {
        let V6Record::ObservedElement(record) = record else {
            panic!("observed")
        };
        record
    }

    #[test]
    fn conflicts_are_symmetric_and_never_choose_by_input_order() {
        let plan_a = planned(
            "assertion:a",
            "assertion-revision:a:1",
            AssertionLifecycle::Accepted,
        );
        let plan_b = planned(
            "assertion:b",
            "assertion-revision:b:1",
            AssertionLifecycle::Accepted,
        );
        let implementation = observed("el:api", "semantic");
        let correspondence_a = correspondence(
            "correspondence:a",
            "correspondence-revision:a:1",
            as_planned(&plan_a),
            Some(as_observed(&implementation)),
            "semantic",
            false,
        );
        let correspondence_b = correspondence(
            "correspondence:b",
            "correspondence-revision:b:1",
            as_planned(&plan_b),
            Some(as_observed(&implementation)),
            "semantic",
            true,
        );
        let retained = RetainedCorrespondences::try_from_records([
            correspondence_b,
            implementation,
            plan_b,
            correspondence_a,
            plan_a,
        ])
        .unwrap();

        let page = retained.current_page(0, 10).unwrap();
        assert_eq!(page.total, 2);
        assert!(page.records.iter().all(|record| {
            record.state == CorrespondenceResolutionState::Conflicting
                && record.effective_primary_element_id.is_none()
        }));
        assert_eq!(
            page.records
                .iter()
                .map(|record| record.record.correspondence_id.as_str())
                .collect::<Vec<_>>(),
            ["correspondence:a", "correspondence:b"]
        );
    }

    #[test]
    fn zero_one_stale_incompatible_and_multiple_candidates_stay_explicit() {
        let plan = planned(
            "assertion:a",
            "assertion-revision:a:1",
            AssertionLifecycle::Accepted,
        );
        let implementation = observed("el:api", "semantic");
        let zero = correspondence(
            "correspondence:zero",
            "correspondence-revision:zero:1",
            as_planned(&plan),
            None,
            "semantic",
            false,
        );
        let retained =
            RetainedCorrespondences::try_from_records([plan.clone(), implementation.clone(), zero])
                .unwrap();
        assert_eq!(
            retained.current_page(0, 10).unwrap().records[0].state,
            CorrespondenceResolutionState::NoCandidates
        );

        let V6Record::Correspondence(mut one) = correspondence(
            "correspondence:one",
            "correspondence-revision:one:1",
            as_planned(&plan),
            Some(as_observed(&implementation)),
            "semantic",
            false,
        ) else {
            unreachable!()
        };
        one.selected_primary_element_id = None;
        one.confidence = None;
        one = finalize_correspondence(one).unwrap();
        let retained = RetainedCorrespondences::try_from_records([
            plan.clone(),
            implementation.clone(),
            V6Record::Correspondence(one.clone()),
        ])
        .unwrap();
        assert_eq!(
            retained.current_page(0, 10).unwrap().records[0].state,
            CorrespondenceResolutionState::OneCandidate
        );

        one.candidates[0].disposition = CorrespondenceCandidateDisposition::Stale;
        one = finalize_correspondence(one).unwrap();
        let retained = RetainedCorrespondences::try_from_records([
            plan.clone(),
            implementation.clone(),
            V6Record::Correspondence(one.clone()),
        ])
        .unwrap();
        assert_eq!(
            retained.current_page(0, 10).unwrap().records[0].state,
            CorrespondenceResolutionState::Stale
        );

        one.candidates[0].disposition = CorrespondenceCandidateDisposition::Incompatible;
        one = finalize_correspondence(one).unwrap();
        let retained = RetainedCorrespondences::try_from_records([
            plan.clone(),
            implementation.clone(),
            V6Record::Correspondence(one),
        ])
        .unwrap();
        assert_eq!(
            retained.current_page(0, 10).unwrap().records[0].state,
            CorrespondenceResolutionState::Incompatible
        );
    }

    #[test]
    fn multiple_compatible_candidates_remain_ambiguous() {
        let plan = planned(
            "assertion:a",
            "assertion-revision:a:1",
            AssertionLifecycle::Accepted,
        );
        let implementation = observed("el:api", "semantic");
        let second_implementation = observed("el:worker", "semantic");
        let V6Record::Correspondence(mut multiple) = correspondence(
            "correspondence:multiple",
            "correspondence-revision:multiple:1",
            as_planned(&plan),
            Some(as_observed(&implementation)),
            "semantic",
            false,
        ) else {
            unreachable!()
        };
        multiple.candidates.push(CorrespondenceCandidate {
            observed_element_id: as_observed(&second_implementation).id.clone(),
            observed_state_witness: as_observed(&second_implementation).content_witness.clone(),
            disposition: CorrespondenceCandidateDisposition::Compatible,
            confidence: 0.8,
            rationale: id("Second compatible match"),
        });
        multiple.selected_primary_element_id = None;
        multiple.ambiguous = true;
        multiple.confidence = None;
        let multiple = finalize_correspondence(multiple).unwrap();
        let retained = RetainedCorrespondences::try_from_records([
            plan,
            implementation,
            second_implementation,
            V6Record::Correspondence(multiple),
        ])
        .unwrap();
        assert_eq!(
            retained.current_page(0, 10).unwrap().records[0].state,
            CorrespondenceResolutionState::Ambiguous
        );
    }

    #[test]
    fn primary_uniqueness_does_not_include_supporting_or_cross_plane_evidence() {
        let plan_a = planned(
            "assertion:a",
            "assertion-revision:a:1",
            AssertionLifecycle::Accepted,
        );
        let plan_b = planned(
            "assertion:b",
            "assertion-revision:b:1",
            AssertionLifecycle::Accepted,
        );
        let semantic = observed("el:api", "semantic");
        let runtime = observed("el:api", "runtime");
        let correspondence_a = correspondence(
            "correspondence:a",
            "correspondence-revision:a:1",
            as_planned(&plan_a),
            Some(as_observed(&semantic)),
            "semantic",
            false,
        );
        let correspondence_b = correspondence(
            "correspondence:b",
            "correspondence-revision:b:1",
            as_planned(&plan_b),
            Some(as_observed(&runtime)),
            "runtime",
            false,
        );
        let retained = RetainedCorrespondences::try_from_records([
            plan_a,
            plan_b,
            semantic,
            runtime,
            correspondence_a,
            correspondence_b,
        ])
        .unwrap();

        assert!(
            retained
                .current_page(0, 10)
                .unwrap()
                .records
                .iter()
                .all(|record| record.state == CorrespondenceResolutionState::Resolved)
        );
    }

    #[test]
    fn history_is_contiguous_bounded_and_canonicalized() {
        let plan = planned(
            "assertion:a",
            "assertion-revision:a:1",
            AssertionLifecycle::Accepted,
        );
        let implementation = observed("el:api", "semantic");
        let V6Record::Correspondence(first) = correspondence(
            "correspondence:a",
            "correspondence-revision:a:1",
            as_planned(&plan),
            Some(as_observed(&implementation)),
            "semantic",
            false,
        ) else {
            unreachable!()
        };
        let initial = RetainedCorrespondences::try_from_records([
            plan.clone(),
            implementation.clone(),
            V6Record::Correspondence(first.clone()),
        ])
        .unwrap();
        let mut second = first;
        second.revision_id = id("correspondence-revision:a:2");
        second.revision = 2;
        second.candidates.reverse();
        let second = initial.preview_append(second).unwrap();
        let retained = RetainedCorrespondences::try_from_records([
            plan,
            implementation,
            V6Record::Correspondence(initial.history("correspondence:a")[0].clone()),
            V6Record::Correspondence(second),
        ])
        .unwrap();

        let page = retained.history_page("correspondence:a", 0, 1).unwrap();
        assert_eq!(page.total, 2);
        assert!(page.has_more);
        assert!(retained.history_page("correspondence:a", 0, 0).is_err());
        assert!(
            retained
                .history_page("correspondence:a", 0, MAX_CORRESPONDENCE_QUERY_LIMIT + 1)
                .is_err()
        );
    }

    #[test]
    fn historical_witness_does_not_block_current_revision_validation() {
        let plan = planned(
            "assertion:a",
            "assertion-revision:a:1",
            AssertionLifecycle::Accepted,
        );
        let initial_observed = observed("el:api", "semantic");
        let initial = correspondence(
            "correspondence:a",
            "correspondence-revision:a:1",
            as_planned(&plan),
            Some(as_observed(&initial_observed)),
            "semantic",
            false,
        );

        let V6Record::ObservedElement(mut refreshed_observed) = initial_observed else {
            unreachable!()
        };
        refreshed_observed.revision_id = id("observed:semantic:el:api:2");
        refreshed_observed.snapshot.snapshot_id = id("snapshot:semantic:2");
        refreshed_observed.snapshot.content_witness = witness('9');
        refreshed_observed.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(refreshed_observed.clone()))
                .unwrap();

        let V6Record::Correspondence(mut replacement) = initial.clone() else {
            unreachable!()
        };
        replacement.revision = 2;
        replacement.revision_id = id("correspondence-revision:a:2");
        replacement.snapshot = refreshed_observed.snapshot.clone();
        replacement.candidates[0].observed_state_witness =
            refreshed_observed.content_witness.clone();
        replacement.input_witnesses = vec![
            as_planned(&plan).content_witness.clone(),
            refreshed_observed.content_witness.clone(),
        ];
        replacement = finalize_correspondence(replacement).unwrap();

        let retained = RetainedCorrespondences::try_from_records([
            plan,
            V6Record::ObservedElement(refreshed_observed),
            initial,
            V6Record::Correspondence(replacement),
        ])
        .unwrap();

        let current = retained.current_page(0, 10).unwrap();
        assert_eq!(current.total, 1);
        assert_eq!(
            current.records[0].state,
            CorrespondenceResolutionState::Resolved
        );
    }

    #[test]
    fn refreshed_observation_supersedes_prior_revision_without_erasing_history() {
        let plan = planned(
            "assertion:a",
            "assertion-revision:a:1",
            AssertionLifecycle::Accepted,
        );
        let implementation = observed("el:api", "semantic");
        let V6Record::PlannedAssertion(plan) = plan else {
            unreachable!()
        };
        let V6Record::ObservedElement(old_observed) = implementation else {
            unreachable!()
        };
        let first = correspondence(
            "correspondence:a",
            "correspondence-revision:a:1",
            &plan,
            Some(&old_observed),
            "semantic",
            false,
        );
        let V6Record::Correspondence(first) = first else {
            unreachable!()
        };

        let mut refreshed_observed = old_observed.clone();
        refreshed_observed.revision_id = id("observed:semantic:el:api:2");
        refreshed_observed.snapshot.snapshot_id = id("snapshot:semantic:2");
        refreshed_observed.snapshot.content_witness = witness('9');
        refreshed_observed.content_witness = zero_witness();
        refreshed_observed.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(refreshed_observed.clone()))
                .unwrap();

        let mut replacement = first.clone();
        replacement.revision = 2;
        replacement.revision_id = id("correspondence-revision:a:2");
        replacement.snapshot = refreshed_observed.snapshot.clone();
        replacement.candidates[0].observed_state_witness =
            refreshed_observed.content_witness.clone();
        replacement.input_witnesses = vec![
            plan.content_witness.clone(),
            refreshed_observed.content_witness.clone(),
        ];
        replacement.supersedes = Some(CorrespondenceSupersessionAnchor {
            predecessor_correspondence_id: first.correspondence_id.clone(),
            predecessor_revision_id: first.revision_id.clone(),
            predecessor_content_witness: first.content_witness.clone(),
            predecessor_selected_primary_element_id: first
                .selected_primary_element_id
                .clone()
                .unwrap(),
            predecessor_observed_state_witness: old_observed.content_witness.clone(),
            predecessor_snapshot: first.snapshot.clone(),
        });
        let replacement = finalize_correspondence(replacement).unwrap();

        let retained = RetainedCorrespondences::try_from_records([
            V6Record::PlannedAssertion(plan),
            V6Record::ObservedElement(old_observed),
            V6Record::ObservedElement(refreshed_observed),
            V6Record::Correspondence(first),
            V6Record::Correspondence(replacement),
        ])
        .unwrap();
        assert_eq!(
            retained.current_page(0, 10).unwrap().records[0].state,
            CorrespondenceResolutionState::Resolved
        );
        let history = retained
            .history_resolution_page("correspondence:a", 0, 10)
            .unwrap();
        assert_eq!(
            history.records[0].state,
            CorrespondenceResolutionState::Superseded
        );
        assert_eq!(
            history.records[0].superseded_by,
            vec!["correspondence-revision:a:2"]
        );
        assert_eq!(
            history.records[1].state,
            CorrespondenceResolutionState::Resolved
        );
    }
}
