//! Append-only Element change ledger and deterministic amendment replay.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    AffectedObservedTarget, ChangeAmendmentAction, ChangeAmendmentId, ChangeCorrection,
    ChangeValidationError, ElementChange, ElementChangeAction, ElementChangeAmendment,
    ElementChangeAnchor, ElementChangeId, ElementChangeLedgerRecord, ElementId,
};
use serde::Serialize;

/// Deterministic effective view produced without mutating the original record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveElementChange {
    /// Original immutable change exactly as appended.
    pub original: ElementChange,
    /// Corrected projection used for current interpretation.
    pub effective: ElementChange,
    /// Whether a later amendment invalidates the change.
    pub invalidated: bool,
    /// Whether a later amendment marks the observed evidence stale.
    pub stale: bool,
    /// Later changes replacing this entry's implementation role.
    pub superseded_by: Vec<ElementChangeId>,
    /// Amendment identities applied in append order.
    pub amendment_ids: Vec<ChangeAmendmentId>,
}

impl EffectiveElementChange {
    fn new(original: ElementChange) -> Self {
        Self {
            effective: original.clone(),
            original,
            invalidated: false,
            stale: false,
            superseded_by: Vec::new(),
            amendment_ids: Vec::new(),
        }
    }

    fn apply(&mut self, amendment: &ElementChangeAmendment) -> Result<(), ChangeLedgerError> {
        match amendment.action() {
            ChangeAmendmentAction::Correction { fields } => {
                self.effective = apply_correction(&self.effective, fields)?;
            }
            ChangeAmendmentAction::Invalidation => self.invalidated = true,
            ChangeAmendmentAction::Staleness => self.stale = true,
            ChangeAmendmentAction::Supersession {
                replacement_change_ids,
            } => {
                for replacement in replacement_change_ids {
                    if !self.superseded_by.contains(replacement) {
                        self.superseded_by.push(replacement.clone());
                    }
                }
            }
        }
        self.amendment_ids.push(amendment.amendment_id().clone());
        Ok(())
    }
}

fn apply_correction(
    change: &ElementChange,
    fields: &ChangeCorrection,
) -> Result<ElementChange, ChangeLedgerError> {
    let mut parts = change.to_parts();
    if let Some(value) = fields.action {
        parts.action = value;
    }
    if let Some(value) = &fields.reason {
        parts.reason.clone_from(value);
    }
    if let Some(value) = &fields.element_ids {
        parts.element_ids.clone_from(value);
    }
    if let Some(value) = &fields.artifacts {
        parts.artifacts.clone_from(value);
    }
    if let Some(value) = &fields.bead_refs {
        parts.bead_refs.clone_from(value);
    }
    if let Some(value) = fields.provenance {
        parts.provenance = value;
    }
    if let Some(value) = &fields.applicability {
        parts.applicability.clone_from(value);
    }
    if let Some(value) = fields.outcome {
        parts.outcome = value;
    }
    if let Some(value) = &fields.reverts_change_ids {
        parts.reverts_change_ids.clone_from(value);
    }
    if let Some(value) = &fields.prior_element_ids {
        parts.prior_element_ids.clone_from(value);
    }
    if let Some(value) = &fields.replacement_element_ids {
        parts.replacement_element_ids.clone_from(value);
    }
    change
        .rebuild(parts)
        .map_err(ChangeLedgerError::InvalidCorrection)
}

/// Pure append-only ledger for all Element changes in one project.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ElementChangeLedger {
    records: Vec<ElementChangeLedgerRecord>,
    change_ids: BTreeSet<ElementChangeId>,
    amendment_ids: BTreeSet<ChangeAmendmentId>,
    native_ids: BTreeSet<String>,
}

impl ElementChangeLedger {
    /// Creates an empty valid project ledger.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: Vec::new(),
            change_ids: BTreeSet::new(),
            amendment_ids: BTreeSet::new(),
            native_ids: BTreeSet::new(),
        }
    }

    /// Replays records in authoritative append order.
    ///
    /// # Errors
    ///
    /// Rejects duplicate IDs, non-initial revisions, forward references, invalid
    /// corrections, missing supersession replacements, and lineage cycles.
    pub fn replay(
        records: impl IntoIterator<Item = ElementChangeLedgerRecord>,
    ) -> Result<Self, ChangeLedgerError> {
        let mut ledger = Self::new();
        for record in records {
            ledger.append_record(record)?;
        }
        Ok(ledger)
    }

    /// Appends a locally validated immutable implementation change.
    ///
    /// External Bead references are deliberately not resolved by this operation.
    ///
    /// # Errors
    ///
    /// Rejects duplicate IDs, non-initial revisions, and missing revert targets.
    pub fn append_change(&mut self, change: ElementChange) -> Result<(), ChangeLedgerError> {
        if change.revision() != 1 {
            return Err(ChangeLedgerError::NewRecordRevision);
        }
        if !self
            .native_ids
            .insert(change.change_id().as_str().to_owned())
        {
            return Err(ChangeLedgerError::DuplicateNativeId);
        }
        if change
            .reverts_change_ids()
            .iter()
            .any(|id| !self.change_ids.contains(id))
        {
            self.native_ids.remove(change.change_id().as_str());
            return Err(ChangeLedgerError::RevertTargetMissing);
        }
        self.change_ids.insert(change.change_id().clone());
        self.records
            .push(ElementChangeLedgerRecord::Change(Box::new(change)));
        Ok(())
    }

    /// Appends a correction, invalidation, or supersession without erasing history.
    ///
    /// # Errors
    ///
    /// Rejects duplicates, non-initial revisions, missing targets or replacements,
    /// invalid corrected state, and supersession cycles.
    pub fn append_amendment(
        &mut self,
        amendment: ElementChangeAmendment,
    ) -> Result<(), ChangeLedgerError> {
        if amendment.revision() != 1 {
            return Err(ChangeLedgerError::NewRecordRevision);
        }
        if self.native_ids.contains(amendment.amendment_id().as_str()) {
            return Err(ChangeLedgerError::DuplicateNativeId);
        }
        if !self.change_ids.contains(amendment.target_change_id()) {
            return Err(ChangeLedgerError::AmendmentTargetMissing);
        }
        if let ChangeAmendmentAction::Supersession {
            replacement_change_ids,
        } = amendment.action()
        {
            if replacement_change_ids
                .iter()
                .any(|id| !self.change_ids.contains(id))
            {
                return Err(ChangeLedgerError::ReplacementMissing);
            }
            if self.supersession_would_cycle(amendment.target_change_id(), replacement_change_ids) {
                return Err(ChangeLedgerError::LineageCycle);
            }
        }
        let mut effective = self.effective_change(amendment.target_change_id())?;
        effective.apply(&amendment)?;
        self.native_ids
            .insert(amendment.amendment_id().as_str().to_owned());
        self.amendment_ids.insert(amendment.amendment_id().clone());
        self.records
            .push(ElementChangeLedgerRecord::Amendment(Box::new(amendment)));
        Ok(())
    }

    /// Appends either supported record kind.
    ///
    /// # Errors
    ///
    /// Returns the corresponding append validation failure.
    pub fn append_record(
        &mut self,
        record: ElementChangeLedgerRecord,
    ) -> Result<(), ChangeLedgerError> {
        match record {
            ElementChangeLedgerRecord::Change(change) => self.append_change(*change),
            ElementChangeLedgerRecord::Amendment(amendment) => self.append_amendment(*amendment),
        }
    }

    /// Returns original records and amendments exactly in append order.
    #[must_use]
    pub fn records(&self) -> &[ElementChangeLedgerRecord] {
        &self.records
    }

    /// Returns one original immutable change by exact identity.
    #[must_use]
    pub fn change(&self, id: &ElementChangeId) -> Option<&ElementChange> {
        self.records.iter().find_map(|record| match record {
            ElementChangeLedgerRecord::Change(change) if change.change_id() == id => {
                Some(change.as_ref())
            }
            ElementChangeLedgerRecord::Change(_) | ElementChangeLedgerRecord::Amendment(_) => None,
        })
    }

    /// Computes one effective change without modifying its immutable history.
    ///
    /// # Errors
    ///
    /// Returns `ChangeMissing` for an unknown identity or an invariant error for
    /// malformed replay state.
    pub fn effective_change(
        &self,
        id: &ElementChangeId,
    ) -> Result<EffectiveElementChange, ChangeLedgerError> {
        let original = self
            .change(id)
            .cloned()
            .ok_or(ChangeLedgerError::ChangeMissing)?;
        let mut effective = EffectiveElementChange::new(original);
        for record in &self.records {
            if let ElementChangeLedgerRecord::Amendment(amendment) = record
                && amendment.target_change_id() == id
            {
                effective.apply(amendment)?;
            }
        }
        Ok(effective)
    }

    /// Computes every effective change in original append order.
    ///
    /// # Errors
    ///
    /// Returns an invariant failure only for malformed in-memory replay state.
    pub fn effective_history(&self) -> Result<Vec<EffectiveElementChange>, ChangeLedgerError> {
        self.records
            .iter()
            .filter_map(|record| match record {
                ElementChangeLedgerRecord::Change(change) => Some(change.change_id()),
                ElementChangeLedgerRecord::Amendment(_) => None,
            })
            .map(|id| self.effective_change(id))
            .collect()
    }

    /// Returns Element identities retained as tombstones after effective deletion
    /// or native Element supersession.
    ///
    /// # Errors
    ///
    /// Returns an invariant failure only for malformed in-memory replay state.
    pub fn tombstoned_element_ids(&self) -> Result<BTreeSet<ElementId>, ChangeLedgerError> {
        let mut tombstones = BTreeSet::new();
        for change in self.effective_history()? {
            if change.invalidated {
                continue;
            }
            match change.effective.action() {
                ElementChangeAction::Delete => {
                    tombstones.extend(change.effective.element_ids().iter().cloned());
                }
                ElementChangeAction::Supersede => {
                    tombstones.extend(change.effective.prior_element_ids().iter().cloned());
                }
                ElementChangeAction::Create
                | ElementChangeAction::Extend
                | ElementChangeAction::Modify
                | ElementChangeAction::Revert => {}
            }
        }
        Ok(tombstones)
    }

    /// Returns exact witnessed observed states retained after effective deletion
    /// or native Element supersession.
    ///
    /// Legacy changes have no witnessed anchors and therefore contribute only
    /// to [`Self::tombstoned_element_ids`]. Specification 5.0 anchors remain
    /// addressable exactly as originally appended even after amendments.
    ///
    /// # Errors
    ///
    /// Returns an invariant failure only for malformed in-memory replay state.
    pub fn tombstoned_observed_anchors(
        &self,
    ) -> Result<BTreeSet<ElementChangeAnchor>, ChangeLedgerError> {
        let mut tombstones = BTreeSet::new();
        for change in self.effective_history()? {
            if change.invalidated {
                continue;
            }
            match change.effective.action() {
                ElementChangeAction::Delete => {
                    tombstones.extend(change.effective.anchors().iter().cloned());
                }
                ElementChangeAction::Supersede => {
                    let prior = change
                        .effective
                        .prior_element_ids()
                        .iter()
                        .collect::<BTreeSet<_>>();
                    tombstones.extend(
                        change
                            .effective
                            .anchors()
                            .iter()
                            .filter(|anchor| prior.contains(anchor.observed_element_id()))
                            .cloned(),
                    );
                }
                ElementChangeAction::Create
                | ElementChangeAction::Extend
                | ElementChangeAction::Modify
                | ElementChangeAction::Revert => {}
            }
        }
        Ok(tombstones)
    }

    /// Returns exact Specification 6 observed states retained after deletion or
    /// native Element supersession.
    ///
    /// Both before-only deletion tombstones and full before/after transitions
    /// remain addressable after correction, staleness, and supersession
    /// amendments. Invalidated records remain in raw history but do not
    /// contribute current tombstone projections.
    ///
    /// # Errors
    ///
    /// Returns an invariant failure only for malformed in-memory replay state.
    pub fn tombstoned_observed_targets(
        &self,
    ) -> Result<BTreeSet<AffectedObservedTarget>, ChangeLedgerError> {
        let mut tombstones = BTreeSet::new();
        for change in self.effective_history()? {
            if change.invalidated {
                continue;
            }
            match change.effective.action() {
                ElementChangeAction::Delete => {
                    tombstones.extend(change.effective.affected_observed_targets().iter().cloned());
                }
                ElementChangeAction::Supersede => {
                    let prior = change
                        .effective
                        .prior_element_ids()
                        .iter()
                        .collect::<BTreeSet<_>>();
                    tombstones.extend(
                        change
                            .effective
                            .affected_observed_targets()
                            .iter()
                            .filter(|target| {
                                target
                                    .observed_element_id()
                                    .is_some_and(|id| prior.contains(id))
                            })
                            .cloned(),
                    );
                }
                ElementChangeAction::Create
                | ElementChangeAction::Extend
                | ElementChangeAction::Modify
                | ElementChangeAction::Revert => {}
            }
        }
        Ok(tombstones)
    }

    fn supersession_would_cycle(
        &self,
        target: &ElementChangeId,
        replacements: &[ElementChangeId],
    ) -> bool {
        let mut graph = BTreeMap::<ElementChangeId, Vec<ElementChangeId>>::new();
        for record in &self.records {
            if let ElementChangeLedgerRecord::Amendment(amendment) = record
                && let ChangeAmendmentAction::Supersession {
                    replacement_change_ids,
                } = amendment.action()
            {
                graph
                    .entry(amendment.target_change_id().clone())
                    .or_default()
                    .extend(replacement_change_ids.iter().cloned());
            }
        }
        graph
            .entry(target.clone())
            .or_default()
            .extend(replacements.iter().cloned());
        replacements
            .iter()
            .any(|replacement| reaches(&graph, replacement, target, &mut BTreeSet::new()))
    }
}

fn reaches(
    graph: &BTreeMap<ElementChangeId, Vec<ElementChangeId>>,
    current: &ElementChangeId,
    target: &ElementChangeId,
    visited: &mut BTreeSet<ElementChangeId>,
) -> bool {
    if current == target {
        return true;
    }
    if !visited.insert(current.clone()) {
        return false;
    }
    graph
        .get(current)
        .is_some_and(|next| next.iter().any(|id| reaches(graph, id, target, visited)))
}

/// Stable failures produced by append-only ledger replay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChangeLedgerError {
    /// A new immutable record did not use revision 1.
    NewRecordRevision,
    /// A change or amendment native identity already exists.
    DuplicateNativeId,
    /// A revert cites a change that is not already present.
    RevertTargetMissing,
    /// An amendment target is absent.
    AmendmentTargetMissing,
    /// A requested change lookup is absent.
    ChangeMissing,
    /// A supersession replacement is absent.
    ReplacementMissing,
    /// Supersession would introduce a cycle.
    LineageCycle,
    /// A correction produces an invalid effective change.
    InvalidCorrection(ChangeValidationError),
}

impl fmt::Display for ChangeLedgerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewRecordRevision => {
                formatter.write_str("new ledger records must use revision 1")
            }
            Self::DuplicateNativeId => {
                formatter.write_str("change ledger native id already exists")
            }
            Self::RevertTargetMissing => formatter.write_str("revert target change is missing"),
            Self::AmendmentTargetMissing => {
                formatter.write_str("amendment target change is missing")
            }
            Self::ChangeMissing => formatter.write_str("Element change is missing"),
            Self::ReplacementMissing => {
                formatter.write_str("supersession replacement change is missing")
            }
            Self::LineageCycle => formatter.write_str("change supersession would create a cycle"),
            Self::InvalidCorrection(error) => write!(
                formatter,
                "correction produces invalid effective state: {error}"
            ),
        }
    }
}

impl std::error::Error for ChangeLedgerError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(json: &str) -> ElementChangeLedgerRecord {
        serde_json::from_str(json).unwrap()
    }

    fn change(id: &str, action_fields: &str) -> ElementChangeLedgerRecord {
        record(&format!(
            r#"{{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"{id}","revision":1,{action_fields},"reason":"fixture","element_ids":["el:api"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{{}},"outcome":"completed"}}"#
        ))
    }

    fn v2_change(id: &str, action_fields: &str) -> ElementChangeLedgerRecord {
        record(&format!(
            r#"{{"schema_version":"elements.change/2.0","record_type":"element_change","change_id":"{id}","revision":1,{action_fields},"reason":"v2 fixture","element_ids":["el:api"],"anchors":[{{"observed_element_id":"el:api","observed_state_witness":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","planned_element_id":"plan:api","planned_element_revision_id":"plan-revision:api:7","realization_binding_revision_id":"binding:api:3"}}],"provenance":"imported","producer":"test","recorded_at":"2026-07-23T00:00:00Z","applicability":{{}},"outcome":"completed"}}"#
        ))
    }

    fn amendment(id: &str, target: &str, action: &str) -> ElementChangeLedgerRecord {
        record(&format!(
            r#"{{"schema_version":"elements.change_amendment/1.0","record_type":"change_amendment","amendment_id":"{id}","target_change_id":"{target}","revision":1,"action":{action},"reason":"fixture amendment","producer":"test","recorded_at":"2026-07-20T01:00:00Z"}}"#
        ))
    }

    #[test]
    fn correction_and_invalidation_preserve_original_change() {
        let ledger = ElementChangeLedger::replay([
            change("change:a", r#""action":"modify""#),
            amendment(
                "amendment:correct",
                "change:a",
                r#"{"kind":"correction","fields":{"outcome":"partial","reason":"corrected"}}"#,
            ),
            amendment(
                "amendment:invalid",
                "change:a",
                r#"{"kind":"invalidation"}"#,
            ),
        ])
        .unwrap();
        let id = ElementChangeId::new("change:a").unwrap();
        let effective = ledger.effective_change(&id).unwrap();
        assert_eq!(
            effective.original.outcome(),
            elements_schema::ElementChangeOutcome::Completed
        );
        assert_eq!(
            effective.effective.outcome(),
            elements_schema::ElementChangeOutcome::Partial
        );
        assert!(effective.invalidated);
        assert_eq!(effective.amendment_ids.len(), 2);
        assert_eq!(ledger.records().len(), 3);
    }

    #[test]
    fn reverts_require_prior_changes_and_supersession_requires_existing_replacements() {
        assert!(
            ElementChangeLedger::replay([change(
                "change:revert",
                r#""action":"revert","reverts_change_ids":["change:missing"]"#,
            )])
            .is_err()
        );
        let result = ElementChangeLedger::replay([
            change("change:a", r#""action":"modify""#),
            amendment(
                "amendment:supersede",
                "change:a",
                r#"{"kind":"supersession","replacement_change_ids":["change:missing"]}"#,
            ),
        ]);
        assert_eq!(result.unwrap_err(), ChangeLedgerError::ReplacementMissing);
    }

    #[test]
    fn tombstones_and_many_to_many_replacements_survive_replay() {
        let ledger = ElementChangeLedger::replay([
            change("change:delete", r#""action":"delete""#),
            record(
                r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:supersede","revision":1,"action":"supersede","reason":"replace split modules","element_ids":["el:old-a","el:old-b","el:new"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed","prior_element_ids":["el:old-a","el:old-b"],"replacement_element_ids":["el:new"]}"#,
            ),
        ])
        .unwrap();
        let ids = ledger
            .tombstoned_element_ids()
            .unwrap()
            .into_iter()
            .map(ElementId::into_inner)
            .collect::<Vec<_>>();
        assert_eq!(ids, vec!["el:api", "el:old-a", "el:old-b"]);
    }

    #[test]
    fn corrections_cannot_bypass_managed_bead_or_action_invariants() {
        let result = ElementChangeLedger::replay([
            change("change:a", r#""action":"modify""#),
            amendment(
                "amendment:bad",
                "change:a",
                r#"{"kind":"correction","fields":{"provenance":"managed"}}"#,
            ),
        ]);
        assert!(matches!(
            result,
            Err(ChangeLedgerError::InvalidCorrection(_))
        ));
    }

    #[test]
    fn supersession_cycles_and_cross_kind_duplicate_ids_are_rejected() {
        let cycle = ElementChangeLedger::replay([
            change("change:a", r#""action":"modify""#),
            change("change:b", r#""action":"modify""#),
            amendment(
                "amendment:a-b",
                "change:a",
                r#"{"kind":"supersession","replacement_change_ids":["change:b"]}"#,
            ),
            amendment(
                "amendment:b-a",
                "change:b",
                r#"{"kind":"supersession","replacement_change_ids":["change:a"]}"#,
            ),
        ]);
        assert_eq!(cycle.unwrap_err(), ChangeLedgerError::LineageCycle);
        let duplicate = ElementChangeLedger::replay([
            change("change:a", r#""action":"modify""#),
            amendment("change:a", "change:a", r#"{"kind":"invalidation"}"#),
        ]);
        assert_eq!(duplicate.unwrap_err(), ChangeLedgerError::DuplicateNativeId);
    }

    #[test]
    fn v2_amendments_preserve_exact_anchor_history() {
        let ledger = ElementChangeLedger::replay([
            v2_change("change:v2", r#""action":"modify""#),
            amendment(
                "amendment:v2-outcome",
                "change:v2",
                r#"{"kind":"correction","fields":{"outcome":"partial"}}"#,
            ),
        ])
        .unwrap();
        let id = ElementChangeId::new("change:v2").unwrap();
        let effective = ledger.effective_change(&id).unwrap();
        assert_eq!(effective.original.anchors(), effective.effective.anchors());
        let anchor = &effective.original.anchors()[0];
        assert_eq!(
            anchor
                .planned_element_revision_id()
                .map(elements_schema::NonBlankText::as_str),
            Some("plan-revision:api:7")
        );
        assert_eq!(
            anchor
                .realization_binding_revision_id()
                .map(elements_schema::NonBlankText::as_str),
            Some("binding:api:3")
        );

        let invalid = ElementChangeLedger::replay([
            v2_change("change:v2", r#""action":"modify""#),
            amendment(
                "amendment:rewrite-anchor",
                "change:v2",
                r#"{"kind":"correction","fields":{"element_ids":["el:other"]}}"#,
            ),
        ]);
        assert!(matches!(
            invalid,
            Err(ChangeLedgerError::InvalidCorrection(
                ChangeValidationError::AnchorElementMismatch
            ))
        ));
    }

    #[test]
    fn v2_deleted_state_retains_witnessed_tombstone_and_mixed_v1_history() {
        let ledger = ElementChangeLedger::replay([
            change("change:legacy", r#""action":"modify""#),
            v2_change("change:deleted", r#""action":"delete""#),
        ])
        .unwrap();
        assert_eq!(ledger.records().len(), 2);
        let tombstones = ledger.tombstoned_observed_anchors().unwrap();
        assert_eq!(tombstones.len(), 1);
        let anchor = tombstones.iter().next().unwrap();
        assert_eq!(anchor.observed_element_id().as_str(), "el:api");
        assert_eq!(
            anchor.observed_state_witness().as_str(),
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            anchor
                .planned_element_id()
                .map(elements_schema::NonBlankText::as_str),
            Some("plan:api")
        );
    }
}
