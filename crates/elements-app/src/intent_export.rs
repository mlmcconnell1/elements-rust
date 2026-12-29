//! Portable, read-only exports of effective working intent.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use crate::{
    ErrorKind, MachineError,
    working_intent_workflow::{self, WorkingIntentViewPageRequest, WorkingIntentViewRequest},
};
use elements_schema::{
    IntentScope, IntentViewConflict, MAX_V8_ELEMENTS, ProjectId, V8IntentElement,
};
use serde::Serialize;

pub const INTENT_EXPORT_SCHEMA_VERSION: &str = "elements.intent-export/1.0";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentExportCounts {
    pub total_elements: usize,
    pub targets: usize,
    pub context: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UnresolvedIntentReference {
    pub from_id: String,
    pub reference_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct IntentExport {
    pub schema_version: &'static str,
    pub project_id: Option<ProjectId>,
    pub scope: Option<IntentScope>,
    pub selector: WorkingIntentViewRequest,
    pub view_witness: String,
    pub complete: bool,
    pub counts: IntentExportCounts,
    pub target_ids: Vec<String>,
    pub context_ids: Vec<String>,
    pub elements: Vec<V8IntentElement>,
    pub conflicts: Vec<IntentViewConflict>,
    pub unresolved_references: Vec<UnresolvedIntentReference>,
}

/// Export a complete effective view or a requested subset with explicit context.
///
/// # Errors
/// Returns an error for invalid selectors, unknown IDs, malformed references,
/// inconsistent page traversal, or a view that exceeds supported bounds.
pub fn export(
    root: &Path,
    selector: &WorkingIntentViewRequest,
    ids: &[String],
) -> Result<IntentExport, MachineError> {
    validate_selector(selector)?;
    export_with_page_limit(
        root,
        selector,
        ids,
        WorkingIntentViewPageRequest::default().limit,
    )
}

fn export_with_page_limit(
    root: &Path,
    selector: &WorkingIntentViewRequest,
    ids: &[String],
    page_limit: u64,
) -> Result<IntentExport, MachineError> {
    let view = collect_view(root, selector, page_limit)?;
    let all = view.elements;
    let total_elements = view.total;
    let requested = ids.iter().cloned().collect::<BTreeSet<_>>();
    for id in &requested {
        if !all.contains_key(id) {
            return Err(MachineError::new(
                ErrorKind::NotFound,
                format!("unknown intent ID: {id}"),
                false,
            ));
        }
    }
    let targets = if requested.is_empty() {
        all.keys().cloned().collect()
    } else {
        requested
    };
    let context = collect_context(&all, &targets)?;
    let included = context.included;
    let unresolved = context.unresolved;
    let context_ids = included.difference(&targets).cloned().collect::<Vec<_>>();
    let project_id = view_project(
        root,
        selector,
        &view.snapshot_ids,
        view.scope.as_ref(),
        all.values(),
    )?;
    let elements = all
        .into_iter()
        .filter_map(|(id, element)| included.contains(&id).then_some(element))
        .collect();
    let target_ids = targets.into_iter().collect::<Vec<_>>();
    let unresolved_references: Vec<UnresolvedIntentReference> = unresolved
        .into_iter()
        .map(|(from_id, reference_id)| UnresolvedIntentReference {
            from_id,
            reference_id,
        })
        .collect();
    let complete = export_is_complete(&unresolved_references, &view.conflicts);

    Ok(IntentExport {
        schema_version: INTENT_EXPORT_SCHEMA_VERSION,
        project_id,
        scope: view.scope,
        selector: selector.clone(),
        view_witness: view.witness,
        complete,
        counts: IntentExportCounts {
            total_elements,
            targets: target_ids.len(),
            context: context_ids.len(),
        },
        target_ids,
        context_ids,
        elements,
        conflicts: view.conflicts,
        unresolved_references,
    })
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message, true)
}

struct CollectedView {
    snapshot_ids: Vec<String>,
    elements: BTreeMap<String, V8IntentElement>,
    conflicts: Vec<IntentViewConflict>,
    witness: String,
    scope: Option<IntentScope>,
    total: usize,
}

struct CollectedContext {
    included: BTreeSet<String>,
    unresolved: BTreeSet<(String, String)>,
}

fn validate_selector(selector: &WorkingIntentViewRequest) -> Result<(), MachineError> {
    if selector.page.is_some() {
        return Err(invalid(
            "intent export selector cannot contain an external page selector",
        ));
    }
    if selector.include_history {
        return Err(invalid(
            "intent export does not support include_history=true",
        ));
    }
    let pinned = matches!(
        selector.version,
        Some(elements_schema::IntentVersionSelection::Pinned { .. })
    );
    if pinned != selector.pin_id.is_some() {
        return Err(invalid(
            "pinned intent export requires both pin_id and a pinned version",
        ));
    }
    if pinned && selector.snapshot.is_some() {
        return Err(invalid("pinned intent export cannot select a snapshot"));
    }
    Ok(())
}

fn collect_view(
    root: &Path,
    selector: &WorkingIntentViewRequest,
    page_limit: u64,
) -> Result<CollectedView, MachineError> {
    let mut request = selector.clone();
    let mut elements = BTreeMap::new();
    let mut conflicts = BTreeMap::new();
    let mut expected = None::<(String, Option<IntentScope>, usize, Vec<String>)>;
    let mut continuations = BTreeSet::new();
    let mut continuation = None;

    loop {
        request.page = Some(WorkingIntentViewPageRequest {
            limit: page_limit,
            continuation,
            ..WorkingIntentViewPageRequest::default()
        });
        let response = working_intent_workflow::view(root, &request)?;
        let Some(page) = response.page else {
            return Err(stale("intent export view did not return a page"));
        };
        let mut snapshot_ids = page
            .snapshot_ids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        snapshot_ids.sort();
        check_selected_snapshot(selector, &snapshot_ids)?;
        if let Some((witness, scope, total, expected_snapshots)) = &expected {
            validate_page_consistency(
                witness,
                Some(*total),
                scope.as_ref(),
                &page.view_witness,
                page.total_items,
                page.scope.as_ref(),
            )?;
            if expected_snapshots != &snapshot_ids {
                return Err(stale(
                    "intent snapshot selection changed during export traversal",
                ));
            }
        } else {
            let total = usize::try_from(page.total_items)
                .map_err(|_| invalid("intent view total exceeds platform bounds"))?;
            check_total_bound(total)?;
            if selector.pin_id.is_some() && selector.scope.is_some() && selector.scope != page.scope
            {
                return Err(invalid(
                    "pinned intent export scope does not match the selected pin",
                ));
            }
            expected = Some((
                page.view_witness.clone(),
                page.scope.clone(),
                total,
                snapshot_ids,
            ));
        }
        let returned = page.elements.len();
        for element in page.elements {
            let id = element.intent_element_id.to_string();
            if elements.insert(id.clone(), element).is_some() {
                return Err(stale(format!(
                    "intent export traversal repeated identity {id}"
                )));
            }
        }
        if elements.len() as u64 > page.total_items || page.total_items != page.total_elements {
            return Err(stale(
                "intent export page exceeds its declared element count",
            ));
        }
        add_conflicts(&mut conflicts, page.conflicts)?;
        let Some(next) = page.continuation else { break };
        if returned == 0 || !continuations.insert(next.clone()) {
            return Err(stale("intent export traversal made no progress"));
        }
        continuation = Some(next);
    }

    let Some((witness, scope, total, snapshot_ids)) = expected else {
        return Err(stale("intent export traversal returned no view metadata"));
    };
    if elements.len() != total {
        return Err(stale(
            "intent export traversal returned an inconsistent element count",
        ));
    }
    Ok(CollectedView {
        snapshot_ids,
        elements,
        conflicts: conflicts.into_values().collect(),
        witness,
        scope,
        total,
    })
}

fn check_selected_snapshot(
    selector: &WorkingIntentViewRequest,
    snapshot_ids: &[String],
) -> Result<(), MachineError> {
    if let Some(snapshot) = &selector.snapshot {
        let expected = [snapshot.snapshot_id.as_str()];
        if snapshot_ids != expected {
            return Err(stale(
                "selected intent snapshot does not match the view snapshot IDs",
            ));
        }
    }
    Ok(())
}

fn export_is_complete(
    unresolved: &[UnresolvedIntentReference],
    conflicts: &[IntentViewConflict],
) -> bool {
    unresolved.is_empty() && conflicts.is_empty()
}

fn collect_context(
    elements: &BTreeMap<String, V8IntentElement>,
    targets: &BTreeSet<String>,
) -> Result<CollectedContext, MachineError> {
    let mut included = targets.clone();
    let mut unresolved = BTreeSet::new();
    let mut queue = targets.iter().cloned().collect::<Vec<_>>();
    while let Some(id) = queue.pop() {
        for reference in explicit_references(&id, &elements[&id])? {
            if elements.contains_key(&reference) {
                if included.insert(reference.clone()) {
                    queue.push(reference);
                }
            } else {
                unresolved.insert((id.clone(), reference));
            }
        }
    }
    Ok(CollectedContext {
        included,
        unresolved,
    })
}

fn explicit_references(id: &str, element: &V8IntentElement) -> Result<Vec<String>, MachineError> {
    let mut references = Vec::new();
    if let Some(parent) = &element.parent_id {
        references.push(parent.to_string());
    }
    if let Some(value) = element.content.get("intent_references") {
        let values = value.as_array().ok_or_else(|| {
            invalid(format!(
                "intent {id} content.intent_references must be an array"
            ))
        })?;
        for reference in values {
            let reference = reference.as_str().ok_or_else(|| {
                invalid(format!(
                    "intent {id} content.intent_references entries must be strings"
                ))
            })?;
            references.push(reference.to_owned());
        }
    }
    references.sort();
    references.dedup();
    Ok(references)
}

fn view_project<'a>(
    root: &Path,
    selector: &WorkingIntentViewRequest,
    snapshot_ids: &[String],
    scope: Option<&IntentScope>,
    elements: impl Iterator<Item = &'a V8IntentElement>,
) -> Result<Option<ProjectId>, MachineError> {
    let mut projects = BTreeSet::new();
    if let Some(project_id) = scope.and_then(|value| value.project_id.as_ref()) {
        projects.insert(project_id.clone());
    }
    for element in elements {
        if let Some(project_id) = &element.project_id {
            projects.insert(project_id.clone());
        }
        if let Some(project_id) = &element.scope.project_id {
            projects.insert(project_id.clone());
        }
    }
    if !projects.is_empty() {
        return Ok(if projects.len() == 1 {
            projects.pop_first()
        } else {
            None
        });
    }
    // Native records can omit their project. Only use metadata from the
    // same snapshot, never an unrelated checkout's project for an import.
    if !snapshot_ids.is_empty() {
        let Some((_, source)) = working_intent_workflow::chunked_source(root, selector)? else {
            return Err(stale("intent snapshot disappeared during export"));
        };
        if snapshot_ids != [source.manifest.snapshot_id.as_str()] {
            return Err(stale("intent snapshot changed during export"));
        }
        return Ok(Some(source.manifest.project_id));
    }
    let metadata = root.join(".elements/elements.project.json");
    if metadata.is_file() {
        return Ok(Some(
            crate::change_provider::load_project_metadata(&metadata)?
                .project_id()
                .clone(),
        ));
    }
    Ok(None)
}

fn check_total_bound(total: usize) -> Result<(), MachineError> {
    if total > MAX_V8_ELEMENTS {
        return Err(invalid(format!(
            "intent export exceeds element bound {MAX_V8_ELEMENTS}"
        )));
    }
    Ok(())
}

fn add_conflicts(
    collected: &mut BTreeMap<String, IntentViewConflict>,
    page_conflicts: impl IntoIterator<Item = IntentViewConflict>,
) -> Result<(), MachineError> {
    for conflict in page_conflicts {
        let key = serde_json::to_string(&conflict)
            .map_err(|error| MachineError::new(ErrorKind::Internal, error.to_string(), false))?;
        collected.insert(key, conflict);
    }
    Ok(())
}

fn validate_page_consistency(
    expected_witness: &str,
    expected_total: Option<usize>,
    expected_scope: Option<&IntentScope>,
    witness: &str,
    total: u64,
    scope: Option<&IntentScope>,
) -> Result<(), MachineError> {
    if expected_witness != witness
        || usize::try_from(total).ok() != expected_total
        || expected_scope != scope
    {
        return Err(stale("intent view changed during export traversal"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::working_intent_workflow::WorkingIntentViewProjection;
    use elements_schema::{V6Identity, V8_INTENT_ELEMENT_SCHEMA_VERSION, WorkingIntentLifecycle};
    use serde_json::Value;
    use serde_json::json;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn element(id: &str, parent: Option<&str>, content: Value) -> V8IntentElement {
        V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: V6Identity::new(id).unwrap(),
            revision_id: V6Identity::new(format!("revision:{id}:1")).unwrap(),
            content_witness: None,
            lifecycle: WorkingIntentLifecycle::Working,
            project_id: None,
            parent_id: parent.map(|value| V6Identity::new(value).unwrap()),
            explicit_root: false,
            kind: V6Identity::new("semantic/test").unwrap(),
            observed_kind: None,
            name: None,
            repo_relative_path: None,
            language: None,
            selector: None,
            scope: IntentScope::default(),
            tombstone: false,
            content,
            recorded_at: String::new(),
            extensions: BTreeMap::new(),
        }
    }

    #[test]
    fn exports_requested_targets_and_transitive_explicit_context() {
        let root = tempdir().unwrap();
        let mut workspace =
            crate::working_intent::WorkingIntentWorkspace::load(root.path()).unwrap();
        for value in [
            element("intent:root", None, json!({})),
            element(
                "intent:target",
                Some("intent:root"),
                json!({"intent_references":["intent:ref"]}),
            ),
            element(
                "intent:ref",
                None,
                json!({"intent_references":["intent:target", "intent:missing"]}),
            ),
            element(
                "intent:unrelated",
                None,
                json!({"purpose":"mentions intent:root"}),
            ),
        ] {
            workspace.upsert(value).unwrap();
        }
        let bundle = export(
            root.path(),
            &WorkingIntentViewRequest::default(),
            &["intent:target".into()],
        )
        .unwrap();
        assert_eq!(bundle.target_ids, ["intent:target"]);
        assert_eq!(bundle.context_ids, ["intent:ref", "intent:root"]);
        assert_eq!(bundle.counts.total_elements, 4);
        assert!(!bundle.complete);
        let single_item_pages = export_with_page_limit(
            root.path(),
            &WorkingIntentViewRequest::default(),
            &["intent:target".into()],
            1,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&bundle).unwrap(),
            serde_json::to_vec(&single_item_pages).unwrap()
        );
        assert_eq!(
            bundle.unresolved_references,
            [UnresolvedIntentReference {
                from_id: "intent:ref".into(),
                reference_id: "intent:missing".into()
            }]
        );
        assert!(
            !bundle
                .elements
                .iter()
                .any(|item| item.intent_element_id.as_str() == "intent:unrelated")
        );
    }

    #[test]
    fn rejects_external_page_selectors_and_unknown_ids() {
        let root = tempdir().unwrap();
        let selected_page = WorkingIntentViewRequest {
            page: Some(WorkingIntentViewPageRequest {
                projection: WorkingIntentViewProjection::Roots,
                ..WorkingIntentViewPageRequest::default()
            }),
            ..WorkingIntentViewRequest::default()
        };
        assert_eq!(
            export(root.path(), &selected_page, &[]).unwrap_err().kind,
            ErrorKind::InvalidInput
        );
        assert_eq!(
            export(
                root.path(),
                &WorkingIntentViewRequest::default(),
                &["intent:absent".into()]
            )
            .unwrap_err()
            .kind,
            ErrorKind::NotFound
        );
    }

    #[test]
    fn rejects_malformed_explicit_reference_content() {
        for content in [
            json!({"intent_references":"intent:other"}),
            json!({"intent_references":[3]}),
        ] {
            let root = tempdir().unwrap();
            let mut workspace =
                crate::working_intent::WorkingIntentWorkspace::load(root.path()).unwrap();
            workspace
                .upsert(element("intent:target", None, content))
                .unwrap();
            assert_eq!(
                export(root.path(), &WorkingIntentViewRequest::default(), &[])
                    .unwrap_err()
                    .kind,
                ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn rejects_pinned_snapshot_combinations_and_unmatched_snapshot_ids() {
        use elements_schema::{ContentWitness, IntentVersionSelection};

        let snapshot_id = V6Identity::new("snapshot:test").unwrap();
        let root_witness = ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap();
        let pinned = WorkingIntentViewRequest {
            pin_id: Some(V6Identity::new("pin:test").unwrap()),
            version: Some(IntentVersionSelection::Pinned {
                revision_id: V6Identity::new("revision:test").unwrap(),
                witness: root_witness.clone(),
                object_id: None,
            }),
            snapshot: Some(
                crate::working_intent_workflow::WorkingIntentSnapshotSelector {
                    snapshot_id: snapshot_id.clone(),
                    root_witness: root_witness.clone(),
                },
            ),
            ..WorkingIntentViewRequest::default()
        };
        assert_eq!(
            validate_selector(&pinned).unwrap_err().kind,
            ErrorKind::InvalidInput
        );
        let selected_snapshot = WorkingIntentViewRequest {
            snapshot: Some(
                crate::working_intent_workflow::WorkingIntentSnapshotSelector {
                    snapshot_id,
                    root_witness,
                },
            ),
            ..WorkingIntentViewRequest::default()
        };
        assert_eq!(
            check_selected_snapshot(&selected_snapshot, &[])
                .unwrap_err()
                .kind,
            ErrorKind::StaleState
        );
    }

    #[test]
    fn checks_bounds_and_rejects_changed_page_witnesses() {
        assert_eq!(
            check_total_bound(MAX_V8_ELEMENTS + 1).unwrap_err().kind,
            ErrorKind::InvalidInput
        );
        let scope = Some(IntentScope::default());
        let stale_error = validate_page_consistency(
            "witness:a",
            Some(1),
            scope.as_ref(),
            "witness:b",
            1,
            scope.as_ref(),
        )
        .unwrap_err();
        assert_eq!(stale_error.kind, ErrorKind::StaleState);
    }

    #[test]
    fn preserves_distinct_view_conflicts_once() {
        use elements_schema::IntentViewConflictKind;

        let conflict = IntentViewConflict {
            kind: IntentViewConflictKind::DuplicateIdentity,
            identity: V6Identity::new("intent:conflicted").unwrap(),
            source_ids: vec![V6Identity::new("source:one").unwrap()],
            message: "duplicate identity".into(),
        };
        let mut collected = BTreeMap::new();
        add_conflicts(&mut collected, [conflict.clone(), conflict.clone()]).unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected.values().next(), Some(&conflict));
        let distinct = collected.values().cloned().collect::<Vec<_>>();
        assert!(!export_is_complete(&[], &distinct));
    }
}
