//! Pure Specification 8 effective intent-view composition.
//!
//! This module only selects and composes supplied records.  It does not read
//! the filesystem, observe source, accept intent, or write any artifact.

use std::{collections::BTreeMap, fmt};

use elements_schema::{
    IntentScope, IntentVersionSelection, IntentViewConflict, IntentViewConflictKind,
    IntentViewSource, IntentViewSourceKind, MAX_V8_CONFLICTS, MAX_V8_ELEMENTS, RootOrigin,
    V6Identity, V8_INTENT_VIEW_SCHEMA_VERSION, V8IntentElement, V8ValidationReport,
    validate_v8_intent_sources,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

const TERMINAL_LIFECYCLES: [elements_schema::WorkingIntentLifecycle; 2] = [
    elements_schema::WorkingIntentLifecycle::Superseded,
    elements_schema::WorkingIntentLifecycle::Retired,
];

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IntentViewRequest {
    pub version: Option<IntentVersionSelection>,
    pub scope: Option<IntentScope>,
    pub include_history: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ViewAssemblyEntry {
    pub intent_element_id: String,
    pub selected_revision_id: String,
    pub selected_source_id: String,
    pub selected_source_kind: IntentViewSourceKind,
    pub replaced_source_ids: Vec<String>,
    pub tombstoned: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentViewRoot {
    pub root_id: String,
    pub origin: RootOrigin,
    pub element_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveIntentView {
    pub schema_version: &'static str,
    pub elements: Vec<V8IntentElement>,
    pub history: BTreeMap<String, Vec<V8IntentElement>>,
    pub assembly: Vec<ViewAssemblyEntry>,
    pub conflicts: Vec<IntentViewConflict>,
    pub roots: Vec<IntentViewRoot>,
    pub scope: Option<IntentScope>,
    pub view_witness: String,
}

impl EffectiveIntentView {
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.conflicts.is_empty()
    }

    #[must_use]
    pub fn element(&self, identity: &str) -> Option<&V8IntentElement> {
        self.elements
            .iter()
            .find(|element| element.intent_element_id.as_str() == identity)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum IntentViewError {
    InvalidInput(V8ValidationReport),
    TooManyConflicts,
    PinnedVersionUnavailable {
        revision_id: String,
        witness: String,
    },
}

impl fmt::Display for IntentViewError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(report) => write!(
                formatter,
                "invalid Specification 8 intent view: {}",
                report
                    .issues
                    .first()
                    .map_or("unknown error".into(), ToString::to_string)
            ),
            Self::TooManyConflicts => {
                formatter.write_str("Specification 8 intent view exceeds its conflict bound")
            }
            Self::PinnedVersionUnavailable {
                revision_id,
                witness,
            } => write!(
                formatter,
                "pinned intent version {revision_id} with witness {witness} is unavailable"
            ),
        }
    }
}

impl std::error::Error for IntentViewError {}

fn path_matches(pattern: &str, path: &str) -> bool {
    let (pattern, path) = (pattern.as_bytes(), path.as_bytes());
    let (mut pi, mut si, mut star, mut checkpoint) = (0, 0, None, 0);
    while si < path.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == path[si]) {
            pi += 1;
            si += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            while pi < pattern.len() && pattern[pi] == b'*' {
                pi += 1;
            }
            star = Some(pi);
            checkpoint = si;
        } else if let Some(after_star) = star {
            checkpoint += 1;
            si = checkpoint;
            pi = after_star;
        } else {
            return false;
        }
    }
    pattern[pi..].iter().all(|byte| *byte == b'*')
}

fn in_scope(element: &V8IntentElement, scope: Option<&IntentScope>) -> bool {
    let Some(scope) = scope else {
        return true;
    };
    if !scope.element_ids.is_empty() && !scope.element_ids.contains(&element.intent_element_id) {
        return false;
    }
    if !scope.path_patterns.is_empty() {
        let Some(path) = element.repo_relative_path.as_ref() else {
            return false;
        };
        if !scope
            .path_patterns
            .iter()
            .any(|pattern| path_matches(pattern.as_str(), path.as_str()))
        {
            return false;
        }
    }
    scope
        .project_id
        .as_ref()
        .is_none_or(|project| element.project_id.as_ref() == Some(project))
}

fn active_by_default(element: &V8IntentElement, include_history: bool) -> bool {
    include_history || !TERMINAL_LIFECYCLES.contains(&element.lifecycle)
}

fn matches_pin(element: &V8IntentElement, version: Option<&IntentVersionSelection>) -> bool {
    match version {
        None | Some(IntentVersionSelection::Current) => true,
        Some(IntentVersionSelection::Pinned {
            revision_id,
            witness,
            ..
        }) => {
            element.revision_id == *revision_id
                && element
                    .content_witness
                    .as_ref()
                    .is_some_and(|value| value == witness)
        }
    }
}

fn source_pin(source: &IntentViewSource) -> Option<(String, String)> {
    match &source.version {
        Some(IntentVersionSelection::Pinned {
            revision_id,
            witness,
            ..
        }) => Some((revision_id.to_string(), witness.to_string())),
        _ => None,
    }
}

fn validate_pins(sources: &[IntentViewSource]) -> Result<(), IntentViewError> {
    for source in sources {
        let Some((revision_id, witness)) = source_pin(source) else {
            continue;
        };
        let found = source.elements.iter().any(|element| {
            element.revision_id.as_str() == revision_id
                && element
                    .content_witness
                    .as_ref()
                    .is_some_and(|value| value.as_str() == witness)
        });
        if !found && !source.elements.is_empty() {
            return Err(IntentViewError::PinnedVersionUnavailable {
                revision_id,
                witness,
            });
        }
    }
    Ok(())
}

fn add_conflict(
    conflicts: &mut Vec<IntentViewConflict>,
    conflict: IntentViewConflict,
) -> Result<(), IntentViewError> {
    conflicts.push(conflict);
    if conflicts.len() > MAX_V8_CONFLICTS {
        Err(IntentViewError::TooManyConflicts)
    } else {
        Ok(())
    }
}

fn witness<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.intent-view/8\0");
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

/// Compose a deterministic effective view from canonical source descriptions.
///
/// Source precedence is explicit.  Equal-precedence active duplicates are
/// retained as conflicts; they are never resolved by input iteration order.
///
/// # Errors
/// Returns a typed error for invalid v8 inputs, unavailable pins, or bounded
/// conflict/output collections.
#[allow(clippy::too_many_lines)]
pub fn compose_intent_view(
    sources: &[IntentViewSource],
    request: &IntentViewRequest,
) -> Result<EffectiveIntentView, IntentViewError> {
    let validation = validate_v8_intent_sources(sources);
    if !validation.is_valid() {
        return Err(IntentViewError::InvalidInput(validation));
    }
    validate_pins(sources)?;

    let mut ordered = sources.to_vec();
    ordered.sort_by(|left, right| {
        left.precedence
            .cmp(&right.precedence)
            .then(left.source_id.cmp(&right.source_id))
    });
    let mut history = BTreeMap::<String, Vec<V8IntentElement>>::new();
    let mut selected =
        BTreeMap::<String, (V8IntentElement, IntentViewSourceKind, V6Identity, u32)>::new();
    let mut replaced = BTreeMap::<String, Vec<String>>::new();
    let mut conflicts = Vec::new();

    for source in &ordered {
        for element in &source.elements {
            let id = element.intent_element_id.as_str().to_owned();
            if !matches_pin(element, request.version.as_ref())
                || !matches_pin(element, source.version.as_ref())
            {
                continue;
            }
            if !in_scope(element, request.scope.as_ref().or(Some(&source.scope))) {
                continue;
            }
            history.entry(id.clone()).or_default().push(element.clone());
            if !active_by_default(element, request.include_history) && request.version.is_none() {
                continue;
            }
            if let Some((current, current_kind, current_source, current_precedence)) =
                selected.get(&id)
            {
                if *current_precedence == source.precedence && current != element {
                    add_conflict(
                        &mut conflicts,
                        IntentViewConflict {
                            kind: IntentViewConflictKind::DuplicateIdentity,
                            identity: element.intent_element_id.clone(),
                            source_ids: vec![current_source.clone(), source.source_id.clone()],
                            message: "active identity has conflicting equal-precedence values"
                                .into(),
                        },
                    )?;
                    let _ = current_kind;
                    continue;
                }
                if source_pin(source).is_some()
                    && source_pin(
                        &ordered
                            .iter()
                            .find(|candidate| candidate.source_id == *current_source)
                            .cloned()
                            .unwrap_or_else(|| source.clone()),
                    )
                    .is_some()
                    && current_source != &source.source_id
                {
                    let existing_pin = ordered
                        .iter()
                        .find(|candidate| candidate.source_id == *current_source)
                        .and_then(source_pin);
                    if existing_pin != source_pin(source) {
                        add_conflict(
                            &mut conflicts,
                            IntentViewConflict {
                                kind: IntentViewConflictKind::ConflictingPins,
                                identity: element.intent_element_id.clone(),
                                source_ids: vec![current_source.clone(), source.source_id.clone()],
                                message: "overlapping sources select conflicting pinned versions"
                                    .into(),
                            },
                        )?;
                    }
                }
                replaced
                    .entry(id.clone())
                    .or_default()
                    .push(current_source.to_string());
            }
            selected.insert(
                id,
                (
                    element.clone(),
                    source.kind,
                    source.source_id.clone(),
                    source.precedence,
                ),
            );
        }
    }

    let mut elements = Vec::new();
    let mut assembly = Vec::new();
    for (id, (element, kind, source_id, _)) in &selected {
        let tombstoned = element.tombstone;
        if !tombstoned {
            elements.push(element.clone());
        }
        assembly.push(ViewAssemblyEntry {
            intent_element_id: id.clone(),
            selected_revision_id: element.revision_id.to_string(),
            selected_source_id: source_id.to_string(),
            selected_source_kind: *kind,
            replaced_source_ids: replaced.remove(id).unwrap_or_default(),
            tombstoned,
        });
    }
    if elements.len() > MAX_V8_ELEMENTS {
        return Err(IntentViewError::TooManyConflicts);
    }
    elements.sort_by(|left, right| left.intent_element_id.cmp(&right.intent_element_id));
    assembly.sort_by(|left, right| left.intent_element_id.cmp(&right.intent_element_id));

    let mut roots = elements
        .iter()
        .filter(|element| element.explicit_root)
        .map(|element| IntentViewRoot {
            root_id: element.intent_element_id.to_string(),
            origin: RootOrigin::Explicit,
            element_id: Some(element.intent_element_id.to_string()),
        })
        .collect::<Vec<_>>();
    if roots.is_empty() {
        let seed = request
            .scope
            .as_ref()
            .and_then(|scope| scope.project_id.as_ref().map(ToString::to_string))
            .unwrap_or_else(|| {
                ordered
                    .iter()
                    .map(|source| source.source_id.to_string())
                    .collect::<Vec<_>>()
                    .join("|")
            });
        roots.push(IntentViewRoot {
            root_id: format!("virtual-root:{}", &witness(&seed)[7..]),
            origin: RootOrigin::Virtual,
            element_id: None,
        });
    }
    roots.sort_by(|left, right| left.root_id.cmp(&right.root_id));
    let view_witness = witness(&(
        elements.clone(),
        &assembly,
        &roots,
        &conflicts,
        request.scope.clone(),
    ));
    Ok(EffectiveIntentView {
        schema_version: V8_INTENT_VIEW_SCHEMA_VERSION,
        elements,
        history,
        assembly,
        conflicts,
        roots,
        scope: request.scope.clone(),
        view_witness,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        ContentWitness, V8_INTENT_ELEMENT_SCHEMA_VERSION, WorkingIntentLifecycle,
    };
    use serde_json::json;

    fn id(value: &str) -> elements_schema::V6Identity {
        elements_schema::V6Identity::new(value).unwrap()
    }
    fn witness(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }
    fn element(name: &str, revision: &str, lifecycle: WorkingIntentLifecycle) -> V8IntentElement {
        V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: id("intent:service"),
            revision_id: id(revision),
            content_witness: Some(witness(revision.as_bytes()[revision.len() - 1] as char)),
            lifecycle,
            project_id: None,
            parent_id: None,
            explicit_root: false,
            kind: id("file"),
            name: Some(name.into()),
            repo_relative_path: Some(id("src/service.py")),
            language: Some(id("python")),
            selector: None,
            scope: IntentScope::default(),
            tombstone: false,
            content: json!({"name":name}),
            recorded_at: "now".into(),
            extensions: BTreeMap::new(),
        }
    }
    fn source(
        id_value: &str,
        precedence: u32,
        elements: Vec<V8IntentElement>,
        kind: IntentViewSourceKind,
    ) -> IntentViewSource {
        IntentViewSource {
            source_id: id(id_value),
            kind,
            precedence,
            version: None,
            lifecycle: None,
            elements,
            scope: IntentScope::default(),
        }
    }

    #[test]
    fn working_overlay_replaces_base_but_keeps_history() {
        let view = compose_intent_view(
            &[
                source(
                    "base",
                    0,
                    vec![element(
                        "old",
                        "revision:1",
                        WorkingIntentLifecycle::Accepted,
                    )],
                    IntentViewSourceKind::Accepted,
                ),
                source(
                    "working",
                    1,
                    vec![element(
                        "new",
                        "revision:2",
                        WorkingIntentLifecycle::Working,
                    )],
                    IntentViewSourceKind::Working,
                ),
            ],
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(view.elements[0].name.as_deref(), Some("new"));
        assert_eq!(view.history["intent:service"].len(), 2);
        assert_eq!(view.assembly[0].replaced_source_ids, vec!["base"]);
    }

    #[test]
    fn tombstone_hides_without_deleting_history() {
        let mut tombstone = element("gone", "revision:2", WorkingIntentLifecycle::Working);
        tombstone.tombstone = true;
        tombstone.content = serde_json::Value::Null;
        let view = compose_intent_view(
            &[
                source(
                    "base",
                    0,
                    vec![element(
                        "old",
                        "revision:1",
                        WorkingIntentLifecycle::Accepted,
                    )],
                    IntentViewSourceKind::Accepted,
                ),
                source("working", 1, vec![tombstone], IntentViewSourceKind::Working),
            ],
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert!(view.elements.is_empty());
        assert!(view.assembly[0].tombstoned);
        assert_eq!(view.history["intent:service"].len(), 2);
    }

    #[test]
    fn terminal_history_is_default_excluded_and_explicitly_selectable() {
        let retired = element("old", "revision:1", WorkingIntentLifecycle::Retired);
        let empty = compose_intent_view(
            &[source(
                "history",
                0,
                vec![retired.clone()],
                IntentViewSourceKind::Historical,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert!(empty.elements.is_empty());
        let selected = compose_intent_view(
            &[source(
                "history",
                0,
                vec![retired],
                IntentViewSourceKind::Historical,
            )],
            &IntentViewRequest {
                include_history: true,
                ..IntentViewRequest::default()
            },
        )
        .unwrap();
        assert_eq!(selected.elements.len(), 1);
    }

    #[test]
    fn explicit_pinned_selection_retrieves_the_base_revision() {
        let base = element("old", "revision:1", WorkingIntentLifecycle::Accepted);
        let pin = IntentVersionSelection::Pinned {
            revision_id: id("revision:1"),
            witness: base.content_witness.clone().unwrap(),
            object_id: None,
        };
        let view = compose_intent_view(
            &[
                source("base", 0, vec![base], IntentViewSourceKind::Accepted),
                source(
                    "working",
                    1,
                    vec![element(
                        "new",
                        "revision:2",
                        WorkingIntentLifecycle::Working,
                    )],
                    IntentViewSourceKind::Working,
                ),
            ],
            &IntentViewRequest {
                version: Some(pin),
                include_history: true,
                ..IntentViewRequest::default()
            },
        )
        .unwrap();
        assert_eq!(view.elements[0].name.as_deref(), Some("old"));
    }

    #[test]
    fn equal_precedence_duplicate_is_a_conflict_and_order_independent() {
        let left = source(
            "a",
            1,
            vec![element("a", "revision:1", WorkingIntentLifecycle::Working)],
            IntentViewSourceKind::Working,
        );
        let right = source(
            "b",
            1,
            vec![element("b", "revision:2", WorkingIntentLifecycle::Working)],
            IntentViewSourceKind::Working,
        );
        let one = compose_intent_view(
            &[left.clone(), right.clone()],
            &IntentViewRequest::default(),
        )
        .unwrap();
        let two = compose_intent_view(&[right, left], &IntentViewRequest::default()).unwrap();
        assert_eq!(one, two);
        assert_eq!(
            one.conflicts[0].kind,
            IntentViewConflictKind::DuplicateIdentity
        );
    }

    #[test]
    fn missing_root_gets_deterministic_virtual_root() {
        let view = compose_intent_view(
            &[source(
                "working",
                0,
                vec![element("x", "revision:1", WorkingIntentLifecycle::Working)],
                IntentViewSourceKind::Working,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(view.roots[0].origin, RootOrigin::Virtual);
        assert_eq!(
            view.roots[0].root_id,
            "virtual-root:4d6e1b1920f41c4aaa0430cf8d8700e3b91da1d88d6953e4cb5eef784b104ecf"
        );
    }
}
