//! Pure Specification 8 effective intent-view composition.
//!
//! This module only selects and composes supplied records.  It does not read
//! the filesystem, observe source, accept intent, or write any artifact.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use elements_schema::{
    IntentScope, IntentVersionSelection, IntentViewConflict, IntentViewConflictKind,
    IntentViewSource, IntentViewSourceKind, MAX_V8_CONFLICTS, MAX_V8_ELEMENTS, RootOrigin,
    V6Identity, V8_INTENT_VIEW_SCHEMA_VERSION, V8IntentElement, V8ValidationReport,
    WorkingIntentLifecycle, validate_v8_intent_sources,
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
    pub selected_content_witness: Option<String>,
    pub selected_source_id: String,
    pub selected_source_kind: IntentViewSourceKind,
    pub selected_source_precedence: u32,
    pub selected_lifecycle: WorkingIntentLifecycle,
    pub selected_pinned: bool,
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
    pub sources: Vec<IntentViewSource>,
    pub elements: Vec<V8IntentElement>,
    pub history: BTreeMap<String, Vec<V8IntentElement>>,
    pub assembly: Vec<ViewAssemblyEntry>,
    pub conflicts: Vec<IntentViewConflict>,
    pub roots: Vec<IntentViewRoot>,
    pub scope: Option<IntentScope>,
    pub view_witness: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentEvidenceSource {
    Authored,
    Inferred,
    Virtual,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootBindingConfidence {
    Exact,
    Inferred,
    Ambiguous,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStructureFindingKind {
    MultipleRoots,
    UnknownParent,
    ContainmentCycle,
    DisconnectedFragment,
    AmbiguousRootBinding,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentStructureFinding {
    pub kind: IntentStructureFindingKind,
    pub element_ids: Vec<String>,
    pub message: String,
}

/// Raw and normalized path evidence are retained together.  The normalized
/// path is only a comparison aid and never replaces authored bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ContainmentEvidence {
    pub child_id: String,
    pub raw_parent_id: Option<String>,
    pub normalized_parent_id: Option<String>,
    pub raw_path: Option<String>,
    pub normalized_path: Option<String>,
    pub source: ContainmentEvidenceSource,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentViewStructure {
    pub roots: Vec<IntentViewRoot>,
    pub root_binding: RootBindingConfidence,
    pub evidence: Vec<ContainmentEvidence>,
    pub findings: Vec<IntentStructureFinding>,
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

    /// Analyze containment for this selected view without creating or
    /// persisting parentage.  Correspondence callers may use the independent
    /// element results even when this report contains structural findings.
    #[must_use]
    pub fn containment_structure(&self, observed_root_ids: &[V6Identity]) -> IntentViewStructure {
        analyze_intent_containment(self, observed_root_ids)
    }
}

fn normalize_path(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            value => parts.push(value),
        }
    }
    parts.join("/")
}

/// Return a bounded, deterministic structural projection for a live view.
/// Explicit roots and parent IDs are authoritative evidence; virtual and
/// inferred links are visibly labeled derived structure.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn analyze_intent_containment(
    view: &EffectiveIntentView,
    observed_root_ids: &[V6Identity],
) -> IntentViewStructure {
    let mut findings = Vec::new();
    let mut evidence = Vec::new();
    let ids = view
        .elements
        .iter()
        .map(|element| element.intent_element_id.to_string())
        .collect::<BTreeSet<_>>();
    let explicit_roots = view
        .elements
        .iter()
        .filter(|element| element.explicit_root)
        .map(|element| element.intent_element_id.to_string())
        .collect::<Vec<_>>();
    if explicit_roots.len() > 1 {
        findings.push(IntentStructureFinding {
            kind: IntentStructureFindingKind::MultipleRoots,
            element_ids: explicit_roots.clone(),
            message: "selected view contains multiple explicit roots".into(),
        });
    }
    let binding = if !explicit_roots.is_empty() {
        if explicit_roots
            .iter()
            .all(|root| observed_root_ids.iter().any(|id| id.as_str() == root))
        {
            RootBindingConfidence::Exact
        } else if observed_root_ids.len() > 1 {
            findings.push(IntentStructureFinding {
                kind: IntentStructureFindingKind::AmbiguousRootBinding,
                element_ids: explicit_roots.clone(),
                message: "explicit roots have multiple possible observed bindings".into(),
            });
            RootBindingConfidence::Ambiguous
        } else {
            RootBindingConfidence::Indeterminate
        }
    } else if observed_root_ids.len() == 1 {
        RootBindingConfidence::Inferred
    } else if observed_root_ids.len() > 1 {
        findings.push(IntentStructureFinding {
            kind: IntentStructureFindingKind::AmbiguousRootBinding,
            element_ids: Vec::new(),
            message: "rootless live view has multiple possible observed roots".into(),
        });
        RootBindingConfidence::Ambiguous
    } else {
        RootBindingConfidence::Indeterminate
    };
    let virtual_root = view
        .roots
        .iter()
        .find(|root| root.origin == RootOrigin::Virtual)
        .map(|root| root.root_id.clone());
    for element in &view.elements {
        let child_id = element.intent_element_id.to_string();
        let (normalized_parent_id, source) = if let Some(parent) = &element.parent_id {
            if ids.contains(parent.as_str()) {
                (
                    Some(parent.to_string()),
                    ContainmentEvidenceSource::Authored,
                )
            } else {
                findings.push(IntentStructureFinding {
                    kind: IntentStructureFindingKind::UnknownParent,
                    element_ids: vec![child_id.clone(), parent.to_string()],
                    message: "authored parent is not present in the selected view".into(),
                });
                (
                    Some(
                        virtual_root
                            .clone()
                            .unwrap_or_else(|| "unbound-parent".into()),
                    ),
                    ContainmentEvidenceSource::Inferred,
                )
            }
        } else if element.explicit_root {
            (None, ContainmentEvidenceSource::Authored)
        } else if let Some(root) = explicit_roots.first() {
            (Some(root.clone()), ContainmentEvidenceSource::Inferred)
        } else {
            (
                Some(
                    virtual_root
                        .clone()
                        .unwrap_or_else(|| "virtual-root:unavailable".into()),
                ),
                ContainmentEvidenceSource::Virtual,
            )
        };
        evidence.push(ContainmentEvidence {
            child_id,
            raw_parent_id: element.parent_id.as_ref().map(ToString::to_string),
            normalized_parent_id,
            raw_path: element.repo_relative_path.as_ref().map(ToString::to_string),
            normalized_path: element
                .repo_relative_path
                .as_ref()
                .map(|path| normalize_path(path.as_str())),
            source,
        });
    }
    let parents = evidence
        .iter()
        .filter_map(|item| {
            item.raw_parent_id
                .as_ref()
                .map(|parent| (item.child_id.as_str(), parent.as_str()))
        })
        .collect::<BTreeMap<_, _>>();
    for start in &ids {
        let mut seen = BTreeSet::<String>::new();
        let mut current = start.as_str();
        while let Some(parent) = parents.get(current) {
            if !seen.insert(current.to_owned()) {
                findings.push(IntentStructureFinding {
                    kind: IntentStructureFindingKind::ContainmentCycle,
                    element_ids: seen.into_iter().collect(),
                    message: "authored containment contains a cycle".into(),
                });
                break;
            }
            current = parent;
        }
    }
    let roots = view.roots.clone();
    if evidence.iter().any(|item| {
        item.source == ContainmentEvidenceSource::Inferred && item.raw_parent_id.is_some()
    }) {
        findings.push(IntentStructureFinding {
            kind: IntentStructureFindingKind::DisconnectedFragment,
            element_ids: evidence
                .iter()
                .filter(|item| {
                    item.source == ContainmentEvidenceSource::Inferred
                        && item.raw_parent_id.is_some()
                })
                .map(|item| item.child_id.clone())
                .collect(),
            message: "fragment has no authored path to a selected root".into(),
        });
    }
    IntentViewStructure {
        roots,
        root_binding: binding,
        evidence,
        findings,
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum IntentViewError {
    InvalidInput(V8ValidationReport),
    TooManyConflicts,
    TooManyElements {
        total: usize,
        limit: usize,
    },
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
            Self::TooManyElements { total, limit } => write!(
                formatter,
                "Specification 8 intent view selects {total} elements, exceeding the {limit} element bound"
            ),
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

fn matches_scope_membership(element: &V8IntentElement, scope: Option<&IntentScope>) -> bool {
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
    true
}

fn context_dimension_matches<T: Eq>(
    element: Option<&T>,
    source: Option<&T>,
    request: Option<&T>,
) -> bool {
    if element.is_some() && source.is_some() && element != source {
        return false;
    }
    request.is_none_or(|requested| element.or(source) == Some(requested))
}

fn in_scopes(
    element: &V8IntentElement,
    source: &IntentScope,
    request: Option<&IntentScope>,
) -> bool {
    if !matches_scope_membership(element, Some(source))
        || !matches_scope_membership(element, request)
    {
        return false;
    }
    let request_repository = request.and_then(|scope| scope.repository.as_ref());
    if !context_dimension_matches(
        element.scope.repository.as_ref(),
        source.repository.as_ref(),
        request_repository,
    ) {
        return false;
    }
    context_dimension_matches(
        element
            .project_id
            .as_ref()
            .or(element.scope.project_id.as_ref()),
        source.project_id.as_ref(),
        request.and_then(|scope| scope.project_id.as_ref()),
    )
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

fn validate_pin<'a>(
    version: Option<&IntentVersionSelection>,
    mut elements: impl Iterator<Item = &'a V8IntentElement>,
) -> Result<(), IntentViewError> {
    let Some(IntentVersionSelection::Pinned {
        revision_id,
        witness,
        ..
    }) = version
    else {
        return Ok(());
    };
    if elements.any(|element| matches_pin(element, version)) {
        Ok(())
    } else {
        Err(IntentViewError::PinnedVersionUnavailable {
            revision_id: revision_id.to_string(),
            witness: witness.to_string(),
        })
    }
}

fn validate_pins(
    sources: &[IntentViewSource],
    request: &IntentViewRequest,
) -> Result<(), IntentViewError> {
    validate_pin(
        request.version.as_ref(),
        sources.iter().flat_map(|source| source.elements.iter()),
    )?;
    for source in sources {
        validate_pin(source.version.as_ref(), source.elements.iter())?;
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

fn canonical_bytes<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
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
    validate_pins(sources, request)?;

    let mut ordered = sources.to_vec();
    for source in &mut ordered {
        source.elements.sort_by(|left, right| {
            left.intent_element_id
                .cmp(&right.intent_element_id)
                .then(left.revision_id.cmp(&right.revision_id))
                .then_with(|| canonical_bytes(left).cmp(&canonical_bytes(right)))
        });
    }
    ordered.sort_by(|left, right| {
        left.precedence
            .cmp(&right.precedence)
            .then(left.source_id.cmp(&right.source_id))
            .then_with(|| canonical_bytes(left).cmp(&canonical_bytes(right)))
    });
    let mut history = BTreeMap::<String, Vec<V8IntentElement>>::new();
    let mut selected =
        BTreeMap::<String, (V8IntentElement, IntentViewSourceKind, V6Identity, u32, bool)>::new();
    let mut replaced = BTreeMap::<String, Vec<String>>::new();
    let mut conflicts = Vec::new();
    let mut pinned_sources =
        BTreeMap::<V6Identity, BTreeMap<(String, String), BTreeSet<V6Identity>>>::new();

    for source in &ordered {
        for element in &source.elements {
            let id = element.intent_element_id.as_str().to_owned();
            if !matches_pin(element, request.version.as_ref())
                || !matches_pin(element, source.version.as_ref())
            {
                continue;
            }
            if !in_scopes(element, &source.scope, request.scope.as_ref()) {
                continue;
            }
            history.entry(id.clone()).or_default().push(element.clone());
            if let Some(pin) = source_pin(source) {
                pinned_sources
                    .entry(element.intent_element_id.clone())
                    .or_default()
                    .entry(pin)
                    .or_default()
                    .insert(source.source_id.clone());
            }
            let explicitly_pinned =
                matches!(request.version, Some(IntentVersionSelection::Pinned { .. }))
                    || matches!(source.version, Some(IntentVersionSelection::Pinned { .. }));
            if !active_by_default(element, request.include_history) && !explicitly_pinned {
                continue;
            }
            if let Some((_, _, current_source, current_precedence, _)) = selected.get(&id) {
                if *current_precedence == source.precedence {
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
                    continue;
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
                    explicitly_pinned,
                ),
            );
        }
    }

    for (identity, pins) in pinned_sources {
        if pins.len() <= 1 {
            continue;
        }
        let source_ids = pins
            .into_values()
            .flatten()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        add_conflict(
            &mut conflicts,
            IntentViewConflict {
                kind: IntentViewConflictKind::ConflictingPins,
                identity,
                source_ids,
                message: "overlapping sources select conflicting pinned versions".into(),
            },
        )?;
    }

    let mut elements = Vec::new();
    let mut assembly = Vec::new();
    for (id, (element, kind, source_id, precedence, pinned)) in &selected {
        let tombstoned = element.tombstone;
        if !tombstoned {
            elements.push(element.clone());
        }
        let mut replaced_source_ids = replaced.remove(id).unwrap_or_default();
        replaced_source_ids.sort();
        replaced_source_ids.dedup();
        assembly.push(ViewAssemblyEntry {
            intent_element_id: id.clone(),
            selected_revision_id: element.revision_id.to_string(),
            selected_content_witness: element.content_witness.as_ref().map(ToString::to_string),
            selected_source_id: source_id.to_string(),
            selected_source_kind: *kind,
            selected_source_precedence: *precedence,
            selected_lifecycle: element.lifecycle,
            selected_pinned: *pinned,
            replaced_source_ids,
            tombstoned,
        });
    }
    if elements.len() > MAX_V8_ELEMENTS {
        return Err(IntentViewError::TooManyElements {
            total: elements.len(),
            limit: MAX_V8_ELEMENTS,
        });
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
        let seed = (
            request.scope.as_ref(),
            ordered
                .iter()
                .map(|source| (&source.source_id, &source.scope))
                .collect::<Vec<_>>(),
        );
        roots.push(IntentViewRoot {
            root_id: format!("virtual-root:{}", &witness(&seed)[7..]),
            origin: RootOrigin::Virtual,
            element_id: None,
        });
    }
    roots.sort_by(|left, right| left.root_id.cmp(&right.root_id));
    let view_witness = witness(&(
        &ordered,
        elements.clone(),
        &assembly,
        &roots,
        &conflicts,
        request.scope.clone(),
    ));
    Ok(EffectiveIntentView {
        schema_version: V8_INTENT_VIEW_SCHEMA_VERSION,
        sources: ordered,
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

    fn element_with_id(
        identity: &str,
        name: &str,
        revision: &str,
        lifecycle: WorkingIntentLifecycle,
    ) -> V8IntentElement {
        let mut value = element(name, revision, lifecycle);
        value.intent_element_id = id(identity);
        value
    }

    fn pin(element: &V8IntentElement) -> IntentVersionSelection {
        IntentVersionSelection::Pinned {
            revision_id: element.revision_id.clone(),
            witness: element.content_witness.clone().unwrap(),
            object_id: None,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn composition_modes_are_table_driven() {
        struct Case {
            name: &'static str,
            sources: Vec<IntentViewSource>,
            request: IntentViewRequest,
            selected_name: Option<&'static str>,
            history_len: usize,
            replaced_sources: Vec<&'static str>,
            selected_kind: Option<IntentViewSourceKind>,
            selected_pinned: bool,
            tombstoned: bool,
        }

        let accepted = element("accepted", "revision:1", WorkingIntentLifecycle::Accepted);
        let historical = element("historical", "revision:7", WorkingIntentLifecycle::Retired);
        let mut tombstone = element("gone", "revision:2", WorkingIntentLifecycle::Working);
        tombstone.tombstone = true;
        tombstone.content = serde_json::Value::Null;

        let cases = vec![
            Case {
                name: "empty view",
                sources: Vec::new(),
                request: IntentViewRequest::default(),
                selected_name: None,
                history_len: 0,
                replaced_sources: Vec::new(),
                selected_kind: None,
                selected_pinned: false,
                tombstoned: false,
            },
            Case {
                name: "working only",
                sources: vec![source(
                    "working",
                    0,
                    vec![element(
                        "working",
                        "revision:1",
                        WorkingIntentLifecycle::Working,
                    )],
                    IntentViewSourceKind::Working,
                )],
                request: IntentViewRequest::default(),
                selected_name: Some("working"),
                history_len: 1,
                replaced_sources: Vec::new(),
                selected_kind: Some(IntentViewSourceKind::Working),
                selected_pinned: false,
                tombstoned: false,
            },
            Case {
                name: "accepted base only",
                sources: vec![source(
                    "accepted",
                    0,
                    vec![accepted.clone()],
                    IntentViewSourceKind::Accepted,
                )],
                request: IntentViewRequest::default(),
                selected_name: Some("accepted"),
                history_len: 1,
                replaced_sources: Vec::new(),
                selected_kind: Some(IntentViewSourceKind::Accepted),
                selected_pinned: false,
                tombstoned: false,
            },
            Case {
                name: "accepted plus working edit",
                sources: vec![
                    source(
                        "accepted",
                        0,
                        vec![accepted.clone()],
                        IntentViewSourceKind::Accepted,
                    ),
                    source(
                        "working",
                        1,
                        vec![element(
                            "working",
                            "revision:2",
                            WorkingIntentLifecycle::Working,
                        )],
                        IntentViewSourceKind::Working,
                    ),
                ],
                request: IntentViewRequest::default(),
                selected_name: Some("working"),
                history_len: 2,
                replaced_sources: vec!["accepted"],
                selected_kind: Some(IntentViewSourceKind::Working),
                selected_pinned: false,
                tombstoned: false,
            },
            Case {
                name: "imported plus local edit",
                sources: vec![
                    source(
                        "imported",
                        0,
                        vec![element(
                            "imported",
                            "revision:1",
                            WorkingIntentLifecycle::Proposed,
                        )],
                        IntentViewSourceKind::Imported,
                    ),
                    source(
                        "local",
                        1,
                        vec![element(
                            "local",
                            "revision:2",
                            WorkingIntentLifecycle::Working,
                        )],
                        IntentViewSourceKind::Working,
                    ),
                ],
                request: IntentViewRequest::default(),
                selected_name: Some("local"),
                history_len: 2,
                replaced_sources: vec!["imported"],
                selected_kind: Some(IntentViewSourceKind::Working),
                selected_pinned: false,
                tombstoned: false,
            },
            Case {
                name: "tombstone",
                sources: vec![
                    source(
                        "accepted",
                        0,
                        vec![accepted.clone()],
                        IntentViewSourceKind::Accepted,
                    ),
                    source("working", 1, vec![tombstone], IntentViewSourceKind::Working),
                ],
                request: IntentViewRequest::default(),
                selected_name: None,
                history_len: 2,
                replaced_sources: vec!["accepted"],
                selected_kind: Some(IntentViewSourceKind::Working),
                selected_pinned: false,
                tombstoned: true,
            },
            Case {
                name: "multiple overlays",
                sources: vec![
                    source(
                        "accepted",
                        0,
                        vec![accepted.clone()],
                        IntentViewSourceKind::Accepted,
                    ),
                    source(
                        "working-one",
                        1,
                        vec![element(
                            "edit-one",
                            "revision:2",
                            WorkingIntentLifecycle::Working,
                        )],
                        IntentViewSourceKind::Working,
                    ),
                    source(
                        "working-two",
                        2,
                        vec![element(
                            "edit-two",
                            "revision:3",
                            WorkingIntentLifecycle::Working,
                        )],
                        IntentViewSourceKind::Working,
                    ),
                ],
                request: IntentViewRequest::default(),
                selected_name: Some("edit-two"),
                history_len: 3,
                replaced_sources: vec!["accepted", "working-one"],
                selected_kind: Some(IntentViewSourceKind::Working),
                selected_pinned: false,
                tombstoned: false,
            },
            Case {
                name: "explicit historical pin",
                sources: vec![
                    source(
                        "history",
                        0,
                        vec![historical.clone()],
                        IntentViewSourceKind::Historical,
                    ),
                    source(
                        "working",
                        1,
                        vec![element(
                            "current",
                            "revision:8",
                            WorkingIntentLifecycle::Working,
                        )],
                        IntentViewSourceKind::Working,
                    ),
                ],
                request: IntentViewRequest {
                    version: Some(pin(&historical)),
                    ..IntentViewRequest::default()
                },
                selected_name: Some("historical"),
                history_len: 1,
                replaced_sources: Vec::new(),
                selected_kind: Some(IntentViewSourceKind::Historical),
                selected_pinned: true,
                tombstoned: false,
            },
            Case {
                name: "unknown lifecycle remains readable",
                sources: vec![source(
                    "future",
                    0,
                    vec![element(
                        "future",
                        "revision:9",
                        WorkingIntentLifecycle::Unknown,
                    )],
                    IntentViewSourceKind::Working,
                )],
                request: IntentViewRequest::default(),
                selected_name: Some("future"),
                history_len: 1,
                replaced_sources: Vec::new(),
                selected_kind: Some(IntentViewSourceKind::Working),
                selected_pinned: false,
                tombstoned: false,
            },
        ];

        for case in cases {
            let view = compose_intent_view(&case.sources, &case.request).unwrap_or_else(|error| {
                panic!("{}: {error}", case.name);
            });
            assert_eq!(
                view.elements
                    .first()
                    .and_then(|element| element.name.as_deref()),
                case.selected_name,
                "{}",
                case.name
            );
            assert_eq!(
                view.history.values().map(Vec::len).sum::<usize>(),
                case.history_len,
                "{}",
                case.name
            );
            assert_eq!(
                view.assembly.len(),
                usize::from(case.selected_kind.is_some()),
                "{}",
                case.name
            );
            if let Some(assembly) = view.assembly.first() {
                assert_eq!(
                    Some(assembly.selected_source_kind),
                    case.selected_kind,
                    "{}",
                    case.name
                );
                assert_eq!(
                    assembly.selected_pinned, case.selected_pinned,
                    "{}",
                    case.name
                );
                assert_eq!(assembly.tombstoned, case.tombstoned, "{}", case.name);
                assert_eq!(
                    assembly.replaced_source_ids, case.replaced_sources,
                    "{}",
                    case.name
                );
                assert!(assembly.selected_content_witness.is_some(), "{}", case.name);
            }
            assert_eq!(view.sources.len(), case.sources.len(), "{}", case.name);
            assert_eq!(view.roots.len(), 1, "{}", case.name);
        }
    }

    #[test]
    fn terminal_history_is_default_excluded_and_explicitly_selectable() {
        let retired = element("old", "revision:1", WorkingIntentLifecycle::Retired);
        for (name, request, expected) in [
            ("implicit current", IntentViewRequest::default(), 0),
            (
                "explicit current",
                IntentViewRequest {
                    version: Some(IntentVersionSelection::Current),
                    ..IntentViewRequest::default()
                },
                0,
            ),
            (
                "included history",
                IntentViewRequest {
                    include_history: true,
                    ..IntentViewRequest::default()
                },
                1,
            ),
        ] {
            let view = compose_intent_view(
                &[source(
                    "history",
                    0,
                    vec![retired.clone()],
                    IntentViewSourceKind::Historical,
                )],
                &request,
            )
            .unwrap();
            assert_eq!(view.elements.len(), expected, "{name}");
        }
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
        assert_eq!(
            one.conflicts[0]
                .source_ids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["a", "b"]
        );
    }

    #[test]
    fn conflicting_pins_report_all_sources() {
        let first = element("one", "revision:1", WorkingIntentLifecycle::Accepted);
        let second = element("two", "revision:2", WorkingIntentLifecycle::Accepted);
        let mut accepted = source(
            "accepted",
            0,
            vec![first.clone()],
            IntentViewSourceKind::Accepted,
        );
        accepted.version = Some(pin(&first));
        let mut imported = source(
            "imported",
            1,
            vec![second.clone()],
            IntentViewSourceKind::Imported,
        );
        imported.version = Some(pin(&second));

        let view =
            compose_intent_view(&[imported, accepted], &IntentViewRequest::default()).unwrap();
        let conflict = view
            .conflicts
            .iter()
            .find(|conflict| conflict.kind == IntentViewConflictKind::ConflictingPins)
            .unwrap();
        assert_eq!(
            conflict
                .source_ids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["accepted", "imported"]
        );
        assert!(!view.is_usable());
    }

    #[test]
    fn unavailable_request_and_source_pins_are_typed_errors() {
        let available = element("one", "revision:1", WorkingIntentLifecycle::Working);
        let unavailable = element("two", "revision:2", WorkingIntentLifecycle::Working);
        let request = IntentViewRequest {
            version: Some(pin(&unavailable)),
            ..IntentViewRequest::default()
        };
        assert!(matches!(
            compose_intent_view(
                &[source(
                    "working",
                    0,
                    vec![available],
                    IntentViewSourceKind::Working,
                )],
                &request,
            ),
            Err(IntentViewError::PinnedVersionUnavailable { .. })
        ));

        let mut empty = source(
            "empty-pinned",
            0,
            Vec::new(),
            IntentViewSourceKind::Historical,
        );
        empty.version = Some(pin(&unavailable));
        assert!(matches!(
            compose_intent_view(&[empty], &IntentViewRequest::default()),
            Err(IntentViewError::PinnedVersionUnavailable { .. })
        ));
    }

    #[test]
    fn source_and_request_scopes_intersect_across_every_dimension() {
        let project = elements_schema::ProjectId::new("project:service").unwrap();
        let repository = id("repository:service");
        let mut first = element_with_id(
            "intent:first",
            "first",
            "revision:1",
            WorkingIntentLifecycle::Working,
        );
        first.repo_relative_path = Some(id("src/first.rs"));
        first.project_id = Some(project.clone());
        first.scope.repository = Some(repository.clone());
        let mut second = element_with_id(
            "intent:second",
            "second",
            "revision:2",
            WorkingIntentLifecycle::Working,
        );
        second.repo_relative_path = Some(id("src/second.rs"));
        second.project_id = Some(project.clone());
        second.scope.repository = Some(repository.clone());
        let mut scoped = source(
            "working",
            0,
            vec![first, second],
            IntentViewSourceKind::Working,
        );
        scoped.scope = IntentScope {
            element_ids: vec![id("intent:first"), id("intent:second")],
            path_patterns: vec![id("src/**")],
            repository: Some(repository.clone()),
            project_id: Some(project.clone()),
        };

        let selected = compose_intent_view(
            &[scoped.clone()],
            &IntentViewRequest {
                scope: Some(IntentScope {
                    element_ids: vec![id("intent:second")],
                    path_patterns: vec![id("src/second.rs")],
                    repository: Some(repository.clone()),
                    project_id: Some(project.clone()),
                }),
                ..IntentViewRequest::default()
            },
        )
        .unwrap();
        assert_eq!(selected.elements.len(), 1);
        assert_eq!(selected.elements[0].intent_element_id, id("intent:second"));

        let mut contextual = scoped.clone();
        for element in &mut contextual.elements {
            element.project_id = None;
            element.scope.repository = None;
        }
        let selected_from_source_context = compose_intent_view(
            &[contextual],
            &IntentViewRequest {
                scope: Some(IntentScope {
                    element_ids: vec![id("intent:second")],
                    repository: Some(repository),
                    project_id: Some(project),
                    ..IntentScope::default()
                }),
                ..IntentViewRequest::default()
            },
        )
        .unwrap();
        assert_eq!(selected_from_source_context.elements.len(), 1);

        scoped.scope.element_ids = vec![id("intent:first")];
        let disjoint = compose_intent_view(
            &[scoped.clone()],
            &IntentViewRequest {
                scope: Some(IntentScope {
                    element_ids: vec![id("intent:second")],
                    ..IntentScope::default()
                }),
                ..IntentViewRequest::default()
            },
        )
        .unwrap();
        assert!(disjoint.elements.is_empty());

        let wrong_repository = compose_intent_view(
            &[scoped],
            &IntentViewRequest {
                scope: Some(IntentScope {
                    repository: Some(id("repository:other")),
                    ..IntentScope::default()
                }),
                ..IntentViewRequest::default()
            },
        )
        .unwrap();
        assert!(wrong_repository.elements.is_empty());
    }

    #[test]
    fn canonical_source_and_element_order_produces_one_view() {
        let base = source(
            "base",
            0,
            vec![
                element_with_id(
                    "intent:second",
                    "second",
                    "revision:2",
                    WorkingIntentLifecycle::Accepted,
                ),
                element_with_id(
                    "intent:first",
                    "first",
                    "revision:1",
                    WorkingIntentLifecycle::Accepted,
                ),
            ],
            IntentViewSourceKind::Accepted,
        );
        let overlay = source(
            "overlay",
            1,
            vec![
                element_with_id(
                    "intent:third",
                    "third",
                    "revision:4",
                    WorkingIntentLifecycle::Working,
                ),
                element_with_id(
                    "intent:first",
                    "edited",
                    "revision:3",
                    WorkingIntentLifecycle::Working,
                ),
            ],
            IntentViewSourceKind::Working,
        );
        let first = compose_intent_view(
            &[base.clone(), overlay.clone()],
            &IntentViewRequest::default(),
        )
        .unwrap();
        let mut reversed_base = base;
        reversed_base.elements.reverse();
        let mut reversed_overlay = overlay;
        reversed_overlay.elements.reverse();
        let second = compose_intent_view(
            &[reversed_overlay, reversed_base],
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first
                .sources
                .iter()
                .map(|source| source.source_id.to_string())
                .collect::<Vec<_>>(),
            vec!["base", "overlay"]
        );
    }

    #[test]
    fn selected_element_overflow_has_its_own_typed_cause() {
        let mut elements = (0..=MAX_V8_ELEMENTS)
            .map(|index| {
                element_with_id(
                    &format!("intent:overflow:{index}"),
                    "overflow",
                    &format!("revision:overflow:{index}"),
                    WorkingIntentLifecycle::Working,
                )
            })
            .collect::<Vec<_>>();
        let remainder = elements.split_off(MAX_V8_ELEMENTS / 2);
        let error = compose_intent_view(
            &[
                source("first", 0, elements, IntentViewSourceKind::Working),
                source("second", 0, remainder, IntentViewSourceKind::Working),
            ],
            &IntentViewRequest::default(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            IntentViewError::TooManyElements {
                total: MAX_V8_ELEMENTS + 1,
                limit: MAX_V8_ELEMENTS,
            }
        );
    }

    #[test]
    fn missing_root_gets_deterministic_virtual_root() {
        let source = source(
            "working",
            0,
            vec![element("x", "revision:1", WorkingIntentLifecycle::Working)],
            IntentViewSourceKind::Working,
        );
        let view =
            compose_intent_view(std::slice::from_ref(&source), &IntentViewRequest::default())
                .unwrap();
        let repeated = compose_intent_view(&[source], &IntentViewRequest::default()).unwrap();
        assert_eq!(view.roots[0].origin, RootOrigin::Virtual);
        assert!(view.roots[0].root_id.starts_with("virtual-root:"));
        assert_eq!(view.roots, repeated.roots);
    }

    #[test]
    fn multiple_roots_and_disconnected_fragments_remain_evaluable() {
        let mut first_root = element_with_id(
            "intent:root-a",
            "root-a",
            "revision:1",
            WorkingIntentLifecycle::Working,
        );
        first_root.explicit_root = true;
        let mut second_root = element_with_id(
            "intent:root-b",
            "root-b",
            "revision:2",
            WorkingIntentLifecycle::Working,
        );
        second_root.explicit_root = true;
        let mut fragment = element_with_id(
            "intent:fragment",
            "fragment",
            "revision:3",
            WorkingIntentLifecycle::Working,
        );
        fragment.parent_id = Some(id("intent:missing"));
        let view = compose_intent_view(
            &[source(
                "working",
                0,
                vec![first_root, second_root, fragment],
                IntentViewSourceKind::Working,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(view.elements.len(), 3);
        assert_eq!(view.roots.len(), 2);
        let structure = view.containment_structure(&[]);
        assert!(
            structure
                .findings
                .iter()
                .any(|finding| { finding.kind == IntentStructureFindingKind::MultipleRoots })
        );
        assert!(
            structure.findings.iter().any(|finding| {
                finding.kind == IntentStructureFindingKind::DisconnectedFragment
            })
        );
    }

    #[test]
    fn containment_keeps_authored_paths_and_distinguishes_root_binding() {
        let mut root = element("root", "revision:1", WorkingIntentLifecycle::Working);
        root.intent_element_id = id("intent:root");
        root.explicit_root = true;
        root.repo_relative_path = Some(id("./src"));
        let mut child = element("child", "revision:2", WorkingIntentLifecycle::Working);
        child.intent_element_id = id("intent:child");
        child.parent_id = Some(id("intent:root"));
        child.repo_relative_path = Some(id("src//service.py"));
        let view = compose_intent_view(
            &[source(
                "working",
                1,
                vec![root, child],
                IntentViewSourceKind::Working,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap();
        let structure = view.containment_structure(&[id("intent:root")]);
        assert_eq!(structure.root_binding, RootBindingConfidence::Exact);
        let child_evidence = structure
            .evidence
            .iter()
            .find(|evidence| evidence.child_id == "intent:child")
            .unwrap();
        assert_eq!(child_evidence.source, ContainmentEvidenceSource::Authored);
        assert_eq!(child_evidence.raw_path.as_deref(), Some("src//service.py"));
        assert_eq!(
            child_evidence.normalized_path.as_deref(),
            Some("src/service.py")
        );
        assert!(
            structure
                .evidence
                .iter()
                .any(|evidence| evidence.child_id == "intent:root"
                    && evidence.normalized_parent_id.is_none())
        );
    }

    #[test]
    fn rootless_binding_is_inferred_or_ambiguous_without_blocking_view() {
        let rootless = compose_intent_view(
            &[source(
                "working",
                1,
                vec![element(
                    "one",
                    "revision:one",
                    WorkingIntentLifecycle::Working,
                )],
                IntentViewSourceKind::Working,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(
            rootless
                .containment_structure(&[id("observed:root")])
                .root_binding,
            RootBindingConfidence::Inferred
        );
        let ambiguous = rootless.containment_structure(&[id("a"), id("b")]);
        assert_eq!(ambiguous.root_binding, RootBindingConfidence::Ambiguous);
        assert!(
            ambiguous
                .findings
                .iter()
                .any(|finding| finding.kind == IntentStructureFindingKind::AmbiguousRootBinding)
        );
    }

    #[test]
    fn unknown_parents_and_cycles_are_typed_structural_findings() {
        let mut left = element("left", "revision:a", WorkingIntentLifecycle::Working);
        left.intent_element_id = id("intent:left");
        left.parent_id = Some(id("intent:right"));
        let mut right = element("right", "revision:b", WorkingIntentLifecycle::Working);
        right.intent_element_id = id("intent:right");
        right.parent_id = Some(id("intent:left"));
        let cycle = compose_intent_view(
            &[source(
                "working",
                1,
                vec![left, right],
                IntentViewSourceKind::Working,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap()
        .containment_structure(&[]);
        assert!(
            cycle
                .findings
                .iter()
                .any(|finding| finding.kind == IntentStructureFindingKind::ContainmentCycle)
        );

        let mut unknown = element("unknown", "revision:3", WorkingIntentLifecycle::Working);
        unknown.intent_element_id = id("intent:unknown");
        unknown.parent_id = Some(id("intent:missing"));
        let structure = compose_intent_view(
            &[source(
                "working",
                1,
                vec![unknown],
                IntentViewSourceKind::Working,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap()
        .containment_structure(&[]);
        assert!(
            structure
                .findings
                .iter()
                .any(|finding| finding.kind == IntentStructureFindingKind::UnknownParent)
        );
    }
}
