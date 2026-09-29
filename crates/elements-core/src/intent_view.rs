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
    IntentViewSource, IntentViewSourceKind, MAX_V8_CANDIDATES, MAX_V8_CONFLICTS, MAX_V8_ELEMENTS,
    RootOrigin, V6Identity, V8_INTENT_VIEW_SCHEMA_VERSION, V8IntentElement, V8ValidationReport,
    WorkingIntentLifecycle, validate_v8_intent_sources,
};
use serde::{Deserialize, Serialize};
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentEvidenceSource {
    Authored,
    Inferred,
    Virtual,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootBindingConfidence {
    Exact,
    Inferred,
    Ambiguous,
    Indeterminate,
}

/// Maximum number of typed structural findings returned by one analysis.
pub const MAX_INTENT_STRUCTURE_FINDINGS: usize = MAX_V8_CONFLICTS;
/// Maximum related identities retained on one structural finding.
pub const MAX_INTENT_STRUCTURE_RELATED_IDS: usize = MAX_V8_CANDIDATES;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExplicitRootBinding {
    pub intent_root_id: V6Identity,
    pub observed_root_id: V6Identity,
}

/// Root evidence supplied by an observation adapter. Explicit bindings are
/// reviewed identity pairs. Candidates are repository-scoped roots from which
/// a live view may infer a binding only when the choice is unique.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct RootBindingInput {
    pub explicit: Vec<ExplicitRootBinding>,
    pub observed_candidates: Vec<V6Identity>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootBindingEvidenceSource {
    Explicit,
    RepositoryInference,
    Correspondence,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RootBindingEvidence {
    pub intent_root_id: String,
    pub observed_root_id: String,
    pub confidence: RootBindingConfidence,
    pub source: RootBindingEvidenceSource,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStructureFindingKind {
    MultipleRoots,
    UnknownParent,
    ContainmentCycle,
    DisconnectedFragment,
    AmbiguousRootBinding,
    IndeterminateRootBinding,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IntentStructureFinding {
    pub kind: IntentStructureFindingKind,
    pub element_ids: Vec<String>,
    pub element_ids_truncated: bool,
    pub message: String,
}

/// Raw and normalized path evidence are retained together.  The normalized
/// path is only a comparison aid and never replaces authored bytes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ContainmentEvidence {
    pub child_id: String,
    pub raw_parent_id: Option<String>,
    pub normalized_parent_id: Option<String>,
    pub raw_path: Option<String>,
    pub normalized_path: Option<String>,
    pub source: ContainmentEvidenceSource,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IntentViewStructure {
    pub roots: Vec<IntentViewRoot>,
    pub root_binding: RootBindingConfidence,
    pub root_bindings: Vec<RootBindingEvidence>,
    pub evidence: Vec<ContainmentEvidence>,
    pub findings: Vec<IntentStructureFinding>,
    pub total_findings: usize,
    pub findings_truncated: bool,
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

    /// Recomputes the canonical witness over this view's effective content.
    ///
    /// This deliberately excludes `history`, which is explanatory source
    /// history rather than selected effective content, and `view_witness`
    /// itself. Durable containers that retain history should bind it with
    /// their own whole-object identity in addition to this witness.
    #[must_use]
    pub fn expected_view_witness(&self) -> String {
        witness(&(
            &self.sources,
            &self.elements,
            &self.assembly,
            &self.roots,
            &self.conflicts,
            &self.scope,
        ))
    }

    /// Analyze containment for this selected view without creating or
    /// persisting parentage.  Correspondence callers may use the independent
    /// element results even when this report contains structural findings.
    #[must_use]
    pub fn containment_structure(&self, observed_root_ids: &[V6Identity]) -> IntentViewStructure {
        analyze_intent_containment(
            self,
            &RootBindingInput {
                explicit: Vec::new(),
                observed_candidates: observed_root_ids.to_vec(),
            },
        )
    }

    /// Analyze containment with distinct explicit binding records and
    /// repository-scoped inference candidates.
    #[must_use]
    pub fn containment_structure_with_bindings(
        &self,
        bindings: &RootBindingInput,
    ) -> IntentViewStructure {
        analyze_intent_containment(self, bindings)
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
    binding_input: &RootBindingInput,
) -> IntentViewStructure {
    let mut findings = Vec::new();
    let mut total_findings = 0_usize;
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
        record_structure_finding(
            &mut findings,
            &mut total_findings,
            IntentStructureFindingKind::MultipleRoots,
            explicit_roots.clone(),
            "selected view contains multiple explicit roots",
        );
    }
    let virtual_root = view
        .roots
        .iter()
        .find(|root| root.origin == RootOrigin::Virtual)
        .map(|root| root.root_id.clone());
    let selected_root_ids = view
        .roots
        .iter()
        .map(|root| root.root_id.clone())
        .collect::<BTreeSet<_>>();
    let (binding, root_bindings) = analyze_root_bindings(
        &explicit_roots,
        virtual_root.as_deref(),
        binding_input,
        &mut findings,
        &mut total_findings,
    );
    for element in &view.elements {
        let child_id = element.intent_element_id.to_string();
        let (normalized_parent_id, source) = if let Some(parent) = &element.parent_id {
            if ids.contains(parent.as_str()) {
                (
                    Some(parent.to_string()),
                    ContainmentEvidenceSource::Authored,
                )
            } else {
                record_structure_finding(
                    &mut findings,
                    &mut total_findings,
                    IntentStructureFindingKind::UnknownParent,
                    vec![child_id.clone(), parent.to_string()],
                    "authored parent is not present in the selected view",
                );
                (None, ContainmentEvidenceSource::Authored)
            }
        } else if element.explicit_root {
            (None, ContainmentEvidenceSource::Authored)
        } else if explicit_roots.len() == 1 {
            (
                explicit_roots.first().cloned(),
                ContainmentEvidenceSource::Inferred,
            )
        } else if explicit_roots.len() > 1 {
            (None, ContainmentEvidenceSource::Inferred)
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
    record_containment_cycles(&ids, &parents, &mut findings, &mut total_findings);
    let roots = view.roots.clone();
    let disconnected = disconnected_elements(&evidence, &selected_root_ids);
    if !disconnected.is_empty() {
        record_structure_finding(
            &mut findings,
            &mut total_findings,
            IntentStructureFindingKind::DisconnectedFragment,
            disconnected,
            "fragment has no unambiguous path to a selected root",
        );
    }
    IntentViewStructure {
        roots,
        root_binding: binding,
        root_bindings,
        evidence,
        findings,
        total_findings,
        findings_truncated: total_findings > MAX_INTENT_STRUCTURE_FINDINGS,
    }
}

fn record_structure_finding(
    findings: &mut Vec<IntentStructureFinding>,
    total_findings: &mut usize,
    kind: IntentStructureFindingKind,
    mut element_ids: Vec<String>,
    message: &str,
) {
    *total_findings = total_findings.saturating_add(1);
    if findings.len() >= MAX_INTENT_STRUCTURE_FINDINGS {
        return;
    }
    element_ids.sort();
    element_ids.dedup();
    let element_ids_truncated = element_ids.len() > MAX_INTENT_STRUCTURE_RELATED_IDS;
    element_ids.truncate(MAX_INTENT_STRUCTURE_RELATED_IDS);
    findings.push(IntentStructureFinding {
        kind,
        element_ids,
        element_ids_truncated,
        message: message.into(),
    });
}

#[allow(clippy::too_many_lines)]
fn analyze_root_bindings(
    explicit_roots: &[String],
    virtual_root: Option<&str>,
    binding_input: &RootBindingInput,
    findings: &mut Vec<IntentStructureFinding>,
    total_findings: &mut usize,
) -> (RootBindingConfidence, Vec<RootBindingEvidence>) {
    let explicit_root_set = explicit_roots
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let explicit_overflow = binding_input.explicit.len() > MAX_V8_ELEMENTS;
    let mut supplied = binding_input
        .explicit
        .iter()
        .take(MAX_V8_ELEMENTS)
        .cloned()
        .collect::<Vec<_>>();
    supplied.sort_by(|left, right| {
        left.intent_root_id
            .cmp(&right.intent_root_id)
            .then(left.observed_root_id.cmp(&right.observed_root_id))
    });
    supplied.dedup();
    let supplied_count = supplied.len();
    let valid = supplied
        .into_iter()
        .filter(|binding| explicit_root_set.contains(binding.intent_root_id.as_str()))
        .collect::<Vec<_>>();
    if explicit_overflow || valid.len() != supplied_count {
        record_structure_finding(
            findings,
            total_findings,
            IntentStructureFindingKind::AmbiguousRootBinding,
            binding_input
                .explicit
                .iter()
                .map(|binding| binding.intent_root_id.to_string())
                .collect(),
            "explicit binding input exceeds its bound or references a root outside the selected view",
        );
    }
    if !valid.is_empty() {
        let by_intent =
            valid
                .iter()
                .fold(BTreeMap::<&str, BTreeSet<&str>>::new(), |mut map, item| {
                    map.entry(item.intent_root_id.as_str())
                        .or_default()
                        .insert(item.observed_root_id.as_str());
                    map
                });
        let by_observed =
            valid
                .iter()
                .fold(BTreeMap::<&str, BTreeSet<&str>>::new(), |mut map, item| {
                    map.entry(item.observed_root_id.as_str())
                        .or_default()
                        .insert(item.intent_root_id.as_str());
                    map
                });
        let exact = !explicit_overflow
            && valid.len() == supplied_count
            && by_intent.len() == explicit_roots.len()
            && by_intent.values().all(|observed| observed.len() == 1)
            && by_observed.values().all(|intent| intent.len() == 1);
        if !exact {
            record_structure_finding(
                findings,
                total_findings,
                IntentStructureFindingKind::AmbiguousRootBinding,
                explicit_roots.to_vec(),
                "explicit root bindings are incomplete or conflicting",
            );
        }
        return (
            if exact {
                RootBindingConfidence::Exact
            } else {
                RootBindingConfidence::Ambiguous
            },
            valid
                .into_iter()
                .map(|binding| RootBindingEvidence {
                    intent_root_id: binding.intent_root_id.to_string(),
                    observed_root_id: binding.observed_root_id.to_string(),
                    confidence: RootBindingConfidence::Exact,
                    source: RootBindingEvidenceSource::Explicit,
                })
                .collect(),
        );
    }

    let mut candidates = BTreeSet::new();
    for candidate in &binding_input.observed_candidates {
        candidates.insert(candidate.to_string());
        if candidates.len() > MAX_V8_CANDIDATES {
            break;
        }
    }
    let intent_root = if explicit_roots.len() == 1 {
        explicit_roots.first().map(String::as_str)
    } else if explicit_roots.is_empty() {
        virtual_root
    } else {
        None
    };
    if let (Some(intent_root), 1) = (intent_root, candidates.len()) {
        return (
            RootBindingConfidence::Inferred,
            vec![RootBindingEvidence {
                intent_root_id: intent_root.into(),
                observed_root_id: candidates.iter().next().cloned().unwrap_or_default(),
                confidence: RootBindingConfidence::Inferred,
                source: RootBindingEvidenceSource::RepositoryInference,
            }],
        );
    }
    if candidates.len() > 1 || (explicit_roots.len() > 1 && !candidates.is_empty()) {
        record_structure_finding(
            findings,
            total_findings,
            IntentStructureFindingKind::AmbiguousRootBinding,
            explicit_roots.to_vec(),
            "selected roots do not have one unique repository-scoped observed binding",
        );
        (RootBindingConfidence::Ambiguous, Vec::new())
    } else {
        (RootBindingConfidence::Indeterminate, Vec::new())
    }
}

fn record_containment_cycles(
    ids: &BTreeSet<String>,
    parents: &BTreeMap<&str, &str>,
    findings: &mut Vec<IntentStructureFinding>,
    total_findings: &mut usize,
) {
    let mut complete = BTreeSet::<String>::new();
    for start in ids {
        if complete.contains(start) {
            continue;
        }
        let mut path = Vec::<String>::new();
        let mut positions = BTreeMap::<String, usize>::new();
        let mut current = start.as_str();
        while ids.contains(current) && !complete.contains(current) {
            if let Some(index) = positions.get(current).copied() {
                record_structure_finding(
                    findings,
                    total_findings,
                    IntentStructureFindingKind::ContainmentCycle,
                    path[index..].to_vec(),
                    "authored containment contains a cycle",
                );
                break;
            }
            positions.insert(current.to_owned(), path.len());
            path.push(current.to_owned());
            let Some(parent) = parents.get(current) else {
                break;
            };
            current = parent;
        }
        complete.extend(path);
    }
}

fn disconnected_elements(
    evidence: &[ContainmentEvidence],
    roots: &BTreeSet<String>,
) -> Vec<String> {
    let by_child = evidence
        .iter()
        .map(|item| (item.child_id.as_str(), item))
        .collect::<BTreeMap<_, _>>();
    let mut connected = BTreeMap::<String, bool>::new();
    for item in evidence {
        if connected.contains_key(&item.child_id) {
            continue;
        }
        let mut path = Vec::<String>::new();
        let mut local = BTreeSet::<String>::new();
        let mut current = item.child_id.as_str();
        let result = loop {
            if roots.contains(current) {
                break true;
            }
            if let Some(value) = connected.get(current) {
                break *value;
            }
            if !local.insert(current.to_owned()) {
                break false;
            }
            path.push(current.to_owned());
            let Some(next) = by_child
                .get(current)
                .and_then(|entry| entry.normalized_parent_id.as_deref())
            else {
                break false;
            };
            current = next;
        };
        for id in path {
            connected.insert(id, result);
        }
    }
    evidence
        .iter()
        .filter(|item| {
            !roots.contains(&item.child_id)
                && !connected.get(&item.child_id).copied().unwrap_or(false)
        })
        .map(|item| item.child_id.clone())
        .collect()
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
    compose_intent_view_with_limit(sources, request, Some(MAX_V8_ELEMENTS))
}

/// Compose a complete immutable view for engine-owned pin materialization.
///
/// This keeps the same source ordering, selection, conflict, scope, history,
/// assembly, and witness rules as [`compose_intent_view`].  Only the transport
/// collection bound is relaxed: the returned view is intentionally retained
/// as a complete pin, while ordinary session projections remain bounded.
///
/// # Errors
/// Returns the same validation, pin-availability, conflict, and selection
/// errors as [`compose_intent_view`].
pub fn compose_intent_view_for_pin(
    sources: &[IntentViewSource],
    request: &IntentViewRequest,
) -> Result<EffectiveIntentView, IntentViewError> {
    compose_intent_view_with_limit(sources, request, None)
}

fn validate_sources(
    sources: &[IntentViewSource],
    allow_large_elements: bool,
) -> V8ValidationReport {
    let mut validation = validate_v8_intent_sources(sources);
    if allow_large_elements {
        validation
            .issues
            .retain(|issue| !(issue.code == "v8.bound_exceeded" && issue.field == "elements"));
    }
    validation
}

#[allow(clippy::too_many_lines)]
fn compose_intent_view_with_limit(
    sources: &[IntentViewSource],
    request: &IntentViewRequest,
    max_elements: Option<usize>,
) -> Result<EffectiveIntentView, IntentViewError> {
    let validation = validate_sources(sources, max_elements.is_none());
    if !validation.is_valid() {
        return Err(IntentViewError::InvalidInput(validation));
    }
    validate_pins(sources, request)?;

    let mut ordered = sources.to_vec();
    for source in &mut ordered {
        source.elements.sort_by(|left, right| {
            left.intent_element_id
                .cmp(&right.intent_element_id)
                .then(left.recorded_at.cmp(&right.recorded_at))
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
                    // Accepted and historical sources may carry an immutable
                    // revision history for one stable identity. Their
                    // deterministic retained order selects the latest active
                    // revision while preserving every revision in `history`.
                    if *current_source == source.source_id
                        && matches!(
                            source.kind,
                            IntentViewSourceKind::Accepted | IntentViewSourceKind::Historical
                        )
                    {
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
                        continue;
                    }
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
    if let Some(limit) = max_elements
        && elements.len() > limit
    {
        return Err(IntentViewError::TooManyElements {
            total: elements.len(),
            limit,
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
    let mut view = EffectiveIntentView {
        schema_version: V8_INTENT_VIEW_SCHEMA_VERSION,
        sources: ordered,
        elements,
        history,
        assembly,
        conflicts,
        roots,
        scope: request.scope.clone(),
        view_witness: String::new(),
    };
    view.view_witness = view.expected_view_witness();
    Ok(view)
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
            observed_kind: None,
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
        let unbounded = compose_intent_view_for_pin(
            &[base.clone(), overlay.clone()],
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(first, unbounded);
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
    fn pin_compositor_relaxes_only_the_collection_bound() {
        let mut elements = (0..=MAX_V8_ELEMENTS)
            .map(|index| {
                element_with_id(
                    &format!("intent:large:{index:04}"),
                    "large",
                    &format!("revision:large:{index:04}"),
                    WorkingIntentLifecycle::Accepted,
                )
            })
            .collect::<Vec<_>>();
        elements[0].explicit_root = true;
        let source = source("accepted", 0, elements, IntentViewSourceKind::Accepted);

        let bounded =
            compose_intent_view(std::slice::from_ref(&source), &IntentViewRequest::default())
                .unwrap_err();
        assert!(matches!(bounded, IntentViewError::InvalidInput(_)));

        let mut invalid_source = source.clone();
        invalid_source.elements[1].record_type = "invalid_record".into();
        assert!(matches!(
            compose_intent_view_for_pin(
                std::slice::from_ref(&invalid_source),
                &IntentViewRequest::default(),
            ),
            Err(IntentViewError::InvalidInput(_))
        ));

        let unbounded = compose_intent_view_for_pin(
            std::slice::from_ref(&source),
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(unbounded.elements.len(), MAX_V8_ELEMENTS + 1);
        assert_eq!(unbounded.sources[0].elements.len(), MAX_V8_ELEMENTS + 1);
        assert_eq!(unbounded.assembly.len(), MAX_V8_ELEMENTS + 1);
    }

    #[test]
    fn pin_compositor_preserves_large_scoped_history_and_tombstones() {
        let mut elements = (0..=MAX_V8_ELEMENTS)
            .map(|index| {
                element_with_id(
                    &format!("intent:outside:{index:04}"),
                    "outside",
                    &format!("revision:outside:{index:04}"),
                    WorkingIntentLifecycle::Accepted,
                )
            })
            .collect::<Vec<_>>();
        let mut previous = element_with_id(
            "intent:scoped",
            "previous",
            "revision:scoped:1",
            WorkingIntentLifecycle::Accepted,
        );
        previous.repo_relative_path = Some(id("src/selected/item.rs"));
        previous.recorded_at = "2026-09-01T00:00:00Z".into();
        let mut tombstone = previous.clone();
        tombstone.revision_id = id("revision:scoped:2");
        tombstone.recorded_at = "2026-09-02T00:00:00Z".into();
        tombstone.lifecycle = WorkingIntentLifecycle::Retired;
        tombstone.tombstone = true;
        tombstone.content = serde_json::Value::Null;
        elements.extend([previous, tombstone]);
        let source = source("accepted", 0, elements, IntentViewSourceKind::Accepted);
        let request = IntentViewRequest {
            scope: Some(IntentScope {
                path_patterns: vec![id("src/selected/*")],
                ..IntentScope::default()
            }),
            include_history: true,
            ..IntentViewRequest::default()
        };

        let view = compose_intent_view_for_pin(std::slice::from_ref(&source), &request).unwrap();
        assert_eq!(view.sources[0].elements.len(), MAX_V8_ELEMENTS + 3);
        assert!(view.elements.is_empty());
        assert_eq!(view.history["intent:scoped"].len(), 2);
        assert!(view.history["intent:scoped"][1].tombstone);
        assert_eq!(view.assembly.len(), 1);
        assert!(view.assembly[0].tombstoned);
        assert_eq!(view.scope, request.scope);

        let mut reversed = source;
        reversed.elements.reverse();
        let repeated = compose_intent_view_for_pin(&[reversed], &request).unwrap();
        assert_eq!(view, repeated);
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
        fragment.parent_id = None;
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
        assert_eq!(
            structure
                .evidence
                .iter()
                .find(|evidence| evidence.child_id == "intent:fragment")
                .unwrap()
                .normalized_parent_id,
            None,
            "a parentless fragment must not be attached to an arbitrary explicit root"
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
        let structure = view.containment_structure_with_bindings(&RootBindingInput {
            explicit: vec![ExplicitRootBinding {
                intent_root_id: id("intent:root"),
                observed_root_id: id("observed:codebase"),
            }],
            observed_candidates: vec![id("observed:codebase")],
        });
        assert_eq!(structure.root_binding, RootBindingConfidence::Exact);
        assert_eq!(
            structure.root_bindings[0].source,
            RootBindingEvidenceSource::Explicit
        );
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
        assert!(
            !structure.findings.iter().any(|finding| {
                finding.kind == IntentStructureFindingKind::DisconnectedFragment
            })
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
    fn explicit_intent_root_with_unique_observed_candidate_is_inferred_not_exact() {
        let mut root = element_with_id(
            "intent:root",
            "root",
            "revision:1",
            WorkingIntentLifecycle::Working,
        );
        root.explicit_root = true;
        let view = compose_intent_view(
            &[source(
                "working",
                1,
                vec![root],
                IntentViewSourceKind::Working,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap();
        let inferred = view.containment_structure(&[id("observed:root")]);
        assert_eq!(inferred.root_binding, RootBindingConfidence::Inferred);
        assert_eq!(
            inferred.root_bindings[0].source,
            RootBindingEvidenceSource::RepositoryInference
        );
        let equal_identity_is_still_inferred = view.containment_structure(&[id("intent:root")]);
        assert_eq!(
            equal_identity_is_still_inferred.root_binding,
            RootBindingConfidence::Inferred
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
        assert_eq!(
            cycle
                .findings
                .iter()
                .filter(|finding| finding.kind == IntentStructureFindingKind::ContainmentCycle)
                .count(),
            1,
            "one authored cycle is reported once rather than once per start node"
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
        let evidence = structure
            .evidence
            .iter()
            .find(|evidence| evidence.child_id == "intent:unknown")
            .unwrap();
        assert_eq!(evidence.raw_parent_id.as_deref(), Some("intent:missing"));
        assert_eq!(evidence.normalized_parent_id, None);
        assert_eq!(evidence.source, ContainmentEvidenceSource::Authored);
    }

    #[test]
    fn cycle_findings_are_deduplicated_and_bounded() {
        let mut elements = Vec::new();
        for index in 0..=MAX_INTENT_STRUCTURE_FINDINGS {
            let left_id = format!("intent:cycle:{index}:left");
            let right_id = format!("intent:cycle:{index}:right");
            let mut left = element_with_id(
                &left_id,
                "left",
                &format!("revision:cycle:{index}:1"),
                WorkingIntentLifecycle::Working,
            );
            let mut right = element_with_id(
                &right_id,
                "right",
                &format!("revision:cycle:{index}:2"),
                WorkingIntentLifecycle::Working,
            );
            left.parent_id = Some(id(&right_id));
            right.parent_id = Some(id(&left_id));
            elements.extend([left, right]);
        }
        let structure = compose_intent_view(
            &[source(
                "working",
                1,
                elements,
                IntentViewSourceKind::Working,
            )],
            &IntentViewRequest::default(),
        )
        .unwrap()
        .containment_structure(&[]);
        assert_eq!(structure.findings.len(), MAX_INTENT_STRUCTURE_FINDINGS);
        assert!(structure.total_findings > structure.findings.len());
        assert!(structure.findings_truncated);
        assert!(
            structure
                .findings
                .iter()
                .all(|finding| { finding.element_ids.len() <= MAX_INTENT_STRUCTURE_RELATED_IDS })
        );
    }

    #[test]
    fn pinned_accepted_root_history_retains_explicit_binding_semantics() {
        let mut accepted = element_with_id(
            "intent:root",
            "accepted root",
            "revision:accepted:1",
            WorkingIntentLifecycle::Accepted,
        );
        accepted.explicit_root = true;
        let accepted_pin = pin(&accepted);
        let mut working = accepted.clone();
        working.revision_id = id("revision:working:2");
        working.content_witness = Some(witness('b'));
        working.lifecycle = WorkingIntentLifecycle::Working;
        working.name = Some("working root".into());
        let view = compose_intent_view(
            &[
                source(
                    "accepted",
                    0,
                    vec![accepted.clone()],
                    IntentViewSourceKind::Accepted,
                ),
                source("working", 1, vec![working], IntentViewSourceKind::Working),
            ],
            &IntentViewRequest {
                version: Some(accepted_pin),
                ..IntentViewRequest::default()
            },
        )
        .unwrap();
        assert_eq!(view.elements, [accepted]);
        let structure = view.containment_structure_with_bindings(&RootBindingInput {
            explicit: vec![ExplicitRootBinding {
                intent_root_id: id("intent:root"),
                observed_root_id: id("observed:accepted-root"),
            }],
            observed_candidates: Vec::new(),
        });
        assert_eq!(structure.root_binding, RootBindingConfidence::Exact);
        assert_eq!(structure.roots[0].origin, RootOrigin::Explicit);
    }
}
